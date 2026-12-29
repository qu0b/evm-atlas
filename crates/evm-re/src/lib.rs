pub mod analysis;
pub mod cfa;
pub mod cfg;
pub mod disasm;
pub mod emit;
pub mod ir;
pub mod metadata;
pub mod opcode;
mod passes;
pub mod pipeline;
pub mod proxy;
pub mod selector;

pub use analysis::ContractAnalysis;

use crate::pipeline::{Cx, Pipeline, assert_usable};
use analysis::ANALYSIS_VERSION;
use cfa::{Word, fold_binary, hash::Seeded};
use cfg::{BasicBlock, ControlFlowGraph, EdgeKind};
use disasm::{Instruction, disassemble};
use ir::{SymbolicSummary, analyze_symbolic};
use metadata::{ContractMetadata, strip_metadata};
use opcode::decode_first;
use proxy::{ProxyInfo, detect_proxy};
use selector::{DispatchAnalysis, analyze_dispatch_and_events};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::LazyLock;
use tiny_keccak::{Hasher, Keccak};

static STANDARD_PIPELINE: LazyLock<Pipeline> = LazyLock::new(Pipeline::standard);

/// What a report says before any pass has run, and still says if one of them fails: that nothing was found.
/// It is made from no code instead of a list of all fields, so new fields need no change here.
static NOTHING_FOUND: LazyLock<(ProxyInfo, DispatchAnalysis, SymbolicSummary)> =
    LazyLock::new(|| {
        let cfg = ControlFlowGraph::build(&[]);
        let mut dispatch = analyze_dispatch_and_events(&[], &cfg);
        // An account without code accepts every call.
        dispatch.has_fallback_or_receive = false;
        (
            detect_proxy(&[], &[]),
            dispatch,
            analyze_symbolic(&[], &cfg),
        )
    });

/// Compute `0x` + lowercase hex keccak256 hash of `bytes`.
pub fn keccak256_hex(bytes: &[u8]) -> String {
    let mut hasher = Keccak::v256();
    let mut out = [0u8; 32];
    hasher.update(bytes);
    hasher.finalize(&mut out);
    format!("0x{}", hex::encode(out))
}

/// Decode hex bytecode string (with or without `0x` prefix, ignoring whitespace).
pub fn decode_hex_bytecode(input: &str) -> Result<Vec<u8>, hex::FromHexError> {
    let cleaned: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    let stripped = cleaned
        .strip_prefix("0x")
        .or_else(|| cleaned.strip_prefix("0X"))
        .unwrap_or(&cleaned);
    hex::decode(stripped)
}

/// Split runtime bytecode into the bytes that the EVM can execute and the compiler metadata.
///
/// - An EIP-7702 delegation designator (`0xef0100 || address`) has neither: a call to the account runs
///   the code at `address`, so the address bytes are data and must not be read as opcodes or CBOR.
/// - Metadata that a call can run is code. Its digest can hold any bytes, so the form of the metadata
///   says nothing about that, and a contract could hide code from the report there.
pub fn split_executable(raw_bytecode: &[u8]) -> (&[u8], Option<ContractMetadata>) {
    match raw_bytecode {
        [0xef, 0x01, 0x00, address @ ..] if address.len() == 20 => (&[], None),
        _ => match strip_metadata(raw_bytecode) {
            (code, Some(_)) if runs_past(raw_bytecode, code.len()) => (raw_bytecode, None),
            split => split,
        },
    }
}

/// Whether execution from PC 0 can get to a byte at or behind `end`: by running on, or by a jump whose target
/// is there or is not known.
fn runs_past(bytecode: &[u8], end: usize) -> bool {
    // Straight-line execution starts at PC 0 or at a `JUMPDEST`. For most contracts, this scan shows that
    // none of it gets past `end`.
    let (mut pc, mut runs) = (0, true);
    loop {
        let Some(op) = bytecode.get(pc..).and_then(decode_first) else {
            return false;
        };
        let next = pc + 1 + usize::from(op.immediate_len);
        runs |= op.byte == 0x5b;
        if runs && next > end {
            break; // Something might, so follow the paths from PC 0.
        }
        // A `JUMPI` (0x57) runs on, and a later fork may define an undefined opcode.
        runs &= !op.is_terminator || op.is_unknown() || op.byte == 0x57;
        pc = next;
    }

    let insns = disassemble(bytecode);
    let cfg = ControlFlowGraph::build(&insns);
    let runs = runs_from(&insns, &cfg, bytecode, false);
    (cfg.blocks.iter()).any(|(&pc, block)| runs[pc] && block.end_pc > end)
}

/// Run the full `evm-re` analysis pipeline on raw runtime bytecode.
///
/// Panics if the pass for a field of the report fails, because callers take "nothing found" for an answer. A pass that
/// writes a section only leaves it out, except in debug builds: tests that look for a panic call this function.
pub fn analyze_bytecode(
    raw_bytecode: &[u8],
) -> (ContractAnalysis, Vec<Instruction>, ControlFlowGraph) {
    let result = analyze_with_pipeline(raw_bytecode, &STANDARD_PIPELINE);
    assert_usable(&result.0, cfg!(debug_assertions));
    result
}

fn analyze_with_pipeline(
    raw_bytecode: &[u8],
    pipeline: &Pipeline,
) -> (ContractAnalysis, Vec<Instruction>, ControlFlowGraph) {
    let codehash = keccak256_hex(raw_bytecode);
    let (exec_slice, metadata) = split_executable(raw_bytecode);
    let insns = disassemble(exec_slice);
    let cfg = ControlFlowGraph::build(&insns);
    let runnable = runnable_blocks(&insns, &cfg, raw_bytecode);

    let (proxy, dispatch, symbolic) = NOTHING_FOUND.clone();
    let mut analysis = ContractAnalysis {
        analysis_version: ANALYSIS_VERSION,
        engine: None,
        codehash,
        raw_len: raw_bytecode.len(),
        exec_len: exec_slice.len(),
        instruction_count: insns.len(),
        block_count: cfg.blocks.len(),
        valid_jumpdest_count: cfg.valid_jumpdests.len(),
        dynamic_jump_block_count: cfg.dynamic_jump_blocks.len(),
        metadata,
        proxy,
        dispatch,
        symbolic,
        sections: BTreeMap::new(),
        diagnostics: Vec::new(),
    };
    pipeline.run(&mut Cx {
        raw_bytecode,
        insns: &insns,
        cfg: &cfg,
        runnable: &runnable,
        analysis: &mut analysis,
    });

    (analysis, insns, cfg)
}

/// The blocks of `cfg` that a call to the contract can run. The findings of a report come from these.
///
/// Compilers append data to the code: creation code of contracts to deploy, long strings, tables. Contracts
/// that store data (SSTORE2, ERC-5202 blueprints) start with an instruction that halts. Read as opcodes, data
/// holds blocks like any other code.
///
/// - A block runs if it is at PC 0, if a running block continues there, or if a running jump may land there.
/// - Where jumps land is found by following the stack from PC 0, see [`landings`]. If the target of one
///   is not known, it may land at any `JUMPDEST`, and nothing counts as data.
/// - An undefined opcode does not hide what follows it, because a later fork may define it.
/// - A branch on an `immutable` goes both ways. The constructor chose its value, and the source has both sides.
pub fn runnable_cfg(insns: &[Instruction], cfg: &ControlFlowGraph) -> ControlFlowGraph {
    let mut bytecode = Vec::new();
    for insn in insns {
        bytecode.push(insn.opcode.byte);
        bytecode.extend(insn.immediate.iter());
    }
    // A last `PUSH` can be truncated, and what comes behind the instructions is not known here.
    bytecode.truncate(insns.last().map_or(0, |last| last.pc + 1));
    runnable_blocks(insns, cfg, &bytecode)
}

/// [`runnable_cfg`] for `insns` from the start of `bytecode`.
fn runnable_blocks(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    bytecode: &[u8],
) -> ControlFlowGraph {
    let runs = runs_from(insns, cfg, bytecode, names_every_jumpdest(insns, cfg));
    ControlFlowGraph {
        blocks: (cfg.blocks.iter())
            .filter(|(pc, _)| runs[**pc])
            .map(|(pc, block)| (*pc, block.clone()))
            .collect(),
        valid_jumpdests: (cfg.valid_jumpdests.iter().copied())
            .filter(|&pc| runs[pc])
            .collect(),
        dynamic_jump_blocks: (cfg.dynamic_jump_blocks.iter().copied())
            .filter(|&pc| runs[pc])
            .collect(),
    }
}

/// Flags the blocks that a call can run: those on static paths from PC 0, and from where jumps land. If that is
/// not known, or not looked for because of `skip`, they may land at any `JUMPDEST`.
fn runs_from(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    bytecode: &[u8],
    skip: bool,
) -> Vec<bool> {
    let runs = follow(insns, cfg, vec![0], |_, _| {});
    if !cfg.dynamic_jump_blocks.iter().any(|&pc| runs[pc]) {
        return runs;
    }
    let landed = (!skip).then(|| landings(insns, cfg, bytecode)).flatten();
    let mut entries = landed.unwrap_or_else(|| cfg.valid_jumpdests.iter().copied().collect());
    entries.push(0);
    follow(insns, cfg, entries, |_, _| {})
}

/// Whether the code on the way from PC 0 pushes the address of every `JUMPDEST`. Then it seems to hold no data,
/// and following all jumps is not worth its cost. If a number is such an address by chance, more is kept.
///
/// The operands of a `CODECOPY` do not count. The length of a contract to deploy is often the address of a
/// `JUMPDEST` in it.
fn names_every_jumpdest(insns: &[Instruction], cfg: &ControlFlowGraph) -> bool {
    let named = follow(insns, cfg, vec![0], |block, work| {
        let block = block_insns(insns, block);
        let mut copies: BTreeSet<usize> = BTreeSet::new();
        if block.iter().any(|insn| insn.opcode.byte == 0x39) {
            trace_operands(block, |at, operands| {
                if block[at].opcode.byte == 0x39 {
                    copies.extend(operands.iter().flatten().copied());
                }
            });
        }
        let constants = block.iter().enumerate();
        let constants = constants.filter(|(at, _)| !copies.contains(at));
        work.extend(
            constants
                .filter_map(|(_, insn)| low_word(insn))
                .filter(|to| cfg.valid_jumpdests.contains(to)),
        );
    });
    cfg.valid_jumpdests.iter().all(|&pc| named[pc])
}

/// Flags the blocks on static paths from `entries`, and from those that `more` adds for each of them.
fn follow(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    entries: Vec<usize>,
    more: impl Fn(&BasicBlock, &mut Vec<usize>),
) -> Vec<bool> {
    let mut found = vec![false; insns.last().map_or(0, |last| last.pc + 1)];
    let mut work = entries;
    while let Some(pc) = work.pop() {
        if found.get(pc) == Some(&false)
            && let Some(block) = cfg.blocks.get(&pc)
        {
            found[pc] = true;
            work.extend(successors(insns, block));
            more(block, &mut work);
        }
    }
    found
}

fn successors<'a>(
    insns: &[Instruction],
    block: &'a BasicBlock,
) -> impl Iterator<Item = usize> + 'a {
    let undefined = (block_insns(insns, block).last()).is_some_and(|i| i.opcode.is_unknown());
    let next = undefined.then_some(block.end_pc);
    (block.edges.iter().map(|edge| edge.target_pc)).chain(next)
}

/// Where a value on the stack comes from: the position of the instruction in the block that computed it, or
/// its depth on the stack before the block.
type Source = Result<usize, usize>;

/// Calls `visit` for each instruction of `block` that does not just copy or swap values, with its position and those
/// of the instructions that computed its operands, the top of the stack last. Returns the same for the
/// stack at the end, and how many values from before the block it used.
fn trace_operands(
    block: &[Instruction],
    mut visit: impl FnMut(usize, &[Source]),
) -> (Vec<Source>, usize) {
    let mut stack: Vec<Source> = Vec::new();
    let mut taken = 0;
    for (at, insn) in block.iter().enumerate() {
        let op = insn.opcode;
        let inputs = usize::from(op.inputs);
        if stack.len() < inputs {
            let missing = inputs - stack.len();
            stack.splice(0..0, (taken..taken + missing).rev().map(Err));
            taken += missing;
        }
        let first = stack.len() - inputs;
        if op.is_dup() {
            stack.push(stack[first]);
        } else if let Some((upper, _)) = insn.swapped_depths() {
            let top = stack.len() - 1;
            stack.swap(first, top - upper);
        } else {
            visit(at, &stack[first..]);
            stack.truncate(first);
            stack.resize(first + usize::from(op.outputs), Ok(at));
        }
    }
    (stack, taken)
}

/// The addresses of the blocks that execution from PC 0 gets to. `None` if it may get to others as well.
///
/// Compilers push the address of a `JUMPDEST` and pass it on as a return address, so
/// [`gets_to`] follows the stack from PC 0. Vyper jumps to an entry of a table in the code, see
/// [`Tables`]. If a target can be anything else, such as calldata or another word in memory, the jump may
/// land anywhere. So may a jump to a function pointer in storage: the constructor can have stored any address,
/// and it is not part of this code.
fn landings(insns: &[Instruction], cfg: &ControlFlowGraph, bytecode: &[u8]) -> Option<Vec<usize>> {
    let mut masks = BTreeSet::new();
    let mut targets = BTreeMap::new();
    for block in cfg.blocks.values().filter(|block| block.has_dynamic_jump) {
        let first = block.insn_start;
        let insns = block_insns(insns, block);
        // The operands of each `AND` and `SHR`. solc masks function pointers before it jumps to them, and an entry of a
        // table can hold more than an address.
        let mut parts = BTreeMap::new();
        let mut target = None;
        let c = constants(insns, |at, _, operands| {
            match (insns[at].opcode.byte, operands) {
                (op @ (0x16 | 0x1c), &[b, a]) => {
                    parts.insert(at, (op, a, b));
                }
                (0x56 | 0x57, &[.., to]) => target = Some(to),
                _ => {}
            }
        });
        let Some(mut value) = target else {
            continue;
        };
        let (mut shift, mut mask) = (0usize, usize::MAX);
        let value = loop {
            let at = match value {
                Ok(at) => at,
                Err(depth) => break Err(depth),
            };
            if let Some(constant) = c.values[at] {
                break Ok(Value::Known(constant));
            }
            let next = parts.get(&at).and_then(|&(op, a, b)| {
                // Of a mask, only the low bits count, unless they come from further up.
                let constant = |of: Source| {
                    let at = of.ok()?;
                    c.values[at].filter(|_| c.exact[at] || op == 0x16 && shift == 0)
                };
                let other = || constant(b).filter(|_| op == 0x16).map(|n| (n, a));
                let (n, of) = constant(a).map(|n| (n, b)).or_else(other)?;
                if op == 0x16 {
                    mask &= n.checked_shr(shift as u32).unwrap_or(0);
                } else {
                    shift = shift.saturating_add(n).min(256);
                }
                Some(of)
            });
            match next {
                Some(next) => value = next,
                None => break Ok(Value::Computed(first + at)),
            }
        };
        if shift == 0 && !matches!(value, Ok(Value::Computed(_))) {
            masks.insert(mask);
        }
        targets.insert(block.start_pc, Target { value, shift, mask });
    }
    gets_to(insns, cfg, bytecode, &targets, &masks)
}

/// Where the computed jump at the end of a block goes: to `(value >> shift) & mask`.
struct Target {
    /// The value, or its depth on the stack before the block.
    value: Result<Value, usize>,
    shift: usize,
    mask: usize,
}

/// What is known about a value on the stack while [`gets_to`] walks.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Value {
    /// Zero, or a constant that can be the address of a `JUMPDEST`.
    Known(usize),
    /// Another constant.
    Number,
    /// A constant that deployment may have written: zero, one that can be the address of a `JUMPDEST`, or another
    /// one. It is known where a jump lands, but a branch on it goes both ways.
    Deployed(Option<usize>),
    /// Not zero, because a branch was taken.
    NonZero,
    /// What the instruction at this position of the listing computes, see [`Tables`].
    Computed(usize),
    Any,
}

/// What a block does to the stack.
struct Effect {
    /// How many values it takes from the stack before it.
    taken: usize,
    /// What it leaves instead.
    left: Vec<Left>,
    /// The value that its `JUMPI` tests, and whether it jumps if that value is zero.
    tested: Option<(Source, bool)>,
}

struct Left {
    value: Option<Result<Value, usize>>,
    /// This is `root`, after so many `ISZERO`s.
    root: Source,
    negated: usize,
}

/// The addresses of the blocks that execution from PC 0 gets to. `None` if the target of a jump is not known, or
/// if there are too many paths to follow all of them.
///
/// solc tests the result of a call a second time after a `try`, and the stack has another height then. So this
/// keeps what a branch says about the value that it tests.
fn gets_to(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    bytecode: &[u8],
    targets: &BTreeMap<usize, Target>,
    masks: &BTreeSet<usize>,
) -> Option<Vec<usize>> {
    let known = |value: usize, exact: bool| {
        let address = |mask| cfg.valid_jumpdests.contains(&(value & mask));
        match value {
            0 if !exact => Value::Any,
            0 => Value::Known(0),
            _ if masks.len() > MAX_MASKS || masks.iter().any(address) => Value::Known(value),
            _ => Value::Number,
        }
    };
    let effect = |block: &BasicBlock| {
        let first = block.insn_start;
        let block = block_insns(insns, block);
        // For each `ISZERO`, what a chain of them started with, and how many there are.
        let mut negations: BTreeMap<usize, (Source, usize)> = BTreeMap::new();
        let mut tested = None;
        // What comes from an entry of a table: what is loaded after a copy from an address that is no constant.
        let mut entries = BTreeSet::new();
        let mut is_entry = false;
        let c = constants(block, |at, values, operands| {
            match (block[at].opcode.byte, operands) {
                (0x15, &[of]) => {
                    let before = of.ok().and_then(|of| negations.get(&of));
                    let &(root, negated) = before.unwrap_or(&(of, 0));
                    negations.insert(at, (root, negated + 1));
                }
                (0x57, &[condition, _]) => tested = Some(condition),
                (0x39, &[_, start, _]) => is_entry = start.ok().and_then(|at| values[at]).is_none(),
                (0x51, _) if is_entry => {
                    entries.insert(at);
                }
                (op, _) if writes_memory(op) => is_entry = false,
                (0x01..=0x1c, _) if operands.iter().flatten().any(|of| entries.contains(of)) => {
                    entries.insert(at);
                }
                _ => {}
            };
        });
        let root = |value: Source| {
            let chain = value.ok().and_then(|at| negations.get(&at));
            *chain.unwrap_or(&(value, 0))
        };
        let left = (c.sources.into_iter().zip(c.stack)).map(|(source, value)| {
            let (root, negated) = root(source);
            let at = source.unwrap_or(0);
            let known = |v| match known(v, c.exact[at]) {
                Value::Known(value) if c.deployed[at] => Value::Deployed(Some(value)),
                Value::Number if c.deployed[at] => Value::Deployed(None),
                value => value,
            };
            let entry = || {
                (source.ok())
                    .filter(|at| entries.contains(at))
                    .map(|at| Value::Computed(first + at))
            };
            let value = value
                .map(|value| value.map(known))
                .or_else(|| entry().map(Ok));
            Left {
                value,
                root,
                negated,
            }
        });
        Effect {
            taken: c.taken,
            left: left.collect(),
            tested: tested.map(|condition| {
                let (value, negated) = root(condition);
                (value, negated % 2 == 1)
            }),
        }
    };
    let truth = |value: Value| match value {
        Value::Known(value) => Some(value != 0),
        Value::Number | Value::NonZero => Some(true),
        Value::Deployed(_) | Value::Computed(_) | Value::Any => None,
    };

    let mut landed = BTreeSet::new();
    let mut effects = BTreeMap::new();
    let len = insns.last().map_or(0, |last| last.pc + 1);
    let mut stacks = Stacks::new(MAX_WALK.max(MAX_WALK_PER_BYTE * len.min(MAX_CODE_LEN)));
    let mut tables = Tables {
        insns,
        cfg,
        bytecode,
        known: HashMap::default(),
        budget: MAX_EVALUATED,
    };
    let mut seen = HashSet::<_, Seeded>::default();
    // What a block does depends only on what it takes, and on the stack below that.
    let mut done = HashSet::<_, Seeded>::default();
    let mut work = vec![(0, vec![], 0)];
    while let Some((pc, taken, top)) = work.pop() {
        landed.insert(pc);
        let Some(block) = cfg.blocks.get(&pc) else {
            continue;
        };
        let effect = effects.entry(pc).or_insert_with(|| effect(block));
        let edges = |jumps: bool| {
            let is_jump =
                |kind: &EdgeKind| matches!(kind, EdgeKind::Jump | EdgeKind::ConditionalJumpTrue);
            let edges = block
                .edges
                .iter()
                .filter(move |edge| is_jump(&edge.kind) == jumps);
            edges.map(|edge| edge.target_pc)
        };
        let ways = stacks.take((pc, taken, top), effect.taken)?;
        for (taken, rest) in ways {
            if !done.insert((pc, taken.clone(), rest)) {
                continue;
            }
            // What the block leaves on the stack, if its `JUMPI` found that the value it tests is not zero.
            let after = |branch: Option<(Source, bool)>| {
                let left = effect.left.iter().map(|left| {
                    let value = match left.value {
                        Some(Ok(value)) => value,
                        Some(Err(depth)) => taken[depth],
                        None => Value::Any,
                    };
                    let root = match (branch, left.root) {
                        (Some((of, nonzero)), root) if of == root => Some(nonzero),
                        (_, Err(depth)) => truth(taken[depth]),
                        _ => None,
                    };
                    match (value, root) {
                        (
                            Value::Any | Value::Computed(_) | Value::Deployed(None | Some(0)),
                            Some(root),
                        ) => {
                            match (root ^ (left.negated % 2 == 1), left.negated) {
                                (false, _) => Value::Known(0),
                                // Where it comes from says more.
                                (true, 0) if matches!(value, Value::Computed(_)) => value,
                                (true, 0) => Value::NonZero,
                                (true, _) => known(1, true),
                            }
                        }
                        _ => value,
                    }
                });
                left.collect::<Vec<Value>>()
            };
            let (mut jumps, mut goes_on) = (true, true);
            let mut branches = [None; 2];
            if let Some((value, if_zero)) = effect.tested {
                let is = value.err().and_then(|depth| truth(taken[depth]));
                (jumps, goes_on) = (is != Some(if_zero), is != Some(!if_zero));
                branches = [Some((value, !if_zero)), Some((value, if_zero))];
            }
            let mut lands_at = BTreeSet::new();
            if jumps {
                lands_at.extend(edges(true));
                if block.has_dynamic_jump {
                    let &Target { value, shift, mask } = targets.get(&pc)?;
                    match value.unwrap_or_else(|depth| taken[depth]) {
                        Value::Computed(at) => {
                            let addresses = tables.addresses(at, shift, mask)?;
                            stacks.charge(addresses.len())?;
                            lands_at.extend(addresses);
                        }
                        _ if shift > 0 => return None,
                        Value::Known(address) | Value::Deployed(Some(address)) => {
                            lands_at.insert(address & mask);
                        }
                        Value::Number | Value::Deployed(None) => {}
                        Value::NonZero | Value::Any => return None,
                    }
                }
            }
            let mut go = |to: usize, left: Vec<Value>| {
                let top = stacks.push(to, rest, left, &mut work)?;
                if seen.insert((to, top)) {
                    stacks.charge(STEP)?;
                    work.push((to, vec![], top));
                }
                Some(())
            };
            for to in lands_at {
                if cfg.valid_jumpdests.contains(&to) {
                    go(to, after(branches[0]))?;
                }
            }
            if goes_on {
                let undefined =
                    (block_insns(insns, block).last()).filter(|i| i.opcode.is_unknown());
                for to in edges(false).chain(undefined.map(|_| block.end_pc)) {
                    go(to, after(branches[1]))?;
                }
            }
        }
    }
    Some(landed.into_iter().collect())
}

/// All stacks of [`gets_to`] as one graph, which stays finite if functions call themselves.
///
/// A path from a node down to the empty stack is a stack. What a block leaves for the next one is a row of
/// nodes, and an equal row for the same block is the same one. What lies above the topmost address in it, such
/// as the arguments above a return address, is a row of its own. So the blocks of a function are walked once for
/// all places that call it, up to the one that takes the return address. That one goes back to each of them,
/// with what the caller had below the address. The graph can hold stacks that never occur, but it holds each one
/// that does.
struct Stacks {
    /// The first one is the empty stack.
    nodes: Vec<StackNode>,
    /// The lowest node of each row.
    rows: HashMap<(usize, Vec<Value>), usize, Seeded>,
    /// Counts down the values that are read or written.
    budget: usize,
}

struct StackNode {
    value: Value,
    /// Only for the lowest one of a row. Below any other one is the node before it.
    lowest: Option<Box<Lowest>>,
}

/// There can be a million nodes, but few of them are the lowest one of a row.
#[derive(Default)]
struct Lowest {
    below: BTreeSet<usize>,
    /// The blocks that took this value, with all values that they took, from the top.
    taken_by: BTreeSet<(usize, Vec<Value>)>,
}

/// A block, the values that it has taken from the top of its stack so far, and the node below them.
type Taking = (usize, Vec<Value>, usize);

impl StackNode {
    fn new(value: Value, is_lowest: bool) -> Self {
        let lowest = is_lowest.then(Box::default);
        Self { value, lowest }
    }
}

impl Stacks {
    fn new(budget: usize) -> Self {
        Self {
            nodes: vec![StackNode::new(Value::Any, true)],
            rows: HashMap::default(),
            budget,
        }
    }

    /// Puts what a block leaves for the block `to` on the stack `below`. Returns the new top. `None` if there
    /// are too many paths.
    fn push(
        &mut self,
        to: usize,
        below: usize,
        left: Vec<Value>,
        work: &mut Vec<Taking>,
    ) -> Option<usize> {
        // This also pays for finding out that `to` was seen before.
        self.charge(left.len().max(1))?;
        let address = left.iter().rposition(|v| matches!(v, Value::Known(1..)));
        let cut = address.map_or(0, |at| at + 1);
        let above = left[cut..].to_vec();
        // Another call can have the same values up to the address and others above it, on another stack. So the lower
        // row is only the same one if all values are.
        let below = self.push_row(to, below, left, cut, work)?;
        let len = above.len();
        self.push_row(to, below, above, len, work)
    }

    /// Puts the first `len` values of `row` on the stack `below`. If this shows more of what lies below a value, the
    /// blocks that took it go on there, in `work`.
    fn push_row(
        &mut self,
        to: usize,
        below: usize,
        row: Vec<Value>,
        len: usize,
        work: &mut Vec<Taking>,
    ) -> Option<usize> {
        if len == 0 {
            return Some(below);
        }
        let nodes = &mut self.nodes;
        let lowest = *self.rows.entry((to, row)).or_insert_with_key(|(_, row)| {
            let lowest = nodes.len();
            let row = row[..len].iter().enumerate();
            nodes.extend(row.map(|(at, &value)| StackNode::new(value, at == 0)));
            lowest
        });
        let known = nodes[lowest].lowest.get_or_insert_default();
        if known.below.insert(below) && !known.taken_by.is_empty() {
            // Pay before copying.
            let costs = known.taken_by.iter().map(|(_, taken)| STEP + taken.len());
            self.budget = self.budget.checked_sub(costs.sum())?;
            let known = known.taken_by.iter();
            work.extend(known.map(|(pc, taken)| (*pc, taken.clone(), below)));
        }
        Some(lowest + len - 1)
    }

    fn charge(&mut self, cost: usize) -> Option<()> {
        self.budget = self.budget.checked_sub(cost)?;
        Some(())
    }

    /// Each way on which a block takes values until it has `count`: the values from the top, and the stack below.
    /// Execution fails if the stack is empty. `None` if there are too many paths.
    fn take(&mut self, from: Taking, count: usize) -> Option<Vec<(Vec<Value>, usize)>> {
        let pc = from.0;
        let mut ways = Vec::new();
        let mut open = vec![(from.1, from.2)];
        'open: while let Some((mut taken, mut top)) = open.pop() {
            while taken.len() < count {
                self.charge(1)?;
                let node = &mut self.nodes[top];
                taken.push(node.value);
                let Some(lowest) = &mut node.lowest else {
                    top -= 1;
                    continue;
                };
                // What is found below this value later goes on from here, too. If the block came here with the
                // same values before, it knows all that is below.
                self.budget = self.budget.checked_sub(taken.len())?;
                if !lowest.taken_by.insert((pc, taken.clone())) {
                    continue 'open;
                }
                let mut below = lowest.below.iter().copied();
                let Some(first) = below.next() else {
                    continue 'open;
                };
                // Pay before copying: a thousand ways can lead to a thousand stacks each.
                self.budget = self.budget.checked_sub(below.len() * taken.len())?;
                open.extend(below.map(|below| (taken.clone(), below)));
                top = first;
            }
            ways.push((taken, top));
        }
        Some(ways)
    }
}

/// Limits the work of [`gets_to`], in values that the blocks on its way take and leave. Each block costs a
/// `STEP` as well, as soon as it waits for its turn: a table leads to thousands at once.
const MAX_WALK: usize = 1 << 20;
const STEP: usize = 32;

/// Code of more than 24,576 bytes, which EIP-7954 allows, has more blocks, and gets more work in proportion.
const MAX_WALK_PER_BYTE: usize = 42;
const MAX_CODE_LEN: usize = 65_536;

/// What the code computes from constants, from tables in it, and from indices with a bound. Such an index is replaced
/// by each value that it can have, so an entry of one table can say where the next table is. Compilers write:
///
/// - Vyper: `CODECOPY(30, table + 2 * (selector % n), 2); JUMP(MLOAD(0))`
/// - Vyper, for less code: the first entry holds the address of a second table and how many entries that one has. One
///   there holds a selector, an address, and flags. It stays on the stack for two branches, and then the
///   code jumps to `(entry >> 8) & 65535`.
/// - Solar: `JUMP(row + 5 * (selector & 15))`, into a row of code that jumps on, and
///   `JUMP(base + BYTE(selector % 15, word))`, mostly without a base
struct Tables<'a> {
    insns: &'a [Instruction],
    cfg: &'a ControlFlowGraph,
    bytecode: &'a [u8],
    /// What [`Tables::addresses`] has found.
    known: HashMap<(usize, usize, usize), BTreeSet<usize>, Seeded>,
    /// Counts down the instructions that are evaluated.
    budget: usize,
}

impl Tables<'_> {
    /// The addresses `(value >> shift) & mask` for all values that the instruction `at` can compute. `None` if one of them
    /// is not known, or if there are too many.
    fn addresses(&mut self, at: usize, shift: usize, mask: usize) -> Option<&BTreeSet<usize>> {
        let key = (at, shift, mask);
        if !self.known.contains_key(&key) {
            let addresses = self.evaluate(at, shift, mask)?;
            self.known.insert(key, addresses);
        }
        self.known.get(&key)
    }

    fn evaluate(&mut self, at: usize, shift: usize, mask: usize) -> Option<BTreeSet<usize>> {
        let (_, block) = self.cfg.blocks.range(..=self.insns[at].pc).next_back()?;
        let block = &self.insns[block.insn_start..=at];
        self.budget = self.budget.checked_sub(block.len())?;
        // The operands of each instruction, the top of the stack first. An `MLOAD` also needs those of the `CODECOPY`
        // before it.
        let mut operands_of = vec![Vec::new(); block.len()];
        let mut copy = Vec::new();
        trace_operands(block, |at, operands| {
            let mut operands: Vec<Source> = operands.iter().rev().copied().collect();
            match block[at].opcode.byte {
                0x39 => copy = operands,
                op => {
                    if op == 0x51 {
                        operands.extend(&copy);
                    } else if writes_memory(op) {
                        copy.clear();
                    }
                    operands_of[at] = operands;
                }
            }
        });
        // What the last one depends on.
        let mut steps = Vec::new();
        let mut needed = BTreeSet::from([block.len() - 1]);
        while let Some(at) = needed.pop_last() {
            needed.extend(operands_of[at].iter().flatten());
            steps.push(at);
        }
        steps.reverse();

        let mut values = vec![LowBits::UNKNOWN; block.len()];
        let mut found = BTreeSet::new();
        // The indices that are chosen so far, in the order of `steps`.
        let mut open = vec![Vec::new()];
        'open: while let Some(chosen) = open.pop() {
            let mut indices = chosen.iter();
            for &at in &steps {
                let mut x = [LowBits::UNKNOWN; 4];
                for (x, operand) in x.iter_mut().zip(&operands_of[at]) {
                    *x = operand.map_or(LowBits::UNKNOWN, |at| values[at]);
                }
                let insn = &block[at];
                let op = insn.opcode.byte;
                if let Some((operand, count)) = LowBits::index(op, &x) {
                    let Some(&index) = indices.next() else {
                        // Pay before copying.
                        let cost = count.checked_mul(steps.len())?;
                        self.budget = self.budget.checked_sub(cost)?;
                        open.extend((0..count).map(|index| [&chosen[..], &[index]].concat()));
                        continue 'open;
                    };
                    x[operand] = LowBits::exact(index);
                }
                values[at] = match insn.imm_as_word32() {
                    Some(word) => LowBits::new(word, 256),
                    None if op == 0x51 => self.load(&x),
                    None if op == 0x58 => LowBits::exact(insn.pc),
                    None => LowBits::compute(op, &x[0], &x[1]),
                };
            }
            // Behind the end of a table, nothing is known, and this gives up at the first such entry.
            found.insert(values.last()?.address(shift, mask, self.bytecode.len())?);
        }
        Some(found)
    }

    /// What an `MLOAD` loads if its word ends where a `CODECOPY` does. `x` is the operand of the one and those of the other.
    fn load(&self, x: &[LowBits; 4]) -> LowBits {
        let copied = || {
            let [from, to, start, length] = x.each_ref().map(LowBits::known);
            let bytes = self.bytecode.get(start?..start?.checked_add(length?)?)?;
            (from?.checked_add(32)? == to?.checked_add(length?)?).then_some(bytes)
        };
        let bytes = copied().unwrap_or_default();
        let bytes = &bytes[bytes.len().saturating_sub(32)..];
        let mut word = [0; 32];
        word[32 - bytes.len()..].copy_from_slice(bytes);
        LowBits::new(word, 8 * bytes.len() as u32)
    }
}

/// Opcodes that write to memory: the copies, `MSTORE`, `MSTORE8`, and the calls, which write what they return.
fn writes_memory(op: u8) -> bool {
    matches!(
        op,
        0x37 | 0x39 | 0x3c | 0x3e | 0x52 | 0x53 | 0x5e | 0xf1 | 0xf2 | 0xf4 | 0xfa
    )
}

/// What is known about a word: so many of its low bits. In `word`, the others are zero.
#[derive(Clone, Copy)]
struct LowBits {
    word: Word,
    bits: u32,
}

impl LowBits {
    const UNKNOWN: Self = Self {
        word: [0; 32],
        bits: 0,
    };

    fn new(word: Word, bits: u32) -> Self {
        let above = Self::exact(256 - bits as usize).word;
        let cleared = fold_binary(0x1b, &above, &word).and_then(|w| fold_binary(0x1c, &above, &w));
        Self {
            word: cleared.unwrap_or_default(),
            bits,
        }
    }

    fn exact(n: usize) -> Self {
        let mut word = [0; 32];
        word[24..].copy_from_slice(&(n as u64).to_be_bytes());
        Self { word, bits: 256 }
    }

    /// The number, if all of it is known and it is not too large to count with.
    fn known(&self) -> Option<usize> {
        (self.bits == 256 && fits_usize(&self.word)).then(|| self.low())
    }

    fn low(&self) -> usize {
        (self.word[24..].iter()).fold(0, |low, &byte| low << 8 | usize::from(byte))
    }

    /// Whether `self & other` is known, because `self` has zeros where `other` is not.
    fn hides_unknown_of(&self, other: &Self) -> bool {
        let first = self.word.iter().position(|&byte| byte != 0);
        let len = first.map_or(0, |at| 256 - 8 * at as u32 - self.word[at].leading_zeros());
        self.bits == 256 && len <= other.bits
    }

    /// The operand of an instruction that is not known, and how many values from 0 on give all results.
    fn index(op: u8, [a, b, ..]: &[Self; 4]) -> Option<(usize, usize)> {
        let (operand, count) = match (op, a.known(), b.known()) {
            (0x06, None, Some(n)) => (0, n.max(1)),
            (0x16, Some(mask), _) if !a.hides_unknown_of(b) => (1, mask.checked_add(1)?),
            (0x16, _, Some(mask)) if !b.hides_unknown_of(a) => (0, mask.checked_add(1)?),
            // `BYTE` gives 0 from 32 on.
            (0x1a, None, _) if b.bits == 256 => (0, 33),
            _ => return None,
        };
        (count <= MAX_ENTRIES).then_some((operand, count))
    }

    /// What an instruction computes from `a`, the top of the stack, and `b`.
    fn compute(op: u8, a: &Self, b: &Self) -> Self {
        let bits = match (op, a.known()) {
            // The low bits of a sum, a difference, or a product depend on no higher ones.
            (0x01..=0x03 | 0x17 | 0x18, _) => a.bits.min(b.bits),
            (0x16, _) if a.hides_unknown_of(b) || b.hides_unknown_of(a) => 256,
            (0x16, _) => a.bits.min(b.bits),
            (0x1b, Some(shift)) => b.bits.saturating_add(shift.min(256) as u32).min(256),
            (0x1c, Some(shift)) if b.bits < 256 => b.bits.saturating_sub(shift.min(256) as u32),
            _ if a.bits == 256 && b.bits == 256 => 256,
            _ => 0,
        };
        let word = match op {
            // `fold_binary` has no `BYTE`. Behind the 32 bytes of a word, it gives 0.
            0x1a => {
                let byte = a.known().and_then(|at| b.word.get(at));
                Some(Self::exact(byte.map_or(0, |&byte| byte.into())).word)
            }
            _ => fold_binary(op, &a.word, &b.word),
        };
        word.map_or(Self::UNKNOWN, |word| Self::new(word, bits))
    }

    /// Where a jump to `(self >> shift) & mask` lands in code of `len` bytes. `None` if that is not known.
    fn address(&self, shift: usize, mask: usize, len: usize) -> Option<usize> {
        let shifted = Self::compute(0x1c, &Self::exact(shift), self);
        let address = Self::compute(0x16, &Self::exact(mask), &shifted);
        // If the bits that are not known are too high for an address, the jump lands there or fails.
        (address.bits >= 64 || len <= 1 << address.bits).then(|| address.low())
    }
}

/// An index with more values than this counts as unknown.
const MAX_ENTRIES: usize = 16_384;

/// Limits the instructions that [`Tables`] evaluates. A table of Vyper takes about 40 for each function.
const MAX_EVALUATED: usize = 1 << 18;

/// What [`constants`] knows about a block.
struct Constants {
    /// The low 64 bits of the value of each instruction that computes one from constants.
    values: Vec<Option<usize>>,
    /// Whether the other bits of that value are zero.
    exact: Vec<bool>,
    /// Whether deployment may have written the value, or one that it is computed from. solc leaves a `PUSH32` for
    /// each `immutable`. Its own numbers are as short as possible, so few others have 32 bytes, and no code
    /// branches on those.
    deployed: Vec<bool>,
    /// The stack at the end: the values, what computed them, and how many from before the block were used.
    stack: Vec<Option<Source>>,
    sources: Vec<Source>,
    taken: usize,
}

/// Evaluates what `block` computes from constants. Calls `visit` like [`trace_operands`], also with the
/// values of the instructions before.
fn constants(
    block: &[Instruction],
    mut visit: impl FnMut(usize, &[Option<usize>], &[Source]),
) -> Constants {
    let mut values: Vec<Option<usize>> = vec![None; block.len()];
    let mut exact = vec![false; block.len()];
    let mut deployed = vec![false; block.len()];
    let (sources, taken) = trace_operands(block, |at, operands| {
        visit(at, &values, operands);
        let of = |operand: Source| values[operand.ok()?];
        let all_of = |operand: Source| of(operand).filter(|_| operand.is_ok_and(|at| exact[at]));
        let result = |low: usize, all: Option<usize>| Some((low, all == Some(low)));
        // The top of the stack is the first operand, and the last one here.
        let value = match (block[at].opcode.byte, operands) {
            (0x58, _) => Some((block[at].pc, true)),
            (0x19, &[a]) => of(a).map(|a| (!a, false)),
            (op, &[b, a]) => of(a).zip(of(b)).and_then(|(low_a, low_b)| {
                let (all_a, all_b) = (all_of(a), all_of(b));
                let all = all_a.zip(all_b);
                // The low bits of these depend on all bits of an operand. Shifts by more than 32 bits are all alike.
                let by = |by: Option<usize>| Some(u32::try_from(by?).unwrap_or(u32::MAX));
                match op {
                    0x01 => result(
                        low_a.wrapping_add(low_b),
                        all.and_then(|(a, b)| a.checked_add(b)),
                    ),
                    0x02 => result(
                        low_a.wrapping_mul(low_b),
                        all.and_then(|(a, b)| a.checked_mul(b)),
                    ),
                    0x03 => result(
                        low_a.wrapping_sub(low_b),
                        all.and_then(|(a, b)| a.checked_sub(b)),
                    ),
                    0x04 => all.map(|(a, b)| (a.checked_div(b).unwrap_or(0), true)),
                    0x06 => all.map(|(a, b)| (a.checked_rem(b).unwrap_or(0), true)),
                    0x0a => all_b.and_then(|b| {
                        let b = u32::try_from(b).ok()?;
                        result(low_a.wrapping_pow(b), all_a.and_then(|a| a.checked_pow(b)))
                    }),
                    0x16 => Some((low_a & low_b, all_a.or(all_b).is_some())),
                    0x17 => Some((low_a | low_b, all.is_some())),
                    0x18 => Some((low_a ^ low_b, all.is_some())),
                    0x1b => by(all_a).and_then(|a| {
                        let low = low_b.checked_shl(a).unwrap_or(0);
                        result(
                            low,
                            all_b
                                .filter(|&b| low.checked_shr(a) == Some(b))
                                .map(|_| low),
                        )
                    }),
                    0x1c => by(all_a)
                        .zip(all_b)
                        .map(|(a, b)| (b.checked_shr(a).unwrap_or(0), true)),
                    _ => None,
                }
            }),
            _ => low_word(&block[at]).zip(block[at].imm_as_word32().map(|word| fits_usize(&word))),
        };
        values[at] = value.map(|(low, _)| low);
        exact[at] = value.is_some_and(|(_, exact)| exact);
        let mut operands = operands.iter().flatten();
        deployed[at] = block[at].opcode.byte == 0x7f || operands.any(|&of| deployed[of]);
    });
    let stack = (sources.iter())
        .map(|&value| constant_or_depth(&values, value))
        .collect();
    Constants {
        values,
        exact,
        deployed,
        stack,
        sources,
        taken,
    }
}

/// Whether [`low_word`] is all of a word. `usize` has 64 bits, or 32.
fn fits_usize(word: &Word) -> bool {
    word[..32 - size_of::<usize>()]
        .iter()
        .all(|&byte| byte == 0)
}

/// The low bits of a constant, as many as a `usize` has.
fn low_word(insn: &Instruction) -> Option<usize> {
    let word = insn.imm_as_word32()?;
    Some((word[24..].iter()).fold(0, |low, &byte| low << 8 | usize::from(byte)))
}

/// A constant, or its depth on the stack before the block. `None` if the block computes it from more.
fn constant_or_depth(values: &[Option<usize>], source: Source) -> Option<Source> {
    match source {
        Ok(at) => values[at].map(Ok),
        Err(depth) => Some(Err(depth)),
    }
}

/// If the code masks jump targets in more ways, [`gets_to`] does not try all of them for each constant. That a
/// constant is no address only saves work. solc has one mask, or two.
const MAX_MASKS: usize = 16;

/// The instructions of the blocks in `cfg`. Data mostly lies behind them, and then nothing is copied.
fn running_insns<'a>(insns: &'a [Instruction], cfg: &ControlFlowGraph) -> Cow<'a, [Instruction]> {
    let blocks = || cfg.blocks.values();
    let end = blocks().next_back().map_or(0, |last| last.insn_end);
    if blocks().map(|b| b.insn_end - b.insn_start).sum::<usize>() == end {
        return Cow::Borrowed(&insns[..end]);
    }
    let copies = blocks()
        .flat_map(|block| block_insns(insns, block))
        .cloned();
    Cow::Owned(copies.collect())
}

fn block_insns<'a>(insns: &'a [Instruction], block: &BasicBlock) -> &'a [Instruction] {
    &insns[block.insn_start..block.insn_end]
}
