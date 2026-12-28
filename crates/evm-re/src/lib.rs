pub mod cfa;
pub mod cfg;
pub mod disasm;
pub mod emit;
pub mod ir;
pub mod metadata;
pub mod opcode;
pub mod proxy;
pub mod selector;

use cfa::ResolvedLogTopic;
use cfg::{BasicBlock, ControlFlowGraph, EdgeKind};
use disasm::{Instruction, disassemble};
use ir::{SymbolicSummary, symbolic_and_topics};
use metadata::{ContractMetadata, strip_metadata};
use opcode::decode_opcode;
use proxy::{ProxyInfo, detect_proxy};
use selector::{DispatchAnalysis, EventTopic, analyze_dispatch_and_events, data_start_pc};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use tiny_keccak::{Hasher, Keccak};

/// Complete Stage 1+2 static & symbolic reverse-engineering report for a single runtime bytecode.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractAnalysis {
    pub codehash: String,
    pub raw_len: usize,
    pub exec_len: usize,
    pub instruction_count: usize,
    pub block_count: usize,
    pub valid_jumpdest_count: usize,
    pub dynamic_jump_block_count: usize,
    pub metadata: Option<ContractMetadata>,
    pub proxy: ProxyInfo,
    pub dispatch: DispatchAnalysis,
    pub symbolic: SymbolicSummary,
}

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
        let Some(&byte) = bytecode.get(pc) else {
            return false;
        };
        let op = decode_opcode(byte);
        let next = pc + 1 + usize::from(op.immediate_len);
        runs |= byte == 0x5b;
        if runs && next > end {
            break; // Something might, so follow the paths from PC 0.
        }
        // A `JUMPI` (0x57) runs on, and a later fork may define an undefined opcode.
        runs &= !op.is_terminator || op.is_unknown() || byte == 0x57;
        pc = next;
    }

    let insns = disassemble(bytecode);
    let cfg = ControlFlowGraph::build(&insns);
    let runs = runs_from(&insns, &cfg, bytecode, false);
    (cfg.blocks.iter()).any(|(&pc, block)| runs[pc] && block.end_pc > end)
}

/// Run the full `evm-re` analysis pipeline on raw runtime bytecode.
pub fn analyze_bytecode(
    raw_bytecode: &[u8],
) -> (ContractAnalysis, Vec<Instruction>, ControlFlowGraph) {
    let codehash = keccak256_hex(raw_bytecode);
    let (exec_slice, metadata) = split_executable(raw_bytecode);
    let insns = disassemble(exec_slice);
    let cfg = ControlFlowGraph::build(&insns);
    let runnable = runnable_blocks(&insns, &cfg, raw_bytecode);
    let running = running_insns(&insns, &runnable);
    let proxy = detect_proxy(raw_bytecode, &running);
    // These two may read the data that the code loads, so they get all instructions. They only enter
    // the blocks that can run.
    let mut dispatch = analyze_dispatch_and_events(&insns, &runnable);
    let (symbolic, topics) = symbolic_and_topics(&insns, &runnable);
    // The exploration for `dispatch` has a lower limit, which large contracts reach. If this one cannot
    // follow a jump, it enters the rest of the code as well, even that of contracts to deploy.
    let mut data_start = None;
    for (entered_at, topic) in topics {
        let ResolvedLogTopic {
            topic0,
            log_arity,
            pc,
        } = topic;
        if (dispatch.events.iter()).any(|known| known.topic0 == topic0) {
            continue;
        }
        let is_of_this_contract = entered_at == 0 || {
            let start = data_start.get_or_insert_with(|| {
                let entry_pcs: Vec<usize> = dispatch.functions.iter().map(|f| f.entry_pc).collect();
                data_start_pc(&insns, &runnable, &entry_pcs)
            });
            entered_at < *start
        };
        if is_of_this_contract {
            dispatch.events.push(EventTopic {
                topic0,
                log_arity,
                pc,
            });
        }
    }

    let analysis = ContractAnalysis {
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
    };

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

/// For each `CODECOPY` in `block` of one entry of a table, its position, the address of the table, and the end
/// of the last entry. The code states it: compilers bound the index with `MOD` or `AND`, multiply it by the size of an
/// entry, and add the address.
fn table_copies(block: &[Instruction]) -> Vec<(usize, usize, usize)> {
    let mut tables = Vec::new();
    if !block.iter().any(|insn| insn.opcode.byte == 0x39) {
        return tables;
    }
    // The largest value that each instruction can compute, and the terms of each sum.
    let mut largest: Vec<Option<usize>> = vec![None; block.len()];
    let mut sums = vec![[Err(0); 2]; block.len()];
    trace_operands(block, |at, operands| {
        let of = |operand: Source| largest[operand.ok()?];
        let constant = |operand: Source| {
            (operand.ok().filter(|&at| block[at].opcode.is_push())).and_then(|at| largest[at])
        };
        let both = |a, b| of(a).zip(of(b));
        let value = match (block[at].opcode.byte, operands) {
            (0x01, &[a, b]) => {
                sums[at] = [a, b];
                both(a, b).and_then(|(a, b)| a.checked_add(b))
            }
            (0x02, &[a, b]) => both(a, b).and_then(|(a, b)| a.checked_mul(b)),
            (0x06, &[divisor, _]) => of(divisor).map(|n| n.saturating_sub(1)),
            (0x16, &[a, b]) => of(a).into_iter().chain(of(b)).min(),
            (0x1b, &[value, shift]) => both(value, shift).and_then(|(value, shift)| {
                value.checked_mul(1usize.checked_shl(shift.try_into().ok()?)?)
            }),
            (0x39, &[length, Ok(offset), _]) => {
                if let Some((length, last)) = constant(length).zip(largest[offset]) {
                    let starts = sums[offset].into_iter().filter_map(constant);
                    tables.extend(starts.map(|start| (at, start, last.saturating_add(length))));
                }
                None
            }
            _ => block[at].imm_as_u64().and_then(|n| n.try_into().ok()),
        };
        largest[at] = value;
    });
    tables
}

/// Where a value on the stack comes from: the position of the instruction in the block that computed it, or
/// its depth on the stack before the block.
type Source = Result<usize, usize>;

/// Calls `visit` for each instruction of `block` that is no `DUP` or `SWAP`, with its position and those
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
        } else if op.is_swap() {
            let top = stack.len() - 1;
            stack.swap(first, top);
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
/// [`TableLoads`]. If a target can be anything else, such as calldata or another word in memory, the jump may
/// land anywhere. So may a jump to a function pointer in storage: the constructor can have stored any address,
/// and it is not part of this code.
fn landings(insns: &[Instruction], cfg: &ControlFlowGraph, bytecode: &[u8]) -> Option<Vec<usize>> {
    let mut masks = BTreeSet::new();
    let mut entries = 0;
    let mut targets = BTreeMap::new();
    for block in cfg.blocks.values().filter(|block| block.has_dynamic_jump) {
        let insns = block_insns(insns, block);
        // The operands of each `AND`. solc masks function pointers before it jumps to them.
        let mut masked = BTreeMap::new();
        let mut target = None;
        let mut tables = TableLoads::default();
        let Constants { values, .. } = constants(insns, |at, values, operands| {
            tables.visit(insns[at].opcode.byte, at, values, operands);
            match (insns[at].opcode.byte, operands) {
                (0x16, &[a, b]) => {
                    masked.insert(at, [a, b]);
                }
                (0x56 | 0x57, &[.., to]) => target = Some(to),
                _ => {}
            }
        });
        let Some(mut target) = target else {
            continue;
        };
        let mut mask = usize::MAX;
        let target = loop {
            if let Some(known) = constant_or_depth(&values, target) {
                masks.insert(mask);
                break Some(Target::Value(known, mask));
            }
            let operands = target.ok().and_then(|at| masked.get(&at));
            let constant = |operand: Source| values[operand.ok()?];
            (target, mask) = match operands.map(|&[a, b]| (a, constant(a), b, constant(b))) {
                Some((_, Some(bits), of, _) | (of, _, _, Some(bits))) => (of, mask & bits),
                _ => {
                    let left = MAX_ENTRIES - entries;
                    let table = tables.entries(insns, bytecode, target, left);
                    let table = table.or_else(|| computed_entries(insns, target));
                    let table = table.filter(|table| table.len() <= left);
                    break table.map(|table| {
                        entries += table.len();
                        let valid = |to: &usize| cfg.valid_jumpdests.contains(to);
                        let table = table.into_iter().map(|to| to & mask).filter(valid);
                        Target::Entries(table.collect())
                    });
                }
            };
        };
        targets.extend(target.map(|target| (block.start_pc, target)));
    }
    gets_to(insns, cfg, &targets, &masks)
}

/// Where the computed jump at the end of a block goes.
enum Target {
    /// To a value, of which only the bits of a mask count.
    Value(Source, usize),
    /// To one of these `JUMPDEST`s.
    Entries(BTreeSet<usize>),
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
        let block = block_insns(insns, block);
        // For each `ISZERO`, what a chain of them started with, and how many there are.
        let mut negations: BTreeMap<usize, (Source, usize)> = BTreeMap::new();
        let mut tested = None;
        let c = constants(block, |at, _, operands| {
            match (block[at].opcode.byte, operands) {
                (0x15, &[of]) => {
                    let before = of.ok().and_then(|of| negations.get(&of));
                    let &(root, negated) = before.unwrap_or(&(of, 0));
                    negations.insert(at, (root, negated + 1));
                }
                (0x57, &[condition, _]) => tested = Some(condition),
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
            let value = value.map(|value| value.map(known));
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
        Value::Deployed(_) | Value::Any => None,
    };

    let mut landed = BTreeSet::new();
    let mut effects = BTreeMap::new();
    let len = insns.last().map_or(0, |last| last.pc + 1);
    let mut stacks = Stacks::new(MAX_WALK.max(MAX_WALK_PER_BYTE * len.min(MAX_CODE_LEN)));
    let mut seen = HashSet::new();
    // What a block does depends only on what it takes, and on the stack below that.
    let mut done = HashSet::new();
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
                        (Value::Any | Value::Deployed(None | Some(0)), Some(root)) => {
                            match (root ^ (left.negated % 2 == 1), left.negated) {
                                (false, _) => Value::Known(0),
                                (true, 0) => Value::NonZero,
                                (true, _) => known(1, true),
                            }
                        }
                        _ => value,
                    }
                });
                left.collect::<Vec<Value>>()
            };
            let mut go = |to: usize, left: Vec<Value>| {
                let top = stacks.push(to, rest, left, &mut work)?;
                if seen.insert((to, top)) {
                    stacks.charge(STEP)?;
                    work.push((to, vec![], top));
                }
                Some(())
            };
            let (mut jumps, mut goes_on) = (true, true);
            let mut branches = [None; 2];
            if let Some((value, if_zero)) = effect.tested {
                let is = value.err().and_then(|depth| truth(taken[depth]));
                (jumps, goes_on) = (is != Some(if_zero), is != Some(!if_zero));
                branches = [Some((value, !if_zero)), Some((value, if_zero))];
            }
            if jumps {
                let mut to: Vec<usize> = edges(true).collect();
                if block.has_dynamic_jump {
                    match targets.get(&pc) {
                        None => return None,
                        Some(Target::Entries(entries)) => to.extend(entries),
                        Some(&Target::Value(value, mask)) => {
                            match value.map_or_else(|depth| taken[depth], Value::Known) {
                                Value::Known(address) | Value::Deployed(Some(address)) => {
                                    to.push(address & mask);
                                }
                                Value::Number | Value::Deployed(None) => {}
                                Value::NonZero | Value::Any => return None,
                            }
                        }
                    }
                }
                for to in to {
                    if cfg.valid_jumpdests.contains(&to) {
                        go(to, after(branches[0]))?;
                    }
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
    rows: HashMap<(usize, Vec<Value>), usize>,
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
            rows: HashMap::new(),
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

/// The `MLOAD`s of a block that load an entry of a table in the code. Vyper jumps to such an entry:
/// `CODECOPY(30, table + 2 * (selector % n), 2); JUMP(MLOAD(0))`.
#[derive(Default)]
struct TableLoads {
    /// If the last write to memory was a `CODECOPY`: its position, the end of what it wrote, and the length.
    written: Option<(usize, usize, usize)>,
    /// For each `MLOAD` whose word ends where such a copy does, the position and the length of that copy.
    loads: BTreeMap<usize, (usize, usize)>,
}

impl TableLoads {
    /// For [`constants`].
    fn visit(&mut self, op: u8, at: usize, values: &[Option<usize>], operands: &[Source]) {
        let constant = |operand: Source| values[operand.ok()?];
        match (op, operands) {
            (0x39, &[length, _, to]) => {
                let ends = constant(length).zip(constant(to));
                self.written = ends.and_then(|(n, to)| Some((at, to.checked_add(n)?, n)));
            }
            (0x51, &[from]) => {
                let end = constant(from).and_then(|from| from.checked_add(32));
                if let Some((copy, _, length)) = self.written.filter(|w| Some(w.1) == end) {
                    self.loads.insert(at, (copy, length));
                }
            }
            // The other copies, `MSTORE`, `MSTORE8`, and what a call returns.
            (0x37 | 0x3c | 0x3e | 0x52 | 0x53 | 0x5e | 0xf1 | 0xf2 | 0xf4 | 0xfa, _) => {
                self.written = None;
            }
            _ => {}
        }
    }

    /// The low 64 bits of all entries that `target` can be, if a valid jump target has no more bytes than an
    /// entry. Then what is in memory before the entry does not matter: the jump fails if that is not zero.
    /// The index is only known to be below the end, so this reads an entry at each address of the table. If
    /// these are more than `limit`, it reads none.
    fn entries(
        &self,
        block: &[Instruction],
        bytecode: &[u8],
        target: Source,
        limit: usize,
    ) -> Option<Vec<usize>> {
        let &(copy, length) = self.loads.get(&target.ok()?)?;
        if length == 0 || length < 8 && bytecode.len() > 1 << (8 * length) {
            return None;
        }
        let tables = table_copies(block);
        let &(_, start, end) = tables.iter().find(|table| table.0 == copy)?;
        let entries = bytecode.get(start..end)?.windows(length);
        if entries.len() > limit {
            return None;
        }
        let low = |entry: &[u8]| {
            let last = &entry[length.saturating_sub(8)..];
            (last.iter()).fold(0, |low, &byte| low << 8 | usize::from(byte))
        };
        Some(entries.map(low).collect())
    }
}

/// All values that `target` can have if the block computes it from an index with a bound. Solar has two tables
/// like this. The row holds a piece of code for each entry, which jumps on, and the word one byte for each:
///
/// - `JUMP(row + 5 * (selector & 15))`
/// - `JUMP(base + BYTE(selector % 15, word))`, mostly without a base
///
/// This can return more values than occur, because not every index has to.
fn computed_entries(block: &[Instruction], target: Source) -> Option<Vec<usize>> {
    // Whatever value the code computes it from, the result is `plus + times * index`.
    #[derive(Clone, Copy)]
    struct Entry {
        index: Index,
        times: usize,
        plus: usize,
    }
    #[derive(Clone, Copy)]
    enum Index {
        UpTo(usize),
        /// Any byte of the constant that this instruction pushes, or 0.
        ByteOf(usize),
    }
    let any = |index| Entry {
        index,
        times: 1,
        plus: 0,
    };
    let mut known: Vec<Option<Entry>> = vec![None; block.len()];
    trace_operands(block, |at, operands| {
        let of = |operand: Source| known[operand.ok()?];
        let constant = |operand| of(operand).filter(|e| e.times == 0).map(|e| e.plus);
        let either = |a, b| (constant(a).map(|n| (n, b))).or_else(|| constant(b).map(|n| (n, a)));
        let multiply = |entry: Entry, by| {
            Some(Entry {
                times: entry.times.checked_mul(by)?,
                plus: entry.plus.checked_mul(by)?,
                ..entry
            })
        };
        // The top of the stack is the first operand, and the last one here.
        known[at] = match (block[at].opcode.byte, operands) {
            (0x01, &[a, b]) => either(a, b).and_then(|(n, entry)| {
                let entry = of(entry)?;
                let plus = entry.plus.checked_add(n)?;
                Some(Entry { plus, ..entry })
            }),
            (0x02, &[a, b]) => either(a, b).and_then(|(n, entry)| multiply(of(entry)?, n)),
            (0x06, &[n, _]) => constant(n).map(|n| any(Index::UpTo(n.saturating_sub(1)))),
            (0x16, &[a, b]) => either(a, b).map(|(mask, _)| any(Index::UpTo(mask))),
            (0x1a, &[Ok(word), _]) => {
                (block[word].imm_as_word32()).map(|_| any(Index::ByteOf(word)))
            }
            (0x1b, &[entry, shift]) => constant(shift).and_then(|shift| {
                multiply(of(entry)?, 1usize.checked_shl(shift.try_into().ok()?)?)
            }),
            _ => block[at].imm_as_u64().and_then(|value| {
                Some(Entry {
                    index: Index::UpTo(0),
                    times: 0,
                    plus: value.try_into().ok()?,
                })
            }),
        };
    });
    let Entry { index, times, plus } = known[target.ok()?]?;
    let value = |index: usize| index.checked_mul(times)?.checked_add(plus);
    match index {
        Index::UpTo(last) if last < MAX_ROW => (0..=last).map(value).collect(),
        Index::UpTo(_) => None,
        // An index of 32 or more gives 0.
        Index::ByteOf(word) => ([0].into_iter().chain(block[word].imm_as_word32()?))
            .map(|byte| value(byte.into()))
            .collect(),
    }
}

/// Limits the entries of a table, see [`computed_entries`]. Solar writes up to 128.
const MAX_ROW: usize = 256;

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
            _ => low_word(&block[at]).map(|low| (low, block[at].imm_as_u64().is_some())),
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

/// The low 64 bits of a constant.
fn low_word(insn: &Instruction) -> Option<usize> {
    let bytes = match &insn.immediate[..] {
        [] if insn.opcode.byte != 0x5f => return None,
        bytes => &bytes[bytes.len().saturating_sub(8)..],
    };
    Some((bytes.iter()).fold(0, |low, &byte| low << 8 | usize::from(byte)))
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

/// Limits the entries of all tables that [`landings`] reads.
const MAX_ENTRIES: usize = 16_384;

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
