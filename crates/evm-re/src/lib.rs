pub mod cfa;
pub mod cfg;
pub mod disasm;
pub mod emit;
pub mod ir;
pub mod metadata;
pub mod opcode;
pub mod proxy;
pub mod selector;

use cfg::{BasicBlock, ControlFlowGraph, EdgeKind};
use disasm::{Instruction, disassemble};
use ir::{SymbolicSummary, analyze_symbolic};
use metadata::{ContractMetadata, strip_metadata};
use opcode::decode_opcode;
use proxy::{ProxyInfo, detect_proxy};
use selector::{DispatchAnalysis, analyze_dispatch_and_events};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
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
    let gets_there = |pc: usize| cfg.blocks.get(&pc).is_some_and(|block| block.end_pc > end);
    let on_static_paths = follow(&insns, &cfg, vec![0], |_, _| {});
    let mut found = cfg.blocks.keys().filter(|&&pc| on_static_paths[pc]);
    found.any(|&pc| gets_there(pc))
        || (cfg.dynamic_jump_blocks.iter()).any(|&pc| on_static_paths[pc])
            && may_land_in(&insns, &cfg, bytecode, |pc| pc < end, gets_there)
}

/// Run the full `evm-re` analysis pipeline on raw runtime bytecode.
pub fn analyze_bytecode(
    raw_bytecode: &[u8],
) -> (ContractAnalysis, Vec<Instruction>, ControlFlowGraph) {
    let codehash = keccak256_hex(raw_bytecode);
    let (exec_slice, metadata) = split_executable(raw_bytecode);
    let insns = disassemble(exec_slice);
    let cfg = ControlFlowGraph::build(&insns);
    let code = runnable_code(&insns);
    let runnable = if code.len() < insns.len() {
        ControlFlowGraph::build(code)
    } else {
        runnable_blocks(&insns, &cfg, raw_bytecode)
    };
    let running = running_insns(code, &runnable);
    let proxy = detect_proxy(raw_bytecode, &running);
    // These two may read the data that the code loads, so they get all instructions.
    let mut dispatch = analyze_dispatch_and_events(code, &runnable);
    // It also finds each `LOG` with a constant next to it, whether or not a block of the CFG holds it.
    let events = &mut dispatch.events;
    let found = events.len();
    events.retain(|event| runnable.block_containing_pc(event.pc).is_some());
    if events.len() < found {
        // It keeps one `LOG` per topic. Another one with the same topic may run, so search without the rest.
        let mut known: BTreeSet<String> = events.iter().map(|e| e.topic0.clone()).collect();
        let again = analyze_dispatch_and_events(&running, &ControlFlowGraph::build(&[])).events;
        events.extend((again.into_iter()).filter(|event| known.insert(event.topic0.clone())));
    }
    let symbolic = analyze_symbolic(code, &runnable);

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

/// The part of a contract's instructions that the findings of a report come from.
///
/// Contracts that store data (SSTORE2, ERC-5202 blueprints) start with an instruction that halts.
/// Execution starts there too, so nothing behind it can run. [`analyze_bytecode`] still returns the
/// instructions and the CFG of all bytes, so that a listing can show the data.
pub fn runnable_code(insns: &[Instruction]) -> &[Instruction] {
    match insns {
        [first, ..] if first.opcode.is_halting() => &insns[..1],
        _ => insns,
    }
}

/// The blocks of `cfg` that a call to the contract can run. The findings of a report come from these.
///
/// Compilers append data to the code: creation code of contracts to deploy, long strings, tables. Read
/// as opcodes, it holds blocks like any other code.
///
/// - A block runs if it is at PC 0, if a running block continues or jumps there, or if it is a
///   `JUMPDEST` and some running jump has a computed target.
/// - An undefined opcode does not hide what follows it, because a later fork may define it.
/// - A computed jump does not land in data. Data begins at an address where nothing can run, although
///   code before it mentions that address, and may copy from there. It ends where the code says, because
///   the address of the code behind it may be computed. If the code does not say where data ends, that
///   data hides nothing.
/// - If a jump may land in data after all, none of it counts as data, see [`may_land_in`].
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
    // One flag per PC.
    let none = vec![false; insns.last().map_or(0, |last| last.pc + 1)];
    let mut jumpdests = none.clone();
    for &pc in &cfg.valid_jumpdests {
        jumpdests[pc] = true;
    }

    // Blocks that something other than a computed jump leads to.
    let mut entered = none.clone();
    let blocks = cfg.blocks.values();
    for pc in blocks.flat_map(|b| successors(insns, b)).chain([0]) {
        if let Some(entered) = entered.get_mut(pc) {
            *entered = true;
        }
    }
    // Blocks that run if a computed jump lands at any `JUMPDEST`.
    let every_jumpdest = cfg.valid_jumpdests.iter().copied().collect();
    let landed = follow(insns, cfg, every_jumpdest, |_, _| {});

    // Data starts where nothing can run. Creation code that is taken for running code here has addresses
    // relative to its own start. They would point into the code before it, so those do not count.
    //
    // The first byte of the data can be that of a `JUMPDEST`: by chance, or because solc did not remove an
    // unused one from a contract to deploy. A computed jump could land there, so the address must have no
    // other use than as the source of a copy.
    let is_gap = |pc: usize| entered.get(pc) == Some(&false) && cfg.blocks.contains_key(&pc);
    let data_starts = |mentioned: &[bool]| -> BTreeSet<usize> {
        let starts_in = |block: &BasicBlock| -> Vec<usize> {
            let start = block.start_pc;
            let block = block_insns(insns, block);
            let mut gaps = mentioned_addresses(block, Instruction::imm_as_u64)
                .filter(|&(_, pc)| pc > start && is_gap(pc) && !(jumpdests[pc] && mentioned[pc]))
                .peekable();
            let uses = gaps.peek().map(|_| data_uses(block));
            gaps.filter(|&(at, pc)| match uses.as_ref().map(|uses| uses[at]) {
                Some(DataUse::OnlyCopied) => true,
                Some(DataUse::Possible) => !jumpdests[pc],
                Some(DataUse::None) | None => false,
            })
            .map(|(_, pc)| pc)
            .collect()
        };
        let blocks = cfg.blocks.values();
        let mut starts: BTreeSet<usize> = (blocks.filter(|block| mentioned[block.start_pc]))
            .flat_map(&starts_in)
            .collect();
        // Only the constructor may call the function that deploys a contract, and solc before 0.4.22 keeps it
        // all the same. So code that nothing mentions can say that data starts earlier. From the front,
        // because creation code further back names data relative to its own start.
        for (&pc, block) in &cfg.blocks {
            let first = starts.first().copied().unwrap_or(usize::MAX);
            if first <= pc {
                break;
            }
            if landed[pc] && !mentioned[pc] {
                let earliest = starts_in(block).into_iter().min();
                starts.extend(earliest.filter(|&start| start < first));
            }
        }
        starts
    };
    let mentioned_outside =
        |data: &[bool]| follow_mentions(insns, cfg, &jumpdests, |_, _, pc| !data[pc]);
    // A computed jump may land at a `JUMPDEST` before all data, so what the code there says about data counts
    // as well, also behind its branches. solc keeps internal functions that nothing calls, also those that
    // deploy a contract.
    let stated_ranges = |mentioned: &[bool], starts: &BTreeSet<usize>, tables: bool| {
        let first = starts.first().copied().unwrap_or(0);
        let mut code = mentioned.to_vec();
        (code.iter_mut().zip(&landed[..first])).for_each(|(code, &landed)| *code |= landed);
        stated_ranges(insns, cfg, &code, starts, tables)
    };

    // Any number can equal the address of a `JUMPDEST` in data by chance, so a number that names one
    // where the code states both the start and the length of the data does not count.
    let mut mentioned = mentioned_outside(&none);
    let mut starts = data_starts(&mentioned);
    let mut stated = stated_ranges(&mentioned, &starts, false);
    if !stated.is_empty() {
        let mut data = none;
        let mut done = 0;
        for &(start, end) in &stated {
            let (start, end) = (start.max(done), end.min(data.len()));
            if start < end {
                data[start..end].fill(true);
                done = end;
            }
        }
        mentioned = mentioned_outside(&data);
        starts = data_starts(&mentioned);
    }

    let mut entries = vec![0];
    if cfg.dynamic_jump_blocks.iter().any(|&pc| mentioned[pc]) {
        stated = stated_ranges(&mentioned, &starts, true);
        let mut stated = stated.into_iter().peekable();
        let mut data_end = 0;
        for &pc in cfg.blocks.keys() {
            while let Some((_, end)) = stated.next_if(|&(start, _)| start <= pc) {
                data_end = data_end.max(end);
            }
            if mentioned[pc] {
                data_end = pc;
            }
            if jumpdests[pc] && pc >= data_end {
                entries.push(pc);
            }
        }
    }
    let mut runs = follow(insns, cfg, entries, |_, _| {});
    let hidden = |pc: usize| cfg.valid_jumpdests.contains(&pc) && !runs[pc];
    if cfg.valid_jumpdests.iter().any(|&pc| hidden(pc))
        && may_land_in(insns, cfg, bytecode, |pc| runs[pc], hidden)
    {
        // What was taken for data may be code.
        let every = cfg.valid_jumpdests.iter().copied().chain([0]).collect();
        runs = follow(insns, cfg, every, |_, _| {});
    }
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

/// Flags the blocks on paths from PC 0, if a `JUMPDEST` that a block mentions comes after that block.
/// The operands of a `CODECOPY` are no mentions. `counts` gets the block, the position of the constant
/// in it, and the address.
fn follow_mentions(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    jumpdests: &[bool],
    counts: impl Fn(&[Instruction], usize, usize) -> bool,
) -> Vec<bool> {
    follow(insns, cfg, vec![0], |block, work| {
        let block = block_insns(insns, block);
        let copies = code_copies(block);
        let used = copies.as_flattened();
        work.extend(
            mentioned_addresses(block, low_address)
                .filter(|&(at, pc)| jumpdests.get(pc) == Some(&true) && !used.contains(&Ok(at)))
                .filter(|&(at, pc)| counts(block, at, pc))
                .map(|(_, pc)| pc),
        );
    })
}

fn successors<'a>(
    insns: &[Instruction],
    block: &'a BasicBlock,
) -> impl Iterator<Item = usize> + 'a {
    let undefined = (block_insns(insns, block).last()).is_some_and(|i| i.opcode.is_unknown());
    let next = undefined.then_some(block.end_pc);
    (block.edges.iter().map(|edge| edge.target_pc)).chain(next)
}

/// Constants in `block` read as addresses, with the position of their `PUSH`. Vyper before 0.3 writes
/// them as `PUSH n; PC; ADD`.
fn mentioned_addresses(
    block: &[Instruction],
    read: impl Fn(&Instruction) -> Option<u64>,
) -> impl Iterator<Item = (usize, usize)> {
    (block.iter().enumerate()).filter_map(move |(at, insn)| {
        let address = usize::try_from(read(insn)?).ok()?;
        match block.get(at + 1..at + 3) {
            Some([pc, add]) if (pc.opcode.byte, add.opcode.byte) == (0x58, 0x01) => {
                Some((at, address.checked_add(pc.pc)?))
            }
            _ => Some((at, address)),
        }
    })
}

/// For each `CODECOPY` in `block`, the positions of the instructions that computed its length, offset, and
/// destination.
fn code_copies(block: &[Instruction]) -> Vec<[Source; 3]> {
    let mut copies = Vec::new();
    if !block.iter().any(|insn| insn.opcode.byte == 0x39) {
        return copies;
    }
    trace_operands(block, |at, operands| {
        if let (0x39, &[length, offset, to]) = (block[at].opcode.byte, operands) {
            copies.push([length, offset, to]);
        }
    });
    copies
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
            _ if block[at].opcode.is_push() => {
                block[at].imm_as_u64().and_then(|n| n.try_into().ok())
            }
            _ => None,
        };
        largest[at] = value;
    });
    tables
}

/// Whether a value can be the address of data.
#[derive(Clone, Copy, PartialEq, Eq)]
enum DataUse {
    None,
    /// A `CODECOPY` reads from there or from a sum with it, or it is still on the stack at the end of the
    /// block, so that a later one can. If execution halts at the end, there is no later block.
    Possible,
    /// A `CODECOPY` in the block reads from there, and nothing else uses the value.
    OnlyCopied,
}

/// For each instruction of `block`, whether its result can be the address of data.
///
/// Dead code can lie anywhere, also at an address that equals a distance to shift by or a length.
fn data_uses(block: &[Instruction]) -> Vec<DataUse> {
    let mut copied = vec![false; block.len()];
    let mut used_otherwise = copied.clone();
    let mut sums = Vec::new();
    let (left, _) = trace_operands(block, |at, operands| {
        let mut others = operands;
        match (block[at].opcode.byte, operands) {
            (0x39, &[length, offset, to]) => {
                offset.into_iter().for_each(|at| copied[at] = true);
                [length, to]
                    .into_iter()
                    .flatten()
                    .for_each(|at| used_otherwise[at] = true);
                others = &[];
            }
            (0x01 | 0x03, &[a, b]) => sums.push((at, [a, b])),
            (0x50, _) => others = &[], // `POP`
            _ => {}
        }
        others
            .iter()
            .flatten()
            .for_each(|&at| used_otherwise[at] = true);
    });
    let mut may = copied;
    if !block.last().is_some_and(|last| last.opcode.is_halting()) {
        for at in left.into_iter().flatten() {
            (may[at], used_otherwise[at]) = (true, true);
        }
    }
    for (sum, terms) in sums.into_iter().rev() {
        if may[sum] {
            terms.into_iter().flatten().for_each(|at| may[at] = true);
        }
    }
    (may.into_iter().zip(used_otherwise))
        .map(|uses| match uses {
            (false, _) => DataUse::None,
            (true, true) => DataUse::Possible,
            (true, false) => DataUse::OnlyCopied,
        })
        .collect()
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

/// `(start, end)` of what the `CODECOPY`s in the `code` blocks read, if start and length are constants. solc
/// often pushes them in an earlier block, so this follows them back along static paths and over calls of
/// internal functions.
///
/// A function leaves what is below its return address alone. How many results it puts there instead is not
/// known here, so a range that was found over a call is only a guess, which has to end at one of `ends`.
fn copied_ranges(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    code: &[bool],
    starts: &BTreeSet<usize>,
    following: &BTreeSet<usize>,
    ends: &BTreeSet<usize>,
) -> Vec<(usize, usize)> {
    let is_data = |start: Source| {
        start.map_or(true, |start| {
            starts.contains(&start) || following.contains(&start)
        })
    };
    let mut work = VecDeque::new();
    for block in cfg.blocks.values().filter(|b| code[b.start_pc]) {
        let insns = block_insns(insns, block);
        let pushed = |source: Source| match source {
            Ok(at) => usize::try_from(insns[at].imm_as_u64()?).ok().map(Ok),
            Err(depth) => Some(Err(depth)),
        };
        for [length, start, _] in code_copies(insns) {
            if let Some((start, length)) = pushed(start).zip(pushed(length))
                && is_data(start)
            {
                work.push_back((block.start_pc, [start, length], false));
            }
        }
    }
    // The stacks at the end of the blocks in front of each block, and how many values from before that block
    // were used. For a call, only what is below the return address.
    let mut before: BTreeMap<usize, Vec<(usize, usize, bool)>> = BTreeMap::new();
    let mut stacks = BTreeMap::new();
    if (work.iter()).any(|(_, values, _)| values.iter().any(|value| value.is_err())) {
        for block in cfg.blocks.values().filter(|b| code[b.start_pc]) {
            let insns_of = block_insns(insns, block);
            let mut target = None;
            let Constants {
                values,
                stack,
                taken,
                ..
            } = constants(insns_of, |at, _, operands| {
                if insns_of[at].opcode.is_jump() {
                    target = operands.last().copied();
                }
            });
            // Where solc inlines a function, its jump back has a target that the block pushes.
            let computed = target.filter(|_| block.has_dynamic_jump);
            let computed = computed.and_then(|to| constant_or_depth(&values, to)?.ok());
            for next in successors(insns, block).chain(computed) {
                (before.entry(next).or_default()).push((block.start_pc, stack.len(), false));
            }
            for (below, &value) in stack.iter().enumerate() {
                if let Some(Ok(pc)) = value
                    && cfg.valid_jumpdests.contains(&pc)
                {
                    (before.entry(pc).or_default()).push((block.start_pc, below, true));
                }
            }
            stacks.insert(block.start_pc, (stack, taken));
        }
    }
    let mut ranges = Vec::new();
    let mut seen = BTreeSet::new();
    let mut steps = 0..MAX_TRACE_STEPS;
    while let Some((pc, values, guess)) = work.pop_front() {
        if let [Ok(start), Ok(length)] = values {
            let end = start.saturating_add(length);
            if !guess || ends.contains(&end) {
                ranges.push((start, end));
            }
            continue;
        }
        for &(from, height, call) in before.get(&pc).into_iter().flatten() {
            let (stack, taken) = &stacks[&from];
            let most_results = values.into_iter().filter_map(Result::err).min();
            for results in 0..=most_results.filter(|_| call).unwrap_or(0) {
                if steps.next().is_none() {
                    return ranges;
                }
                let back = |value: Source| match value {
                    Err(depth) if depth - results < height => stack[height - 1 - (depth - results)],
                    Err(depth) => Some(Err(taken + depth - results - height)),
                    known => Some(known),
                };
                let [start, length] = values;
                if let Some((start, length)) = back(start).zip(back(length))
                    && start != length
                    && is_data(start)
                {
                    let state = (from, [start, length], guess || call);
                    if seen.insert(state) {
                        work.push_back(state);
                    }
                }
            }
        }
    }
    ranges
}

/// Whether execution from PC 0 may get to a block that is `hidden`. All others that it gets to are in `runs`.
///
/// Compilers push the address of a `JUMPDEST` and pass it on as a return address, so
/// [`gets_to`] follows the stack from PC 0. Vyper jumps to an entry of a table in the code, see
/// [`TableLoads`]. If a target can be anything else, such as calldata or another word in memory, the jump may
/// land anywhere. So may a jump to a function pointer in storage: the constructor can have stored any address,
/// and it is not part of this code.
fn may_land_in(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    bytecode: &[u8],
    runs: impl Fn(usize) -> bool,
    hidden: impl Fn(usize) -> bool,
) -> bool {
    let mut masks = BTreeSet::new();
    let mut entries = 0;
    let mut targets = BTreeMap::new();
    for block in cfg.blocks.values().filter(|b| runs(b.start_pc)) {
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
        let Some(mut target) = target.filter(|_| block.has_dynamic_jump) else {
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
                    let table = tables.entries(insns, bytecode, target);
                    let table = table.or_else(|| computed_entries(insns, target));
                    let table = table.filter(|table| entries + table.len() <= MAX_TRACE_STEPS);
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
    gets_to(insns, cfg, &targets, &masks, hidden)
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

/// Whether a jump may land at a `hidden` address if execution starts at PC 0: if it does, if its target is not
/// known, or if there are too many paths to follow all of them.
///
/// solc tests the result of a call a second time after a `try`, and the stack has another height then. So this
/// keeps what a branch says about the value that it tests.
fn gets_to(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    targets: &BTreeMap<usize, Target>,
    masks: &BTreeSet<usize>,
    hidden: impl Fn(usize) -> bool,
) -> bool {
    let known = |value: usize, exact: bool| {
        let address = |mask| cfg.valid_jumpdests.contains(&(value & mask));
        match value {
            0 if !exact => Value::Any,
            0 => Value::Known(0),
            _ if masks.iter().any(address) => Value::Known(value),
            _ => Value::Number,
        }
    };
    let effect = |block: &BasicBlock| {
        let block = block_insns(insns, block);
        let mut negations = BTreeMap::new();
        let mut tested = None;
        let c = constants(block, |at, _, operands| {
            match (block[at].opcode.byte, operands) {
                (0x15, &[of]) => {
                    negations.insert(at, of);
                }
                (0x57, &[condition, _]) => tested = Some(condition),
                _ => {}
            };
        });
        let root = |mut value: Source| {
            let mut negated = 0;
            while let Some(&of) = value.ok().and_then(|at| negations.get(&at)) {
                (value, negated) = (of, negated + 1);
            }
            (value, negated)
        };
        let left = (c.sources.into_iter().zip(c.stack)).map(|(source, value)| {
            let (root, negated) = root(source);
            let value = value.map(|value| value.map(|v| known(v, c.exact[source.unwrap_or(0)])));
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
        Value::Any => None,
    };

    let mut effects = BTreeMap::new();
    let mut stacks = Stacks::new();
    let mut seen = HashSet::new();
    // What a block does depends only on what it takes, and on the stack below that.
    let mut done = HashSet::new();
    // A block and the top of its stack.
    let mut work = BTreeSet::from([(0, 0)]);
    while let Some((pc, top)) = work.pop_last() {
        if hidden(pc) {
            return true;
        }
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
        let Some(ways) = stacks.split((pc, top), effect.taken) else {
            return true;
        };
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
                        (Value::Any, Some(root)) => {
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
                    work.insert((to, top));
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
                        None => return true,
                        Some(Target::Entries(entries)) => to.extend(entries),
                        Some(&Target::Value(value, mask)) => {
                            match value.map_or_else(|depth| taken[depth], Value::Known) {
                                Value::Known(address) => to.push(address & mask),
                                Value::Number => {}
                                Value::NonZero | Value::Any => return true,
                            }
                        }
                    }
                }
                for to in to {
                    if cfg.valid_jumpdests.contains(&to) && go(to, after(branches[0])).is_none() {
                        return true;
                    }
                }
            }
            if goes_on {
                let undefined =
                    (block_insns(insns, block).last()).filter(|i| i.opcode.is_unknown());
                for to in edges(false).chain(undefined.map(|_| block.end_pc)) {
                    if go(to, after(branches[1])).is_none() {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// All stacks of [`gets_to`] as one graph, which stays finite if functions call themselves.
///
/// A path from a node down to the empty stack is a stack. What a block leaves for the next one is a row of
/// nodes, and an equal row for the same block is the same one. So a return address keeps what its own caller
/// had below it, while a function that many places call is walked once for each address. The graph can hold
/// stacks that never occur, but it holds each one that does.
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
    below: BTreeSet<usize>,
    /// The blocks that took this value, and the top of their stack.
    taken_by: BTreeSet<(usize, usize)>,
}

impl StackNode {
    fn new(value: Value, below: Option<usize>) -> Self {
        let mut node = Self {
            value,
            below: BTreeSet::new(),
            taken_by: BTreeSet::new(),
        };
        node.below.extend(below);
        node
    }
}

impl Stacks {
    fn new() -> Self {
        Self {
            nodes: vec![StackNode::new(Value::Any, None)],
            rows: HashMap::new(),
            budget: MAX_WALK,
        }
    }

    /// Puts what a block leaves for the block `to` on the stack `below`. Returns the new top. If this shows
    /// more of what lies below a value, the blocks that took it come back to `work`. `None` if there are too
    /// many paths.
    fn push(
        &mut self,
        to: usize,
        below: usize,
        left: Vec<Value>,
        work: &mut BTreeSet<(usize, usize)>,
    ) -> Option<usize> {
        // This also pays for finding out that `to` was seen before.
        self.charge(left.len().max(1))?;
        if left.is_empty() {
            return Some(below);
        }
        let above = left.len() - 1;
        let mut cost = 0;
        let nodes = &mut self.nodes;
        let lowest = *self.rows.entry((to, left)).or_insert_with_key(|(_, left)| {
            let lowest = nodes.len();
            for (at, &value) in left.iter().enumerate() {
                let below = at.checked_sub(1).map(|at| lowest + at);
                nodes.push(StackNode::new(value, below));
            }
            lowest
        });
        let known = &mut nodes[lowest];
        if known.below.insert(below) {
            for &state in &known.taken_by {
                cost += if work.insert(state) { 1 + STEP } else { 1 };
            }
        }
        self.charge(cost)?;
        Some(lowest + above)
    }

    fn charge(&mut self, cost: usize) -> Option<()> {
        self.budget = self.budget.checked_sub(cost)?;
        Some(())
    }

    /// Each way to take `count` values from the stack of a block: the values from the top, and the stack below.
    /// `None` if there are too many paths.
    fn split(&mut self, of: (usize, usize), count: usize) -> Option<Vec<(Vec<Value>, usize)>> {
        let mut ways = vec![(Vec::with_capacity(count), of.1)];
        for taken in 0..count {
            let mut more = Vec::new();
            // Execution fails if the stack is empty.
            ways.retain_mut(|(values, top)| {
                let node = &mut self.nodes[*top];
                let mut below = node.below.iter().copied();
                let Some(first) = below.next() else {
                    return false;
                };
                node.taken_by.insert(of);
                values.push(node.value);
                more.extend(below.map(|below| (values.clone(), below)));
                *top = first;
                true
            });
            self.charge(ways.len() + more.len() * taken)?;
            if !more.is_empty() {
                ways.append(&mut more);
                ways.sort_unstable();
                ways.dedup();
            }
        }
        Some(ways)
    }
}

/// Limits the work of [`gets_to`], in values that the blocks on its way take and leave. Each block costs a
/// `STEP` as well, as soon as it waits for its turn: a table leads to thousands at once.
const MAX_WALK: usize = 1 << 20;
const STEP: usize = 32;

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
    /// The index is only known to be below the end, so this reads an entry at each address of the table.
    fn entries(
        &self,
        block: &[Instruction],
        bytecode: &[u8],
        target: Source,
    ) -> Option<Vec<usize>> {
        let &(copy, length) = self.loads.get(&target.ok()?)?;
        if length == 0 || length < 8 && bytecode.len() > 1 << (8 * length) {
            return None;
        }
        let tables = table_copies(block);
        let &(_, start, end) = tables.iter().find(|table| table.0 == copy)?;
        let entries = bytecode.get(start..end)?.windows(length);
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
    });
    let stack = (sources.iter())
        .map(|&value| constant_or_depth(&values, value))
        .collect();
    Constants {
        values,
        exact,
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

/// Limits the work for code in which many paths lead to many copies or jumps.
const MAX_TRACE_STEPS: usize = 16_384;

/// Sorted `(start, end)` of the data for which the `code` blocks state both start and length: as the
/// operands of a `CODECOPY`, see [`copied_ranges`].
///
/// With `tables`, also those of which a copy reads one entry. An index can be bounded by more than the
/// table has entries, so this is no reason to ignore an address in there.
fn stated_ranges(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    code: &[bool],
    starts: &BTreeSet<usize>,
    tables: bool,
) -> BTreeSet<(usize, usize)> {
    let (Some(last), false) = (insns.last(), starts.is_empty()) else {
        return BTreeSet::new();
    };
    // The operand of a truncated last `PUSH` is longer than the code.
    let code_ends = last.pc + 1..=last.pc + last.byte_len();
    let mut ends: BTreeSet<usize> = starts.iter().copied().chain(code_ends.clone()).collect();
    // Data that follows directly on other data. What comes before it is no code, but was read as such: as
    // instructions that run into it, or as a `PUSH` that reaches into it, so that no block starts there.
    let mut following = BTreeSet::new();
    let mut copies = Vec::new();
    for block in cfg.blocks.values().filter(|b| code[b.start_pc]) {
        let block = block_insns(insns, block);
        // Nothing asks for ends before the first data.
        let mut behind = mentioned_addresses(block, Instruction::imm_as_u64)
            .filter(|(_, pc)| {
                starts.first().is_some_and(|start| start < pc) && pc <= code_ends.end()
            })
            .peekable();
        if behind.peek().is_some() && block.last().map(|last| last.pc) < starts.first().copied() {
            let uses = data_uses(block);
            following.extend(
                behind
                    .filter(|(at, pc)| match uses[*at] {
                        // An address to return to has another use, or is left for a later block.
                        DataUse::OnlyCopied => code.get(*pc) != Some(&true),
                        DataUse::Possible => !cfg.blocks.contains_key(pc),
                        DataUse::None => false,
                    })
                    .map(|(_, pc)| pc),
            );
        }
        if tables {
            copies.extend((table_copies(block).into_iter()).map(|(_, start, end)| (start, end)));
        }
    }
    ends.extend(&following);
    copies.extend(copied_ranges(insns, cfg, code, starts, &following, &ends));
    copies.sort_unstable();
    let mut ranges = BTreeSet::new();
    let mut data_end = 0;
    for (start, end) in copies {
        if starts.contains(&start) || following.contains(&start) && start <= data_end {
            data_end = data_end.max(end);
            ranges.insert((start, end));
        }
    }
    ranges
}

/// The low 32 bits of a constant. Function pointers of solc have a second address above them.
fn low_address(insn: &Instruction) -> Option<u64> {
    low_word(insn).map(|low| (low as u32).into())
}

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
