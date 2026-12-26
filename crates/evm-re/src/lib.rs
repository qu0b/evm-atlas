pub mod cfa;
pub mod cfg;
pub mod disasm;
pub mod emit;
pub mod ir;
pub mod metadata;
pub mod opcode;
pub mod proxy;
pub mod selector;

use cfg::{BasicBlock, ControlFlowGraph};
use disasm::{Instruction, disassemble};
use ir::{SymbolicSummary, analyze_symbolic};
use metadata::{ContractMetadata, strip_metadata};
use opcode::decode_opcode;
use proxy::{ProxyInfo, detect_proxy};
use selector::{DispatchAnalysis, analyze_dispatch_and_events};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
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

/// Whether execution from PC 0 can get to a byte at or behind `end`: by running on, by a static jump,
/// or, if a jump on the way has a computed target, at a `JUMPDEST` that the code mentions.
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
    let gets_there = |found: &[bool]| {
        let mut blocks = cfg.blocks.values();
        blocks.any(|block| block.end_pc > end && found[block.start_pc])
    };
    let on_static_paths = follow(&insns, &cfg, vec![0], |_, _| {});
    gets_there(&on_static_paths)
        || (cfg.dynamic_jump_blocks.iter()).any(|&pc| on_static_paths[pc])
            && gets_there(&follow_mentions(&insns, &cfg, |block, at, _| {
                // `MLOAD` to `SSTORE` use up a constant as an address in memory or storage.
                (block.get(at + 1)).is_none_or(|i| !(0x51..=0x55).contains(&i.opcode.byte))
            }))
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
        runnable_cfg(&insns, &cfg)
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
pub fn runnable_cfg(insns: &[Instruction], cfg: &ControlFlowGraph) -> ControlFlowGraph {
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
                .filter(|&(_, pc)| pc > start && is_gap(pc))
                .peekable();
            let uses = gaps.peek().map(|_| data_uses(block));
            gaps.filter(|&(at, pc)| match uses.as_ref().map(|uses| uses[at]) {
                Some(DataUse::OnlyCopied) => !jumpdests[pc] || !mentioned[pc],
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
    let mentioned_outside = |data: &[bool]| follow_mentions(insns, cfg, |_, _, pc| !data[pc]);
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
    let runs = follow(insns, cfg, entries, |_, _| {});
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
    counts: impl Fn(&[Instruction], usize, usize) -> bool,
) -> Vec<bool> {
    follow(insns, cfg, vec![0], |block, work| {
        let block = block_insns(insns, block);
        let used: BTreeSet<usize> = code_copies(block).into_iter().flatten().flatten().collect();
        work.extend(
            mentioned_addresses(block, low_address)
                .filter(|(at, pc)| cfg.valid_jumpdests.contains(pc) && !used.contains(at))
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

/// For each `CODECOPY` in `block` of one entry of a table, the address of the table and the end of the last
/// entry. The code states it: compilers bound the index with `MOD` or `AND`, multiply it by the size of an
/// entry, and add the address.
fn table_copies(block: &[Instruction]) -> Vec<(usize, usize)> {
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
                    tables.extend(starts.map(|start| (start, last.saturating_add(length))));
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
    let blocks = || cfg.blocks.values().filter(|b| code[b.start_pc]);
    // A constant, or its depth on the stack before the block. `None` if the block computes it.
    let resolve = |block: &[Instruction], source: Source| match source {
        Ok(at) => usize::try_from(block[at].imm_as_u64()?).ok().map(Ok),
        Err(depth) => Some(Err(depth)),
    };
    let is_data = |start: Source| {
        start.map_or(true, |start| {
            starts.contains(&start) || following.contains(&start)
        })
    };
    let mut work = VecDeque::new();
    for block in blocks() {
        let insns = block_insns(insns, block);
        for [length, start, _] in code_copies(insns) {
            if let Some((start, length)) = resolve(insns, start).zip(resolve(insns, length))
                && is_data(start)
            {
                work.push_back((block.start_pc, start, length, false));
            }
        }
    }
    // The stacks at the end of the blocks in front of each block. For a call, only what is below the
    // return address.
    let mut before: BTreeMap<usize, Vec<(usize, usize, bool)>> = BTreeMap::new();
    let mut stacks = BTreeMap::new();
    if work
        .iter()
        .any(|(_, start, length, _)| start.is_err() || length.is_err())
    {
        for block in blocks() {
            let insns_of = block_insns(insns, block);
            let mut target = None;
            let (stack, taken) = trace_operands(insns_of, |at, operands| {
                if insns_of[at].opcode.is_jump() {
                    target = operands.last().copied();
                }
            });
            // Where solc inlines a function, its jump back has a target that the block pushes.
            let computed = target.filter(|_| block.has_dynamic_jump);
            let computed = computed.and_then(|to| resolve(insns_of, to)?.ok());
            for next in successors(insns, block).chain(computed) {
                (before.entry(next).or_default()).push((block.start_pc, stack.len(), false));
            }
            for (below, &value) in stack.iter().enumerate() {
                if let Some(Ok(pc)) = resolve(insns_of, value)
                    && cfg.valid_jumpdests.contains(&pc)
                {
                    (before.entry(pc).or_default()).push((block.start_pc, below, true));
                }
            }
            stacks.insert(block.start_pc, (insns_of, stack, taken));
        }
    }
    let mut ranges = Vec::new();
    let mut seen = BTreeSet::new();
    let mut steps = 0..MAX_COPY_STEPS;
    while let Some((pc, start, length, guess)) = work.pop_front() {
        if let (Ok(start), Ok(length)) = (start, length) {
            let end = start.saturating_add(length);
            if !guess || ends.contains(&end) {
                ranges.push((start, end));
            }
            continue;
        }
        for &(from, height, call) in before.get(&pc).into_iter().flatten() {
            let (block, stack, taken) = &stacks[&from];
            let most_results = [start, length].into_iter().filter_map(Result::err).min();
            for results in 0..=most_results.filter(|_| call).unwrap_or(0) {
                if steps.next().is_none() {
                    return ranges;
                }
                let back = |value: Source| match value {
                    Err(depth) if depth - results < height => {
                        resolve(block, stack[height - 1 - (depth - results)])
                    }
                    Err(depth) => Some(Err(taken + depth - results - height)),
                    known => Some(known),
                };
                if let Some((start, length)) = back(start).zip(back(length))
                    && start != length
                    && is_data(start)
                {
                    let state = (from, start, length, guess || call);
                    if seen.insert(state) {
                        work.push_back(state);
                    }
                }
            }
        }
    }
    ranges
}

/// Limits the work for code in which many paths lead to many copies. What is not found hides nothing.
const MAX_COPY_STEPS: usize = 16_384;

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
            copies.extend(table_copies(block));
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
    let word = insn.imm_as_word32()?;
    word.last_chunk().map(|low| u32::from_be_bytes(*low).into())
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
