//! Stage-3 research prototype: low-level ABI encoding & memory-copy security analyzer.
//!
//! This module is deliberately self-contained in an integration test so it can be studied and
//! evaluated without modifying `crates/evm-re/src/`. It reuses the public disassembler, CFG,
//! metadata stripper, and dispatcher recovery APIs from `evm-re` and detects four classes of
//! ABI/memory-copy hazards directly from runtime bytecode:
//!
//! 1. `UnboundedReturnDataBomb` (`High`): `RETURNDATACOPY` whose length derives from an uncapped
//!    `RETURNDATASIZE` after an external call.
//! 2. `UncheckedCalldataLength` (`Medium`): `CALLDATALOAD(offset >= 4)` without a dominating
//!    `CALLDATASIZE` lower-bound guard.
//! 3. `EncodePackedHashCollision` (`High`): two or more contiguous variable-length
//!    `CALLDATACOPY`/`MCOPY` writes feeding one `KECCAK256` without a fixed-width delimiter.
//! 4. `DirtyUpperBitsHazard` (`Medium`): an unmasked `CALLDATALOAD` word used as an address-like
//!    value in `KECCAK256`/`CALL`/`EQ`/`SSTORE` without a 160-bit mask or shift clamp.

use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::disasm::{Instruction, disassemble};
use evm_re::metadata::strip_metadata;
use evm_re::selector::analyze_dispatch_and_events;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Instant;

const ZERO_WORD: [u8; 32] = [0u8; 32];
const ALL_ONES_WORD: [u8; 32] = [0xffu8; 32];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    High,
    Medium,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum AbiCorruptionKind {
    UnboundedReturnDataBomb,
    UncheckedCalldataLength,
    EncodePackedHashCollision,
    DirtyUpperBitsHazard,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbiFinding {
    pub kind: AbiCorruptionKind,
    pub severity: Severity,
    /// Primary program counter for the finding (sink PC).
    pub pc: usize,
    /// Optional related PC (for example the uncapped copy or the offending load).
    pub related_pc: Option<usize>,
    /// Function selectors whose statically reachable block contains this finding.
    pub selectors: Vec<String>,
    /// Deterministic human-readable explanation.
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbiCorruptionReport {
    pub raw_len: usize,
    pub exec_len: usize,
    pub instruction_count: usize,
    pub counts_by_kind: BTreeMap<String, usize>,
    pub counts_by_severity: BTreeMap<String, usize>,
    pub findings: Vec<AbiFinding>,
}

/// Analyze raw runtime bytecode and produce a deterministic JSON-serializable security report.
pub fn analyze_abi_corruption(raw_bytecode: &[u8]) -> AbiCorruptionReport {
    let (exec_slice, _metadata) = strip_metadata(raw_bytecode);
    let insns = disassemble(exec_slice);
    let cfg = ControlFlowGraph::build(&insns);
    let findings = analyze_insns(&insns, &cfg);
    build_report(raw_bytecode.len(), exec_slice.len(), insns.len(), findings)
}

fn build_report(
    raw_len: usize,
    exec_len: usize,
    instruction_count: usize,
    mut findings: Vec<AbiFinding>,
) -> AbiCorruptionReport {
    findings.sort_by(|a, b| {
        (a.pc, a.kind, a.severity, &a.related_pc, &a.summary).cmp(&(
            b.pc,
            b.kind,
            b.severity,
            &b.related_pc,
            &b.summary,
        ))
    });
    findings.dedup();

    let mut counts_by_kind = BTreeMap::new();
    let mut counts_by_severity = BTreeMap::new();
    for finding in &findings {
        let kind = format!("{:?}", finding.kind);
        *counts_by_kind.entry(kind).or_insert(0) += 1;
        let severity = format!("{:?}", finding.severity);
        *counts_by_severity.entry(severity).or_insert(0) += 1;
    }

    AbiCorruptionReport {
        raw_len,
        exec_len,
        instruction_count,
        counts_by_kind,
        counts_by_severity,
        findings,
    }
}

fn analyze_insns(insns: &[Instruction], cfg: &ControlFlowGraph) -> Vec<AbiFinding> {
    let mut sims: BTreeMap<usize, BlockSim> = BTreeMap::new();
    for (&block_pc, block) in &cfg.blocks {
        let sim = simulate_block(insns, block.insn_start, block.insn_end);
        sims.insert(block_pc, sim);
    }

    let facts = propagate_facts(cfg, &sims);
    let predecessors = build_predecessors(cfg);
    let block_selectors = attribute_selectors(insns, cfg);

    let mut raw_findings: Vec<(usize, AbiFinding)> = Vec::new();

    // Dirty-upper-bits findings are aggregated per source CALLDATALOAD so one load used in both
    // a mapping hash and a CALL target yields a single deterministic finding.
    let mut dirty_uses: BTreeMap<(usize, Option<u64>), DirtyAggregate> = BTreeMap::new();

    for (&block_pc, sim) in &sims {
        let block_facts = facts.get(&block_pc).cloned().unwrap_or_default();

        detect_returnbomb(
            block_pc,
            sim,
            &block_facts,
            &sims,
            &predecessors,
            &block_selectors,
            &mut raw_findings,
        );
        detect_unchecked_calldata_length(
            block_pc,
            sim,
            &block_facts,
            &block_selectors,
            &mut raw_findings,
        );
        detect_encode_packed_collision(block_pc, sim, &block_selectors, &mut raw_findings);
        collect_dirty_uses(sim, &block_facts, &mut dirty_uses);
    }

    for ((source_pc, offset), aggregate) in dirty_uses {
        // An unmasked value is only a dirty-upper-bits hazard when it actually flows into an
        // address-consuming context. Raw uint256 amounts/IDs hashed or stored as values are not
        // address hazards.
        let has_address_sink = aggregate.sinks.iter().any(|sink| {
            matches!(
                *sink,
                "CALL" | "CALLCODE" | "DELEGATECALL" | "STATICCALL" | "EQ"
            )
        });
        if !has_address_sink {
            continue;
        }
        let block_pc = pc_to_block(insns, cfg, source_pc);
        let selectors = selectors_for_block(&block_selectors, block_pc);
        let sinks = aggregate.sinks.into_iter().collect::<Vec<_>>().join(", ");
        let offset_text = offset
            .map(|v| format!("0x{v:x}"))
            .unwrap_or_else(|| "dynamic".to_string());
        raw_findings.push((
            block_pc,
            AbiFinding {
                kind: AbiCorruptionKind::DirtyUpperBitsHazard,
                severity: Severity::Medium,
                pc: source_pc,
                related_pc: Some(aggregate.first_sink_pc),
                selectors,
                summary: format!(
                    "unmasked CALLDATALOAD(offset {offset_text}) feeds {sinks}; add a 160-bit mask or shift clamp"
                ),
            },
        ));
    }

    raw_findings
        .into_iter()
        .map(|(_, finding)| finding)
        .collect()
}

fn selectors_for_block(
    block_selectors: &BTreeMap<usize, BTreeSet<String>>,
    block_pc: usize,
) -> Vec<String> {
    block_selectors
        .get(&block_pc)
        .map(|set| set.iter().cloned().collect())
        .unwrap_or_default()
}

fn pc_to_block(insns: &[Instruction], cfg: &ControlFlowGraph, pc: usize) -> usize {
    for (&block_pc, block) in &cfg.blocks {
        if block.insn_start < insns.len() && block.insn_end <= insns.len() {
            let start_pc = insns[block.insn_start].pc;
            let end_pc = block.end_pc;
            if pc >= start_pc && pc < end_pc {
                return block_pc;
            }
        }
    }
    0
}

fn attribute_selectors(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
) -> BTreeMap<usize, BTreeSet<String>> {
    let dispatch = analyze_dispatch_and_events(insns, cfg);
    let mut mapping: BTreeMap<usize, BTreeSet<String>> = BTreeMap::new();
    for function in &dispatch.functions {
        let entry_pc = if cfg.blocks.contains_key(&function.entry_pc) {
            function.entry_pc
        } else {
            pc_to_block(insns, cfg, function.entry_pc)
        };
        if !cfg.blocks.contains_key(&entry_pc) {
            continue;
        }
        let reachable = cfg.reachable_from(entry_pc, 4_096);
        for block_pc in reachable {
            mapping
                .entry(block_pc)
                .or_default()
                .insert(function.selector.clone());
        }
    }
    mapping
}

fn build_predecessors(cfg: &ControlFlowGraph) -> BTreeMap<usize, BTreeSet<usize>> {
    let mut preds: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for (&from, block) in &cfg.blocks {
        for edge in &block.edges {
            if cfg.blocks.contains_key(&edge.target_pc) {
                preds.entry(edge.target_pc).or_default().insert(from);
            }
        }
    }
    preds
}

// ---------------------------------------------------------------------------
// Detectors
// ---------------------------------------------------------------------------

fn detect_returnbomb(
    block_pc: usize,
    sim: &BlockSim,
    facts: &PathFacts,
    sims: &BTreeMap<usize, BlockSim>,
    predecessors: &BTreeMap<usize, BTreeSet<usize>>,
    block_selectors: &BTreeMap<usize, BTreeSet<String>>,
    out: &mut Vec<(usize, AbiFinding)>,
) {
    for copy in &sim.ret_copies {
        if !uses_ret_size(&copy.len) {
            continue;
        }
        if ret_expr_is_capped(&copy.len) {
            continue;
        }
        if facts.ret_max.is_some() {
            continue;
        }
        // Forwarding the callee's return data unchanged (`RETURNDATACOPY` followed only by
        // stack preparation for `RETURN`/`REVERT` of `RETURNDATASIZE` bytes) is the standard
        // proxy and revert-bubbling idiom, not a best-effort return-data bomb.
        if copy.passthrough_tail
            && sim
                .exit
                .as_ref()
                .is_some_and(|exit| uses_ret_size(&exit.size))
        {
            continue;
        }
        let Some(call_pc) = prior_call_pc(block_pc, copy.pc, sims, predecessors) else {
            continue;
        };
        out.push((
            block_pc,
            AbiFinding {
                kind: AbiCorruptionKind::UnboundedReturnDataBomb,
                severity: Severity::High,
                pc: copy.pc,
                related_pc: Some(call_pc),
                selectors: selectors_for_block(block_selectors, block_pc),
                summary: format!(
                    "RETURNDATACOPY length derives from uncapped RETURNDATASIZE after external call at PC {call_pc}"
                ),
            },
        ));
    }
}

fn prior_call_pc(
    block_pc: usize,
    copy_pc: usize,
    sims: &BTreeMap<usize, BlockSim>,
    predecessors: &BTreeMap<usize, BTreeSet<usize>>,
) -> Option<usize> {
    if let Some(sim) = sims.get(&block_pc) {
        let same_block = sim
            .calls
            .iter()
            .filter(|call| call.pc < copy_pc)
            .map(|call| call.pc)
            .max();
        if same_block.is_some() {
            return same_block;
        }
    }

    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    if let Some(preds) = predecessors.get(&block_pc) {
        for &pred in preds {
            if visited.insert(pred) {
                queue.push_back(pred);
            }
        }
    }
    while let Some(pred_pc) = queue.pop_front() {
        if let Some(sim) = sims.get(&pred_pc)
            && let Some(call) = sim.calls.iter().map(|call| call.pc).min()
        {
            return Some(call);
        }
        if let Some(preds) = predecessors.get(&pred_pc) {
            for &pred in preds {
                if visited.insert(pred) {
                    queue.push_back(pred);
                }
            }
        }
    }
    None
}

fn detect_unchecked_calldata_length(
    block_pc: usize,
    sim: &BlockSim,
    facts: &PathFacts,
    block_selectors: &BTreeMap<usize, BTreeSet<String>>,
    out: &mut Vec<(usize, AbiFinding)>,
) {
    for load in &sim.calldata_loads {
        let Some(offset) = load.offset.as_u64() else {
            continue;
        };
        if offset < 4 {
            continue;
        }
        let required = offset.saturating_add(32);
        if facts.calldata_min >= required {
            continue;
        }
        out.push((
            block_pc,
            AbiFinding {
                kind: AbiCorruptionKind::UncheckedCalldataLength,
                severity: Severity::Medium,
                pc: load.pc,
                related_pc: None,
                selectors: selectors_for_block(block_selectors, block_pc),
                summary: format!(
                    "CALLDATALOAD(0x{offset:x}) outside a dominating CALLDATASIZE >= {required} guard"
                ),
            },
        ));
    }
}

fn detect_encode_packed_collision(
    block_pc: usize,
    sim: &BlockSim,
    block_selectors: &BTreeMap<usize, BTreeSet<String>>,
    out: &mut Vec<(usize, AbiFinding)>,
) {
    let mut write_cursor = 0usize;
    for keccak in &sim.keccaks {
        let end = keccak.write_count.min(sim.mem_writes.len());
        let start = write_cursor.min(end);
        // Writes already consumed by an earlier KECCAK belong to that hash, not this one.
        let writes = &sim.mem_writes[start..end];
        write_cursor = end;
        let mut segment: Vec<&MemWriteEvent> = Vec::new();

        for write in writes {
            let variable_copy =
                matches!(write.kind, MemWriteKind::CalldataCopy | MemWriteKind::Mcopy)
                    && !write.len.is_const();

            if variable_copy {
                if let Some(previous) = segment.last().copied()
                    && copies_are_contiguous(previous, write)
                    && writes_feed_keccak(previous, write, keccak)
                {
                    out.push((
                        block_pc,
                        AbiFinding {
                            kind: AbiCorruptionKind::EncodePackedHashCollision,
                            severity: Severity::High,
                            pc: keccak.pc,
                            related_pc: Some(write.pc),
                            selectors: selectors_for_block(block_selectors, block_pc),
                            summary: format!(
                                "contiguous variable-length CALLDATACOPY/MCOPY writes at PCs {} and {} feed KECCAK256 without a fixed-width delimiter",
                                previous.pc, write.pc
                            ),
                        },
                    ));
                    break;
                }
                segment.push(write);
            } else if matches!(
                write.kind,
                MemWriteKind::Mstore
                    | MemWriteKind::Mstore8
                    | MemWriteKind::CalldataCopy
                    | MemWriteKind::Mcopy
            ) {
                // Fixed-width stores and fixed-length copies act as explicit delimiters.
                segment.clear();
            }
        }
    }
}

fn copies_are_contiguous(previous: &MemWriteEvent, current: &MemWriteEvent) -> bool {
    if is_zero_const(&previous.dst) && current.dst == previous.len {
        return true;
    }
    if let SymVal::Bin {
        op: "ADD",
        lhs,
        rhs,
    } = &current.dst
    {
        let left = lhs.as_ref();
        let right = rhs.as_ref();
        if (left == &previous.dst && right == &previous.len)
            || (left == &previous.len && right == &previous.dst)
        {
            return true;
        }
    }
    if !previous.dst.is_const() || !current.dst.is_const() {
        // A dynamic destination pointer (for example `ptr + len`) is assumed to keep packing
        // into the same buffer unless a fixed-width delimiter intervened.
        return true;
    }
    match (previous.dst.as_u64(), current.dst.as_u64()) {
        (Some(a), Some(b)) => b > a,
        _ => false,
    }
}

fn writes_feed_keccak(
    previous: &MemWriteEvent,
    current: &MemWriteEvent,
    keccak: &KeccakEvent,
) -> bool {
    let Some(offset) = keccak.offset.as_u64() else {
        return true;
    };
    let size = keccak.size.as_u64();
    let in_range = |write: &MemWriteEvent| -> bool {
        let Some(dst) = write.dst.as_u64() else {
            return true;
        };
        if dst < offset {
            return false;
        }
        match size {
            Some(len) => dst < offset.saturating_add(len),
            None => true,
        }
    };
    in_range(previous) && in_range(current)
}

fn collect_dirty_uses(
    sim: &BlockSim,
    facts: &PathFacts,
    aggregates: &mut BTreeMap<(usize, Option<u64>), DirtyAggregate>,
) {
    for sink in &sim.dirty_sinks {
        if let Some(offset) = sink.offset
            && facts.cleaned_offsets.contains(&offset)
        {
            continue;
        }
        let entry = aggregates
            .entry((sink.source_pc, sink.offset))
            .or_insert_with(|| DirtyAggregate {
                first_sink_pc: sink.sink_pc,
                sinks: BTreeSet::new(),
            });
        entry.first_sink_pc = entry.first_sink_pc.min(sink.sink_pc);
        entry.sinks.insert(sink.sink);
    }
}

struct DirtyAggregate {
    first_sink_pc: usize,
    sinks: BTreeSet<&'static str>,
}

// ---------------------------------------------------------------------------
// Block simulation and symbolic values
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
struct BlockSim {
    guard_cond: Option<SymVal>,
    exit: Option<ExitEvent>,
    calldata_loads: Vec<CalldataLoadEvent>,
    ret_copies: Vec<ReturnDataCopyEvent>,
    calls: Vec<CallEvent>,
    keccaks: Vec<KeccakEvent>,
    mem_writes: Vec<MemWriteEvent>,
    dirty_sinks: Vec<DirtySinkEvent>,
}

#[derive(Debug, Clone)]
struct ExitEvent {
    #[allow(dead_code)]
    offset: SymVal,
    size: SymVal,
}

#[derive(Debug, Clone)]
struct CalldataLoadEvent {
    pc: usize,
    offset: SymVal,
}

#[derive(Debug, Clone)]
struct ReturnDataCopyEvent {
    pc: usize,
    #[allow(dead_code)]
    dest: SymVal,
    #[allow(dead_code)]
    offset: SymVal,
    len: SymVal,
    /// True when only stack preparation for a `RETURN`/`REVERT` follows this copy in the block.
    passthrough_tail: bool,
}

#[derive(Debug, Clone)]
struct CallEvent {
    pc: usize,
    #[allow(dead_code)]
    kind: &'static str,
    #[allow(dead_code)]
    addr: SymVal,
}

#[derive(Debug, Clone)]
struct KeccakEvent {
    pc: usize,
    offset: SymVal,
    size: SymVal,
    write_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MemWriteKind {
    Mstore,
    Mstore8,
    CalldataCopy,
    Mcopy,
}

#[derive(Debug, Clone)]
struct MemWriteEvent {
    pc: usize,
    kind: MemWriteKind,
    dst: SymVal,
    len: SymVal,
    #[allow(dead_code)]
    value: Option<SymVal>,
}

#[derive(Debug, Clone)]
struct DirtySinkEvent {
    source_pc: usize,
    sink: &'static str,
    sink_pc: usize,
    offset: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SymVal {
    Const([u8; 32]),
    CalldataLoad {
        offset: Box<SymVal>,
        pc: usize,
    },
    CalldataSize,
    RetDataSize,
    Env(&'static str),
    CallResult,
    MemoryLoad(Box<SymVal>),
    Bin {
        op: &'static str,
        lhs: Box<SymVal>,
        rhs: Box<SymVal>,
    },
    Unary {
        op: &'static str,
        arg: Box<SymVal>,
    },
    Unknown(&'static str),
}

impl SymVal {
    fn as_u64(&self) -> Option<u64> {
        if let SymVal::Const(word) = self {
            word_as_u64(word)
        } else {
            None
        }
    }

    fn is_const(&self) -> bool {
        matches!(self, SymVal::Const(_))
    }
}

fn pop_val(stack: &mut Vec<SymVal>) -> SymVal {
    stack.pop().unwrap_or(SymVal::Unknown("stack_underflow"))
}

fn simulate_block(insns: &[Instruction], start: usize, end: usize) -> BlockSim {
    let mut sim = BlockSim::default();
    let mut stack: Vec<SymVal> = Vec::new();
    let mut mem: BTreeMap<u64, SymVal> = BTreeMap::new();

    for (rel_idx, insn) in insns[start..end].iter().enumerate() {
        let byte = insn.opcode.byte;
        match byte {
            0x5f => stack.push(SymVal::Const(ZERO_WORD)),
            0x60..=0x7f => stack.push(SymVal::Const(word_from_be_bytes(&insn.immediate))),
            0x80..=0x8f => {
                let depth = (byte - 0x80) as usize;
                if stack.len() > depth {
                    let value = stack[stack.len() - 1 - depth].clone();
                    stack.push(value);
                } else {
                    stack.push(SymVal::Unknown("dup_underflow"));
                }
            }
            0x90..=0x9f => {
                let depth = (byte - 0x90 + 1) as usize;
                if stack.len() > depth {
                    let top = stack.len() - 1;
                    stack.swap(top, top - depth);
                }
            }
            0x50 => {
                let _ = pop_val(&mut stack);
            }
            0x01 | 0x02 | 0x03 | 0x04 | 0x05 | 0x06 | 0x07 | 0x0a | 0x0b | 0x10 | 0x11 | 0x12
            | 0x13 | 0x14 | 0x16 | 0x17 | 0x18 | 0x1a | 0x1b | 0x1c | 0x1d => {
                let top = pop_val(&mut stack);
                let second = pop_val(&mut stack);
                if byte == 0x14 {
                    collect_dirty_sinks(&top, "EQ", insn.pc, &mut sim.dirty_sinks);
                    collect_dirty_sinks(&second, "EQ", insn.pc, &mut sim.dirty_sinks);
                }
                let (lhs, rhs) = if matches!(byte, 0x1a..=0x1d) {
                    // BYTE/SHL/SHR/SAR take the index/shift from the top of the stack and the
                    // value from the second stack item.
                    (second, top)
                } else {
                    (top, second)
                };
                stack.push(make_bin(insn.opcode.name, lhs, rhs));
            }
            0x15 | 0x19 | 0x1e => {
                let arg = pop_val(&mut stack);
                stack.push(make_unary(insn.opcode.name, arg));
            }
            0x20 => {
                // KECCAK256(offset, size): offset is top, size is second.
                let offset = pop_val(&mut stack);
                let size = pop_val(&mut stack);
                let write_count = sim.mem_writes.len();
                collect_keccak_dirty_sinks(&mem, &offset, &size, insn.pc, &mut sim.dirty_sinks);
                sim.keccaks.push(KeccakEvent {
                    pc: insn.pc,
                    offset,
                    size,
                    write_count,
                });
                stack.push(SymVal::Unknown("KECCAK256"));
            }
            0x30 => stack.push(SymVal::Env("ADDRESS")),
            0x32 => stack.push(SymVal::Env("ORIGIN")),
            0x33 => stack.push(SymVal::Env("CALLER")),
            0x34 => stack.push(SymVal::Env("CALLVALUE")),
            0x35 => {
                let offset = pop_val(&mut stack);
                if offset.as_u64().is_some() {
                    sim.calldata_loads.push(CalldataLoadEvent {
                        pc: insn.pc,
                        offset: offset.clone(),
                    });
                }
                stack.push(SymVal::CalldataLoad {
                    offset: Box::new(offset),
                    pc: insn.pc,
                });
            }
            0x36 => stack.push(SymVal::CalldataSize),
            0x37 => {
                // CALLDATACOPY(destOffset, dataOffset, size): dest top, data second, size third.
                let dest = pop_val(&mut stack);
                let data = pop_val(&mut stack);
                let size = pop_val(&mut stack);
                let _ = data;
                sim.mem_writes.push(MemWriteEvent {
                    pc: insn.pc,
                    kind: MemWriteKind::CalldataCopy,
                    dst: dest,
                    len: size,
                    value: None,
                });
            }
            0x3d => stack.push(SymVal::RetDataSize),
            0x3e => {
                // RETURNDATACOPY(destOffset, offset, size): dest is top, offset second, size third.
                let dest = pop_val(&mut stack);
                let offset = pop_val(&mut stack);
                let len = pop_val(&mut stack);
                let passthrough_tail = is_passthrough_tail(&insns[start + rel_idx + 1..end]);
                sim.ret_copies.push(ReturnDataCopyEvent {
                    pc: insn.pc,
                    dest,
                    offset,
                    len,
                    passthrough_tail,
                });
            }
            0x51 => {
                let offset = pop_val(&mut stack);
                if let Some(slot) = offset.as_u64()
                    && let Some(value) = mem.get(&slot)
                {
                    stack.push(value.clone());
                } else {
                    stack.push(SymVal::MemoryLoad(Box::new(offset)));
                }
            }
            0x52 => {
                // MSTORE(offset, value): offset top, value second.
                let offset = pop_val(&mut stack);
                let value = pop_val(&mut stack);
                if let Some(slot) = offset.as_u64() {
                    mem.insert(slot, value.clone());
                }
                sim.mem_writes.push(MemWriteEvent {
                    pc: insn.pc,
                    kind: MemWriteKind::Mstore,
                    dst: offset,
                    len: SymVal::Const(word_from_u64(32)),
                    value: Some(value),
                });
            }
            0x53 => {
                // MSTORE8(offset, value).
                let offset = pop_val(&mut stack);
                let value = pop_val(&mut stack);
                sim.mem_writes.push(MemWriteEvent {
                    pc: insn.pc,
                    kind: MemWriteKind::Mstore8,
                    dst: offset,
                    len: SymVal::Const(word_from_u64(1)),
                    value: Some(value),
                });
            }
            0x54 => {
                let _slot = pop_val(&mut stack);
                stack.push(SymVal::Unknown("SLOAD"));
            }
            0x55 => {
                // SSTORE(slot, value): slot top, value second.
                let _slot = pop_val(&mut stack);
                let value = pop_val(&mut stack);
                collect_dirty_sinks(&value, "SSTORE", insn.pc, &mut sim.dirty_sinks);
            }
            0x56 => {
                let _dest = pop_val(&mut stack);
            }
            0x57 => {
                // JUMPI(dest, cond): dest top, cond second.
                let _dest = pop_val(&mut stack);
                let cond = pop_val(&mut stack);
                sim.guard_cond = Some(cond);
            }
            0x5c => {
                let _slot = pop_val(&mut stack);
                stack.push(SymVal::Unknown("TLOAD"));
            }
            0x5d => {
                let _slot = pop_val(&mut stack);
                let _value = pop_val(&mut stack);
            }
            0x5e => {
                // MCOPY(destOffset, offset, size): dest top, src second, size third.
                let dest = pop_val(&mut stack);
                let src = pop_val(&mut stack);
                let size = pop_val(&mut stack);
                let _ = src;
                sim.mem_writes.push(MemWriteEvent {
                    pc: insn.pc,
                    kind: MemWriteKind::Mcopy,
                    dst: dest,
                    len: size,
                    value: None,
                });
            }
            0xf3 | 0xfd => {
                // RETURN/REVERT(offset, size): offset is top, size second.
                let offset = pop_val(&mut stack);
                let size = pop_val(&mut stack);
                sim.exit = Some(ExitEvent { offset, size });
            }
            0xf1 | 0xf2 => {
                // CALL/CALLCODE(gas, address, value, inOff, inSize, outOff, outSize).
                let _gas = pop_val(&mut stack);
                let addr = pop_val(&mut stack);
                let _value = pop_val(&mut stack);
                let _in_off = pop_val(&mut stack);
                let _in_size = pop_val(&mut stack);
                let _out_off = pop_val(&mut stack);
                let _out_size = pop_val(&mut stack);
                let kind = if byte == 0xf1 { "CALL" } else { "CALLCODE" };
                collect_dirty_sinks(&addr, kind, insn.pc, &mut sim.dirty_sinks);
                sim.calls.push(CallEvent {
                    pc: insn.pc,
                    kind,
                    addr,
                });
                stack.push(SymVal::CallResult);
            }
            0xf4 | 0xfa => {
                // DELEGATECALL/STATICCALL(gas, address, inOff, inSize, outOff, outSize).
                let _gas = pop_val(&mut stack);
                let addr = pop_val(&mut stack);
                let _in_off = pop_val(&mut stack);
                let _in_size = pop_val(&mut stack);
                let _out_off = pop_val(&mut stack);
                let _out_size = pop_val(&mut stack);
                let kind = if byte == 0xf4 {
                    "DELEGATECALL"
                } else {
                    "STATICCALL"
                };
                collect_dirty_sinks(&addr, kind, insn.pc, &mut sim.dirty_sinks);
                sim.calls.push(CallEvent {
                    pc: insn.pc,
                    kind,
                    addr,
                });
                stack.push(SymVal::CallResult);
            }
            _ => {
                for _ in 0..insn.opcode.inputs {
                    let _ = pop_val(&mut stack);
                }
                for _ in 0..insn.opcode.outputs {
                    stack.push(SymVal::Unknown(insn.opcode.name));
                }
            }
        }
    }

    sim
}

fn is_passthrough_tail(insns: &[Instruction]) -> bool {
    for insn in insns {
        match insn.opcode.byte {
            0xf3 | 0xfd => return true,
            0x5f..=0x7f | 0x80..=0x9f | 0x3d | 0x5a => {}
            _ => return false,
        }
    }
    false
}

fn collect_keccak_dirty_sinks(
    mem: &BTreeMap<u64, SymVal>,
    offset: &SymVal,
    size: &SymVal,
    pc: usize,
    sinks: &mut Vec<DirtySinkEvent>,
) {
    let offset_u64 = offset.as_u64();
    let size_u64 = size.as_u64();
    for (&slot, value) in mem {
        let in_range = match (offset_u64, size_u64) {
            (Some(start), Some(len)) => slot >= start && slot < start.saturating_add(len),
            (Some(start), None) => slot >= start,
            _ => true,
        };
        if in_range {
            collect_dirty_sinks(value, "KECCAK256", pc, sinks);
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Provenance {
    source_pc: usize,
    offset: Option<u64>,
}

fn collect_dirty_sinks(
    value: &SymVal,
    sink: &'static str,
    sink_pc: usize,
    sinks: &mut Vec<DirtySinkEvent>,
) {
    let mut sources = Vec::new();
    collect_dirty_sources(value, &mut sources);
    for source in sources {
        sinks.push(DirtySinkEvent {
            source_pc: source.source_pc,
            sink,
            sink_pc,
            offset: source.offset,
        });
    }
}

fn collect_dirty_sources(value: &SymVal, out: &mut Vec<Provenance>) {
    match value {
        SymVal::CalldataLoad { offset, pc } => {
            if let Some(offset) = offset.as_u64()
                && offset >= 4
            {
                out.push(Provenance {
                    source_pc: *pc,
                    offset: Some(offset),
                });
            }
        }
        SymVal::Bin { op, lhs, rhs } => {
            if *op == "AND" {
                if let Some(mask) = const_word(lhs)
                    && clears_upper_96_bits(&mask)
                {
                    return;
                }
                if let Some(mask) = const_word(rhs)
                    && clears_upper_96_bits(&mask)
                {
                    return;
                }
            }
            if *op == "SHR"
                && rhs.as_u64() == Some(96)
                && let SymVal::Bin {
                    op: "SHL",
                    lhs: inner_lhs,
                    rhs: inner_rhs,
                } = lhs.as_ref()
                && inner_rhs.as_u64() == Some(96)
            {
                let _ = inner_lhs;
                return;
            }
            collect_dirty_sources(lhs, out);
            collect_dirty_sources(rhs, out);
        }
        SymVal::Unary { arg, .. } => collect_dirty_sources(arg, out),
        SymVal::MemoryLoad(offset) => collect_dirty_sources(offset, out),
        _ => {}
    }
}

fn uses_ret_size(value: &SymVal) -> bool {
    match value {
        SymVal::RetDataSize => true,
        SymVal::Bin { lhs, rhs, .. } => uses_ret_size(lhs) || uses_ret_size(rhs),
        SymVal::Unary { arg, .. } => uses_ret_size(arg),
        SymVal::MemoryLoad(offset) => uses_ret_size(offset),
        _ => false,
    }
}

fn ret_expr_is_capped(value: &SymVal) -> bool {
    match value {
        SymVal::Bin {
            op: "AND",
            lhs,
            rhs,
        } => {
            let mask = const_word(lhs).or_else(|| const_word(rhs));
            mask.is_some_and(|word| {
                word != ALL_ONES_WORD && word[..24].iter().all(|&byte| byte == 0)
            })
        }
        SymVal::Unary { arg, .. } => ret_expr_is_capped(arg),
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Guard / path-fact dataflow
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct PathFacts {
    /// Minimum CALLDATASIZE guaranteed on every path reaching a block.
    calldata_min: u64,
    /// Maximum RETURNDATASIZE guaranteed on every path reaching a block, if bounded.
    ret_max: Option<u64>,
    /// Calldata offsets whose upper 96 bits were proven zero (for example by a Vyper
    /// `SHR(160, value)` clamp) on every path reaching a block.
    cleaned_offsets: BTreeSet<u64>,
}

impl PathFacts {
    fn tighten_calldata_min(&mut self, bound: u64) {
        self.calldata_min = self.calldata_min.max(bound);
    }

    fn tighten_ret_max(&mut self, bound: u64) {
        self.ret_max = Some(match self.ret_max {
            Some(current) => current.min(bound),
            None => bound,
        });
    }

    /// Intersect facts from two incoming paths: a guarantee holds only if both paths provide it.
    fn intersect(&mut self, other: PathFacts) -> bool {
        let new_min = self.calldata_min.min(other.calldata_min);
        let new_ret = match (self.ret_max, other.ret_max) {
            (Some(a), Some(b)) => Some(a.max(b)),
            _ => None,
        };
        let new_cleaned: BTreeSet<u64> = self
            .cleaned_offsets
            .intersection(&other.cleaned_offsets)
            .copied()
            .collect();
        let changed = new_min != self.calldata_min
            || new_ret != self.ret_max
            || new_cleaned != self.cleaned_offsets;
        self.calldata_min = new_min;
        self.ret_max = new_ret;
        self.cleaned_offsets = new_cleaned;
        changed
    }
}

fn propagate_facts(
    cfg: &ControlFlowGraph,
    sims: &BTreeMap<usize, BlockSim>,
) -> BTreeMap<usize, PathFacts> {
    let mut facts: BTreeMap<usize, PathFacts> = BTreeMap::new();
    let mut worklist: VecDeque<usize> = VecDeque::new();
    if cfg.blocks.contains_key(&0) {
        facts.insert(0, PathFacts::default());
        worklist.push_back(0);
    }
    let max_steps = cfg.blocks.len().saturating_mul(8).max(64);
    let mut steps = 0usize;

    while let Some(block_pc) = worklist.pop_front() {
        steps += 1;
        if steps > max_steps {
            break;
        }
        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        let Some(current_facts) = facts.get(&block_pc).cloned() else {
            continue;
        };
        let guard_cond = sims.get(&block_pc).and_then(|sim| sim.guard_cond.as_ref());

        for edge in &block.edges {
            if !cfg.blocks.contains_key(&edge.target_pc) {
                continue;
            }
            let mut next_facts = current_facts.clone();
            if let Some(cond) = guard_cond {
                match edge.kind {
                    EdgeKind::ConditionalJumpTrue => {
                        apply_cond_facts(cond, true, &mut next_facts);
                    }
                    EdgeKind::ConditionalJumpFalse => {
                        apply_cond_facts(cond, false, &mut next_facts);
                    }
                    EdgeKind::Jump | EdgeKind::Fallthrough => {}
                }
            }
            if let Some(existing) = facts.get_mut(&edge.target_pc) {
                if existing.intersect(next_facts) {
                    worklist.push_back(edge.target_pc);
                }
            } else {
                facts.insert(edge.target_pc, next_facts);
                worklist.push_back(edge.target_pc);
            }
        }
    }
    facts
}

fn apply_cond_facts(cond: &SymVal, truth: bool, facts: &mut PathFacts) {
    record_clean_guards(cond, truth, facts);
    match cond {
        SymVal::Unary { op: "ISZERO", arg } => apply_cond_facts(arg, !truth, facts),
        SymVal::Bin { op: "EQ", lhs, rhs } => {
            if truth {
                if let Some(k) = rhs.as_u64() {
                    apply_eq_facts(lhs, k, facts);
                } else if let Some(k) = lhs.as_u64() {
                    apply_eq_facts(rhs, k, facts);
                }
            }
        }
        SymVal::Bin {
            op: "LT" | "SLT",
            lhs,
            rhs,
        } => apply_lt_facts(lhs, rhs, truth, facts),
        SymVal::Bin {
            op: "GT" | "SGT",
            lhs,
            rhs,
        } => apply_lt_facts(rhs, lhs, truth, facts),
        _ => {}
    }
}

/// Record calldata offsets proven to be address-clean (upper 96 bits zero) by a guard.
fn record_clean_guards(cond: &SymVal, truth: bool, facts: &mut PathFacts) {
    match cond {
        SymVal::Unary { op: "ISZERO", arg } => record_clean_guards(arg, !truth, facts),
        // `SHR(160, x)` is zero iff the upper 96 bits of x are all zero. A guard that takes the
        // false edge (or `ISZERO` true edge) therefore proves x address-clean on that path.
        SymVal::Bin {
            op: "SHR",
            lhs,
            rhs,
        } => {
            if rhs.as_u64() == Some(160) && !truth {
                collect_cleaned_offsets(lhs, &mut facts.cleaned_offsets);
            }
        }
        SymVal::Bin { op: "EQ", lhs, rhs } if truth => {
            if is_zero_const(rhs) {
                record_zero_shift_clean(lhs, facts);
            } else if is_zero_const(lhs) {
                record_zero_shift_clean(rhs, facts);
            }
        }
        _ => {}
    }
}

fn record_zero_shift_clean(expr: &SymVal, facts: &mut PathFacts) {
    if let SymVal::Bin {
        op: "SHR",
        lhs,
        rhs,
    } = expr
        && rhs.as_u64() == Some(160)
    {
        collect_cleaned_offsets(lhs, &mut facts.cleaned_offsets);
    }
}

fn collect_cleaned_offsets(value: &SymVal, out: &mut BTreeSet<u64>) {
    match value {
        SymVal::CalldataLoad { offset, .. } => {
            if let Some(offset) = offset.as_u64() {
                out.insert(offset);
            }
        }
        SymVal::Bin { lhs, rhs, .. } => {
            collect_cleaned_offsets(lhs, out);
            collect_cleaned_offsets(rhs, out);
        }
        SymVal::Unary { arg, .. } => collect_cleaned_offsets(arg, out),
        SymVal::MemoryLoad(offset) => collect_cleaned_offsets(offset, out),
        _ => {}
    }
}

fn apply_eq_facts(expr: &SymVal, constant: u64, facts: &mut PathFacts) {
    if matches!(expr, SymVal::CalldataSize) {
        facts.tighten_calldata_min(constant);
    } else if let Some(sub) = calldata_minus_constant(expr) {
        facts.tighten_calldata_min(constant.saturating_add(sub));
    } else if matches!(expr, SymVal::RetDataSize) {
        facts.tighten_ret_max(constant);
    }
}

fn apply_lt_facts(a: &SymVal, b: &SymVal, truth: bool, facts: &mut PathFacts) {
    let a_const = a.as_u64();
    let b_const = b.as_u64();

    if truth {
        // a < b
        if matches!(a, SymVal::RetDataSize)
            && let Some(k) = b_const
        {
            facts.tighten_ret_max(k.saturating_sub(1));
        }
        if let Some(k) = a_const {
            if matches!(b, SymVal::CalldataSize) {
                facts.tighten_calldata_min(k.saturating_add(1));
            }
            if let Some(sub) = calldata_minus_constant(b) {
                facts.tighten_calldata_min(k.saturating_add(sub).saturating_add(1));
            }
        }
    } else {
        // !(a < b) => a >= b
        if matches!(a, SymVal::CalldataSize)
            && let Some(k) = b_const
        {
            facts.tighten_calldata_min(k);
        }
        if let Some(sub) = calldata_minus_constant(a)
            && let Some(k) = b_const
        {
            facts.tighten_calldata_min(k.saturating_add(sub));
        }
        if let Some(k) = a_const
            && matches!(b, SymVal::RetDataSize)
        {
            facts.tighten_ret_max(k);
        }
    }
}

fn calldata_minus_constant(value: &SymVal) -> Option<u64> {
    if let SymVal::Bin {
        op: "SUB",
        lhs,
        rhs,
    } = value
        && matches!(lhs.as_ref(), SymVal::CalldataSize)
    {
        return rhs.as_u64();
    }
    None
}

// ---------------------------------------------------------------------------
// Constant helpers and expression builders
// ---------------------------------------------------------------------------

fn word_from_u64(value: u64) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[24..32].copy_from_slice(&value.to_be_bytes());
    word
}

fn word_from_be_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut word = [0u8; 32];
    let len = bytes.len().min(32);
    if len > 0 {
        word[32 - len..].copy_from_slice(&bytes[bytes.len() - len..]);
    }
    word
}

fn word_as_u64(word: &[u8; 32]) -> Option<u64> {
    if word[..24].iter().any(|&byte| byte != 0) {
        return None;
    }
    let mut tail = [0u8; 8];
    tail.copy_from_slice(&word[24..32]);
    Some(u64::from_be_bytes(tail))
}

fn word_is_zero(word: &[u8; 32]) -> bool {
    word.iter().all(|&byte| byte == 0)
}

fn clears_upper_96_bits(word: &[u8; 32]) -> bool {
    word[..12].iter().all(|&byte| byte == 0)
}

fn const_word(value: &SymVal) -> Option<[u8; 32]> {
    if let SymVal::Const(word) = value {
        Some(*word)
    } else {
        None
    }
}

fn is_zero_const(value: &SymVal) -> bool {
    matches!(value, SymVal::Const(word) if word_is_zero(word))
}

fn make_unary(op: &'static str, arg: SymVal) -> SymVal {
    if op == "ISZERO"
        && let SymVal::Const(word) = &arg
    {
        return SymVal::Const(word_from_u64(u64::from(word_is_zero(word))));
    }
    SymVal::Unary {
        op,
        arg: Box::new(arg),
    }
}

fn make_bin(op: &'static str, lhs: SymVal, rhs: SymVal) -> SymVal {
    match op {
        "ADD" => {
            if is_zero_const(&lhs) {
                return rhs;
            }
            if is_zero_const(&rhs) {
                return lhs;
            }
            if let (Some(a), Some(b)) = (lhs.as_u64(), rhs.as_u64())
                && let Some(sum) = a.checked_add(b)
            {
                return SymVal::Const(word_from_u64(sum));
            }
        }
        "SUB" => {
            if is_zero_const(&rhs) {
                return lhs;
            }
            if let (Some(a), Some(b)) = (lhs.as_u64(), rhs.as_u64())
                && let Some(diff) = a.checked_sub(b)
            {
                return SymVal::Const(word_from_u64(diff));
            }
        }
        "AND" => {
            if let SymVal::Const(word) = &lhs {
                if word_is_zero(word) {
                    return lhs;
                }
                if *word == ALL_ONES_WORD {
                    return rhs;
                }
            }
            if let SymVal::Const(word) = &rhs {
                if word_is_zero(word) {
                    return rhs;
                }
                if *word == ALL_ONES_WORD {
                    return lhs;
                }
            }
            if let (SymVal::Const(a), SymVal::Const(b)) = (&lhs, &rhs) {
                let mut out = [0u8; 32];
                for i in 0..32 {
                    out[i] = a[i] & b[i];
                }
                return SymVal::Const(out);
            }
        }
        "OR" => {
            if let (SymVal::Const(a), SymVal::Const(b)) = (&lhs, &rhs) {
                let mut out = [0u8; 32];
                for i in 0..32 {
                    out[i] = a[i] | b[i];
                }
                return SymVal::Const(out);
            }
        }
        "XOR" => {
            if let (SymVal::Const(a), SymVal::Const(b)) = (&lhs, &rhs) {
                let mut out = [0u8; 32];
                for i in 0..32 {
                    out[i] = a[i] ^ b[i];
                }
                return SymVal::Const(out);
            }
        }
        _ => {}
    }
    SymVal::Bin {
        op,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
    }
}

// ---------------------------------------------------------------------------
// Minimal test bytecode assembler and tests
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Asm {
    code: Vec<u8>,
    labels: BTreeMap<String, usize>,
    fixups: Vec<(usize, String)>,
}

impl Asm {
    fn op(&mut self, byte: u8) -> &mut Self {
        self.code.push(byte);
        self
    }

    fn push1(&mut self, value: u8) -> &mut Self {
        self.code.push(0x60);
        self.code.push(value);
        self
    }

    fn push_bytes(&mut self, bytes: &[u8]) -> &mut Self {
        assert!(!bytes.is_empty() && bytes.len() <= 32);
        self.code.push(0x5f + bytes.len() as u8);
        self.code.extend_from_slice(bytes);
        self
    }

    fn push20_all_ff(&mut self) -> &mut Self {
        self.push_bytes(&[0xffu8; 20])
    }

    fn label(&mut self, name: &str) -> &mut Self {
        self.labels.insert(name.to_string(), self.code.len());
        self
    }

    fn push_label(&mut self, name: &str) -> &mut Self {
        self.code.push(0x61); // PUSH2 target, patched in finish()
        let pos = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((pos, name.to_string()));
        self
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, name) in self.fixups {
            let target = *self
                .labels
                .get(&name)
                .unwrap_or_else(|| panic!("missing test label {name}"));
            let target = u16::try_from(target).expect("test label fits in u16");
            self.code[pos..pos + 2].copy_from_slice(&target.to_be_bytes());
        }
        self.code
    }
}

fn emit_call(asm: &mut Asm, kind: u8, target_push: bool) {
    // All pushes are in reverse order so the EVM stack matches the CALL-family input order.
    if kind == 0xf1 {
        asm.push1(0x00) // retSize
            .push1(0x00) // retOffset
            .push1(0x00) // argsSize
            .push1(0x00) // argsOffset
            .push1(0x00); // value
    } else {
        asm.push1(0x00) // retSize
            .push1(0x00) // retOffset
            .push1(0x00) // argsSize
            .push1(0x00); // argsOffset
    }
    if target_push {
        asm.push1(0xab);
    }
    asm.op(0x5a).op(kind);
}

#[test]
fn detects_unbounded_returndata_bomb() {
    let mut asm = Asm::default();
    emit_call(&mut asm, 0xf1, true);
    asm.op(0x50) // POP success
        .op(0x3d) // RETURNDATASIZE (copy length)
        .push1(0x00)
        .push1(0x00)
        .op(0x3e) // RETURNDATACOPY
        .op(0x00);
    let code = asm.finish();
    let report = analyze_abi_corruption(&code);

    let bomb = report
        .findings
        .iter()
        .find(|f| f.kind == AbiCorruptionKind::UnboundedReturnDataBomb)
        .expect("expected returnbomb finding");
    assert_eq!(bomb.severity, Severity::High);
    assert!(bomb.pc > 0);
    assert!(bomb.related_pc.is_some());
}

#[test]
fn detects_staticcall_unbounded_returndata_bomb() {
    let mut asm = Asm::default();
    emit_call(&mut asm, 0xfa, true);
    asm.op(0x50)
        .op(0x3d)
        .push1(0x00)
        .push1(0x00)
        .op(0x3e)
        .op(0x00);
    let report = analyze_abi_corruption(&asm.finish());
    assert!(report.findings.iter().any(|f| {
        f.kind == AbiCorruptionKind::UnboundedReturnDataBomb && f.severity == Severity::High
    }));
}

#[test]
fn safe_fixed_length_returndatacopy() {
    let mut asm = Asm::default();
    emit_call(&mut asm, 0xf1, true);
    asm.op(0x50)
        .push1(0x20) // fixed 32-byte copy
        .push1(0x00)
        .push1(0x00)
        .op(0x3e)
        .op(0x00);
    let report = analyze_abi_corruption(&asm.finish());
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.kind != AbiCorruptionKind::UnboundedReturnDataBomb)
    );
}

#[test]
fn safe_clamped_returndatasize_branch_guard() {
    let mut asm = Asm::default();
    emit_call(&mut asm, 0xf1, true);
    asm.op(0x50)
        .push1(0x20) // 32
        .op(0x3d) // RETURNDATASIZE
        .op(0x11) // GT: returndatasize > 32
        .push_label("revert")
        .op(0x57) // JUMPI: if returndatasize > 32 -> revert
        .op(0x3d)
        .push1(0x00)
        .push1(0x00)
        .op(0x3e) // on fallthrough, RETURNDATASIZE <= 32 is guaranteed
        .op(0x00)
        .label("revert")
        .op(0x5b)
        .push1(0x00)
        .push1(0x00)
        .op(0xfd);
    let report = analyze_abi_corruption(&asm.finish());
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.kind != AbiCorruptionKind::UnboundedReturnDataBomb),
        "branch-clamped RETURNDATASIZE must be safe, got {:?}",
        report.findings
    );
}

#[test]
fn safe_returndatasize_and_mask_cap() {
    let mut asm = Asm::default();
    emit_call(&mut asm, 0xfa, true);
    asm.op(0x50)
        .op(0x3d)
        .push1(0x3f)
        .op(0x16) // AND 0x3f caps the copy length
        .push1(0x00)
        .push1(0x00)
        .op(0x3e)
        .op(0x00);
    let report = analyze_abi_corruption(&asm.finish());
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.kind != AbiCorruptionKind::UnboundedReturnDataBomb)
    );
}

#[test]
fn detects_unchecked_calldata_length() {
    let mut asm = Asm::default();
    asm.push1(0x04).op(0x35).op(0x00); // CALLDATALOAD(4)
    let report = analyze_abi_corruption(&asm.finish());
    let finding = report
        .findings
        .iter()
        .find(|f| f.kind == AbiCorruptionKind::UncheckedCalldataLength)
        .expect("expected unchecked calldata length finding");
    assert_eq!(finding.severity, Severity::Medium);
    assert_eq!(finding.pc, 2);
}

#[test]
fn detects_unchecked_calldata_length_for_offset_36() {
    let mut asm = Asm::default();
    asm.push1(0x24).op(0x35).op(0x00); // CALLDATALOAD(36) requires 68 bytes
    let report = analyze_abi_corruption(&asm.finish());
    assert!(report.findings.iter().any(|f| {
        f.kind == AbiCorruptionKind::UncheckedCalldataLength
            && f.severity == Severity::Medium
            && f.summary.contains("0x24")
    }));
}

#[test]
fn safe_checked_calldata_length_solidity_style() {
    let mut asm = Asm::default();
    asm.push1(0x44) // 68
        .op(0x36) // CALLDATASIZE
        .op(0x10) // LT: CALLDATASIZE < 68
        .push_label("revert")
        .op(0x57)
        .push1(0x04)
        .op(0x35) // CALLDATALOAD(4) needs 36
        .push1(0x24)
        .op(0x35) // CALLDATALOAD(36) needs 68
        .op(0x00)
        .label("revert")
        .op(0x5b)
        .push1(0x00)
        .push1(0x00)
        .op(0xfd);
    let report = analyze_abi_corruption(&asm.finish());
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.kind != AbiCorruptionKind::UncheckedCalldataLength),
        "guarded CALLDATALOAD must be safe, got {:?}",
        report.findings
    );
}

#[test]
fn insufficient_calldata_guard_still_flags_later_offset() {
    let mut asm = Asm::default();
    asm.push1(0x24) // only 36 bytes guaranteed
        .op(0x36)
        .op(0x10)
        .push_label("revert")
        .op(0x57)
        .push1(0x04)
        .op(0x35) // safe (needs 36)
        .push1(0x24)
        .op(0x35) // unsafe (needs 68)
        .op(0x00)
        .label("revert")
        .op(0x5b)
        .push1(0x00)
        .push1(0x00)
        .op(0xfd);
    let report = analyze_abi_corruption(&asm.finish());
    let unchecked: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.kind == AbiCorruptionKind::UncheckedCalldataLength)
        .collect();
    assert_eq!(unchecked.len(), 1);
    assert!(unchecked[0].summary.contains("0x24"));
}

#[test]
fn detects_encode_packed_hash_collision_call_data_copy() {
    let mut asm = Asm::default();
    // First variable-length copy: CALLDATACOPY(0, 4, CALLDATASIZE - 4).
    asm.push1(0x04)
        .op(0x36)
        .op(0x03) // SUB: calldatasize - 4
        .push1(0x04)
        .push1(0x00)
        .op(0x37);
    // Second variable-length copy packed right after the first: dest = len1.
    asm.push1(0x04)
        .op(0x36)
        .op(0x03)
        .op(0x80) // DUP1
        .push1(0x04)
        .op(0x90) // SWAP1 -> [size, offset, dest]
        .op(0x37);
    // KECCAK256(0, 2 * (calldatasize - 4)).
    asm.push1(0x04)
        .op(0x36)
        .op(0x03)
        .op(0x80)
        .op(0x01)
        .push1(0x00)
        .op(0x20)
        .op(0x00);
    let report = analyze_abi_corruption(&asm.finish());
    let finding = report
        .findings
        .iter()
        .find(|f| f.kind == AbiCorruptionKind::EncodePackedHashCollision)
        .expect("expected encodePacked collision finding");
    assert_eq!(finding.severity, Severity::High);
    assert!(finding.related_pc.is_some());
}

#[test]
fn detects_encode_packed_hash_collision_mcopy() {
    let mut asm = Asm::default();
    // MCOPY(0, 0, CALLDATASIZE)
    asm.op(0x36).push1(0x00).push1(0x00).op(0x5e);
    // MCOPY(CALLDATASIZE, 0, CALLDATASIZE)
    asm.op(0x36).op(0x80).push1(0x00).op(0x90).op(0x5e);
    // KECCAK256(0, 2 * CALLDATASIZE)
    asm.op(0x36).op(0x80).op(0x01).push1(0x00).op(0x20).op(0x00);
    let report = analyze_abi_corruption(&asm.finish());
    assert!(report.findings.iter().any(|f| {
        f.kind == AbiCorruptionKind::EncodePackedHashCollision && f.severity == Severity::High
    }));
}

#[test]
fn safe_fixed_mstore_mapping_hash() {
    let mut asm = Asm::default();
    // MSTORE(0, calldataload(4)); MSTORE(32, 1); KECCAK256(0, 64)
    asm.push1(0x04)
        .op(0x35)
        .push1(0x00)
        .op(0x52)
        .push1(0x01)
        .push1(0x20)
        .op(0x52)
        .push1(0x40)
        .push1(0x00)
        .op(0x20)
        .op(0x00);
    let report = analyze_abi_corruption(&asm.finish());
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.kind != AbiCorruptionKind::EncodePackedHashCollision)
    );
}

#[test]
fn safe_fixed_length_calldatacopy_hash() {
    let mut asm = Asm::default();
    asm.push1(0x20)
        .push1(0x04)
        .push1(0x00)
        .op(0x37)
        .push1(0x20)
        .push1(0x24)
        .push1(0x20)
        .op(0x37)
        .push1(0x40)
        .push1(0x00)
        .op(0x20)
        .op(0x00);
    let report = analyze_abi_corruption(&asm.finish());
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.kind != AbiCorruptionKind::EncodePackedHashCollision)
    );
}

#[test]
fn detects_dirty_upper_bits_hazard() {
    let mut asm = Asm::default();
    // key = CALLDATALOAD(4), stored raw at memory[0].
    asm.push1(0x04).op(0x35).op(0x80).push1(0x00).op(0x52);
    // mapping slot word at memory[32], hash(0, 64).
    asm.push1(0x01)
        .push1(0x20)
        .op(0x52)
        .push1(0x40)
        .push1(0x00)
        .op(0x20)
        .op(0x50);
    // Reload raw address from memory and use as CALL target.
    asm.push1(0x00) // retSize
        .push1(0x00) // retOffset
        .push1(0x00) // argsSize
        .push1(0x00) // argsOffset
        .push1(0x00) // value
        .push1(0x00)
        .op(0x51) // MLOAD(0) -> raw CALLDATALOAD(4)
        .op(0x5a)
        .op(0xf1)
        .op(0x50)
        .op(0x00);
    let report = analyze_abi_corruption(&asm.finish());
    let finding = report
        .findings
        .iter()
        .find(|f| f.kind == AbiCorruptionKind::DirtyUpperBitsHazard)
        .expect("expected dirty upper bits finding");
    assert_eq!(finding.severity, Severity::Medium);
    assert_eq!(finding.pc, 2);
    assert!(finding.summary.contains("KECCAK256"));
    assert!(finding.summary.contains("CALL"));
}

#[test]
fn safe_160bit_masked_address() {
    let mut asm = Asm::default();
    asm.push1(0x04)
        .op(0x35)
        .push20_all_ff()
        .op(0x16) // AND with 0x0000...ffffffffffffffffffffffffffffffffffffffff
        .op(0x80)
        .push1(0x00)
        .op(0x52);
    asm.push1(0x01)
        .push1(0x20)
        .op(0x52)
        .push1(0x40)
        .push1(0x00)
        .op(0x20)
        .op(0x50);
    asm.push1(0x00)
        .push1(0x00)
        .push1(0x00)
        .push1(0x00)
        .push1(0x00)
        .push1(0x00)
        .op(0x51)
        .op(0x5a)
        .op(0xf1)
        .op(0x50)
        .op(0x00);
    let report = analyze_abi_corruption(&asm.finish());
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.kind != AbiCorruptionKind::DirtyUpperBitsHazard),
        "masked address must be safe, got {:?}",
        report.findings
    );
}

#[test]
fn safe_shift_clamped_address() {
    let mut asm = Asm::default();
    // (x << 96) >> 96 clears the upper 96 bits, equivalent to a 160-bit mask.
    asm.push1(0x04)
        .op(0x35)
        .push1(0x60)
        .op(0x1b) // SHL 96
        .push1(0x60)
        .op(0x1c) // SHR 96
        .op(0x80)
        .push1(0x00)
        .op(0x52);
    asm.push1(0x01)
        .push1(0x20)
        .op(0x52)
        .push1(0x40)
        .push1(0x00)
        .op(0x20)
        .op(0x50);
    asm.push1(0x00)
        .push1(0x00)
        .push1(0x00)
        .push1(0x00)
        .push1(0x00)
        .push1(0x00)
        .op(0x51)
        .op(0x5a)
        .op(0xf1)
        .op(0x50)
        .op(0x00);
    let report = analyze_abi_corruption(&asm.finish());
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.kind != AbiCorruptionKind::DirtyUpperBitsHazard),
        "shift-clamped address must be safe, got {:?}",
        report.findings
    );
}

#[test]
fn zero_arg_view_function_has_no_findings() {
    // Minimal dispatcher for selector 0x18160ddd (totalSupply()): no CALLDATALOAD >= 4.
    let mut code = Vec::new();
    code.extend_from_slice(&[
        0x36, 0x60, 0x04, 0x10, 0x60, 0x26,
        0x57, // CALLDATASIZE; PUSH1 4; LT; PUSH1 0x26; JUMPI
        0x5f, 0x35, 0x60, 0xe0, 0x1c, // PUSH0; CALLDATALOAD; PUSH1 0xe0; SHR
        0x80, 0x63, 0x18, 0x16, 0x0d, 0xdd, 0x14, 0x60, 0x19,
        0x57, // DUP1; PUSH4 sel; EQ; PUSH1 0x19; JUMPI
        0x60, 0x26, 0x56, // PUSH1 0x26; JUMP
        0x5b, 0x5f, 0x54, 0x00, // 0x19: JUMPDEST; PUSH0; SLOAD; STOP
        0x5b, 0x5f, 0x5f, 0xfd, // 0x26: JUMPDEST; PUSH0; PUSH0; REVERT
    ]);
    let report = analyze_abi_corruption(&code);
    assert!(
        report.findings.is_empty(),
        "zero-arg view function should have no findings, got {:?}",
        report.findings
    );
}

#[test]
fn empty_bytecode_is_safe_and_serializable() {
    let report = analyze_abi_corruption(&[]);
    assert_eq!(report.raw_len, 0);
    assert_eq!(report.instruction_count, 0);
    assert!(report.findings.is_empty());
    let json = serde_json::to_string(&report).expect("report serializes");
    assert!(json.contains("\"findings\":[]"));
}

#[test]
fn selector_attribution_in_report() {
    // Dispatcher: if calldatasize < 4 -> revert; if selector == 0xaabbccdd -> vulnerable body.
    let mut asm = Asm::default();
    asm.push1(0x04)
        .op(0x36)
        .op(0x10) // CALLDATASIZE < 4? (top=4 < second=calldatasize check handled via facts)
        .push_label("revert")
        .op(0x57)
        .push1(0x00)
        .op(0x35)
        .push1(0xe0)
        .op(0x1c)
        .push_bytes(&[0xaa, 0xbb, 0xcc, 0xdd])
        .op(0x14)
        .push_label("body")
        .op(0x57)
        .push_label("revert")
        .op(0x56)
        .label("body")
        .op(0x5b)
        .push1(0x04)
        .op(0x35) // unchecked CALLDATALOAD(4)
        .op(0x00)
        .label("revert")
        .op(0x5b)
        .push1(0x00)
        .push1(0x00)
        .op(0xfd);
    let report = analyze_abi_corruption(&asm.finish());
    let finding = report
        .findings
        .iter()
        .find(|f| f.kind == AbiCorruptionKind::UncheckedCalldataLength)
        .expect("expected finding in dispatched function");
    assert_eq!(finding.selectors, vec!["0xaabbccdd".to_string()]);
}

#[test]
fn deterministic_json_report() {
    let mut asm = Asm::default();
    emit_call(&mut asm, 0xf1, true);
    asm.op(0x50)
        .op(0x3d)
        .push1(0x00)
        .push1(0x00)
        .op(0x3e)
        .push1(0x04)
        .op(0x35)
        .push1(0x00)
        .op(0x52)
        .push1(0x40)
        .push1(0x00)
        .op(0x20)
        .op(0x00);
    let code = asm.finish();
    let first = analyze_abi_corruption(&code);
    let second = analyze_abi_corruption(&code);
    assert_eq!(first, second);
    let first_json = serde_json::to_string(&first).expect("serialize");
    let second_json = serde_json::to_string(&second).expect("serialize");
    assert_eq!(first_json, second_json);
    assert!(!first.findings.is_empty());
}

#[test]
fn truncated_push_bytecode_does_not_panic() {
    // PUSH32 with only 3 immediate bytes at EOF; disassembler zero-pads the truncated immediate.
    let code = [0x7f, 0xaa, 0xbb, 0xcc];
    let report = analyze_abi_corruption(&code);
    assert_eq!(report.raw_len, 4);
    assert_eq!(report.instruction_count, 1);
}

#[test]
fn adversarial_24kib_bytecode_is_bounded_and_panic_free() {
    // Deterministic xorshift stream produces a 24 KiB bytecode blob with valid and invalid
    // opcodes, truncated PUSH data, and many JUMPDESTs.
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut code = Vec::with_capacity(24 * 1024);
    for _ in 0..(24 * 1024) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        code.push((state & 0xff) as u8);
    }
    let started = Instant::now();
    let first = analyze_abi_corruption(&code);
    let elapsed = started.elapsed();
    let second = analyze_abi_corruption(&code);
    assert_eq!(first, second);
    assert_eq!(first.raw_len, 24 * 1024);
    assert!(first.instruction_count > 0);
    assert!(first.findings.len() <= first.instruction_count.saturating_mul(4));
    assert!(
        elapsed.as_secs() < 15,
        "adversarial analysis took too long: {elapsed:?}"
    );
}

#[test]
fn revert_bubbling_passthrough_is_not_returnbomb_fp() {
    let mut asm = Asm::default();
    emit_call(&mut asm, 0xf1, true);
    asm.op(0x15) // ISZERO(ok)
        .push_label("revert")
        .op(0x57) // if failure -> bubble revert
        .push1(0x00)
        .push1(0x00)
        .op(0xf3) // success path: RETURN(0, 0)
        .label("revert")
        .op(0x5b)
        .op(0x3d) // size = RETURNDATASIZE
        .push1(0x00) // offset
        .push1(0x00) // dest
        .op(0x3e) // RETURNDATACOPY(0, 0, RETURNDATASIZE)
        .op(0x3d) // size = RETURNDATASIZE
        .push1(0x00) // offset
        .op(0xfd); // REVERT(0, RETURNDATASIZE)
    let report = analyze_abi_corruption(&asm.finish());
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.kind != AbiCorruptionKind::UnboundedReturnDataBomb),
        "revert-bubbling pass-through must not be reported, got {:?}",
        report.findings
    );
}

#[test]
fn eip1967_proxy_passthrough_is_not_returnbomb_fp() {
    let mut asm = Asm::default();
    asm.op(0x36) // CALLDATASIZE
        .push1(0x00) // data offset
        .push1(0x00) // dest offset
        .op(0x37) // CALLDATACOPY(0, 0, CALLDATASIZE)
        .push1(0x00) // retSize
        .push1(0x00) // retOffset
        .op(0x36) // argsSize = CALLDATASIZE
        .push1(0x00) // argsOffset
        .push1(0xab) // implementation address
        .op(0x5a) // GAS
        .op(0xf4) // DELEGATECALL
        .op(0x50) // POP success
        .op(0x3d) // size = RETURNDATASIZE
        .push1(0x00) // offset
        .push1(0x00) // dest
        .op(0x3e) // RETURNDATACOPY(0, 0, RETURNDATASIZE)
        .op(0x3d) // size = RETURNDATASIZE
        .push1(0x00) // offset
        .op(0xf3); // RETURN(0, RETURNDATASIZE)
    let report = analyze_abi_corruption(&asm.finish());
    assert!(
        report.findings.is_empty(),
        "EIP-1967/EIP-1167 proxy pass-through must be clean, got {:?}",
        report.findings
    );
}

#[test]
fn continuing_call_with_empty_return_still_flags_returnbomb() {
    let mut asm = Asm::default();
    emit_call(&mut asm, 0xf1, true);
    asm.op(0x50) // POP success
        .op(0x3d) // size = RETURNDATASIZE (unbounded)
        .push1(0x00)
        .push1(0x00)
        .op(0x3e) // RETURNDATACOPY(0, 0, RETURNDATASIZE)
        .push1(0x00) // size = 0
        .push1(0x00) // offset = 0
        .op(0xf3); // RETURN(0, 0)
    let report = analyze_abi_corruption(&asm.finish());
    assert!(report.findings.iter().any(|f| {
        f.kind == AbiCorruptionKind::UnboundedReturnDataBomb && f.severity == Severity::High
    }));
}

#[test]
fn checked_calldata_36_still_flags_load_36() {
    let mut asm = Asm::default();
    // CALLDATASIZE >= 36 expressed as ISZERO(GT(CALLDATASIZE, 35)) -> revert.
    asm.push1(0x23) // 35
        .op(0x36) // CALLDATASIZE
        .op(0x11) // GT(CALLDATASIZE, 35)
        .op(0x15) // ISZERO => CALLDATASIZE <= 35
        .push_label("revert")
        .op(0x57)
        .push1(0x24) // CALLDATALOAD(36) needs 68 bytes
        .op(0x35)
        .op(0x00)
        .label("revert")
        .op(0x5b)
        .push1(0x00)
        .push1(0x00)
        .op(0xfd);
    let report = analyze_abi_corruption(&asm.finish());
    let unchecked: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.kind == AbiCorruptionKind::UncheckedCalldataLength)
        .collect();
    assert_eq!(unchecked.len(), 1);
    assert!(unchecked[0].summary.contains("0x24"));
}

#[test]
fn single_dynamic_calldatacopy_keccak_is_not_encode_packed_fp() {
    let mut asm = Asm::default();
    asm.push1(0x04)
        .op(0x36)
        .op(0x03) // size = CALLDATASIZE - 4
        .push1(0x04) // data offset
        .push1(0x00) // dest offset
        .op(0x37) // CALLDATACOPY(0, 4, CALLDATASIZE - 4)
        .push1(0x04)
        .op(0x36)
        .op(0x03) // size = CALLDATASIZE - 4
        .push1(0x00) // offset
        .op(0x20) // KECCAK256(0, CALLDATASIZE - 4)
        .op(0x00);
    let report = analyze_abi_corruption(&asm.finish());
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.kind != AbiCorruptionKind::EncodePackedHashCollision),
        "single dynamic buffer cannot collide with itself, got {:?}",
        report.findings
    );
}

#[test]
fn vyper_shr160_guard_cleans_address() {
    let mut asm = Asm::default();
    // Guard: if SHR(160, CALLDATALOAD(4)) != 0 -> revert.
    asm.push1(0x04)
        .op(0x35)
        .push1(0xa0)
        .op(0x1c) // SHR(160, value)
        .push_label("revert")
        .op(0x57)
        // Fallthrough: CALLDATALOAD(4) is address-clean; use it as CALL target.
        .push1(0x00)
        .push1(0x00)
        .push1(0x00)
        .push1(0x00)
        .push1(0x00)
        .push1(0x04)
        .op(0x35)
        .op(0x5a)
        .op(0xf1)
        .op(0x50)
        .op(0x00)
        .label("revert")
        .op(0x5b)
        .push1(0x00)
        .push1(0x00)
        .op(0xfd);
    let report = analyze_abi_corruption(&asm.finish());
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.kind != AbiCorruptionKind::DirtyUpperBitsHazard),
        "SHR(160) guard must clean the address, got {:?}",
        report.findings
    );
}

#[test]
fn via_ir_slt_sub_calldatasize_safe() {
    let mut asm = Asm::default();
    // if SLT(SUB(CALLDATASIZE, 4), 64) -> revert.
    asm.push1(0x40) // 64
        .op(0x36) // CALLDATASIZE
        .push1(0x04)
        .op(0x90) // SWAP1 => [64, 4, CALLDATASIZE]
        .op(0x03) // SUB => CALLDATASIZE - 4
        .op(0x12) // SLT(SUB(CALLDATASIZE - 4), 64)
        .push_label("revert")
        .op(0x57)
        .push1(0x04)
        .op(0x35) // CALLDATALOAD(4) needs 36
        .op(0x50)
        .push1(0x24)
        .op(0x35) // CALLDATALOAD(36) needs 68
        .op(0x50)
        .op(0x00)
        .label("revert")
        .op(0x5b)
        .push1(0x00)
        .push1(0x00)
        .op(0xfd);
    let report = analyze_abi_corruption(&asm.finish());
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.kind != AbiCorruptionKind::UncheckedCalldataLength),
        "via-ir SUB(CALLDATASIZE, 4)/SLT guard must certify calldata length, got {:?}",
        report.findings
    );
}

#[test]
fn uint256_keccak_key_is_not_dirty_upper_bits_fp() {
    let mut asm = Asm::default();
    // Ensure CALLDATASIZE >= 68 so the only possible finding is DirtyUpperBitsHazard.
    asm.push1(0x44)
        .op(0x36)
        .op(0x10)
        .push_label("revert")
        .op(0x57)
        .push1(0x24)
        .op(0x35)
        .push1(0x00)
        .op(0x52) // memory[0] = uint256 key
        .push1(0x01)
        .push1(0x20)
        .op(0x52) // memory[32] = mapping slot
        .push1(0x40)
        .push1(0x00)
        .op(0x20) // KECCAK256(0, 64)
        .op(0x50)
        .push1(0x24)
        .op(0x35)
        .push1(0x05)
        .op(0x01) // ADD(amount, 5)
        .push1(0x00)
        .op(0x55) // SSTORE(0, amount + 5)
        .op(0x00)
        .label("revert")
        .op(0x5b)
        .push1(0x00)
        .push1(0x00)
        .op(0xfd);
    let report = analyze_abi_corruption(&asm.finish());
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.kind != AbiCorruptionKind::DirtyUpperBitsHazard),
        "uint256 key/amount must not be treated as an address, got {:?}",
        report.findings
    );
}

#[test]
fn safe_lt_clamped_returndatasize_branch_guard() {
    let mut asm = Asm::default();
    emit_call(&mut asm, 0xf1, true);
    // if ISZERO(RETURNDATASIZE < 32) -> revert leaves RETURNDATASIZE < 32.
    asm.op(0x50)
        .push1(0x20)
        .op(0x3d)
        .op(0x10) // LT(RETURNDATASIZE, 32)
        .op(0x15) // ISZERO => RETURNDATASIZE >= 32
        .push_label("revert")
        .op(0x57)
        .op(0x3d)
        .push1(0x00)
        .push1(0x00)
        .op(0x3e)
        .op(0x00)
        .label("revert")
        .op(0x5b)
        .push1(0x00)
        .push1(0x00)
        .op(0xfd);
    let report = analyze_abi_corruption(&asm.finish());
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.kind != AbiCorruptionKind::UnboundedReturnDataBomb),
        "LT-based RETURNDATASIZE clamp must be safe, got {:?}",
        report.findings
    );
}

#[test]
fn inverted_lt_returndatasize_guard_still_flags() {
    let mut asm = Asm::default();
    emit_call(&mut asm, 0xf1, true);
    // Inverted clamp: reverts when RETURNDATASIZE < 32, continues only with >= 32.
    asm.op(0x50)
        .push1(0x20)
        .op(0x3d)
        .op(0x10) // LT(RETURNDATASIZE, 32)
        .push_label("revert")
        .op(0x57)
        .op(0x3d)
        .push1(0x00)
        .push1(0x00)
        .op(0x3e)
        .op(0x00)
        .label("revert")
        .op(0x5b)
        .push1(0x00)
        .push1(0x00)
        .op(0xfd);
    let report = analyze_abi_corruption(&asm.finish());
    assert!(report.findings.iter().any(|f| {
        f.kind == AbiCorruptionKind::UnboundedReturnDataBomb && f.severity == Severity::High
    }));
}

#[test]
fn returndatacopy_fixed_size_with_retsize_dest_offset_is_safe() {
    let mut asm = Asm::default();
    emit_call(&mut asm, 0xf1, true);
    // Stack order is destOffset, offset, size: size is fixed at 32 even though the other two
    // operands derive from RETURNDATASIZE.
    asm.op(0x50)
        .push1(0x20) // size = 32
        .op(0x3d) // offset = RETURNDATASIZE
        .op(0x3d) // destOffset = RETURNDATASIZE
        .op(0x3e)
        .op(0x00);
    let report = analyze_abi_corruption(&asm.finish());
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.kind != AbiCorruptionKind::UnboundedReturnDataBomb),
        "RETURNDATACOPY with fixed size must be safe regardless of dest/offset, got {:?}",
        report.findings
    );
}

#[test]
fn max_u256_copy_lengths_do_not_panic() {
    let mut asm = Asm::default();
    asm.push_bytes(&[0xff; 32])
        .push1(0x00)
        .push1(0x00)
        .op(0x37) // CALLDATACOPY(0, 0, u256::MAX)
        .push_bytes(&[0xff; 32])
        .push1(0x00)
        .push1(0x00)
        .op(0x5e) // MCOPY(0, 0, u256::MAX)
        .push_bytes(&[0xff; 32])
        .push1(0x00)
        .op(0x20) // KECCAK256(0, u256::MAX)
        .op(0x00);
    let code = asm.finish();
    let first = analyze_abi_corruption(&code);
    let second = analyze_abi_corruption(&code);
    assert_eq!(first, second);
}
