//! Stage-3 research prototype: natural-loop induction-variable recovery, symbolic trip-count
//! bounds, and a parametric per-iteration gas model built on `evm_re::{disasm, cfg}`.
//!
//! This file is intentionally self-contained so the research pass can be evaluated and reviewed
//! without touching `crates/evm-re/src/`.

use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::disasm::{Instruction, disassemble};
use evm_re::metadata::strip_metadata;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Report model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BoundClass {
    Bounded,
    CalldataBounded,
    StorageUnbounded,
    UnboundedUnknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LoopBound {
    /// Constant trip count, e.g. `i < 8` or `i = 16; i > 0; i -= 1`.
    StaticConstant(u64),
    /// Dynamic length guarded/clamped by a constant cap before entering the loop.
    CappedDynamic { cap: u64 },
    /// Dynamic length sourced from `CALLDATASIZE` / `CALLDATALOAD` without a static cap.
    CalldataLength,
    /// Dynamic length sourced from `SLOAD(slot)` without a static cap.
    StorageLength { slot: u64 },
    /// Symbolic/convergence-only condition whose trip count cannot be bounded.
    Unknown,
}

impl LoopBound {
    fn class(&self) -> BoundClass {
        match self {
            LoopBound::StaticConstant(_) | LoopBound::CappedDynamic { .. } => BoundClass::Bounded,
            LoopBound::CalldataLength => BoundClass::CalldataBounded,
            LoopBound::StorageLength { .. } => BoundClass::StorageUnbounded,
            LoopBound::Unknown => BoundClass::UnboundedUnknown,
        }
    }

    fn is_uncapped_dynamic(&self) -> bool {
        matches!(
            self,
            LoopBound::CalldataLength | LoopBound::StorageLength { .. } | LoopBound::Unknown
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LoopConditionKind {
    Lt,
    Gt,
    Slt,
    Sgt,
    Eq,
    IsZero,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoopGasModel {
    pub base_gas: u64,
    pub iter_gas: u64,
    pub formula: String,
    pub max_iters_at_30m: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoopInfo {
    pub header_pc: usize,
    pub backedge_tails: Vec<usize>,
    pub body_blocks: Vec<usize>,
    pub exit_blocks: Vec<usize>,
    pub nesting_depth: usize,
    pub parent_header_pc: Option<usize>,
    pub condition: LoopConditionKind,
    pub stride: Option<i64>,
    pub init_constant: Option<u64>,
    pub bound: LoopBound,
    pub bound_class: BoundClass,
    pub gas: LoopGasModel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Severity {
    Critical,
    High,
    Medium,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FindingKind {
    UnboundedStorageArrayLoop,
    NestedUnboundedLoopQuadraticGas,
    IrreducibleControlFlowLoop,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub kind: FindingKind,
    pub severity: Severity,
    pub loop_header_pc: Option<usize>,
    pub block_pcs: Vec<usize>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrreducibleCycle {
    pub blocks: Vec<usize>,
    pub entry_blocks: Vec<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoopAnalysisReport {
    pub executable_len: usize,
    pub block_count: usize,
    pub reachable_block_count: usize,
    pub loops: Vec<LoopInfo>,
    pub irreducible_cycles: Vec<IrreducibleCycle>,
    pub findings: Vec<Finding>,
}

// ---------------------------------------------------------------------------
// Gas model (minimum per-iteration tiers, saturating arithmetic)
// ---------------------------------------------------------------------------

const GAS_BLOCK_LIMIT: u64 = 30_000_000;

// SSTORE tiers: 2_900 warm reset / 5_000 reset / 20_000 fresh set.
// The analyzer uses the minimum tier so `max_iters_at_30m` is an upper bound on attacker
// iterations (the conservative direction for a DoS risk estimate).
const SSTORE_MIN_GAS: u64 = 2_900;
// SLOAD: 100 warm / 2_100 cold -> minimum warm tier.
const SLOAD_MIN_GAS: u64 = 100;
// CALL family: 100 warm / 2_600 cold (+ optional 2_300 value stipend) -> minimum warm tier.
const CALL_MIN_GAS: u64 = 100;
const KECCAK256_GAS: u64 = 30;
const LOG_BASE_GAS: u64 = 375;
const LOG_TOPIC_GAS: u64 = 375;
const MEMORY_GAS: u64 = 3;
const ALU_GAS: u64 = 3;
const MUL_DIV_GAS: u64 = 5;

fn opcode_gas(byte: u8) -> u64 {
    match byte {
        0x55 => SSTORE_MIN_GAS,
        0x54 => SLOAD_MIN_GAS,
        0xf1 | 0xf2 | 0xf4 | 0xfa => CALL_MIN_GAS,
        0x20 => KECCAK256_GAS,
        0xa0..=0xa4 => LOG_BASE_GAS + LOG_TOPIC_GAS * u64::from(byte - 0xa0),
        0x51 | 0x52 => MEMORY_GAS,
        0x01 | 0x03 | 0x10 | 0x11 | 0x12 | 0x13 | 0x14 | 0x15 => ALU_GAS,
        0x02 | 0x04 | 0x05 | 0x06 | 0x07 | 0x08 | 0x09 => MUL_DIV_GAS,
        0x57 => 10, // JUMPI
        0x56 => 8,  // JUMP
        0x5b => 1,  // JUMPDEST
        0x5f => 2,  // PUSH0
        0x60..=0x7f => 3,
        0x00 | 0xf3 | 0xfd | 0xfe | 0xff => 0,
        _ => ALU_GAS,
    }
}

fn gas_sum_saturating(insns: &[Instruction]) -> u64 {
    insns.iter().fold(0u64, |acc, insn| {
        acc.saturating_add(opcode_gas(insn.opcode.byte))
    })
}

fn max_iters_for_gas_limit(base_gas: u64, iter_gas: u64) -> u64 {
    GAS_BLOCK_LIMIT.saturating_sub(base_gas) / iter_gas.max(1)
}

// ---------------------------------------------------------------------------
// Dominators, natural loops, nesting, irreducible SCCs
// ---------------------------------------------------------------------------

fn build_graph(
    cfg: &ControlFlowGraph,
    reachable: &BTreeSet<usize>,
) -> (BTreeMap<usize, Vec<usize>>, BTreeMap<usize, Vec<usize>>) {
    let mut succ: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    let mut pred: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for &pc in reachable {
        succ.entry(pc).or_default();
        pred.entry(pc).or_default();
    }
    for &pc in reachable {
        if let Some(block) = cfg.blocks.get(&pc) {
            for edge in &block.edges {
                if reachable.contains(&edge.target_pc) {
                    succ.entry(pc).or_default().push(edge.target_pc);
                    pred.entry(edge.target_pc).or_default().push(pc);
                }
            }
        }
    }
    for list in succ.values_mut() {
        list.sort_unstable();
        list.dedup();
    }
    for list in pred.values_mut() {
        list.sort_unstable();
        list.dedup();
    }
    (succ, pred)
}

fn reverse_postorder(entry: usize, succ: &BTreeMap<usize, Vec<usize>>) -> Vec<usize> {
    let mut visited = BTreeSet::new();
    let mut postorder = Vec::new();
    visited.insert(entry);
    let mut stack: Vec<(usize, usize)> = vec![(entry, 0)];
    while let Some(&(node, next_idx)) = stack.last() {
        let children = succ.get(&node).map(Vec::as_slice).unwrap_or(&[]);
        if next_idx < children.len() {
            let child = children[next_idx];
            if let Some(top) = stack.last_mut() {
                top.1 += 1;
            }
            if visited.insert(child) {
                stack.push((child, 0));
            }
        } else {
            postorder.push(node);
            stack.pop();
        }
    }
    postorder.reverse();
    postorder
}

fn intersect_dominators(
    mut a: usize,
    mut b: usize,
    idom: &BTreeMap<usize, Option<usize>>,
    rpo_index: &BTreeMap<usize, usize>,
    entry: usize,
) -> usize {
    loop {
        if a == b {
            return a;
        }
        let ia = rpo_index.get(&a).copied().unwrap_or(0);
        let ib = rpo_index.get(&b).copied().unwrap_or(0);
        if ia > ib {
            a = idom.get(&a).copied().flatten().unwrap_or(entry);
        } else {
            b = idom.get(&b).copied().flatten().unwrap_or(entry);
        }
    }
}

fn compute_idom(
    entry: usize,
    rpo: &[usize],
    pred: &BTreeMap<usize, Vec<usize>>,
) -> BTreeMap<usize, Option<usize>> {
    let rpo_index: BTreeMap<usize, usize> =
        rpo.iter().enumerate().map(|(idx, &pc)| (pc, idx)).collect();
    let mut idom: BTreeMap<usize, Option<usize>> = rpo.iter().map(|&pc| (pc, None)).collect();
    idom.insert(entry, Some(entry));
    let mut changed = true;
    while changed {
        changed = false;
        for &block in rpo {
            if block == entry {
                continue;
            }
            let mut new_idom: Option<usize> = None;
            if let Some(preds) = pred.get(&block) {
                for &p in preds {
                    if idom.get(&p).copied().flatten().is_none() {
                        continue;
                    }
                    new_idom = Some(match new_idom {
                        None => p,
                        Some(cur) => intersect_dominators(cur, p, &idom, &rpo_index, entry),
                    });
                }
            }
            if let Some(ni) = new_idom
                && idom.get(&block).copied().flatten() != Some(ni)
            {
                idom.insert(block, Some(ni));
                changed = true;
            }
        }
    }
    idom
}

#[derive(Debug, Clone)]
struct DomIntervals {
    tin: BTreeMap<usize, usize>,
    tout: BTreeMap<usize, usize>,
}

impl DomIntervals {
    fn build(entry: usize, idom: &BTreeMap<usize, Option<usize>>) -> Self {
        let mut children: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for (&node, &parent) in idom {
            if let Some(parent) = parent
                && parent != node
            {
                children.entry(parent).or_default().push(node);
            }
        }
        for list in children.values_mut() {
            list.sort_unstable();
        }
        let mut tin = BTreeMap::new();
        let mut tout = BTreeMap::new();
        let mut timer = 0usize;
        let mut stack = vec![(entry, false)];
        while let Some((node, exiting)) = stack.pop() {
            if exiting {
                timer += 1;
                tout.insert(node, timer);
            } else {
                timer += 1;
                tin.insert(node, timer);
                stack.push((node, true));
                if let Some(kids) = children.get(&node) {
                    for &kid in kids.iter().rev() {
                        stack.push((kid, false));
                    }
                }
            }
        }
        Self { tin, tout }
    }

    fn dominates(&self, a: usize, b: usize) -> bool {
        match (
            self.tin.get(&a),
            self.tin.get(&b),
            self.tout.get(&a),
            self.tout.get(&b),
        ) {
            (Some(&tin_a), Some(&tin_b), Some(&tout_a), Some(&tout_b)) => {
                tin_a <= tin_b && tout_b <= tout_a
            }
            _ => false,
        }
    }
}

fn irreducible_cycles(
    entry: usize,
    reachable: &BTreeSet<usize>,
    succ: &BTreeMap<usize, Vec<usize>>,
    pred: &BTreeMap<usize, Vec<usize>>,
) -> Vec<IrreducibleCycle> {
    // Kosaraju first pass: finish order over the forward graph.
    let mut visited = BTreeSet::new();
    let mut finish_order = Vec::new();
    for &start in reachable {
        if !visited.insert(start) {
            continue;
        }
        let mut stack: Vec<(usize, usize)> = vec![(start, 0)];
        while let Some(&(node, next_idx)) = stack.last() {
            let children = succ.get(&node).map(Vec::as_slice).unwrap_or(&[]);
            if next_idx < children.len() {
                let child = children[next_idx];
                if let Some(top) = stack.last_mut() {
                    top.1 += 1;
                }
                if visited.insert(child) {
                    stack.push((child, 0));
                }
            } else {
                finish_order.push(node);
                stack.pop();
            }
        }
    }

    // Second pass over the transpose in reverse finish order.
    let mut assigned = BTreeSet::new();
    let mut sccs: Vec<Vec<usize>> = Vec::new();
    for &start in finish_order.iter().rev() {
        if !assigned.insert(start) {
            continue;
        }
        let mut comp = Vec::new();
        let mut stack = vec![start];
        while let Some(node) = stack.pop() {
            comp.push(node);
            if let Some(preds) = pred.get(&node) {
                for &p in preds {
                    if assigned.insert(p) {
                        stack.push(p);
                    }
                }
            }
        }
        comp.sort_unstable();
        sccs.push(comp);
    }
    sccs.sort_by_key(|comp| comp.first().copied().unwrap_or(usize::MAX));

    let mut cycles = Vec::new();
    for comp in sccs {
        let comp_set: BTreeSet<usize> = comp.iter().copied().collect();
        let cyclic = comp.len() > 1 || succ.get(&comp[0]).is_some_and(|s| s.contains(&comp[0]));
        if !cyclic {
            continue;
        }
        let mut entries = BTreeSet::new();
        for &node in &comp {
            if node == entry {
                entries.insert(node);
            }
            if let Some(preds) = pred.get(&node)
                && preds.iter().any(|p| !comp_set.contains(p))
            {
                entries.insert(node);
            }
        }
        if entries.len() >= 2 {
            cycles.push(IrreducibleCycle {
                blocks: comp,
                entry_blocks: entries.into_iter().collect(),
            });
        }
    }
    cycles
}

// ---------------------------------------------------------------------------
// Loop pattern recovery
// ---------------------------------------------------------------------------

fn block_slice<'a>(
    insns: &'a [Instruction],
    cfg: &ControlFlowGraph,
    pc: usize,
) -> &'a [Instruction] {
    match cfg.blocks.get(&pc) {
        Some(block) => &insns[block.insn_start..block.insn_end],
        None => &[],
    }
}

fn nearest_push_before(
    slice: &[Instruction],
    idx: usize,
    excluded: &BTreeSet<usize>,
) -> Option<(usize, u64)> {
    let mut cursor = idx;
    let mut steps = 0usize;
    while cursor > 0 && steps < 4 {
        cursor -= 1;
        steps += 1;
        let insn = &slice[cursor];
        let byte = insn.opcode.byte;
        if insn.opcode.is_push() {
            if excluded.contains(&cursor) {
                return None;
            }
            return insn.imm_as_u64().map(|v| (cursor, v));
        }
        if (0x80..=0x9f).contains(&byte) {
            // Skip DUP/SWAP stack plumbing between the constant and the comparison/ALU op.
            continue;
        }
        return None;
    }
    None
}

fn find_condition(slice: &[Instruction]) -> (LoopConditionKind, Option<usize>) {
    let mut last_iszero: Option<usize> = None;
    for (idx, insn) in slice.iter().enumerate().rev() {
        match insn.opcode.byte {
            0x10 => return (LoopConditionKind::Lt, Some(idx)),
            0x11 => return (LoopConditionKind::Gt, Some(idx)),
            0x12 => return (LoopConditionKind::Slt, Some(idx)),
            0x13 => return (LoopConditionKind::Sgt, Some(idx)),
            0x14 => return (LoopConditionKind::Eq, Some(idx)),
            0x15 if last_iszero.is_none() => last_iszero = Some(idx),
            _ => {}
        }
    }
    match last_iszero {
        Some(idx) => (LoopConditionKind::IsZero, Some(idx)),
        None => (LoopConditionKind::Unknown, None),
    }
}

fn detect_update_at(slice: &[Instruction], idx: usize) -> Option<i64> {
    let byte = slice[idx].opcode.byte;
    match byte {
        0x01 => {
            let (_, value) = nearest_push_before(slice, idx, &BTreeSet::new())?;
            if value == 0 {
                None
            } else {
                i64::try_from(value).ok()
            }
        }
        0x03 => {
            if idx < 2 || slice[idx - 1].opcode.byte != 0x90 {
                return None;
            }
            let (_, value) = nearest_push_before(slice, idx - 1, &BTreeSet::new())?;
            if value == 0 {
                None
            } else {
                i64::try_from(value).ok().map(|v| -v)
            }
        }
        _ => None,
    }
}

fn find_stride(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    body: &BTreeSet<usize>,
    backedge_tails: &[usize],
) -> Option<i64> {
    // Prefer the latch/back-edge tail block; loop increment lives there in compiler output.
    let mut tail_blocks: Vec<usize> = backedge_tails.to_vec();
    tail_blocks.sort_unstable();
    tail_blocks.dedup();
    for tail in tail_blocks {
        let slice = block_slice(insns, cfg, tail);
        for idx in (0..slice.len()).rev() {
            if let Some(stride) = detect_update_at(slice, idx) {
                return Some(stride);
            }
        }
    }
    for &pc in body {
        let slice = block_slice(insns, cfg, pc);
        for idx in (0..slice.len()).rev() {
            if let Some(stride) = detect_update_at(slice, idx) {
                return Some(stride);
            }
        }
    }
    None
}

fn find_init_constant(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    header_pc: usize,
    body: &BTreeSet<usize>,
    pred: &BTreeMap<usize, Vec<usize>>,
) -> Option<u64> {
    let mut candidates: Vec<usize> = pred
        .get(&header_pc)
        .into_iter()
        .flatten()
        .copied()
        .filter(|pc| !body.contains(pc))
        .collect();
    candidates.sort_unstable();
    candidates.dedup();
    for pc in candidates.into_iter().rev() {
        let slice = block_slice(insns, cfg, pc);
        let mut excluded = BTreeSet::new();
        for idx in 0..slice.len() {
            if matches!(slice[idx].opcode.byte, 0x56 | 0x57)
                && idx > 0
                && slice[idx - 1].opcode.is_push()
            {
                excluded.insert(idx - 1);
            }
        }
        for idx in (0..slice.len()).rev() {
            if excluded.contains(&idx) || !slice[idx].opcode.is_push() {
                continue;
            }
            if let Some(value) = slice[idx].imm_as_u64() {
                return Some(value);
            }
        }
    }
    None
}

fn ceil_div(diff: u64, step: u64) -> u64 {
    if step == 0 {
        return 0;
    }
    diff / step + u64::from(!diff.is_multiple_of(step))
}

fn static_trip_count(
    bound: u64,
    condition: LoopConditionKind,
    stride: Option<i64>,
    init: Option<u64>,
    countdown_zero_bound: bool,
) -> Option<u64> {
    let stride = stride?;
    if stride > 0 {
        let step = u64::try_from(stride).ok()?;
        let start = init.unwrap_or(0);
        if bound <= start {
            return Some(0);
        }
        Some(ceil_div(bound - start, step))
    } else if stride < 0 {
        let step = stride.unsigned_abs();
        let start = init.unwrap_or(0);
        match condition {
            LoopConditionKind::IsZero | LoopConditionKind::Eq if countdown_zero_bound => {
                Some(ceil_div(start, step))
            }
            LoopConditionKind::Gt | LoopConditionKind::Sgt => {
                if start <= bound {
                    Some(0)
                } else {
                    Some(ceil_div(start - bound, step))
                }
            }
            _ => {
                if start <= bound {
                    Some(0)
                } else {
                    Some(ceil_div(start - bound, step))
                }
            }
        }
    } else {
        None
    }
}

fn classify_bound(
    header: &[Instruction],
    condition: LoopConditionKind,
    cmp_idx: Option<usize>,
    stride: Option<i64>,
    init: Option<u64>,
) -> LoopBound {
    let mut excluded = BTreeSet::new();
    // Exclude static JUMP/JUMPI targets.
    for idx in 0..header.len() {
        if matches!(header[idx].opcode.byte, 0x56 | 0x57)
            && idx > 0
            && header[idx - 1].opcode.is_push()
        {
            excluded.insert(idx - 1);
        }
    }
    // Exclude SLOAD slot constants and remember the slot.
    let mut sload_slots = Vec::new();
    for idx in 0..header.len() {
        if header[idx].opcode.byte == 0x54 {
            if let Some((push_idx, slot)) = nearest_push_before(header, idx, &BTreeSet::new()) {
                excluded.insert(push_idx);
                sload_slots.push(slot);
            } else {
                sload_slots.push(0);
            }
        }
    }
    let has_calldata_source = header
        .iter()
        .any(|insn| matches!(insn.opcode.byte, 0x35 | 0x36));
    if let Some(slot) = sload_slots.first().copied() {
        return LoopBound::StorageLength { slot };
    }
    if has_calldata_source {
        return LoopBound::CalldataLength;
    }

    let static_bound = cmp_idx
        .and_then(|idx| nearest_push_before(header, idx, &excluded))
        .map(|(_, value)| value);
    if let Some(bound) = static_bound {
        if let Some(trip) = static_trip_count(bound, condition, stride, init, bound == 0) {
            return LoopBound::StaticConstant(trip);
        }
        return LoopBound::Unknown;
    }
    if condition == LoopConditionKind::IsZero
        && stride.is_some_and(|s| s < 0)
        && let Some(trip) = static_trip_count(0, condition, stride, init, true)
    {
        return LoopBound::StaticConstant(trip);
    }
    LoopBound::Unknown
}

fn leads_to_revert(cfg: &ControlFlowGraph, pc: usize, fuel: usize) -> bool {
    let Some(block) = cfg.blocks.get(&pc) else {
        return false;
    };
    if block.ends_with_revert {
        return true;
    }
    if fuel == 0 || block.edges.len() != 1 {
        return false;
    }
    leads_to_revert(cfg, block.edges[0].target_pc, fuel - 1)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DynSource {
    Calldata,
    Storage(u64),
    UnknownStorage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CmpOp {
    Lt,
    Gt,
    Slt,
    Sgt,
    Eq,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SymVal {
    Const(u64),
    Dyn(DynSource),
    Cmp {
        op: CmpOp,
        lhs: Box<SymVal>,
        rhs: Box<SymVal>,
    },
    Other,
}

fn stack_pop(stack: &mut Vec<SymVal>) -> SymVal {
    stack.pop().unwrap_or(SymVal::Other)
}

/// Lightweight symbolic stack evaluator for a single guard block.
/// Returns the symbolic condition consumed by the block's terminating JUMPI.
fn eval_guard_condition(slice: &[Instruction]) -> Option<SymVal> {
    let mut stack: Vec<SymVal> = Vec::new();
    let mut jumpi_cond = None;
    for insn in slice {
        let byte = insn.opcode.byte;
        match byte {
            0x5f => stack.push(SymVal::Const(0)),
            0x60..=0x7f => {
                let value = insn.imm_as_u64().map_or(SymVal::Other, SymVal::Const);
                stack.push(value);
            }
            0x80..=0x8f => {
                let depth = usize::from(byte - 0x7f);
                let value = stack
                    .len()
                    .checked_sub(depth)
                    .map(|idx| stack[idx].clone())
                    .unwrap_or(SymVal::Other);
                stack.push(value);
            }
            0x90..=0x9f => {
                let depth = usize::from(byte - 0x8f);
                if stack.len() > depth {
                    let top = stack.len() - 1;
                    let other = top - depth;
                    stack.swap(top, other);
                } else {
                    stack.clear();
                }
            }
            0x54 => {
                let slot = stack_pop(&mut stack);
                let source = match slot {
                    SymVal::Const(slot) => DynSource::Storage(slot),
                    _ => DynSource::UnknownStorage,
                };
                stack.push(SymVal::Dyn(source));
            }
            0x36 => stack.push(SymVal::Dyn(DynSource::Calldata)),
            0x35 => {
                stack_pop(&mut stack);
                stack.push(SymVal::Dyn(DynSource::Calldata));
            }
            0x10..=0x14 => {
                let lhs = stack_pop(&mut stack);
                let rhs = stack_pop(&mut stack);
                let op = match byte {
                    0x10 => CmpOp::Lt,
                    0x11 => CmpOp::Gt,
                    0x12 => CmpOp::Slt,
                    0x13 => CmpOp::Sgt,
                    _ => CmpOp::Eq,
                };
                stack.push(SymVal::Cmp {
                    op,
                    lhs: Box::new(lhs),
                    rhs: Box::new(rhs),
                });
            }
            0x15 => {
                stack_pop(&mut stack);
                stack.push(SymVal::Other);
            }
            0x57 => {
                stack_pop(&mut stack);
                jumpi_cond = Some(stack_pop(&mut stack));
            }
            _ => {
                for _ in 0..insn.opcode.inputs {
                    stack_pop(&mut stack);
                }
                for _ in 0..insn.opcode.outputs {
                    stack.push(SymVal::Other);
                }
            }
        }
    }
    jumpi_cond
}

fn bound_source(bound: &LoopBound) -> Option<DynSource> {
    match bound {
        LoopBound::StorageLength { slot } => Some(DynSource::Storage(*slot)),
        LoopBound::CalldataLength => Some(DynSource::Calldata),
        _ => None,
    }
}

/// Only an unsigned `len > cap` revert (or its equivalent `cap < len` operand order) bounds
/// the loop length by `cap`. Inverted guards (`len < cap -> revert`), signed comparisons, and
/// comparisons against a different dynamic source must never become `CappedDynamic`.
fn cap_from_revert_condition(cond: &SymVal, expected: &DynSource) -> Option<u64> {
    let SymVal::Cmp { op, lhs, rhs } = cond else {
        return None;
    };
    match op {
        CmpOp::Gt => match (lhs.as_ref(), rhs.as_ref()) {
            (SymVal::Dyn(source), SymVal::Const(cap)) if source == expected => Some(*cap),
            _ => None,
        },
        CmpOp::Lt => match (lhs.as_ref(), rhs.as_ref()) {
            (SymVal::Const(cap), SymVal::Dyn(source)) if source == expected => Some(*cap),
            _ => None,
        },
        CmpOp::Slt | CmpOp::Sgt | CmpOp::Eq => None,
    }
}

fn cap_in_block(
    cfg: &ControlFlowGraph,
    insns: &[Instruction],
    pc: usize,
    expected: &DynSource,
) -> Option<u64> {
    let slice = block_slice(insns, cfg, pc);
    let cond = eval_guard_condition(slice)?;
    let block = cfg.blocks.get(&pc)?;
    let leads = |kind: EdgeKind| {
        block
            .edges
            .iter()
            .filter(|edge| edge.kind == kind)
            .any(|edge| leads_to_revert(cfg, edge.target_pc, 4))
    };
    // A cap guard reverts on the comparison being true and continues on false.
    if !leads(EdgeKind::ConditionalJumpTrue) || leads(EdgeKind::ConditionalJumpFalse) {
        return None;
    }
    cap_from_revert_condition(&cond, expected)
}

fn detect_cap_guard(
    cfg: &ControlFlowGraph,
    insns: &[Instruction],
    header_pc: usize,
    body: &BTreeSet<usize>,
    idom: &BTreeMap<usize, Option<usize>>,
    bound: &LoopBound,
) -> Option<u64> {
    let expected = bound_source(bound)?;
    let mut visited = BTreeSet::new();
    let mut cursor = Some(header_pc);
    while let Some(pc) = cursor {
        if !visited.insert(pc) {
            break;
        }
        if !body.contains(&pc)
            && let Some(cap) = cap_in_block(cfg, insns, pc, &expected)
        {
            return Some(cap);
        }
        let parent = idom.get(&pc).copied().flatten();
        if parent == Some(pc) || parent.is_none() {
            break;
        }
        cursor = parent;
    }
    None
}

// ---------------------------------------------------------------------------
// Top-level analyzer
// ---------------------------------------------------------------------------

/// Run the research loop analyzer over raw runtime bytecode (CBOR metadata is stripped first).
pub fn analyze_loops(raw_bytecode: &[u8]) -> LoopAnalysisReport {
    let (exec_slice, _) = strip_metadata(raw_bytecode);
    let insns = disassemble(exec_slice);
    let cfg = ControlFlowGraph::build(&insns);
    if insns.is_empty() || cfg.blocks.is_empty() {
        return LoopAnalysisReport {
            executable_len: exec_slice.len(),
            block_count: cfg.blocks.len(),
            reachable_block_count: 0,
            loops: Vec::new(),
            irreducible_cycles: Vec::new(),
            findings: Vec::new(),
        };
    }

    let entry = 0usize;
    let reachable = cfg.reachable_from(entry, cfg.blocks.len().saturating_add(1));
    let (succ, pred) = build_graph(&cfg, &reachable);
    let rpo = reverse_postorder(entry, &succ);
    let idom = compute_idom(entry, &rpo, &pred);
    let dom = DomIntervals::build(entry, &idom);

    // Natural loops: back-edges where header dominates tail, grouped by header.
    let mut backedges: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for &pc in &reachable {
        if let Some(block) = cfg.blocks.get(&pc) {
            for edge in &block.edges {
                let header = edge.target_pc;
                if reachable.contains(&header) && dom.dominates(header, pc) {
                    backedges.entry(header).or_default().insert(pc);
                }
            }
        }
    }

    struct RawLoop {
        header_pc: usize,
        tails: Vec<usize>,
        body: BTreeSet<usize>,
        exits: Vec<usize>,
    }
    let mut raw_loops: Vec<RawLoop> = Vec::new();
    for (header_pc, tails) in backedges {
        let mut body = BTreeSet::new();
        body.insert(header_pc);
        for &tail in &tails {
            if tail == header_pc {
                continue;
            }
            let mut stack = vec![tail];
            while let Some(node) = stack.pop() {
                if node == header_pc || !body.insert(node) {
                    continue;
                }
                if let Some(preds) = pred.get(&node) {
                    for &p in preds {
                        if !body.contains(&p) {
                            stack.push(p);
                        }
                    }
                }
            }
        }
        let mut exits = BTreeSet::new();
        for &block_pc in &body {
            if let Some(block) = cfg.blocks.get(&block_pc) {
                for edge in &block.edges {
                    if !body.contains(&edge.target_pc) && reachable.contains(&edge.target_pc) {
                        exits.insert(edge.target_pc);
                    }
                }
            }
        }
        raw_loops.push(RawLoop {
            header_pc,
            tails: tails.into_iter().collect(),
            body,
            exits: exits.into_iter().collect(),
        });
    }
    raw_loops.sort_by_key(|l| l.header_pc);

    // Precompute per-block gas once; summing all reachable blocks per loop is quadratic on
    // contracts with many sequential loops.
    let block_gas: BTreeMap<usize, u64> = reachable
        .iter()
        .map(|&pc| (pc, gas_sum_saturating(block_slice(&insns, &cfg, pc))))
        .collect();
    let total_gas = block_gas
        .values()
        .fold(0u64, |acc, &gas| acc.saturating_add(gas));
    let gas_saturated = total_gas == u64::MAX;

    // Nesting depth and immediate parent by strict body containment.
    let mut depths = vec![1usize; raw_loops.len()];
    let mut parents: Vec<Option<usize>> = vec![None; raw_loops.len()];
    for i in 0..raw_loops.len() {
        let mut best: Option<(usize, usize)> = None; // (body_len, index)
        let mut containing = 0usize;
        for j in 0..raw_loops.len() {
            if i == j {
                continue;
            }
            let outer = &raw_loops[j].body;
            let inner = &raw_loops[i].body;
            if outer.len() > inner.len() && inner.is_subset(outer) {
                containing += 1;
                let len = outer.len();
                if best.is_none_or(|(best_len, _)| len < best_len) {
                    best = Some((len, j));
                }
            }
        }
        depths[i] = 1 + containing;
        parents[i] = best.map(|(_, idx)| idx);
    }

    let mut loops = Vec::with_capacity(raw_loops.len());
    for (i, raw) in raw_loops.iter().enumerate() {
        let header_slice = block_slice(&insns, &cfg, raw.header_pc);
        let (mut condition, mut cmp_idx) = find_condition(header_slice);
        let mut condition_slice = header_slice;
        // Bottom-tested do-while loops keep their comparison in a latch block.
        if condition == LoopConditionKind::Unknown {
            for &tail in &raw.tails {
                if tail == raw.header_pc {
                    continue;
                }
                let tail_slice = block_slice(&insns, &cfg, tail);
                let (tail_condition, tail_cmp_idx) = find_condition(tail_slice);
                if tail_condition != LoopConditionKind::Unknown {
                    condition = tail_condition;
                    cmp_idx = tail_cmp_idx;
                    condition_slice = tail_slice;
                    break;
                }
            }
        }
        let stride = find_stride(&insns, &cfg, &raw.body, &raw.tails);
        let init_constant = find_init_constant(&insns, &cfg, raw.header_pc, &raw.body, &pred);
        let mut bound = classify_bound(condition_slice, condition, cmp_idx, stride, init_constant);
        if bound.is_uncapped_dynamic()
            && let Some(cap) =
                detect_cap_guard(&cfg, &insns, raw.header_pc, &raw.body, &idom, &bound)
        {
            bound = LoopBound::CappedDynamic { cap };
        }
        let bound_class = bound.class();

        let iter_gas = raw.body.iter().fold(0u64, |acc, &pc| {
            acc.saturating_add(block_gas.get(&pc).copied().unwrap_or(0))
        });
        let base_gas = if gas_saturated {
            let mut sum = 0u64;
            for &pc in &reachable {
                if !raw.body.contains(&pc) {
                    sum = sum.saturating_add(block_gas.get(&pc).copied().unwrap_or(0));
                }
            }
            sum
        } else {
            total_gas.saturating_sub(iter_gas)
        };
        let max_iters_at_30m = max_iters_for_gas_limit(base_gas, iter_gas);
        let gas = LoopGasModel {
            base_gas,
            iter_gas,
            formula: format!("{base_gas} + {iter_gas} * N"),
            max_iters_at_30m,
        };

        loops.push(LoopInfo {
            header_pc: raw.header_pc,
            backedge_tails: raw.tails.clone(),
            body_blocks: raw.body.iter().copied().collect(),
            exit_blocks: raw.exits.clone(),
            nesting_depth: depths[i],
            parent_header_pc: parents[i].map(|idx| raw_loops[idx].header_pc),
            condition,
            stride,
            init_constant,
            bound,
            bound_class,
            gas,
        });
    }

    let irreducible_cycles = irreducible_cycles(entry, &reachable, &succ, &pred);

    let mut findings = Vec::new();
    // 1) Storage-length loops with state writes / external calls / logs and no cap.
    for info in &loops {
        if matches!(info.bound, LoopBound::StorageLength { .. }) {
            let mut risky = false;
            for &block_pc in &info.body_blocks {
                let slice = block_slice(&insns, &cfg, block_pc);
                if slice.iter().any(|insn| {
                    matches!(
                        insn.opcode.byte,
                        0x55 | 0xf0 | 0xf1 | 0xf2 | 0xf4 | 0xf5 | 0xfa
                    ) || (0xa0..=0xa4).contains(&insn.opcode.byte)
                }) {
                    risky = true;
                    break;
                }
            }
            if risky {
                findings.push(Finding {
                    kind: FindingKind::UnboundedStorageArrayLoop,
                    severity: Severity::High,
                    loop_header_pc: Some(info.header_pc),
                    block_pcs: info.body_blocks.clone(),
                    message: format!(
                        "storage-length loop at header pc {} contains SSTORE/CALL/LOG without a dominating cap",
                        info.header_pc
                    ),
                });
            }
        }
    }
    // 2) Nested loops where an inner uncapped loop has an uncapped enclosing loop.
    for (i, info) in loops.iter().enumerate() {
        if info.nesting_depth < 2 || !info.bound.is_uncapped_dynamic() {
            continue;
        }
        let mut ancestor = parents[i];
        let mut outer_header = None;
        while let Some(idx) = ancestor {
            if loops[idx].bound.is_uncapped_dynamic() {
                outer_header = Some(loops[idx].header_pc);
                break;
            }
            ancestor = parents[idx];
        }
        if let Some(outer_header_pc) = outer_header {
            findings.push(Finding {
                kind: FindingKind::NestedUnboundedLoopQuadraticGas,
                severity: Severity::Critical,
                loop_header_pc: Some(info.header_pc),
                block_pcs: info.body_blocks.clone(),
                message: format!(
                    "nested uncapped loops (outer header pc {}, inner header pc {}) yield quadratic gas",
                    outer_header_pc, info.header_pc
                ),
            });
        }
    }
    // 3) Irreducible multi-entry cycles.
    for cycle in &irreducible_cycles {
        findings.push(Finding {
            kind: FindingKind::IrreducibleControlFlowLoop,
            severity: Severity::Medium,
            loop_header_pc: cycle.entry_blocks.first().copied(),
            block_pcs: cycle.blocks.clone(),
            message: format!(
                "irreducible multi-entry cycle spanning {} blocks with {} entry nodes",
                cycle.blocks.len(),
                cycle.entry_blocks.len()
            ),
        });
    }

    LoopAnalysisReport {
        executable_len: exec_slice.len(),
        block_count: cfg.blocks.len(),
        reachable_block_count: reachable.len(),
        loops,
        irreducible_cycles,
        findings,
    }
}

// ---------------------------------------------------------------------------
// Tiny test assembler
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Asm {
    bytes: Vec<u8>,
    labels: BTreeMap<String, usize>,
    fixups: Vec<(usize, String)>,
}

impl Asm {
    fn new() -> Self {
        Self::default()
    }

    fn mark(&mut self, name: &str) {
        self.labels.insert(name.to_string(), self.bytes.len());
    }

    fn op(&mut self, byte: u8) {
        self.bytes.push(byte);
    }

    fn push_u64(&mut self, value: u64) {
        if value <= 0xff {
            self.bytes.push(0x60);
            self.bytes.push(value as u8);
        } else if value <= 0xffff {
            self.bytes.push(0x61);
            self.bytes.extend_from_slice(&(value as u16).to_be_bytes());
        } else if value <= 0xffff_ffff {
            self.bytes.push(0x63);
            self.bytes.extend_from_slice(&(value as u32).to_be_bytes());
        } else {
            self.bytes.push(0x67);
            self.bytes.extend_from_slice(&value.to_be_bytes());
        }
    }

    fn push_label(&mut self, name: &str) {
        self.bytes.push(0x61); // PUSH2
        let pos = self.bytes.len();
        self.bytes.extend_from_slice(&[0, 0]);
        self.fixups.push((pos, name.to_string()));
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, name) in self.fixups {
            let target = self.labels.get(&name).copied().unwrap_or(0);
            let encoded = (target as u16).to_be_bytes();
            self.bytes[pos] = encoded[0];
            self.bytes[pos + 1] = encoded[1];
        }
        self.bytes
    }
}

// ---------------------------------------------------------------------------
// Test bytecode builders
// ---------------------------------------------------------------------------

fn build_forward_static(limit: u64) -> Vec<u8> {
    let mut a = Asm::new();
    a.push_u64(0); // i = 0
    a.mark("header");
    a.op(0x5b); // JUMPDEST
    a.push_u64(limit);
    a.op(0x81); // DUP2 (i)
    a.op(0x10); // LT: top i < second limit
    a.op(0x15); // ISZERO
    a.push_label("exit");
    a.op(0x57); // JUMPI
    // Body / latch
    a.mark("body");
    a.push_u64(1);
    a.op(0x01); // ADD
    a.push_label("header");
    a.op(0x56); // JUMP
    a.mark("exit");
    a.op(0x5b); // JUMPDEST
    a.op(0x00); // STOP
    a.finish()
}

fn build_forward_stride(limit: u64, stride: u64) -> Vec<u8> {
    let mut a = Asm::new();
    a.push_u64(0);
    a.mark("header");
    a.op(0x5b);
    a.push_u64(limit);
    a.op(0x81); // DUP2
    a.op(0x10); // LT
    a.op(0x15); // ISZERO
    a.push_label("exit");
    a.op(0x57);
    a.push_u64(stride);
    a.op(0x01); // ADD
    a.push_label("header");
    a.op(0x56);
    a.mark("exit");
    a.op(0x5b);
    a.op(0x00);
    a.finish()
}

fn build_countdown_gt_zero(init: u64) -> Vec<u8> {
    let mut a = Asm::new();
    a.push_u64(init);
    a.mark("header");
    a.op(0x5b);
    a.push_u64(0);
    a.op(0x81); // DUP2 (i)
    a.op(0x11); // GT: top i > second 0
    a.op(0x15); // ISZERO -> exit when i <= 0
    a.push_label("exit");
    a.op(0x57);
    a.push_u64(1);
    a.op(0x90); // SWAP1
    a.op(0x03); // SUB: i - 1
    a.push_label("header");
    a.op(0x56);
    a.mark("exit");
    a.op(0x5b);
    a.op(0x00);
    a.finish()
}

fn build_countdown_iszero(init: u64) -> Vec<u8> {
    let mut a = Asm::new();
    a.push_u64(init);
    a.mark("header");
    a.op(0x5b);
    a.op(0x80); // DUP1
    a.op(0x15); // ISZERO
    a.push_label("exit");
    a.op(0x57);
    a.push_u64(1);
    a.op(0x90);
    a.op(0x03);
    a.push_label("header");
    a.op(0x56);
    a.mark("exit");
    a.op(0x5b);
    a.op(0x00);
    a.finish()
}

fn build_calldata_loop(use_calldataload: bool) -> Vec<u8> {
    let mut a = Asm::new();
    a.push_u64(0);
    a.mark("header");
    a.op(0x5b);
    if use_calldataload {
        a.push_u64(4);
        a.op(0x35); // CALLDATALOAD(4)
    } else {
        a.op(0x36); // CALLDATASIZE
    }
    a.op(0x81); // DUP2
    a.op(0x10); // LT
    a.op(0x15);
    a.push_label("exit");
    a.op(0x57);
    a.push_u64(1);
    a.op(0x01);
    a.push_label("header");
    a.op(0x56);
    a.mark("exit");
    a.op(0x5b);
    a.op(0x00);
    a.finish()
}

fn build_storage_loop(extra_body: &[u8]) -> Vec<u8> {
    let mut a = Asm::new();
    a.push_u64(0);
    a.mark("header");
    a.op(0x5b);
    a.push_u64(0);
    a.op(0x54); // SLOAD(0)
    a.op(0x81); // DUP2
    a.op(0x10); // LT
    a.op(0x15);
    a.push_label("exit");
    a.op(0x57);
    // Body
    a.op(0x80); // DUP1
    for &byte in extra_body {
        a.op(byte);
    }
    a.push_u64(1);
    a.op(0x01);
    a.push_label("header");
    a.op(0x56);
    a.mark("exit");
    a.op(0x5b);
    a.op(0x00);
    a.finish()
}

fn build_capped_storage_loop(cap: u64, slot: u64) -> Vec<u8> {
    let mut a = Asm::new();
    // Guard: if SLOAD(slot) > cap revert.
    a.push_u64(slot);
    a.op(0x54); // SLOAD
    a.push_u64(cap);
    a.op(0x81); // DUP2 (len)
    a.op(0x11); // GT: top len > second cap
    a.push_label("revert");
    a.op(0x57);
    a.op(0x50); // POP guard length
    a.push_u64(0); // i = 0
    a.mark("header");
    a.op(0x5b);
    a.push_u64(slot);
    a.op(0x54);
    a.op(0x81);
    a.op(0x10);
    a.op(0x15);
    a.push_label("exit");
    a.op(0x57);
    // Body: DUP1; PUSH1 1; SSTORE; i += 1; loop
    a.op(0x80);
    a.push_u64(1);
    a.op(0x55); // SSTORE
    a.push_u64(1);
    a.op(0x01);
    a.push_label("header");
    a.op(0x56);
    a.mark("exit");
    a.op(0x5b);
    a.op(0x00);
    a.mark("revert");
    a.op(0x5b);
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd); // REVERT
    a.finish()
}

fn build_nested_loops(inner_static_limit: Option<u64>) -> Vec<u8> {
    let mut a = Asm::new();
    a.push_u64(0); // outer i = 0
    a.mark("outer_header");
    a.op(0x5b);
    a.push_u64(0);
    a.op(0x54); // SLOAD(0)
    a.op(0x81); // DUP2
    a.op(0x10);
    a.op(0x15);
    a.push_label("outer_exit");
    a.op(0x57);
    // Outer body: j = 0
    a.push_u64(0);
    a.mark("inner_header");
    a.op(0x5b);
    if let Some(limit) = inner_static_limit {
        a.push_u64(limit);
    } else {
        a.op(0x36); // CALLDATASIZE
    }
    a.op(0x81); // DUP2 (j)
    a.op(0x10);
    a.op(0x15);
    a.push_label("inner_exit");
    a.op(0x57);
    // Inner body
    a.push_u64(1);
    a.op(0x01);
    a.push_label("inner_header");
    a.op(0x56);
    a.mark("inner_exit");
    a.op(0x5b);
    a.op(0x50); // POP j
    a.push_u64(1);
    a.op(0x01); // i += 1
    a.push_label("outer_header");
    a.op(0x56);
    a.mark("outer_exit");
    a.op(0x5b);
    a.op(0x00);
    a.finish()
}

fn build_irreducible_two_entry_loop() -> Vec<u8> {
    let mut a = Asm::new();
    a.op(0x36); // CALLDATASIZE
    a.push_label("a");
    a.op(0x57); // JUMPI: true -> a, false -> fallthrough b
    a.mark("b");
    a.op(0x5b);
    a.push_label("a");
    a.op(0x56);
    a.mark("a");
    a.op(0x5b);
    a.push_label("b");
    a.op(0x56);
    a.finish()
}

fn build_reducible_loop_with_exit() -> Vec<u8> {
    build_forward_static(4)
}

fn build_multi_continue_loop() -> Vec<u8> {
    let mut a = Asm::new();
    a.push_u64(0); // i = 0
    a.mark("header");
    a.op(0x5b);
    a.push_u64(8);
    a.op(0x81);
    a.op(0x10);
    a.op(0x15);
    a.push_label("exit");
    a.op(0x57);
    // Branching continue: two distinct latches both jump back to `header`.
    a.op(0x36);
    a.push_label("cont_a");
    a.op(0x57);
    a.mark("cont_b");
    a.op(0x5b);
    a.push_u64(1);
    a.op(0x01);
    a.push_label("header");
    a.op(0x56);
    a.mark("cont_a");
    a.op(0x5b);
    a.push_u64(1);
    a.op(0x01);
    a.push_label("header");
    a.op(0x56);
    a.mark("exit");
    a.op(0x5b);
    a.op(0x00);
    a.finish()
}

fn build_three_level_nested_loops() -> Vec<u8> {
    let mut a = Asm::new();
    a.push_u64(0); // i = 0
    a.mark("outer_header");
    a.op(0x5b);
    a.push_u64(3);
    a.op(0x81);
    a.op(0x10);
    a.op(0x15);
    a.push_label("outer_exit");
    a.op(0x57);
    a.push_u64(0); // j = 0
    a.mark("middle_header");
    a.op(0x5b);
    a.push_u64(4);
    a.op(0x81);
    a.op(0x10);
    a.op(0x15);
    a.push_label("middle_exit");
    a.op(0x57);
    a.push_u64(0); // k = 0
    a.mark("inner_header");
    a.op(0x5b);
    a.push_u64(5);
    a.op(0x81);
    a.op(0x10);
    a.op(0x15);
    a.push_label("inner_exit");
    a.op(0x57);
    a.push_u64(1);
    a.op(0x01);
    a.push_label("inner_header");
    a.op(0x56);
    a.mark("inner_exit");
    a.op(0x5b);
    a.op(0x50);
    a.push_u64(1);
    a.op(0x01);
    a.push_label("middle_header");
    a.op(0x56);
    a.mark("middle_exit");
    a.op(0x5b);
    a.op(0x50);
    a.push_u64(1);
    a.op(0x01);
    a.push_label("outer_header");
    a.op(0x56);
    a.mark("outer_exit");
    a.op(0x5b);
    a.op(0x00);
    a.finish()
}

fn build_do_while_lt10() -> Vec<u8> {
    let mut a = Asm::new();
    a.push_u64(0); // i = 0
    a.mark("header");
    a.op(0x5b);
    // Split the latch into its own block so the comparison lives only at the tail.
    a.mark("tail");
    a.op(0x5b);
    a.push_u64(1);
    a.op(0x01); // i += 1
    a.op(0x80); // DUP1 (i)
    a.push_u64(10);
    a.op(0x90); // SWAP1 -> [.., 10, i]
    a.op(0x10); // LT: i < 10
    a.push_label("header");
    a.op(0x57);
    a.op(0x00);
    a.finish()
}

fn build_inverted_lt_cap_storage_loop() -> Vec<u8> {
    let mut a = Asm::new();
    // Guard: len < 50 -> REVERT (requires len >= 50; unbounded above).
    a.push_u64(0);
    a.op(0x54);
    a.push_u64(50);
    a.op(0x81);
    a.op(0x10);
    a.push_label("revert");
    a.op(0x57);
    a.op(0x50);
    a.push_u64(0);
    a.mark("header");
    a.op(0x5b);
    a.push_u64(0);
    a.op(0x54);
    a.op(0x81);
    a.op(0x10);
    a.op(0x15);
    a.push_label("exit");
    a.op(0x57);
    a.op(0x80);
    a.push_u64(1);
    a.op(0x55);
    a.push_u64(1);
    a.op(0x01);
    a.push_label("header");
    a.op(0x56);
    a.mark("exit");
    a.op(0x5b);
    a.op(0x00);
    a.mark("revert");
    a.op(0x5b);
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd);
    a.finish()
}

fn build_inverted_gt_cap_storage_loop() -> Vec<u8> {
    let mut a = Asm::new();
    // Guard: 50 > len -> REVERT, i.e. len < 50 -> REVERT (inverted, unbounded above).
    a.push_u64(0);
    a.op(0x54);
    a.push_u64(50);
    a.op(0x11);
    a.push_label("revert");
    a.op(0x57);
    a.push_u64(0);
    a.mark("header");
    a.op(0x5b);
    a.push_u64(0);
    a.op(0x54);
    a.op(0x81);
    a.op(0x10);
    a.op(0x15);
    a.push_label("exit");
    a.op(0x57);
    a.op(0x80);
    a.push_u64(1);
    a.op(0x55);
    a.push_u64(1);
    a.op(0x01);
    a.push_label("header");
    a.op(0x56);
    a.mark("exit");
    a.op(0x5b);
    a.op(0x00);
    a.mark("revert");
    a.op(0x5b);
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd);
    a.finish()
}

fn build_storage_loop_with_post_loop_cap_guard() -> Vec<u8> {
    let mut a = Asm::new();
    a.push_u64(0);
    a.mark("header");
    a.op(0x5b);
    a.push_u64(0);
    a.op(0x54);
    a.op(0x81);
    a.op(0x10);
    a.op(0x15);
    a.push_label("exit");
    a.op(0x57);
    a.op(0x80);
    a.push_u64(1);
    a.op(0x55);
    a.push_u64(1);
    a.op(0x01);
    a.push_label("header");
    a.op(0x56);
    a.mark("exit");
    a.op(0x5b);
    // Cap guard only reachable AFTER the loop; it does not dominate the header.
    a.push_u64(0);
    a.op(0x54);
    a.push_u64(50);
    a.op(0x81);
    a.op(0x11);
    a.push_label("revert");
    a.op(0x57);
    a.op(0x50);
    a.op(0x00);
    a.mark("revert");
    a.op(0x5b);
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd);
    a.finish()
}

fn build_wrong_slot_cap_storage_loop() -> Vec<u8> {
    let mut a = Asm::new();
    // Guard caps SLOAD(1), but the loop iterates over SLOAD(0).
    a.push_u64(1);
    a.op(0x54);
    a.push_u64(50);
    a.op(0x81);
    a.op(0x11);
    a.push_label("revert");
    a.op(0x57);
    a.op(0x50);
    a.push_u64(0);
    a.mark("header");
    a.op(0x5b);
    a.push_u64(0);
    a.op(0x54);
    a.op(0x81);
    a.op(0x10);
    a.op(0x15);
    a.push_label("exit");
    a.op(0x57);
    a.op(0x80);
    a.push_u64(1);
    a.op(0x55);
    a.push_u64(1);
    a.op(0x01);
    a.push_label("header");
    a.op(0x56);
    a.mark("exit");
    a.op(0x5b);
    a.op(0x00);
    a.mark("revert");
    a.op(0x5b);
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd);
    a.finish()
}

fn build_dispatcher_reversed_gt_guard_calldata_loop() -> Vec<u8> {
    let mut a = Asm::new();
    // Dispatcher guard: 4 > CALLDATASIZE -> REVERT (i.e. calldatasize < 4).
    a.op(0x36);
    a.push_u64(4);
    a.op(0x11);
    a.push_label("revert");
    a.op(0x57);
    // Selector EQ guard block.
    a.push_u64(0);
    a.op(0x35);
    a.push_u64(0x1234_5678);
    a.op(0x14);
    a.push_label("init");
    a.op(0x57);
    a.mark("init");
    a.op(0x5b);
    a.push_u64(0);
    a.mark("header");
    a.op(0x5b);
    a.op(0x36);
    a.op(0x81);
    a.op(0x10);
    a.op(0x15);
    a.push_label("exit");
    a.op(0x57);
    a.push_u64(1);
    a.op(0x01);
    a.push_label("header");
    a.op(0x56);
    a.mark("exit");
    a.op(0x5b);
    a.op(0x00);
    a.mark("revert");
    a.op(0x5b);
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd);
    a.finish()
}

fn build_dispatcher_lt_guard_calldata_loop() -> Vec<u8> {
    let mut a = Asm::new();
    // Dispatcher guard: CALLDATASIZE < 4 -> REVERT.
    a.op(0x36);
    a.push_u64(4);
    a.op(0x81);
    a.op(0x10);
    a.push_label("revert");
    a.op(0x57);
    a.op(0x50);
    a.push_u64(0);
    a.mark("header");
    a.op(0x5b);
    a.op(0x36);
    a.op(0x81);
    a.op(0x10);
    a.op(0x15);
    a.push_label("exit");
    a.op(0x57);
    a.push_u64(1);
    a.op(0x01);
    a.push_label("header");
    a.op(0x56);
    a.mark("exit");
    a.op(0x5b);
    a.op(0x00);
    a.mark("revert");
    a.op(0x5b);
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd);
    a.finish()
}

fn build_calldata_cap_guard_storage_loop() -> Vec<u8> {
    let mut a = Asm::new();
    // Guard caps CALLDATASIZE, not the SLOAD(0) driving the loop.
    a.op(0x36);
    a.push_u64(50);
    a.op(0x81);
    a.op(0x11);
    a.push_label("revert");
    a.op(0x57);
    a.op(0x50);
    a.push_u64(0);
    a.mark("header");
    a.op(0x5b);
    a.push_u64(0);
    a.op(0x54);
    a.op(0x81);
    a.op(0x10);
    a.op(0x15);
    a.push_label("exit");
    a.op(0x57);
    a.op(0x80);
    a.push_u64(1);
    a.op(0x55);
    a.push_u64(1);
    a.op(0x01);
    a.push_label("header");
    a.op(0x56);
    a.mark("exit");
    a.op(0x5b);
    a.op(0x00);
    a.mark("revert");
    a.op(0x5b);
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd);
    a.finish()
}

fn build_nested_calldata_outer_storage_inner() -> Vec<u8> {
    let mut a = Asm::new();
    a.push_u64(0);
    a.mark("outer_header");
    a.op(0x5b);
    a.op(0x36);
    a.op(0x81);
    a.op(0x10);
    a.op(0x15);
    a.push_label("outer_exit");
    a.op(0x57);
    a.push_u64(0);
    a.mark("inner_header");
    a.op(0x5b);
    a.push_u64(0);
    a.op(0x54);
    a.op(0x81);
    a.op(0x10);
    a.op(0x15);
    a.push_label("inner_exit");
    a.op(0x57);
    a.push_u64(1);
    a.op(0x01);
    a.push_label("inner_header");
    a.op(0x56);
    a.mark("inner_exit");
    a.op(0x5b);
    a.op(0x50);
    a.push_u64(1);
    a.op(0x01);
    a.push_label("outer_header");
    a.op(0x56);
    a.mark("outer_exit");
    a.op(0x5b);
    a.op(0x00);
    a.finish()
}

fn build_nested_calldata_outer_capped_storage_inner() -> Vec<u8> {
    let mut a = Asm::new();
    a.push_u64(0);
    a.mark("outer_header");
    a.op(0x5b);
    a.op(0x36);
    a.op(0x81);
    a.op(0x10);
    a.op(0x15);
    a.push_label("outer_exit");
    a.op(0x57);
    // Dominating guard: SLOAD(0) > 10 -> REVERT.
    a.push_u64(0);
    a.op(0x54);
    a.push_u64(10);
    a.op(0x81);
    a.op(0x11);
    a.push_label("revert");
    a.op(0x57);
    a.op(0x50);
    a.push_u64(0);
    a.mark("inner_header");
    a.op(0x5b);
    a.push_u64(0);
    a.op(0x54);
    a.op(0x81);
    a.op(0x10);
    a.op(0x15);
    a.push_label("inner_exit");
    a.op(0x57);
    a.push_u64(1);
    a.op(0x01);
    a.push_label("inner_header");
    a.op(0x56);
    a.mark("inner_exit");
    a.op(0x5b);
    a.op(0x50);
    a.push_u64(1);
    a.op(0x01);
    a.push_label("outer_header");
    a.op(0x56);
    a.mark("outer_exit");
    a.op(0x5b);
    a.op(0x00);
    a.mark("revert");
    a.op(0x5b);
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd);
    a.finish()
}

fn build_nested_capped_calldata_outer_storage_inner() -> Vec<u8> {
    let mut a = Asm::new();
    // Dominating guard: CALLDATASIZE > 10 -> REVERT (caps both calldata and outer loop).
    a.op(0x36);
    a.push_u64(10);
    a.op(0x81);
    a.op(0x11);
    a.push_label("revert");
    a.op(0x57);
    a.op(0x50);
    a.push_u64(0);
    a.mark("outer_header");
    a.op(0x5b);
    a.op(0x36);
    a.op(0x81);
    a.op(0x10);
    a.op(0x15);
    a.push_label("outer_exit");
    a.op(0x57);
    a.push_u64(0);
    a.mark("inner_header");
    a.op(0x5b);
    a.push_u64(0);
    a.op(0x54);
    a.op(0x81);
    a.op(0x10);
    a.op(0x15);
    a.push_label("inner_exit");
    a.op(0x57);
    a.push_u64(1);
    a.op(0x01);
    a.push_label("inner_header");
    a.op(0x56);
    a.mark("inner_exit");
    a.op(0x5b);
    a.op(0x50);
    a.push_u64(1);
    a.op(0x01);
    a.push_label("outer_header");
    a.op(0x56);
    a.mark("outer_exit");
    a.op(0x5b);
    a.op(0x00);
    a.mark("revert");
    a.op(0x5b);
    a.op(0x5f);
    a.op(0x5f);
    a.op(0xfd);
    a.finish()
}

fn cbor_metadata() -> Vec<u8> {
    // CBOR map {"solc": bytes(0, 8, 26), "ipfs": bytes(32 crafted loop-like bytes)}
    let mut slice = vec![0xa2];
    slice.push(0x64);
    slice.extend_from_slice(b"solc");
    slice.push(0x43);
    slice.extend_from_slice(&[0x00, 0x08, 0x1a]);
    slice.push(0x64);
    slice.extend_from_slice(b"ipfs");
    slice.push(0x58);
    slice.push(0x20);
    let crafted = [
        0x5b, 0x60, 0x00, 0x56, 0x5b, 0x60, 0x01, 0x56, 0x5b, 0x36, 0x60, 0x00, 0x57, 0x5b, 0x00,
        0xfd, 0x5b, 0x60, 0x08, 0x81, 0x10, 0x15, 0x60, 0x00, 0x57, 0x55, 0x54, 0x36, 0x35, 0x00,
        0xfe, 0xff,
    ];
    slice.extend_from_slice(&crafted);
    let len = slice.len() as u16;
    slice.extend_from_slice(&len.to_be_bytes());
    slice
}

// ---------------------------------------------------------------------------
// Tests (24+ offline cases)
// ---------------------------------------------------------------------------

#[test]
fn straight_line_contract_has_zero_loops_and_findings() {
    let mut a = Asm::new();
    a.push_u64(1);
    a.push_u64(2);
    a.op(0x01);
    a.op(0x00);
    let report = analyze_loops(&a.finish());
    assert!(report.loops.is_empty());
    assert!(report.irreducible_cycles.is_empty());
    assert!(report.findings.is_empty());
}

#[test]
fn empty_bytecode_is_handled() {
    let report = analyze_loops(&[]);
    assert_eq!(report.executable_len, 0);
    assert_eq!(report.block_count, 0);
    assert!(report.loops.is_empty());
    assert!(report.findings.is_empty());
}

#[test]
fn truncated_push_at_eof_does_not_panic() {
    let report = analyze_loops(&[0x7f, 0x01]);
    assert_eq!(report.executable_len, 2);
}

#[test]
fn static_bounded_i_lt_8() {
    let report = analyze_loops(&build_forward_static(8));
    assert_eq!(report.loops.len(), 1);
    let lp = &report.loops[0];
    assert_eq!(lp.bound, LoopBound::StaticConstant(8));
    assert_eq!(lp.bound_class, BoundClass::Bounded);
    assert_eq!(lp.stride, Some(1));
    assert_eq!(lp.condition, LoopConditionKind::Lt);
    assert_eq!(lp.nesting_depth, 1);
    assert_eq!(lp.init_constant, Some(0));
    assert!(report.findings.is_empty());
}

#[test]
fn static_bounded_i_lt_255() {
    let report = analyze_loops(&build_forward_static(255));
    assert_eq!(report.loops.len(), 1);
    let lp = &report.loops[0];
    assert_eq!(lp.bound, LoopBound::StaticConstant(255));
    assert_eq!(lp.bound_class, BoundClass::Bounded);
    assert!(report.findings.is_empty());
}

#[test]
fn static_bounded_i_lt_zero_loop_not_flagged() {
    let report = analyze_loops(&build_forward_static(0));
    assert_eq!(report.loops.len(), 1);
    assert_eq!(report.loops[0].bound, LoopBound::StaticConstant(0));
    assert!(report.findings.is_empty());
}

#[test]
fn countdown_i16_gt_zero_sub_1() {
    let report = analyze_loops(&build_countdown_gt_zero(16));
    assert_eq!(report.loops.len(), 1);
    let lp = &report.loops[0];
    assert_eq!(lp.stride, Some(-1));
    assert_eq!(lp.init_constant, Some(16));
    assert_eq!(lp.condition, LoopConditionKind::Gt);
    assert_eq!(lp.bound, LoopBound::StaticConstant(16));
    assert!(report.findings.is_empty());
}

#[test]
fn countdown_iszero_variant() {
    let report = analyze_loops(&build_countdown_iszero(16));
    assert_eq!(report.loops.len(), 1);
    let lp = &report.loops[0];
    assert_eq!(lp.stride, Some(-1));
    assert_eq!(lp.condition, LoopConditionKind::IsZero);
    assert_eq!(lp.bound, LoopBound::StaticConstant(16));
    assert!(report.findings.is_empty());
}

#[test]
fn memory_stride_0x20_abi_copy_loop() {
    let report = analyze_loops(&build_forward_stride(0x100, 0x20));
    assert_eq!(report.loops.len(), 1);
    let lp = &report.loops[0];
    assert_eq!(lp.stride, Some(32));
    assert_eq!(lp.bound, LoopBound::StaticConstant(8));
    assert_eq!(lp.bound_class, BoundClass::Bounded);
    assert!(report.findings.is_empty());
}

#[test]
fn calldata_length_loop_is_calldata_bounded() {
    let report = analyze_loops(&build_calldata_loop(false));
    assert_eq!(report.loops.len(), 1);
    let lp = &report.loops[0];
    assert_eq!(lp.bound, LoopBound::CalldataLength);
    assert_eq!(lp.bound_class, BoundClass::CalldataBounded);
    assert!(report.findings.is_empty());
}

#[test]
fn calldataload_length_loop_is_calldata_bounded() {
    let report = analyze_loops(&build_calldata_loop(true));
    assert_eq!(report.loops.len(), 1);
    assert_eq!(report.loops[0].bound, LoopBound::CalldataLength);
    assert_eq!(report.loops[0].bound_class, BoundClass::CalldataBounded);
}

#[test]
fn uncapped_storage_loop_with_sstore_flags_high() {
    // DUP1; PUSH1 1; SSTORE body then loop increment.
    let report = analyze_loops(&build_storage_loop(&[0x60, 0x01, 0x55]));
    assert_eq!(report.loops.len(), 1);
    let lp = &report.loops[0];
    assert_eq!(lp.bound, LoopBound::StorageLength { slot: 0 });
    assert_eq!(lp.bound_class, BoundClass::StorageUnbounded);
    assert!(lp.gas.iter_gas > 0);
    assert!(lp.gas.max_iters_at_30m > 0);
    assert!(lp.gas.formula.contains(" * N"));
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].kind,
        FindingKind::UnboundedStorageArrayLoop
    );
    assert_eq!(report.findings[0].severity, Severity::High);
}

#[test]
fn uncapped_storage_loop_with_call_flags_high() {
    // DUP1; CALL (0xf1) in body.
    let report = analyze_loops(&build_storage_loop(&[0xf1]));
    assert_eq!(report.loops.len(), 1);
    assert!(report.findings.iter().any(|f| {
        f.kind == FindingKind::UnboundedStorageArrayLoop && f.severity == Severity::High
    }));
}

#[test]
fn uncapped_storage_loop_with_log_flags_high() {
    // DUP1; LOG2 (0xa2) in body.
    let report = analyze_loops(&build_storage_loop(&[0xa2]));
    assert_eq!(report.loops.len(), 1);
    assert!(report.findings.iter().any(|f| {
        f.kind == FindingKind::UnboundedStorageArrayLoop && f.severity == Severity::High
    }));
}

#[test]
fn storage_slot_extraction_reports_slot_number() {
    let mut a = Asm::new();
    a.push_u64(0);
    a.mark("header");
    a.op(0x5b);
    a.push_u64(3);
    a.op(0x54); // SLOAD(3)
    a.op(0x81);
    a.op(0x10);
    a.op(0x15);
    a.push_label("exit");
    a.op(0x57);
    a.push_u64(1);
    a.op(0x01);
    a.push_label("header");
    a.op(0x56);
    a.mark("exit");
    a.op(0x5b);
    a.op(0x00);
    let report = analyze_loops(&a.finish());
    assert_eq!(report.loops.len(), 1);
    assert_eq!(report.loops[0].bound, LoopBound::StorageLength { slot: 3 });
}

#[test]
fn capped_storage_loop_guard_revert_is_clean() {
    let report = analyze_loops(&build_capped_storage_loop(50, 0));
    assert_eq!(report.loops.len(), 1);
    let lp = &report.loops[0];
    assert_eq!(lp.bound, LoopBound::CappedDynamic { cap: 50 });
    assert_eq!(lp.bound_class, BoundClass::Bounded);
    assert!(report.findings.is_empty());
}

#[test]
fn capped_storage_loop_arbitrary_cap_and_slot() {
    let report = analyze_loops(&build_capped_storage_loop(17, 2));
    assert_eq!(report.loops.len(), 1);
    assert_eq!(report.loops[0].bound, LoopBound::CappedDynamic { cap: 17 });
    assert!(report.findings.is_empty());
}

#[test]
fn exact_gas_formula_and_max_iters_at_30m() {
    let report = analyze_loops(&build_forward_static(8));
    let lp = &report.loops[0];
    // base = entry PUSH1 0 (3) + exit JUMPDEST (1) + STOP (0) = 4
    // iter = header [JUMPDEST 1, PUSH 3, DUP 3, LT 3, ISZERO 3, PUSH 3, JUMPI 10] = 26
    //      + latch  [PUSH 3, ADD 3, PUSH 3, JUMP 8] = 17 -> 43
    assert_eq!(lp.gas.base_gas, 4);
    assert_eq!(lp.gas.iter_gas, 43);
    assert_eq!(lp.gas.formula, "4 + 43 * N");
    let expected = (30_000_000u64 - 4) / 43;
    assert_eq!(lp.gas.max_iters_at_30m, expected);
    assert_eq!(lp.gas.max_iters_at_30m, 697_674);
}

#[test]
fn gas_model_includes_sstore_sload_call_and_log_costs() {
    let report = analyze_loops(&build_storage_loop(&[0x60, 0x01, 0x55, 0x54, 0xf1, 0xa4]));
    let lp = &report.loops[0];
    // Minimum tiers: SSTORE 2900, SLOAD 100, CALL 100, LOG4 375 + 375*4 = 1875.
    assert!(lp.gas.iter_gas >= 2_900 + 100 + 100 + 1_875);
    assert!(lp.gas.max_iters_at_30m > 0);
}

#[test]
fn nested_two_unbounded_loops_flags_critical_quadratic() {
    let report = analyze_loops(&build_nested_loops(None));
    assert_eq!(report.loops.len(), 2);
    let mut depths: Vec<usize> = report.loops.iter().map(|l| l.nesting_depth).collect();
    depths.sort_unstable();
    assert_eq!(depths, vec![1, 2]);
    let inner = report
        .loops
        .iter()
        .find(|l| l.nesting_depth == 2)
        .expect("inner loop");
    assert_eq!(inner.bound, LoopBound::CalldataLength);
    assert!(inner.parent_header_pc.is_some());
    assert!(report.findings.iter().any(|f| {
        f.kind == FindingKind::NestedUnboundedLoopQuadraticGas && f.severity == Severity::Critical
    }));
}

#[test]
fn nested_static_inner_loop_is_not_quadratic() {
    let report = analyze_loops(&build_nested_loops(Some(4)));
    assert_eq!(report.loops.len(), 2);
    let inner = report
        .loops
        .iter()
        .find(|l| l.nesting_depth == 2)
        .expect("inner loop");
    assert_eq!(inner.bound, LoopBound::StaticConstant(4));
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::NestedUnboundedLoopQuadraticGas)
    );
}

#[test]
fn nested_static_outer_dynamic_inner_is_not_quadratic() {
    // Outer loop bounded i < 3, inner calldata loop: outer bound is constant so not quadratic.
    let mut a = Asm::new();
    a.push_u64(0);
    a.mark("outer_header");
    a.op(0x5b);
    a.push_u64(3);
    a.op(0x81);
    a.op(0x10);
    a.op(0x15);
    a.push_label("outer_exit");
    a.op(0x57);
    a.push_u64(0);
    a.mark("inner_header");
    a.op(0x5b);
    a.op(0x36);
    a.op(0x81);
    a.op(0x10);
    a.op(0x15);
    a.push_label("inner_exit");
    a.op(0x57);
    a.push_u64(1);
    a.op(0x01);
    a.push_label("inner_header");
    a.op(0x56);
    a.mark("inner_exit");
    a.op(0x5b);
    a.op(0x50);
    a.push_u64(1);
    a.op(0x01);
    a.push_label("outer_header");
    a.op(0x56);
    a.mark("outer_exit");
    a.op(0x5b);
    a.op(0x00);
    let report = analyze_loops(&a.finish());
    assert_eq!(report.loops.len(), 2);
    let inner = report
        .loops
        .iter()
        .find(|l| l.nesting_depth == 2)
        .expect("inner loop");
    assert_eq!(inner.bound, LoopBound::CalldataLength);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::NestedUnboundedLoopQuadraticGas)
    );
}

#[test]
fn irreducible_two_entry_loop_flags_medium() {
    let report = analyze_loops(&build_irreducible_two_entry_loop());
    assert_eq!(report.irreducible_cycles.len(), 1);
    assert_eq!(report.irreducible_cycles[0].entry_blocks.len(), 2);
    assert_eq!(report.irreducible_cycles[0].blocks.len(), 2);
    assert!(report.findings.iter().any(|f| {
        f.kind == FindingKind::IrreducibleControlFlowLoop && f.severity == Severity::Medium
    }));
}

#[test]
fn reducible_loop_is_not_flagged_irreducible() {
    let report = analyze_loops(&build_reducible_loop_with_exit());
    assert_eq!(report.loops.len(), 1);
    assert!(report.irreducible_cycles.is_empty());
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::IrreducibleControlFlowLoop)
    );
}

#[test]
fn loop_exits_are_reported() {
    let report = analyze_loops(&build_forward_static(8));
    let lp = &report.loops[0];
    assert!(!lp.exit_blocks.is_empty());
    assert!(!lp.body_blocks.contains(&lp.exit_blocks[0]));
}

#[test]
fn cbor_metadata_is_stripped_and_isolated() {
    let mut raw = build_forward_static(8);
    let exec_len = raw.len();
    raw.extend_from_slice(&cbor_metadata());
    let report = analyze_loops(&raw);
    assert_eq!(report.executable_len, exec_len);
    assert_eq!(report.loops.len(), 1);
    assert_eq!(report.loops[0].bound, LoopBound::StaticConstant(8));
    assert!(report.findings.is_empty());
    let baseline = analyze_loops(&build_forward_static(8));
    assert_eq!(report, baseline);
}

#[test]
fn deterministic_json_report_is_stable() {
    let code = build_nested_loops(None);
    let report_a = analyze_loops(&code);
    let report_b = analyze_loops(&code);
    let json_a = serde_json::to_string_pretty(&report_a).expect("serialize");
    let json_b = serde_json::to_string_pretty(&report_b).expect("serialize");
    assert_eq!(json_a, json_b);
    assert!(json_a.contains("NestedUnboundedLoopQuadraticGas"));
    let decoded: LoopAnalysisReport = serde_json::from_str(&json_a).expect("deserialize");
    assert_eq!(decoded, report_a);
}

#[test]
fn json_report_exposes_parametric_gas_fields() {
    let report = analyze_loops(&build_capped_storage_loop(50, 0));
    let value = serde_json::to_value(&report).expect("json value");
    let gas = &value["loops"][0]["gas"];
    assert_eq!(gas["base_gas"], report.loops[0].gas.base_gas);
    assert_eq!(gas["iter_gas"], report.loops[0].gas.iter_gas);
    assert_eq!(
        gas["max_iters_at_30m"],
        report.loops[0].gas.max_iters_at_30m
    );
    assert_eq!(gas["formula"], report.loops[0].gas.formula);
}

#[test]
fn adversarial_24kib_bytecode_completes_under_one_second() {
    let mut a = Asm::new();
    // 6200 straight-line 4-byte blocks (JUMPDEST PUSH1 1 POP) = 24_800 bytes.
    for _ in 0..6_200 {
        a.op(0x5b);
        a.push_u64(1);
        a.op(0x50);
    }
    a.op(0x00);
    let code = a.finish();
    assert!(code.len() >= 24 * 1024);
    let start = Instant::now();
    let report = analyze_loops(&code);
    let elapsed = start.elapsed();
    assert!(elapsed < Duration::from_secs(1), "elapsed: {elapsed:?}");
    assert!(report.loops.is_empty());
}

#[test]
fn large_loop_body_gas_sum_does_not_overflow() {
    // A 24 KiB loop body full of SSTORE opcodes: iter gas must stay saturated and finite.
    let mut a = Asm::new();
    a.push_u64(0);
    a.mark("header");
    a.op(0x5b);
    a.push_u64(0xff);
    a.op(0x81);
    a.op(0x10);
    a.op(0x15);
    a.push_label("exit");
    a.op(0x57);
    for _ in 0..8_000 {
        a.op(0x55); // SSTORE
    }
    a.push_u64(1);
    a.op(0x01);
    a.push_label("header");
    a.op(0x56);
    a.mark("exit");
    a.op(0x5b);
    a.op(0x00);
    let code = a.finish();
    assert!(code.len() >= 8_000);
    let report = analyze_loops(&code);
    assert_eq!(report.loops.len(), 1);
    let gas = &report.loops[0].gas;
    assert!(gas.iter_gas >= 8_000 * 2_900);
    assert!(gas.max_iters_at_30m > 0);
}

#[test]
fn multiple_backedges_to_same_header_merge_into_one_loop() {
    // Header branches to two different latches that both jump back to the header.
    let mut a = Asm::new();
    a.push_u64(0); // i = 0
    a.mark("header");
    a.op(0x5b);
    a.op(0x36); // CALLDATASIZE as branch selector
    a.push_label("latch_a");
    a.op(0x57); // true -> latch_a, fallthrough -> latch_b
    a.mark("latch_b");
    a.op(0x5b);
    a.push_u64(1);
    a.op(0x01);
    a.push_label("header");
    a.op(0x56);
    a.mark("latch_a");
    a.op(0x5b);
    a.push_u64(1);
    a.op(0x01);
    a.push_label("header");
    a.op(0x56);
    let report = analyze_loops(&a.finish());
    assert_eq!(report.loops.len(), 1);
    assert_eq!(report.loops[0].backedge_tails.len(), 2);
    assert_eq!(report.loops[0].bound, LoopBound::CalldataLength);
}

#[test]
fn sibling_loops_both_have_depth_one() {
    // Two sequential forward loops with independent init/headers.
    let mut a = Asm::new();
    a.push_u64(0);
    a.mark("h1");
    a.op(0x5b);
    a.push_u64(4);
    a.op(0x81);
    a.op(0x10);
    a.op(0x15);
    a.push_label("e1");
    a.op(0x57);
    a.push_u64(1);
    a.op(0x01);
    a.push_label("h1");
    a.op(0x56);
    a.mark("e1");
    a.op(0x5b);
    a.op(0x50); // POP i
    a.push_u64(0);
    a.mark("h2");
    a.op(0x5b);
    a.push_u64(6);
    a.op(0x81);
    a.op(0x10);
    a.op(0x15);
    a.push_label("e2");
    a.op(0x57);
    a.push_u64(1);
    a.op(0x01);
    a.push_label("h2");
    a.op(0x56);
    a.mark("e2");
    a.op(0x5b);
    a.op(0x00);
    let report = analyze_loops(&a.finish());
    assert_eq!(report.loops.len(), 2);
    assert!(report.loops.iter().all(|l| l.nesting_depth == 1));
    let bounds: Vec<LoopBound> = report.loops.iter().map(|l| l.bound.clone()).collect();
    assert!(bounds.contains(&LoopBound::StaticConstant(4)));
    assert!(bounds.contains(&LoopBound::StaticConstant(6)));
}

#[test]
fn unknown_condition_classified_as_unbounded_unknown() {
    let mut a = Asm::new();
    a.push_u64(0);
    a.mark("header");
    a.op(0x5b);
    // Pure symbolic condition: MLOAD(0x40) == CALLER, no static/calldata/storage bound.
    a.push_u64(0x40);
    a.op(0x51); // MLOAD(0x40)
    a.op(0x33); // CALLER
    a.op(0x14); // EQ
    a.op(0x15);
    a.push_label("exit");
    a.op(0x57);
    a.push_u64(1);
    a.op(0x01);
    a.push_label("header");
    a.op(0x56);
    a.mark("exit");
    a.op(0x5b);
    a.op(0x00);
    let report = analyze_loops(&a.finish());
    assert_eq!(report.loops.len(), 1);
    assert_eq!(report.loops[0].bound, LoopBound::Unknown);
    assert_eq!(report.loops[0].bound_class, BoundClass::UnboundedUnknown);
}

#[test]
fn push0_gas_is_two_and_push_immediate_is_three() {
    let mut a = Asm::new();
    a.push_u64(0);
    a.mark("header");
    a.op(0x5b);
    a.op(0x5f); // PUSH0
    a.op(0x50); // POP
    a.push_u64(2);
    a.op(0x81);
    a.op(0x10);
    a.op(0x15);
    a.push_label("exit");
    a.op(0x57);
    a.push_u64(1);
    a.op(0x01);
    a.push_label("header");
    a.op(0x56);
    a.mark("exit");
    a.op(0x5b);
    a.op(0x00);
    let report = analyze_loops(&a.finish());
    assert_eq!(report.loops.len(), 1);
    assert_eq!(report.loops[0].bound, LoopBound::StaticConstant(2));
    // Header includes JUMPDEST 1 + PUSH0 2 + POP 3 + PUSH 3 + DUP 3 + LT 3 + ISZERO 3
    // + PUSH 3 + JUMPI 10 = 31; latch = PUSH 3 + ADD 3 + PUSH 3 + JUMP 8 = 17 => 48.
    assert_eq!(report.loops[0].gas.iter_gas, 48);
}

#[test]
fn multi_backedge_continue_loop_is_one_depth_one_loop() {
    let report = analyze_loops(&build_multi_continue_loop());
    assert_eq!(report.loops.len(), 1);
    let lp = &report.loops[0];
    assert_eq!(lp.nesting_depth, 1);
    assert_eq!(lp.parent_header_pc, None);
    assert_eq!(lp.backedge_tails.len(), 2);
    for tail in &lp.backedge_tails {
        assert!(lp.body_blocks.contains(tail));
    }
    assert_eq!(lp.bound, LoopBound::StaticConstant(8));
    assert_eq!(lp.stride, Some(1));
    assert!(report.findings.is_empty());
}

#[test]
fn three_level_nested_loop_reports_depths_one_two_three() {
    let report = analyze_loops(&build_three_level_nested_loops());
    assert_eq!(report.loops.len(), 3);
    let by_bound = |trip: u64| {
        report
            .loops
            .iter()
            .find(|l| l.bound == LoopBound::StaticConstant(trip))
            .expect("loop bound")
    };
    let outer = by_bound(3);
    let middle = by_bound(4);
    let inner = by_bound(5);
    assert_eq!(outer.nesting_depth, 1);
    assert_eq!(middle.nesting_depth, 2);
    assert_eq!(inner.nesting_depth, 3);
    assert_eq!(outer.parent_header_pc, None);
    assert_eq!(middle.parent_header_pc, Some(outer.header_pc));
    assert_eq!(inner.parent_header_pc, Some(middle.header_pc));
    assert!(report.findings.is_empty());
}

#[test]
fn bottom_tested_do_while_recovers_stride_and_static_bound() {
    let report = analyze_loops(&build_do_while_lt10());
    assert_eq!(report.loops.len(), 1);
    let lp = &report.loops[0];
    assert_ne!(lp.backedge_tails[0], lp.header_pc);
    assert_eq!(lp.condition, LoopConditionKind::Lt);
    assert_eq!(lp.stride, Some(1));
    assert_eq!(lp.init_constant, Some(0));
    assert_eq!(lp.bound, LoopBound::StaticConstant(10));
    assert_eq!(lp.bound_class, BoundClass::Bounded);
    assert_eq!(lp.nesting_depth, 1);
    assert!(report.findings.is_empty());
}

#[test]
fn inverted_lt_cap_guard_still_flags_unbounded_storage_loop() {
    let report = analyze_loops(&build_inverted_lt_cap_storage_loop());
    assert_eq!(report.loops.len(), 1);
    let lp = &report.loops[0];
    assert_eq!(lp.bound, LoopBound::StorageLength { slot: 0 });
    assert_eq!(lp.bound_class, BoundClass::StorageUnbounded);
    assert!(report.findings.iter().any(|f| {
        f.kind == FindingKind::UnboundedStorageArrayLoop && f.severity == Severity::High
    }));
}

#[test]
fn inverted_reversed_gt_cap_guard_still_flags_unbounded_storage_loop() {
    let report = analyze_loops(&build_inverted_gt_cap_storage_loop());
    assert_eq!(report.loops.len(), 1);
    let lp = &report.loops[0];
    assert_eq!(lp.bound, LoopBound::StorageLength { slot: 0 });
    assert!(report.findings.iter().any(|f| {
        f.kind == FindingKind::UnboundedStorageArrayLoop && f.severity == Severity::High
    }));
}

#[test]
fn post_loop_non_dominating_cap_guard_does_not_cap_loop() {
    let report = analyze_loops(&build_storage_loop_with_post_loop_cap_guard());
    assert_eq!(report.loops.len(), 1);
    let lp = &report.loops[0];
    assert_eq!(lp.bound, LoopBound::StorageLength { slot: 0 });
    assert!(report.findings.iter().any(|f| {
        f.kind == FindingKind::UnboundedStorageArrayLoop && f.severity == Severity::High
    }));
}

#[test]
fn wrong_slot_cap_guard_does_not_cap_storage_loop() {
    let report = analyze_loops(&build_wrong_slot_cap_storage_loop());
    assert_eq!(report.loops.len(), 1);
    let lp = &report.loops[0];
    assert_eq!(lp.bound, LoopBound::StorageLength { slot: 0 });
    assert!(report.findings.iter().any(|f| {
        f.kind == FindingKind::UnboundedStorageArrayLoop && f.severity == Severity::High
    }));
}

#[test]
fn calldata_cap_guard_does_not_cap_storage_loop() {
    let report = analyze_loops(&build_calldata_cap_guard_storage_loop());
    assert_eq!(report.loops.len(), 1);
    let lp = &report.loops[0];
    assert_eq!(lp.bound, LoopBound::StorageLength { slot: 0 });
    assert!(report.findings.iter().any(|f| {
        f.kind == FindingKind::UnboundedStorageArrayLoop && f.severity == Severity::High
    }));
}

#[test]
fn dispatcher_reversed_gt_guard_and_selector_eq_never_cap_calldata_loop() {
    let report = analyze_loops(&build_dispatcher_reversed_gt_guard_calldata_loop());
    assert_eq!(report.loops.len(), 1);
    let lp = &report.loops[0];
    assert_eq!(lp.bound, LoopBound::CalldataLength);
    assert_eq!(lp.bound_class, BoundClass::CalldataBounded);
    assert!(!matches!(lp.bound, LoopBound::CappedDynamic { .. }));
    assert!(report.findings.is_empty());
}

#[test]
fn dispatcher_lt_guard_never_caps_calldata_loop() {
    let report = analyze_loops(&build_dispatcher_lt_guard_calldata_loop());
    assert_eq!(report.loops.len(), 1);
    let lp = &report.loops[0];
    assert_eq!(lp.bound, LoopBound::CalldataLength);
    assert!(!matches!(lp.bound, LoopBound::CappedDynamic { .. }));
    assert!(report.findings.is_empty());
}

#[test]
fn base_gas_above_30m_saturates_max_iters_to_zero() {
    let mut a = Asm::new();
    for _ in 0..12_000 {
        a.op(0x55); // SSTORE in straight-line entry: 12_000 * 2_900 > 30M gas
    }
    a.push_u64(0);
    a.mark("header");
    a.op(0x5b);
    a.push_u64(2);
    a.op(0x81);
    a.op(0x10);
    a.op(0x15);
    a.push_label("exit");
    a.op(0x57);
    a.push_u64(1);
    a.op(0x01);
    a.push_label("header");
    a.op(0x56);
    a.mark("exit");
    a.op(0x5b);
    a.op(0x00);
    let report = analyze_loops(&a.finish());
    assert_eq!(report.loops.len(), 1);
    let gas = &report.loops[0].gas;
    assert!(gas.base_gas > 30_000_000);
    assert_eq!(gas.max_iters_at_30m, 0);
    assert_eq!(report.loops[0].bound, LoopBound::StaticConstant(2));
}

#[test]
fn max_iters_helper_handles_zero_iter_gas_and_over_limit_base() {
    assert_eq!(max_iters_for_gas_limit(30_000_001, 10), 0);
    assert_eq!(max_iters_for_gas_limit(u64::MAX, 10), 0);
    assert_eq!(max_iters_for_gas_limit(100, 0), 29_999_900);
    assert_eq!(max_iters_for_gas_limit(0, 0), 30_000_000);
}

#[test]
fn read_only_storage_scan_is_clean() {
    let report = analyze_loops(&build_storage_loop(&[]));
    assert_eq!(report.loops.len(), 1);
    let lp = &report.loops[0];
    assert_eq!(lp.bound, LoopBound::StorageLength { slot: 0 });
    assert_eq!(lp.bound_class, BoundClass::StorageUnbounded);
    assert!(lp.gas.iter_gas > 0);
    assert!(report.findings.is_empty());
}

#[test]
fn static_constant_sstore_loop_is_clean() {
    let mut a = Asm::new();
    a.push_u64(0);
    a.mark("header");
    a.op(0x5b);
    a.push_u64(8);
    a.op(0x81);
    a.op(0x10);
    a.op(0x15);
    a.push_label("exit");
    a.op(0x57);
    a.push_u64(1);
    a.push_u64(2);
    a.op(0x55);
    a.push_u64(1);
    a.op(0x01);
    a.push_label("header");
    a.op(0x56);
    a.mark("exit");
    a.op(0x5b);
    a.op(0x00);
    let report = analyze_loops(&a.finish());
    assert_eq!(report.loops.len(), 1);
    assert_eq!(report.loops[0].bound, LoopBound::StaticConstant(8));
    assert!(report.findings.is_empty());
}

#[test]
fn storage_loop_create_and_create2_sinks_flag_high() {
    for extra in [[0xf0u8], [0xf5u8]] {
        let report = analyze_loops(&build_storage_loop(&extra));
        assert_eq!(report.loops.len(), 1);
        assert_eq!(report.loops[0].bound, LoopBound::StorageLength { slot: 0 });
        assert!(report.findings.iter().any(|f| {
            f.kind == FindingKind::UnboundedStorageArrayLoop && f.severity == Severity::High
        }));
    }
}

#[test]
fn nested_calldata_outer_storage_inner_flags_critical_quadratic() {
    let report = analyze_loops(&build_nested_calldata_outer_storage_inner());
    assert_eq!(report.loops.len(), 2);
    let outer = report
        .loops
        .iter()
        .find(|l| l.nesting_depth == 1)
        .expect("outer loop");
    let inner = report
        .loops
        .iter()
        .find(|l| l.nesting_depth == 2)
        .expect("inner loop");
    assert_eq!(outer.bound, LoopBound::CalldataLength);
    assert_eq!(inner.bound, LoopBound::StorageLength { slot: 0 });
    assert_eq!(inner.parent_header_pc, Some(outer.header_pc));
    assert!(report.findings.iter().any(|f| {
        f.kind == FindingKind::NestedUnboundedLoopQuadraticGas && f.severity == Severity::Critical
    }));
}

#[test]
fn nested_calldata_outer_capped_storage_inner_is_not_quadratic() {
    let report = analyze_loops(&build_nested_calldata_outer_capped_storage_inner());
    assert_eq!(report.loops.len(), 2);
    let outer = report
        .loops
        .iter()
        .find(|l| l.nesting_depth == 1)
        .expect("outer loop");
    let inner = report
        .loops
        .iter()
        .find(|l| l.nesting_depth == 2)
        .expect("inner loop");
    assert_eq!(outer.bound, LoopBound::CalldataLength);
    assert_eq!(inner.bound, LoopBound::CappedDynamic { cap: 10 });
    assert_eq!(inner.bound_class, BoundClass::Bounded);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::NestedUnboundedLoopQuadraticGas)
    );
}

#[test]
fn nested_capped_calldata_outer_uncapped_storage_inner_is_not_quadratic() {
    let report = analyze_loops(&build_nested_capped_calldata_outer_storage_inner());
    assert_eq!(report.loops.len(), 2);
    let outer = report
        .loops
        .iter()
        .find(|l| l.nesting_depth == 1)
        .expect("outer loop");
    let inner = report
        .loops
        .iter()
        .find(|l| l.nesting_depth == 2)
        .expect("inner loop");
    assert_eq!(outer.bound, LoopBound::CappedDynamic { cap: 10 });
    assert_eq!(inner.bound, LoopBound::StorageLength { slot: 0 });
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::NestedUnboundedLoopQuadraticGas)
    );
}

#[test]
fn irreducible_loop_is_not_also_classified_as_natural_loop() {
    let report = analyze_loops(&build_irreducible_two_entry_loop());
    assert_eq!(report.loops.len(), 0);
    assert_eq!(report.irreducible_cycles.len(), 1);
    assert_eq!(report.irreducible_cycles[0].entry_blocks.len(), 2);
    assert!(report.findings.iter().any(|f| {
        f.kind == FindingKind::IrreducibleControlFlowLoop && f.severity == Severity::Medium
    }));
}

#[test]
fn unreachable_data_section_never_creates_phantom_loops() {
    let base_code = build_forward_static(8);
    let baseline = analyze_loops(&base_code);
    let start = base_code.len();
    assert!(start < 256, "payload target must fit PUSH1");
    let mut code = base_code.clone();
    // Unreachable self-loop payload after STOP: JUMPDEST; PUSH0; SLOAD; PUSH0; SSTORE;
    // CALLDATASIZE; PUSH1 start; JUMPI; STOP.
    code.extend_from_slice(&[
        0x5b,
        0x60,
        0x00,
        0x54,
        0x60,
        0x00,
        0x55,
        0x36,
        0x60,
        start as u8,
        0x57,
        0x00,
    ]);
    let report = analyze_loops(&code);
    assert_eq!(report.executable_len, code.len());
    assert!(report.executable_len > baseline.executable_len);
    assert!(report.block_count > baseline.block_count);
    assert_eq!(report.reachable_block_count, baseline.reachable_block_count);
    assert_eq!(report.loops, baseline.loops);
    assert!(report.irreducible_cycles.is_empty());
    assert!(report.findings.is_empty());
}

#[test]
fn adversarial_24kib_many_loop_contract_finishes_under_one_second() {
    let mut a = Asm::new();
    let loop_count = 1_200usize;
    for k in 0..loop_count {
        let header = format!("h{k}");
        let exit = format!("e{k}");
        a.push_u64(0);
        a.mark(&header);
        a.op(0x5b);
        a.push_u64(4);
        a.op(0x81);
        a.op(0x10);
        a.op(0x15);
        a.push_label(&exit);
        a.op(0x57);
        a.push_u64(1);
        a.op(0x01);
        a.push_label(&header);
        a.op(0x56);
        a.mark(&exit);
        a.op(0x5b);
        a.op(0x50);
    }
    a.op(0x00);
    let code = a.finish();
    assert!(code.len() >= 24 * 1024);
    let start = Instant::now();
    let report = analyze_loops(&code);
    let elapsed = start.elapsed();
    assert!(elapsed < Duration::from_secs(1), "elapsed: {elapsed:?}");
    assert!(report.reachable_block_count >= 200);
    assert_eq!(report.loops.len(), loop_count);
    assert!(report.loops.iter().all(|l| l.nesting_depth == 1));
    assert!(report.findings.is_empty());
}
