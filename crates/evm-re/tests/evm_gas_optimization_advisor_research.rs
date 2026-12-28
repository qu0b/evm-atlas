//! Stage-3 research prototype: bounded, reachable-only EVM bytecode gas-optimization advisor.
//!
//! The advisor is intentionally self-contained in this integration test so that research
//! prototypes do not change the `evm-re` library surface. It builds directly on
//! [`evm_re::disasm`] and [`evm_re::cfg`], strips compiler CBOR metadata, restricts all
//! analysis to statically reachable basic blocks, and returns a deterministic JSON scorecard.

use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::disasm::{Instruction, disassemble};
use evm_re::metadata::strip_metadata;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const MAX_REACHABLE_BLOCKS: usize = 4096;
const MAX_LOOP_BLOCKS: usize = 1024;
const MAX_NATURAL_LOOPS: usize = 128;
const MAX_PACKING_SLOT: u64 = 64;
const REDUNDANT_WARM_SLOAD_SAVINGS: u64 = 97; // 100 gas warm SLOAD vs 3 gas DUP
const PUSH0_RUNTIME_SAVINGS: u64 = 1; // PUSH1 0x00: 3 gas / 2 bytes; PUSH0: 2 gas / 1 byte
const PUSH0_DEPLOY_BYTES_SAVINGS: u64 = 1;
const CODE_DEPOSIT_GAS_PER_BYTE: u64 = 200;
const PACKED_SLOT_COLD_SLOAD_SAVINGS: u64 = 2100;

/// Detector identifier emitted in the deterministic scorecard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum GasDetector {
    RedundantSloadUncachedInFunction,
    SloadInsideLoopInvariantSlot,
    LegacyPush1ZeroUpgradeToPush0,
    UnpackedConsecutiveSmallStorageSlots,
}

/// Severity assigned to each detector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Low,
    Medium,
    High,
}

/// One deterministic gas-optimization finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GasFinding {
    pub detector: GasDetector,
    pub severity: Severity,
    pub pc: usize,
    pub slot: Option<u64>,
    pub slot_b: Option<u64>,
    pub width_bits_a: Option<u32>,
    pub width_bits_b: Option<u32>,
    pub count: u64,
    pub runtime_gas_saved: u64,
    pub deploy_gas_saved: u64,
    pub per_iteration_gas_saved: u64,
    pub summary: String,
}

/// Deterministic JSON gas-savings scorecard for a runtime bytecode blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GasAdvisorReport {
    pub raw_len: usize,
    pub exec_len: usize,
    pub reachable_block_count: usize,
    pub reachable_instruction_count: usize,
    pub total_runtime_gas_savings: u64,
    pub total_deploy_gas_savings: u64,
    pub per_iter_loop_savings: u64,
    pub findings: Vec<GasFinding>,
}

impl GasAdvisorReport {
    pub fn findings_for(&self, detector: GasDetector) -> Vec<&GasFinding> {
        self.findings
            .iter()
            .filter(|f| f.detector == detector)
            .collect()
    }
}

/// Concrete 256-bit value representation used by the block-local stack simulator.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Value {
    Const([u8; 32]),
    SLoad { id: usize, slot: u64 },
    Masked { inner: Box<Value>, width: u32 },
    Shifted { inner: Box<Value>, right: bool },
    IsZero(Box<Value>),
    Unknown,
}

impl Value {
    fn as_u64(&self) -> Option<u64> {
        let Value::Const(word) = self else {
            return None;
        };
        if word[..24].iter().any(|&b| b != 0) {
            return None;
        }
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&word[24..]);
        Some(u64::from_be_bytes(buf))
    }

    fn from_word(word: [u8; 32]) -> Self {
        Value::Const(word)
    }

    fn from_u64(v: u64) -> Self {
        let mut word = [0u8; 32];
        word[24..].copy_from_slice(&v.to_be_bytes());
        Value::Const(word)
    }
}

#[derive(Debug, Clone)]
enum StorageEvent {
    SLoad { pc: usize, slot: u64 },
    SStore { slot: Option<u64> },
    MutatingCall,
}

#[derive(Debug, Clone, Default)]
struct SlotProfile {
    narrow_widths: BTreeSet<u32>,
    full_access: bool,
    packed_with_shift: bool,
}

impl SlotProfile {
    fn narrow_candidate_width(&self) -> Option<u32> {
        if self.full_access || self.packed_with_shift || self.narrow_widths.is_empty() {
            return None;
        }
        // Widths >= 256 are recorded as `full_access`, so any remaining narrow width fits
        // inside a single 256-bit slot. The caller validates that the adjacent pair fits.
        self.narrow_widths.iter().next_back().copied()
    }
}

#[derive(Debug, Clone, Default)]
struct BlockEffects {
    events: Vec<StorageEvent>,
}

#[derive(Debug, Default)]
struct SimState {
    events: Vec<StorageEvent>,
    sload_ids: BTreeMap<usize, u64>, // instruction pc -> direct slot
    resolved_ids: BTreeSet<usize>,
    profiles: BTreeMap<u64, SlotProfile>,
}

impl SimState {
    fn profile_mut(&mut self, slot: u64) -> &mut SlotProfile {
        self.profiles.entry(slot).or_default()
    }

    fn resolve_narrow(&mut self, id: usize, slot: u64, width: u32) {
        self.resolved_ids.insert(id);
        let profile = self.profile_mut(slot);
        if width >= 256 {
            profile.full_access = true;
        } else if width > 0 {
            profile.narrow_widths.insert(width);
        }
    }

    fn resolve_packed(&mut self, id: usize, slot: u64) {
        self.resolved_ids.insert(id);
        self.profile_mut(slot).packed_with_shift = true;
    }

    /// A raw (unmasked) SLOAD value consumed by a full-width operation observes all 256 bits.
    fn mark_full(&mut self, value: &Value) {
        if let Some((id, slot)) = direct_sload(value) {
            self.resolve_narrow(id, slot, 256);
        }
    }

    fn finalize_unresolved_loads(&mut self) {
        let unresolved: Vec<(usize, u64)> = self
            .sload_ids
            .iter()
            .filter(|(id, _)| !self.resolved_ids.contains(id))
            .map(|(&id, &slot)| (id, slot))
            .collect();
        for (_id, slot) in unresolved {
            self.profile_mut(slot).full_access = true;
        }
    }
}

/// Byte offset width of a contiguous low-ones bitmask, if `word == 2^width - 1`.
fn low_ones_width(word: &[u8; 32]) -> Option<u32> {
    let mut width = 0u32;
    let mut seen_zero = false;
    for bit in 0usize..256 {
        let byte = word[31 - (bit / 8)];
        let is_one = ((byte >> (bit % 8)) & 1) == 1;
        if !seen_zero {
            if is_one {
                width += 1;
            } else {
                seen_zero = true;
            }
        } else if is_one {
            return None;
        }
    }
    Some(width)
}

fn opcode_barrier(byte: u8) -> bool {
    matches!(byte, 0xf1 | 0xf2 | 0xf4 | 0xf0 | 0xf5)
}

fn pop_or_unknown(stack: &mut Vec<Value>) -> Value {
    stack.pop().unwrap_or(Value::Unknown)
}

/// Only an unmasked `SLOAD` result still has unresolved access width. Values already
/// wrapped by `Masked`/`Shifted`/`IsZero` have had their storage bit-width accounted for.
fn direct_sload(value: &Value) -> Option<(usize, u64)> {
    match value {
        Value::SLoad { id, slot } => Some((*id, *slot)),
        _ => None,
    }
}

fn simulate_block(
    insns: &[Instruction],
    block_start: usize,
    block_end: usize,
    profiles: &mut BTreeMap<u64, SlotProfile>,
) -> BlockEffects {
    let mut state = SimState::default();
    let mut stack: Vec<Value> = Vec::with_capacity(32);

    for insn in &insns[block_start..block_end] {
        let b = insn.opcode.byte;
        match b {
            // PUSH0..PUSH32
            0x5f..=0x7f => {
                let word = insn.imm_as_word32().unwrap_or([0u8; 32]);
                stack.push(Value::from_word(word));
            }
            // DUP1..DUP16
            0x80..=0x8f => {
                let depth = (b - 0x7f) as usize;
                let v = if stack.len() >= depth {
                    stack[stack.len() - depth].clone()
                } else {
                    Value::Unknown
                };
                stack.push(v);
            }
            // SWAP1..SWAP16
            0x90..=0x9f => {
                let depth = (b - 0x8f) as usize;
                let top = stack.len().saturating_sub(1);
                if stack.len() > depth {
                    stack.swap(top, top - depth);
                } else {
                    // Normalize underflow into unknown placeholders for deterministic stack shape.
                    while stack.len() <= depth {
                        stack.push(Value::Unknown);
                    }
                    let top = stack.len() - 1;
                    stack.swap(top, top - depth);
                }
            }
            // POP
            0x50 => {
                let _ = pop_or_unknown(&mut stack);
            }
            // AND
            0x16 => {
                let a = pop_or_unknown(&mut stack);
                let c = pop_or_unknown(&mut stack);
                let result = match (a, c) {
                    (Value::Const(mask), other) | (other, Value::Const(mask)) => {
                        if let Some(width) = low_ones_width(&mask) {
                            if let Some((id, slot)) = direct_sload(&other) {
                                state.resolve_narrow(id, slot, width);
                            }
                            Value::Masked {
                                inner: Box::new(other),
                                width,
                            }
                        } else {
                            // Non-contiguous mask makes this a full-width comparison access.
                            state.mark_full(&other);
                            Value::Masked {
                                inner: Box::new(other),
                                width: 256,
                            }
                        }
                    }
                    (left, right) => {
                        state.mark_full(&left);
                        state.mark_full(&right);
                        Value::Unknown
                    }
                };
                stack.push(result);
            }
            // SHL / SHR
            0x1b | 0x1c => {
                let shift_val = pop_or_unknown(&mut stack);
                let value = pop_or_unknown(&mut stack);
                let right = b == 0x1c;
                if let Some((id, slot)) = direct_sload(&value) {
                    if right {
                        state.resolve_packed(id, slot);
                    } else {
                        // A left shift of a raw slot value is not a low-bit mask access.
                        state.resolve_narrow(id, slot, 256);
                    }
                }
                let _ = shift_val;
                stack.push(Value::Shifted {
                    inner: Box::new(value),
                    right,
                });
            }
            // ISZERO
            0x15 => {
                let v = pop_or_unknown(&mut stack);
                // Zero-testing a raw slot observes all 256 bits (masked/derived values
                // already recorded their access width).
                state.mark_full(&v);
                stack.push(Value::IsZero(Box::new(v)));
            }
            // SLOAD
            0x54 => {
                let slot_val = pop_or_unknown(&mut stack);
                state.mark_full(&slot_val);
                if let Some(slot) = slot_val.as_u64() {
                    let id = insn.pc;
                    state.events.push(StorageEvent::SLoad { pc: insn.pc, slot });
                    state.sload_ids.insert(id, slot);
                    stack.push(Value::SLoad { id, slot });
                } else {
                    stack.push(Value::Unknown);
                }
            }
            // SSTORE
            0x55 => {
                let slot_val = pop_or_unknown(&mut stack);
                let value = pop_or_unknown(&mut stack);
                state.mark_full(&slot_val);
                state.mark_full(&value);
                let slot = slot_val.as_u64();
                state.events.push(StorageEvent::SStore { slot });
            }
            _ if opcode_barrier(b) => {
                state.events.push(StorageEvent::MutatingCall);
                for _ in 0..insn.opcode.inputs {
                    let v = pop_or_unknown(&mut stack);
                    state.mark_full(&v);
                }
                for _ in 0..insn.opcode.outputs {
                    stack.push(Value::Unknown);
                }
            }
            _ => match b {
                // Constant-fold simple slot arithmetic when operands fit u64.
                0x01 | 0x03 => {
                    let a = pop_or_unknown(&mut stack);
                    let c = pop_or_unknown(&mut stack);
                    state.mark_full(&a);
                    state.mark_full(&c);
                    let folded = match (a.as_u64(), c.as_u64()) {
                        (Some(x), Some(y)) => Some(if b == 0x01 {
                            x.wrapping_add(y)
                        } else {
                            x.wrapping_sub(y)
                        }),
                        _ => None,
                    };
                    stack.push(match folded {
                        Some(v) => Value::from_u64(v),
                        None => Value::Unknown,
                    });
                }
                _ => {
                    // Any generic consumer (DIV, EQ, arithmetic, hashing, ...) observes
                    // the full 256-bit value of a raw SLOAD result.
                    for _ in 0..insn.opcode.inputs {
                        let v = pop_or_unknown(&mut stack);
                        state.mark_full(&v);
                    }
                    for _ in 0..insn.opcode.outputs {
                        stack.push(Value::Unknown);
                    }
                }
            },
        }
    }

    state.finalize_unresolved_loads();
    for (slot, profile) in state.profiles {
        let entry = profiles.entry(slot).or_default();
        if profile.full_access {
            entry.full_access = true;
        }
        if profile.packed_with_shift {
            entry.packed_with_shift = true;
        }
        entry.narrow_widths.extend(profile.narrow_widths);
    }

    BlockEffects {
        events: state.events,
    }
}

/// Detector 1: redundant `SLOAD(k)` on dominated straight-line paths / basic blocks.
fn detect_redundant_sloads(
    reachable: &[usize],
    cfg: &ControlFlowGraph,
    effects: &BTreeMap<usize, BlockEffects>,
    findings: &mut Vec<GasFinding>,
) {
    let reachable_set: BTreeSet<usize> = reachable.iter().copied().collect();
    let mut predecessors: BTreeMap<usize, Vec<(usize, EdgeKind)>> = BTreeMap::new();
    for &pc in reachable {
        if let Some(block) = cfg.blocks.get(&pc) {
            for edge in &block.edges {
                if reachable_set.contains(&edge.target_pc) {
                    predecessors
                        .entry(edge.target_pc)
                        .or_default()
                        .push((pc, edge.kind.clone()));
                }
            }
        }
    }

    let mut chain_starts: Vec<usize> = Vec::new();
    for &pc in reachable {
        let is_chain_start = match predecessors.get(&pc) {
            None => true,
            Some(preds) if preds.len() != 1 => true,
            Some(preds) => {
                let (pred_pc, kind) = &preds[0];
                let pred_out_degree = cfg
                    .blocks
                    .get(pred_pc)
                    .map(|b| {
                        b.edges
                            .iter()
                            .filter(|e| reachable_set.contains(&e.target_pc))
                            .count()
                    })
                    .unwrap_or(0);
                !matches!(kind, EdgeKind::Fallthrough) || pred_out_degree != 1
            }
        };
        if is_chain_start {
            chain_starts.push(pc);
        }
    }

    let mut visited: BTreeSet<usize> = BTreeSet::new();
    for start in chain_starts {
        if !visited.insert(start) {
            continue;
        }
        // Walk forward while the continuation is unique and fallthrough-only.
        let mut chain = vec![start];
        let mut current = start;
        while let Some(block) = cfg.blocks.get(&current) {
            let out: Vec<_> = block
                .edges
                .iter()
                .filter(|e| reachable_set.contains(&e.target_pc))
                .collect();
            if out.len() != 1 || !matches!(out[0].kind, EdgeKind::Fallthrough) {
                break;
            }
            let next = out[0].target_pc;
            if visited.contains(&next) {
                break;
            }
            let pred_count = predecessors
                .get(&next)
                .map(|p| {
                    p.iter()
                        .filter(|(p_pc, k)| {
                            matches!(k, EdgeKind::Fallthrough)
                                && cfg
                                    .blocks
                                    .get(p_pc)
                                    .map(|b| {
                                        b.edges
                                            .iter()
                                            .filter(|e| reachable_set.contains(&e.target_pc))
                                            .count()
                                            == 1
                                    })
                                    .unwrap_or(false)
                        })
                        .count()
                })
                .unwrap_or(0);
            if pred_count != 1 {
                break;
            }
            visited.insert(next);
            chain.push(next);
            current = next;
        }

        let mut cached: BTreeMap<u64, (usize, u64)> = BTreeMap::new();
        let flush_slot = |cached: &mut BTreeMap<u64, (usize, u64)>,
                          slot: Option<u64>,
                          findings: &mut Vec<GasFinding>| {
            let slots: Vec<u64> = match slot {
                Some(s) => vec![s],
                None => cached.keys().copied().collect(),
            };
            for s in slots {
                if let Some((first_pc, count)) = cached.remove(&s)
                    && count >= 2
                {
                    let redundant = count - 1;
                    findings.push(GasFinding {
                        detector: GasDetector::RedundantSloadUncachedInFunction,
                        severity: Severity::Medium,
                        pc: first_pc,
                        slot: Some(s),
                        slot_b: None,
                        width_bits_a: None,
                        width_bits_b: None,
                        count,
                        runtime_gas_saved: redundant.saturating_mul(REDUNDANT_WARM_SLOAD_SAVINGS),
                        deploy_gas_saved: 0,
                        per_iteration_gas_saved: 0,
                        summary: format!(
                            "slot {s} loaded {count} times without an intervening storage barrier"
                        ),
                    });
                }
            }
        };

        for block_pc in chain {
            let Some(effects) = effects.get(&block_pc) else {
                continue;
            };
            for event in &effects.events {
                match event {
                    StorageEvent::SLoad { pc, slot } => {
                        cached
                            .entry(*slot)
                            .and_modify(|(_, count)| *count = count.saturating_add(1))
                            .or_insert((*pc, 1));
                    }
                    StorageEvent::SStore { slot: Some(s) } => {
                        flush_slot(&mut cached, Some(*s), findings);
                    }
                    StorageEvent::SStore { slot: None } => {
                        flush_slot(&mut cached, None, findings);
                    }
                    StorageEvent::MutatingCall => {
                        flush_slot(&mut cached, None, findings);
                    }
                }
            }
        }
        flush_slot(&mut cached, None, findings);
    }
}

struct NaturalLoop {
    header: usize,
    blocks: BTreeSet<usize>,
}

/// Compute dominators and natural loops on the reachable CFG using Cooper-Harvey-Kennedy.
fn compute_natural_loops(reachable: &[usize], cfg: &ControlFlowGraph) -> Vec<NaturalLoop> {
    if reachable.len() <= 1 || reachable.len() > MAX_LOOP_BLOCKS {
        return Vec::new();
    }
    let index: BTreeMap<usize, usize> = reachable
        .iter()
        .enumerate()
        .map(|(i, &pc)| (pc, i))
        .collect();
    let n = reachable.len();
    let mut succs: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (i, &pc) in reachable.iter().enumerate() {
        if let Some(block) = cfg.blocks.get(&pc) {
            for edge in &block.edges {
                if let Some(&j) = index.get(&edge.target_pc) {
                    succs[i].push(j);
                    preds[j].push(i);
                }
            }
        }
    }
    let entry = *index.get(&0).unwrap_or(&0);

    // Iterative DFS postorder -> reverse postorder.
    let mut state = vec![0u8; n];
    let mut postorder = Vec::with_capacity(n);
    let mut dfs_stack: Vec<(usize, usize)> = vec![(entry, 0)];
    state[entry] = 1;
    while let Some((node, next_child)) = dfs_stack.last_mut() {
        if *next_child < succs[*node].len() {
            let child = succs[*node][*next_child];
            *next_child += 1;
            if state[child] == 0 {
                state[child] = 1;
                dfs_stack.push((child, 0));
            }
        } else {
            let node = *node;
            state[node] = 2;
            postorder.push(node);
            dfs_stack.pop();
        }
    }
    postorder.reverse(); // reverse postorder
    let mut rpo_num = vec![usize::MAX; n];
    for (pos, &node) in postorder.iter().enumerate() {
        rpo_num[node] = pos;
    }

    let mut idom: Vec<Option<usize>> = vec![None; n];
    idom[entry] = Some(entry);
    let intersect = |mut a: usize, mut b: usize, idom: &[Option<usize>]| -> usize {
        while a != b {
            while rpo_num[a] > rpo_num[b] {
                a = idom[a].unwrap_or(a);
            }
            while rpo_num[b] > rpo_num[a] {
                b = idom[b].unwrap_or(b);
            }
        }
        a
    };

    let mut changed = true;
    while changed {
        changed = false;
        for &b in postorder.iter().skip(1) {
            let processed_preds: Vec<usize> = preds[b]
                .iter()
                .copied()
                .filter(|&p| idom[p].is_some())
                .collect();
            if processed_preds.is_empty() {
                continue;
            }
            let mut new_idom = processed_preds[0];
            for &p in processed_preds.iter().skip(1) {
                new_idom = intersect(p, new_idom, &idom);
            }
            if idom[b] != Some(new_idom) {
                idom[b] = Some(new_idom);
                changed = true;
            }
        }
    }

    // Dominator tree tin/tout for O(1) dominance checks.
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (node, parent) in idom.iter().enumerate() {
        if let Some(parent) = *parent
            && parent != node
        {
            children[parent].push(node);
        }
    }
    let mut tin = vec![0usize; n];
    let mut tout = vec![0usize; n];
    let mut timer = 0usize;
    let mut dom_stack: Vec<(usize, usize)> = vec![(entry, 0)];
    tin[entry] = timer;
    timer += 1;
    while let Some((node, child_idx)) = dom_stack.last_mut() {
        if *child_idx < children[*node].len() {
            let child = children[*node][*child_idx];
            *child_idx += 1;
            tin[child] = timer;
            timer += 1;
            dom_stack.push((child, 0));
        } else {
            let node = *node;
            tout[node] = timer;
            timer += 1;
            dom_stack.pop();
        }
    }
    let dominates = |a: usize, b: usize| tin[a] <= tin[b] && tout[b] <= tout[a];

    let mut loops_by_header: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    let mut backedge_count = 0usize;
    for u in 0..n {
        for &v in &succs[u] {
            if dominates(v, u) {
                backedge_count += 1;
                if backedge_count > MAX_NATURAL_LOOPS * 4 {
                    break;
                }
                let header_pc = reachable[v];
                let body = loops_by_header.entry(header_pc).or_default();
                body.insert(header_pc);
                let mut work = VecDeque::new();
                if u != v {
                    body.insert(reachable[u]);
                    work.push_back(u);
                }
                while let Some(cur) = work.pop_front() {
                    if body.len() > MAX_LOOP_BLOCKS {
                        break;
                    }
                    for &p in &preds[cur] {
                        if p != v && body.insert(reachable[p]) {
                            work.push_back(p);
                        }
                    }
                }
            }
        }
        if backedge_count > MAX_NATURAL_LOOPS * 4 {
            break;
        }
    }

    let mut loops: Vec<NaturalLoop> = loops_by_header
        .into_iter()
        .map(|(header, blocks)| NaturalLoop { header, blocks })
        .collect();
    loops.sort_by(|a, b| {
        a.blocks
            .len()
            .cmp(&b.blocks.len())
            .then_with(|| a.header.cmp(&b.header))
    });
    loops.truncate(MAX_NATURAL_LOOPS);
    loops
}

/// Detector 2: loop-invariant concrete direct `SLOAD(k)` inside a natural loop.
fn detect_loop_invariant_sloads(
    reachable: &[usize],
    cfg: &ControlFlowGraph,
    effects: &BTreeMap<usize, BlockEffects>,
    findings: &mut Vec<GasFinding>,
) {
    let loops = compute_natural_loops(reachable, cfg);
    let mut reported_pcs: BTreeSet<usize> = BTreeSet::new();
    let mut emitted_keys: BTreeSet<(usize, u64)> = BTreeSet::new();

    for natural in loops {
        let mut has_mutating_call = false;
        let mut has_unknown_sstore = false;
        let mut written_slots: BTreeSet<u64> = BTreeSet::new();
        let mut loads_by_slot: BTreeMap<u64, Vec<usize>> = BTreeMap::new();

        for block_pc in &natural.blocks {
            let Some(block_effects) = effects.get(block_pc) else {
                continue;
            };
            for ev in &block_effects.events {
                match ev {
                    StorageEvent::SLoad { pc, slot } => {
                        if !reported_pcs.contains(pc) {
                            loads_by_slot.entry(*slot).or_default().push(*pc);
                        }
                    }
                    StorageEvent::SStore { slot: Some(s) } => {
                        written_slots.insert(*s);
                    }
                    StorageEvent::SStore { slot: None } => {
                        has_unknown_sstore = true;
                    }
                    StorageEvent::MutatingCall => {
                        has_mutating_call = true;
                    }
                }
            }
        }

        if has_mutating_call || has_unknown_sstore {
            continue;
        }

        for (slot, pcs) in loads_by_slot {
            if pcs.is_empty() || written_slots.contains(&slot) {
                continue;
            }
            if !emitted_keys.insert((natural.header, slot)) {
                continue;
            }
            let load_count = pcs.len() as u64;
            let first_pc = *pcs.iter().min().unwrap_or(&natural.header);
            let per_iter = load_count.saturating_mul(REDUNDANT_WARM_SLOAD_SAVINGS);
            for pc in pcs {
                reported_pcs.insert(pc);
            }
            findings.push(GasFinding {
                detector: GasDetector::SloadInsideLoopInvariantSlot,
                severity: Severity::High,
                pc: first_pc,
                slot: Some(slot),
                slot_b: None,
                width_bits_a: None,
                width_bits_b: None,
                count: load_count,
                runtime_gas_saved: per_iter,
                deploy_gas_saved: 0,
                per_iteration_gas_saved: per_iter,
                summary: format!(
                    "slot {slot} is read {load_count}x per iteration in loop at pc {} without mutation",
                    natural.header
                ),
            });
        }
    }
}

/// Detector 3: reachable legacy `PUSH1 0x00` occurrences replaceable by `PUSH0`.
fn detect_legacy_push1_zero(
    insns: &[Instruction],
    reachable_blocks: &BTreeSet<usize>,
    cfg: &ControlFlowGraph,
    findings: &mut Vec<GasFinding>,
) {
    let mut count = 0u64;
    let mut first_pc = None;
    let mut pcs = Vec::new();
    for &block_pc in reachable_blocks {
        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        for insn in &insns[block.insn_start..block.insn_end] {
            if insn.opcode.byte == 0x60 && insn.immediate == [0x00] {
                count = count.saturating_add(1);
                let pc = insn.pc;
                first_pc.get_or_insert(pc);
                pcs.push(pc);
            }
        }
    }
    if count == 0 {
        return;
    }
    let runtime = count.saturating_mul(PUSH0_RUNTIME_SAVINGS);
    let deploy = count
        .saturating_mul(PUSH0_DEPLOY_BYTES_SAVINGS)
        .saturating_mul(CODE_DEPOSIT_GAS_PER_BYTE);
    findings.push(GasFinding {
        detector: GasDetector::LegacyPush1ZeroUpgradeToPush0,
        severity: Severity::Low,
        pc: first_pc.unwrap_or(0),
        slot: None,
        slot_b: None,
        width_bits_a: None,
        width_bits_b: None,
        count,
        runtime_gas_saved: runtime,
        deploy_gas_saved: deploy,
        per_iteration_gas_saved: 0,
        summary: format!(
            "{count} reachable PUSH1 0x00 instructions can become PUSH0 (1 byte / 1 gas each)"
        ),
    });
}

/// Detector 4: adjacent narrow direct storage slots that fit into one packed slot.
fn detect_unpacked_consecutive_slots(
    profiles: &BTreeMap<u64, SlotProfile>,
    findings: &mut Vec<GasFinding>,
) {
    for slot in 0..MAX_PACKING_SLOT {
        let Some(profile_a) = profiles.get(&slot) else {
            continue;
        };
        let Some(profile_b) = profiles.get(&(slot + 1)) else {
            continue;
        };
        let (Some(width_a), Some(width_b)) = (
            profile_a.narrow_candidate_width(),
            profile_b.narrow_candidate_width(),
        ) else {
            continue;
        };
        if width_a + width_b > 256 {
            continue;
        }
        findings.push(GasFinding {
            detector: GasDetector::UnpackedConsecutiveSmallStorageSlots,
            severity: Severity::Medium,
            pc: 0,
            slot: Some(slot),
            slot_b: Some(slot + 1),
            width_bits_a: Some(width_a),
            width_bits_b: Some(width_b),
            count: 2,
            runtime_gas_saved: PACKED_SLOT_COLD_SLOAD_SAVINGS,
            deploy_gas_saved: 0,
            per_iteration_gas_saved: 0,
            summary: format!(
                "slots {slot} ({width_a} bits) and {} ({width_b} bits) fit into one 256-bit slot",
                slot + 1
            ),
        });
    }
}

/// Analyze raw runtime bytecode and return a deterministic gas-optimization scorecard.
pub fn analyze_gas_optimizations(raw_bytecode: &[u8]) -> GasAdvisorReport {
    let (exec_slice, _metadata) = strip_metadata(raw_bytecode);
    let insns = disassemble(exec_slice);
    let cfg = ControlFlowGraph::build(&insns);
    let reachable_set = cfg.reachable_from(0, MAX_REACHABLE_BLOCKS);
    let reachable: Vec<usize> = reachable_set.iter().copied().collect();
    let reachable_instruction_count: usize = reachable
        .iter()
        .filter_map(|pc| cfg.blocks.get(pc))
        .map(|block| block.insn_end.saturating_sub(block.insn_start))
        .fold(0usize, usize::saturating_add);

    let mut profiles: BTreeMap<u64, SlotProfile> = BTreeMap::new();
    let mut effects: BTreeMap<usize, BlockEffects> = BTreeMap::new();
    for &block_pc in &reachable {
        if let Some(block) = cfg.blocks.get(&block_pc) {
            let block_effects = simulate_block(
                insns.as_slice(),
                block.insn_start,
                block.insn_end,
                &mut profiles,
            );
            effects.insert(block_pc, block_effects);
        }
    }

    let mut findings: Vec<GasFinding> = Vec::new();
    detect_redundant_sloads(&reachable, &cfg, &effects, &mut findings);
    detect_loop_invariant_sloads(&reachable, &cfg, &effects, &mut findings);
    detect_legacy_push1_zero(&insns, &reachable_set, &cfg, &mut findings);
    detect_unpacked_consecutive_slots(&profiles, &mut findings);

    findings.sort_by(|a, b| {
        a.detector
            .cmp(&b.detector)
            .then_with(|| a.pc.cmp(&b.pc))
            .then_with(|| a.slot.cmp(&b.slot))
            .then_with(|| a.slot_b.cmp(&b.slot_b))
            .then_with(|| a.summary.cmp(&b.summary))
    });

    let total_runtime_gas_savings = findings
        .iter()
        .fold(0u64, |acc, f| acc.saturating_add(f.runtime_gas_saved));
    let total_deploy_gas_savings = findings
        .iter()
        .fold(0u64, |acc, f| acc.saturating_add(f.deploy_gas_saved));
    let per_iter_loop_savings = findings
        .iter()
        .fold(0u64, |acc, f| acc.saturating_add(f.per_iteration_gas_saved));

    GasAdvisorReport {
        raw_len: raw_bytecode.len(),
        exec_len: exec_slice.len(),
        reachable_block_count: reachable.len(),
        reachable_instruction_count,
        total_runtime_gas_savings,
        total_deploy_gas_savings,
        per_iter_loop_savings,
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Asm {
        code: Vec<u8>,
        labels: BTreeMap<&'static str, usize>,
        fixups: Vec<(usize, &'static str)>,
    }

    impl Asm {
        fn new() -> Self {
            Self {
                code: Vec::new(),
                labels: BTreeMap::new(),
                fixups: Vec::new(),
            }
        }
        fn op(&mut self, byte: u8) -> &mut Self {
            self.code.push(byte);
            self
        }
        fn push0(&mut self) -> &mut Self {
            self.code.push(0x5f);
            self
        }
        fn push1(&mut self, v: u8) -> &mut Self {
            self.code.push(0x60);
            self.code.push(v);
            self
        }
        fn push_word(&mut self, bytes: &[u8]) -> &mut Self {
            assert!(!bytes.is_empty() && bytes.len() <= 32);
            self.code.push(0x5f + bytes.len() as u8);
            self.code.extend_from_slice(bytes);
            self
        }
        fn push20_mask(&mut self) -> &mut Self {
            self.push_word(&[0xff; 20])
        }
        fn label(&mut self, name: &'static str) -> &mut Self {
            self.labels.insert(name, self.code.len());
            self
        }
        fn push1_label(&mut self, name: &'static str) -> &mut Self {
            self.code.push(0x60);
            let pos = self.code.len();
            self.code.push(0);
            self.fixups.push((pos, name));
            self
        }
        fn jumpi(&mut self, name: &'static str) -> &mut Self {
            self.push1_label(name).op(0x57)
        }
        fn build(mut self) -> Vec<u8> {
            for (pos, name) in self.fixups {
                let target = *self.labels.get(name).expect("defined label");
                assert!(
                    target <= 0xff,
                    "test bytecode label out of PUSH1 range: {target}"
                );
                self.code[pos] = target as u8;
            }
            self.code
        }
    }

    fn empty_clean() -> Vec<u8> {
        let mut a = Asm::new();
        a.push0().op(0x54).op(0x50).op(0x00);
        a.build()
    }

    fn redundant_three_reads() -> Vec<u8> {
        let mut a = Asm::new();
        for _ in 0..3 {
            a.push0().op(0x54).op(0x50);
        }
        a.op(0x00);
        a.build()
    }

    fn sload_sstore_then_sload(sstore_slot: u8) -> Vec<u8> {
        let mut a = Asm::new();
        a.push0().op(0x54).op(0x50);
        // SSTORE pops slot (top) then value.
        a.push1(0x2a).push1(sstore_slot).op(0x55);
        a.push0().op(0x54).op(0x50);
        a.op(0x00);
        a.build()
    }

    fn sload_call_then_sload(call_opcode: u8) -> Vec<u8> {
        let mut a = Asm::new();
        a.push0().op(0x54).op(0x50);
        // Push 7 dummy call arguments then CALL-family opcode.
        for _ in 0..7 {
            a.push0();
        }
        a.op(call_opcode);
        a.op(0x50); // pop call success flag
        a.push0().op(0x54).op(0x50);
        a.op(0x00);
        a.build()
    }

    fn loop_with_sload_and_body(include_sstore_slot0: bool, include_call: bool) -> Vec<u8> {
        let mut a = Asm::new();
        a.push1(3).op(0x50); // fake counter setup (no effect on loop structure)
        a.label("loop");
        a.op(0x5b); // JUMPDEST
        a.push0().op(0x54).op(0x50);
        if include_sstore_slot0 {
            a.push1(1).push1(0).op(0x55);
        }
        if include_call {
            for _ in 0..7 {
                a.push0();
            }
            a.op(0xf1);
            a.op(0x50);
        }
        a.push0().op(0x50);
        a.jumpi("loop");
        a.op(0x00);
        a.build()
    }

    fn loop_with_sload_other_sstore() -> Vec<u8> {
        let mut a = Asm::new();
        a.label("loop");
        a.op(0x5b);
        a.push0().op(0x54).op(0x50);
        a.push1(1).push1(1).op(0x55); // SSTORE slot 1, not slot 0
        a.push0().op(0x50);
        a.jumpi("loop");
        a.op(0x00);
        a.build()
    }

    fn two_masked_slots(slot_a: u8, mask_a: &[u8], slot_b: u8, mask_b: &[u8]) -> Vec<u8> {
        let mut a = Asm::new();
        a.push1(slot_a).op(0x54);
        a.push_word(mask_a);
        a.op(0x16).op(0x50);
        a.push1(slot_b).op(0x54);
        a.push_word(mask_b);
        a.op(0x16).op(0x50);
        a.op(0x00);
        a.build()
    }

    fn bool_slot(slot: u8) -> Vec<u8> {
        let mut a = Asm::new();
        a.push1(slot).op(0x54);
        a.push_word(&[0xff]);
        a.op(0x16); // AND
        a.op(0x15); // ISZERO
        a.op(0x15); // ISZERO -> bool
        a.op(0x50);
        a.op(0x00);
        a.build()
    }

    #[test]
    fn clean_controls_produce_zero_findings_and_zero_waste() {
        // PUSH0-based cached slot read; no PUSH1 0x00, no redundancy, no loop, no packing pair.
        let code = empty_clean();
        let report = analyze_gas_optimizations(&code);
        assert_eq!(report.total_runtime_gas_savings, 0);
        assert_eq!(report.total_deploy_gas_savings, 0);
        assert_eq!(report.per_iter_loop_savings, 0);
        assert!(report.findings.is_empty());
    }

    #[test]
    fn empty_and_truncated_bytecode_are_safe() {
        for code in [vec![], vec![0x60], vec![0x7f, 1, 2, 3], vec![0xfe]] {
            let report = analyze_gas_optimizations(&code);
            assert!(report.total_runtime_gas_savings <= 1000);
        }
    }

    #[test]
    fn detector1_three_same_slot_sloads_save_exact_194_gas() {
        let code = redundant_three_reads();
        let report = analyze_gas_optimizations(&code);
        let f = report.findings_for(GasDetector::RedundantSloadUncachedInFunction);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Medium);
        assert_eq!(f[0].slot, Some(0));
        assert_eq!(f[0].count, 3);
        assert_eq!(f[0].runtime_gas_saved, 194);
        assert_eq!(report.total_deploy_gas_savings, 0);
    }

    #[test]
    fn detector1_two_same_slot_sloads_save_exact_97_gas() {
        let mut a = Asm::new();
        a.push0().op(0x54).op(0x50);
        a.push0().op(0x54).op(0x50);
        a.op(0x00);
        let report = analyze_gas_optimizations(&a.build());
        let f = report.findings_for(GasDetector::RedundantSloadUncachedInFunction);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].runtime_gas_saved, 97);
    }

    #[test]
    fn detector1_intervening_sstore_same_slot_is_non_fp() {
        let report = analyze_gas_optimizations(&sload_sstore_then_sload(0));
        let f = report.findings_for(GasDetector::RedundantSloadUncachedInFunction);
        assert!(f.is_empty(), "SSTORE(0) must invalidate cached SLOAD(0)");
    }

    #[test]
    fn detector1_intervening_sstore_other_slot_still_flags() {
        let report = analyze_gas_optimizations(&sload_sstore_then_sload(1));
        let f = report.findings_for(GasDetector::RedundantSloadUncachedInFunction);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].runtime_gas_saved, 97);
    }

    #[test]
    fn detector1_unknown_slot_sstore_is_barrier() {
        let mut a = Asm::new();
        a.push0().op(0x54).op(0x50);
        // SSTORE pops key (top) then value. Key loaded from calldata is an unknown
        // concrete slot -> must be a universal storage barrier.
        a.push0(); // value
        a.push0().op(0x35); // CALLDATALOAD(0) -> unknown slot/key
        a.op(0x55); // SSTORE(unknown, 0)
        a.push0().op(0x54).op(0x50);
        a.op(0x00);
        let report = analyze_gas_optimizations(&a.build());
        assert!(
            report
                .findings_for(GasDetector::RedundantSloadUncachedInFunction)
                .is_empty()
        );
    }

    #[test]
    fn detector1_sstore_same_slot_unknown_value_is_barrier() {
        let mut a = Asm::new();
        a.push0().op(0x54).op(0x50);
        a.push0().op(0x35); // CALLDATALOAD(0) -> unknown value
        a.push0(); // concrete slot 0 key
        a.op(0x55); // SSTORE(0, unknown)
        a.push0().op(0x54).op(0x50);
        a.op(0x00);
        let report = analyze_gas_optimizations(&a.build());
        assert!(
            report
                .findings_for(GasDetector::RedundantSloadUncachedInFunction)
                .is_empty(),
            "SSTORE(0, unknown) still mutates slot 0"
        );
    }

    #[test]
    fn detector1_tstore_is_not_a_persistent_storage_barrier() {
        let mut a = Asm::new();
        a.push0().op(0x54).op(0x50);
        a.push1(0x2a); // value
        a.push0(); // key (top)
        a.op(0x5d); // TSTORE(0, 0x2a): transient storage, not persistent slot 0
        a.push0().op(0x54).op(0x50);
        a.op(0x00);
        let report = analyze_gas_optimizations(&a.build());
        let f = report.findings_for(GasDetector::RedundantSloadUncachedInFunction);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].runtime_gas_saved, 97);
    }

    #[test]
    fn detector1_mutually_exclusive_if_else_sloads_are_non_fp() {
        let mut a = Asm::new();
        a.push0(); // condition placeholder
        a.jumpi("else_branch");
        // then branch
        a.push0().op(0x54).op(0x50);
        a.push1_label("after_branch").op(0x56);
        a.label("else_branch");
        a.op(0x5b);
        a.push0().op(0x54).op(0x50);
        a.label("after_branch");
        a.op(0x5b);
        a.op(0x00);
        let report = analyze_gas_optimizations(&a.build());
        assert!(
            report
                .findings_for(GasDetector::RedundantSloadUncachedInFunction)
                .is_empty(),
            "SLOADs in mutually exclusive branches never execute on the same path"
        );
    }

    #[test]
    fn detector1_call_and_delegatecall_are_barriers() {
        for call_opcode in [0xf1u8, 0xf2, 0xf4, 0xf0, 0xf5] {
            let code = sload_call_then_sload(call_opcode);
            let report = analyze_gas_optimizations(&code);
            assert!(
                report
                    .findings_for(GasDetector::RedundantSloadUncachedInFunction)
                    .is_empty(),
                "opcode 0x{call_opcode:02x} must invalidate cached SLOAD"
            );
        }
    }

    #[test]
    fn detector1_staticcall_is_not_a_storage_barrier() {
        let code = sload_call_then_sload(0xfa);
        let report = analyze_gas_optimizations(&code);
        let f = report.findings_for(GasDetector::RedundantSloadUncachedInFunction);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].runtime_gas_saved, 97);
    }

    #[test]
    fn detector1_different_slots_do_not_merge() {
        let mut a = Asm::new();
        a.push0().op(0x54).op(0x50);
        a.push1(1).op(0x54).op(0x50);
        a.op(0x00);
        let report = analyze_gas_optimizations(&a.build());
        assert!(
            report
                .findings_for(GasDetector::RedundantSloadUncachedInFunction)
                .is_empty()
        );
    }

    #[test]
    fn detector1_repeated_after_barrier_segment_still_counts() {
        let mut a = Asm::new();
        // First segment is a single read: no finding. After barrier two reads: one finding.
        a.push0().op(0x54).op(0x50);
        a.push1(1).push1(0).op(0x55);
        a.push0().op(0x54).op(0x50);
        a.push0().op(0x54).op(0x50);
        a.op(0x00);
        let report = analyze_gas_optimizations(&a.build());
        let f = report.findings_for(GasDetector::RedundantSloadUncachedInFunction);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].count, 2);
    }

    #[test]
    fn detector1_across_dominated_fallthrough_blocks() {
        // A JUMPDEST splits the basic blocks; the path is straight-line fallthrough.
        let mut a = Asm::new();
        a.push0().op(0x54).op(0x50);
        a.op(0x5b); // JUMPDEST starts a new block, still dominated fallthrough
        a.push0().op(0x54).op(0x50);
        a.op(0x00);
        let report = analyze_gas_optimizations(&a.build());
        let f = report.findings_for(GasDetector::RedundantSloadUncachedInFunction);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].runtime_gas_saved, 97);
    }

    #[test]
    fn detector2_loop_invariant_sload_saves_97_per_iteration() {
        let code = loop_with_sload_and_body(false, false);
        let report = analyze_gas_optimizations(&code);
        let f = report.findings_for(GasDetector::SloadInsideLoopInvariantSlot);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::High);
        assert_eq!(f[0].slot, Some(0));
        assert_eq!(f[0].per_iteration_gas_saved, 97);
        assert_eq!(f[0].runtime_gas_saved, 97);
        assert_eq!(report.per_iter_loop_savings, 97);
    }

    #[test]
    fn detector2_sstore_same_slot_in_loop_is_non_fp() {
        let report = analyze_gas_optimizations(&loop_with_sload_and_body(true, false));
        assert!(
            report
                .findings_for(GasDetector::SloadInsideLoopInvariantSlot)
                .is_empty(),
            "loop SSTORE(0) mutates the slot"
        );
    }

    #[test]
    fn detector2_call_in_loop_is_non_fp() {
        let report = analyze_gas_optimizations(&loop_with_sload_and_body(false, true));
        assert!(
            report
                .findings_for(GasDetector::SloadInsideLoopInvariantSlot)
                .is_empty(),
            "CALL in loop can mutate storage"
        );
    }

    #[test]
    fn detector2_sstore_other_slot_in_loop_still_flags() {
        let report = analyze_gas_optimizations(&loop_with_sload_other_sstore());
        let f = report.findings_for(GasDetector::SloadInsideLoopInvariantSlot);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].slot, Some(0));
        assert_eq!(f[0].per_iteration_gas_saved, 97);
    }

    #[test]
    fn detector2_unknown_slot_sstore_in_loop_is_non_fp() {
        let mut a = Asm::new();
        a.label("loop");
        a.op(0x5b);
        a.push0().op(0x54).op(0x50); // SLOAD(0)
        // SSTORE(unknown key, 0) inside the loop may alias slot 0.
        a.push0(); // value
        a.push0().op(0x35); // key = CALLDATALOAD(0) -> unknown
        a.op(0x55);
        a.push0().op(0x50);
        a.jumpi("loop");
        a.op(0x00);
        let report = analyze_gas_optimizations(&a.build());
        assert!(
            report
                .findings_for(GasDetector::SloadInsideLoopInvariantSlot)
                .is_empty()
        );
    }

    #[test]
    fn detector2_staticcall_in_loop_still_flags() {
        let mut a = Asm::new();
        a.label("loop");
        a.op(0x5b);
        a.push0().op(0x54).op(0x50); // SLOAD(0)
        for _ in 0..6 {
            a.push0();
        }
        a.op(0xfa); // STATICCALL is read-only and cannot mutate slot 0
        a.op(0x50);
        a.push0().op(0x50);
        a.jumpi("loop");
        a.op(0x00);
        let report = analyze_gas_optimizations(&a.build());
        let f = report.findings_for(GasDetector::SloadInsideLoopInvariantSlot);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].slot, Some(0));
    }

    #[test]
    fn detector2_dynamic_keccak_slot_in_loop_is_non_fp() {
        let mut a = Asm::new();
        a.label("loop");
        a.op(0x5b);
        // SLOAD(keccak256(i, base)): dynamic mapping slot, not a constant slot.
        a.push0().op(0x35); // loop-varying index from calldata
        a.push1(1); // constant base
        a.op(0x20); // KECCAK256 -> unknown dynamic slot
        a.op(0x54).op(0x50); // SLOAD(dynamic) -> not a constant-slot access
        a.push0().op(0x50);
        a.jumpi("loop");
        a.op(0x00);
        let report = analyze_gas_optimizations(&a.build());
        assert!(
            report
                .findings_for(GasDetector::SloadInsideLoopInvariantSlot)
                .is_empty(),
            "dynamic mapping slot is not loop-invariant concrete slot 0"
        );
    }

    #[test]
    fn detector2_tstore_in_loop_still_flags_persistent_sload() {
        let mut a = Asm::new();
        a.label("loop");
        a.op(0x5b);
        a.push0().op(0x54).op(0x50); // persistent SLOAD(0)
        a.push1(1); // value
        a.push0(); // key (top)
        a.op(0x5d); // TSTORE(0, 1) does not mutate persistent slot 0
        a.push0().op(0x50);
        a.jumpi("loop");
        a.op(0x00);
        let report = analyze_gas_optimizations(&a.build());
        let f = report.findings_for(GasDetector::SloadInsideLoopInvariantSlot);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].slot, Some(0));
    }

    #[test]
    fn detector3_push1_zero_count_and_exact_gas_savings() {
        let mut a = Asm::new();
        for _ in 0..10 {
            a.push1(0).op(0x50);
        }
        a.op(0x00);
        let report = analyze_gas_optimizations(&a.build());
        let f = report.findings_for(GasDetector::LegacyPush1ZeroUpgradeToPush0);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Low);
        assert_eq!(f[0].count, 10);
        assert_eq!(f[0].runtime_gas_saved, 10);
        assert_eq!(f[0].deploy_gas_saved, 2000);
        assert_eq!(report.total_runtime_gas_savings, 10);
        assert_eq!(report.total_deploy_gas_savings, 2000);
    }

    #[test]
    fn detector3_push2_zero_is_not_miscounted_as_push1_zero() {
        let mut a = Asm::new();
        a.push_word(&[0x00, 0x00]); // PUSH2 0x0000
        a.op(0x50);
        a.push1(0); // the only real PUSH1 0x00
        a.op(0x50);
        a.op(0x00);
        let report = analyze_gas_optimizations(&a.build());
        let f = report.findings_for(GasDetector::LegacyPush1ZeroUpgradeToPush0);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].count, 1);
        assert_eq!(f[0].runtime_gas_saved, 1);
        assert_eq!(f[0].deploy_gas_saved, 200);
    }

    #[test]
    fn detector3_push0_compiled_bytecode_is_non_fp() {
        let mut a = Asm::new();
        for _ in 0..5 {
            a.push0().op(0x50);
        }
        a.op(0x00);
        let report = analyze_gas_optimizations(&a.build());
        assert!(
            report
                .findings_for(GasDetector::LegacyPush1ZeroUpgradeToPush0)
                .is_empty()
        );
    }

    #[test]
    fn detector3_unreachable_data_bytes_are_ignored() {
        let mut a = Asm::new();
        a.push0().op(0x50);
        a.op(0x00); // STOP ends reachable code
        // Unreachable raw bytes containing PUSH1 0x00 sequences.
        for _ in 0..7 {
            a.code.extend_from_slice(&[0x60, 0x00, 0x50]);
        }
        let report = analyze_gas_optimizations(&a.build());
        assert!(
            report
                .findings_for(GasDetector::LegacyPush1ZeroUpgradeToPush0)
                .is_empty()
        );
    }

    #[test]
    fn detector3_cbor_metadata_isolated_from_code_scan() {
        let mut code = Asm::new();
        code.push0().op(0x50).op(0x00);
        let mut bytecode = code.build();
        // Valid CBOR map {"ipfs": h'60 00 60 00'} with PUSH1 0x00 bytes embedded.
        let payload = [0x60, 0x00, 0x60, 0x00];
        let mut cbor = vec![0xa1, 0x64];
        cbor.extend_from_slice(b"ipfs");
        cbor.push(0x44);
        cbor.extend_from_slice(&payload);
        let len = cbor.len() as u16;
        bytecode.extend_from_slice(&cbor);
        bytecode.extend_from_slice(&len.to_be_bytes());
        let report = analyze_gas_optimizations(&bytecode);
        assert_eq!(report.exec_len, 3);
        assert!(
            report
                .findings_for(GasDetector::LegacyPush1ZeroUpgradeToPush0)
                .is_empty()
        );
    }

    #[test]
    fn detector4_address_plus_bool_flags_2100_gas() {
        let mut a = Asm::new();
        // slot 0: address (160 bits), slot 1: bool (8 bits)
        a.push1(0).op(0x54).push20_mask().op(0x16).op(0x50);
        a.push1(1)
            .op(0x54)
            .push_word(&[0xff])
            .op(0x16)
            .op(0x15)
            .op(0x15)
            .op(0x50);
        a.op(0x00);
        let report = analyze_gas_optimizations(&a.build());
        let f = report.findings_for(GasDetector::UnpackedConsecutiveSmallStorageSlots);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].slot, Some(0));
        assert_eq!(f[0].slot_b, Some(1));
        assert_eq!(f[0].width_bits_a, Some(160));
        assert_eq!(f[0].width_bits_b, Some(8));
        assert_eq!(f[0].runtime_gas_saved, 2100);
    }

    #[test]
    fn detector4_address_plus_uint96_exactly_fits_256() {
        let code = two_masked_slots(0, &[0xff; 20], 1, &[0xff; 12]);
        let report = analyze_gas_optimizations(&code);
        let f = report.findings_for(GasDetector::UnpackedConsecutiveSmallStorageSlots);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].width_bits_a, Some(160));
        assert_eq!(f[0].width_bits_b, Some(96));
    }

    #[test]
    fn detector4_address_plus_uint128_cannot_fit_is_non_fp() {
        let code = two_masked_slots(0, &[0xff; 20], 1, &[0xff; 16]);
        let report = analyze_gas_optimizations(&code);
        assert!(
            report
                .findings_for(GasDetector::UnpackedConsecutiveSmallStorageSlots)
                .is_empty(),
            "160 + 128 = 288 bits exceeds one 256-bit slot"
        );
    }

    #[test]
    fn detector4_consecutive_uint256_slots_are_non_fp() {
        let mut a = Asm::new();
        a.push1(0).op(0x54).op(0x50);
        a.push1(1).op(0x54).op(0x50);
        a.op(0x00);
        let report = analyze_gas_optimizations(&a.build());
        assert!(
            report
                .findings_for(GasDetector::UnpackedConsecutiveSmallStorageSlots)
                .is_empty()
        );
    }

    #[test]
    fn detector4_already_packed_shr_slot_is_non_fp() {
        let mut a = Asm::new();
        // Slot 0 already packs address at low 160 bits and bool at SHR(160).
        a.push1(0).op(0x54).push20_mask().op(0x16).op(0x50);
        a.push1(0).op(0x54);
        a.push1(160).op(0x1c); // SHR 160
        a.push_word(&[0xff]).op(0x16).op(0x50);
        // Slot 1 is narrow, but slot 0 is already packed via SHR -> no pair.
        a.push1(1).op(0x54).push_word(&[0xff]).op(0x16).op(0x50);
        a.op(0x00);
        let report = analyze_gas_optimizations(&a.build());
        assert!(
            report
                .findings_for(GasDetector::UnpackedConsecutiveSmallStorageSlots)
                .is_empty()
        );
    }

    #[test]
    fn detector4_mixed_masked_and_unmasked_slot_is_non_fp() {
        let mut a = Asm::new();
        // slot 0 masked to 8 bits in one function...
        a.push1(0).op(0x54).push_word(&[0xff]).op(0x16).op(0x50);
        // ...but read in full (unmasked) in another function.
        a.push1(0).op(0x54).op(0x50);
        // slot 1 is narrow, but slot 0 is also accessed full-width.
        a.push1(1).op(0x54).push_word(&[0xff]).op(0x16).op(0x50);
        a.op(0x00);
        let report = analyze_gas_optimizations(&a.build());
        assert!(
            report
                .findings_for(GasDetector::UnpackedConsecutiveSmallStorageSlots)
                .is_empty(),
            "a slot with any full-width access is not strictly narrow"
        );
    }

    #[test]
    fn detector4_iszero_then_mask_is_not_narrow_non_fp() {
        let mut a = Asm::new();
        // slot 0 is zero-tested at full width before its 1-bit result is masked.
        a.push1(0)
            .op(0x54)
            .op(0x15) // ISZERO observes all 256 bits
            .push_word(&[0xff])
            .op(0x16)
            .op(0x50);
        a.push1(1).op(0x54).push_word(&[0xff]).op(0x16).op(0x50);
        a.op(0x00);
        let report = analyze_gas_optimizations(&a.build());
        assert!(
            report
                .findings_for(GasDetector::UnpackedConsecutiveSmallStorageSlots)
                .is_empty(),
            "zero-testing a raw slot is a full-width access"
        );
    }

    #[test]
    fn detector4_legacy_div_packed_slot_is_non_fp() {
        let mut a = Asm::new();
        // Low 160 bits: address field.
        a.push1(0).op(0x54).push20_mask().op(0x16).op(0x50);
        // High bits of the same slot via legacy pre-Constantinople DIV(..., 2^160).
        let mut divisor = [0u8; 21];
        divisor[0] = 1; // 2^160
        a.push_word(&divisor);
        a.push1(0).op(0x54);
        a.op(0x04); // DIV
        a.op(0x50);
        // Adjacent slot 1 is narrow.
        a.push1(1).op(0x54).push_word(&[0xff]).op(0x16).op(0x50);
        a.op(0x00);
        let report = analyze_gas_optimizations(&a.build());
        assert!(
            report
                .findings_for(GasDetector::UnpackedConsecutiveSmallStorageSlots)
                .is_empty(),
            "DIV by 2^160 indicates an already-packed slot, not unpacked fields"
        );
    }

    #[test]
    fn detector4_non_consecutive_slot_0_and_2_is_non_fp() {
        let mut a = Asm::new();
        // slot 0 narrow, slot 1 full-width, slot 2 narrow: slots 0 and 2 are not adjacent.
        a.push1(0).op(0x54).push_word(&[0xff]).op(0x16).op(0x50);
        a.push1(1).op(0x54).op(0x50);
        a.push1(2).op(0x54).push_word(&[0xff]).op(0x16).op(0x50);
        a.op(0x00);
        let report = analyze_gas_optimizations(&a.build());
        assert!(
            report
                .findings_for(GasDetector::UnpackedConsecutiveSmallStorageSlots)
                .is_empty(),
            "only consecutive (k, k+1) slot pairs may be packed"
        );
    }

    #[test]
    fn detector4_uint192_plus_uint64_exactly_fits_256() {
        let code = two_masked_slots(0, &[0xff; 24], 1, &[0xff; 8]);
        let report = analyze_gas_optimizations(&code);
        let f = report.findings_for(GasDetector::UnpackedConsecutiveSmallStorageSlots);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].width_bits_a, Some(192));
        assert_eq!(f[0].width_bits_b, Some(64));
    }

    #[test]
    fn detector4_already_packed_slot_without_adjacent_flags_primary_address() {
        // Slot 0 only address, slot 1 uint64 => valid adjacent pair.
        let code = two_masked_slots(0, &[0xff; 20], 1, &[0xff; 8]);
        let report = analyze_gas_optimizations(&code);
        let f = report.findings_for(GasDetector::UnpackedConsecutiveSmallStorageSlots);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].width_bits_b, Some(64));
    }

    #[test]
    fn combined_scorecard_is_deterministic_json() {
        let mut a = Asm::new();
        // Redundant SLOAD(2) x3 + PUSH1 0x00 twice + packed pair slots 3/4.
        for _ in 0..3 {
            a.push1(2).op(0x54).op(0x50);
        }
        a.push1(3).op(0x54).push20_mask().op(0x16).op(0x50);
        a.push1(4).op(0x54).push_word(&[0xff]).op(0x16).op(0x50);
        a.push1(0).op(0x50).push1(0).op(0x50);
        a.op(0x00);
        let code = a.build();
        let report1 = analyze_gas_optimizations(&code);
        let report2 = analyze_gas_optimizations(&code);
        assert_eq!(report1, report2);
        let json1 = serde_json::to_string(&report1).unwrap();
        let json2 = serde_json::to_string(&report2).unwrap();
        assert_eq!(json1, json2);
        let value: serde_json::Value = serde_json::from_str(&json1).unwrap();
        assert!(value.get("total_runtime_gas_savings").is_some());
        assert!(value.get("total_deploy_gas_savings").is_some());
        assert!(value.get("per_iter_loop_savings").is_some());
        assert!(value.get("findings").and_then(|v| v.as_array()).is_some());
        // 194 redundant + 2100 packing runtime; 2 PUSH1 zeros -> 2 runtime + 400 deploy.
        assert_eq!(report1.total_runtime_gas_savings, 194 + 2100 + 2);
        assert_eq!(report1.total_deploy_gas_savings, 400);
    }

    #[test]
    fn combined_loop_and_redundant_findings_are_sorted() {
        let mut a = Asm::new();
        a.label("loop");
        a.op(0x5b);
        a.push0().op(0x54).op(0x50);
        a.push0().op(0x54).op(0x50);
        a.push0().op(0x50);
        a.jumpi("loop");
        a.op(0x00);
        let report = analyze_gas_optimizations(&a.build());
        assert!(
            !report
                .findings_for(GasDetector::RedundantSloadUncachedInFunction)
                .is_empty()
        );
        assert!(
            report
                .findings_for(GasDetector::SloadInsideLoopInvariantSlot)
                .len()
                == 1
        );
        let mut sorted = report.findings.clone();
        sorted.sort_by(|a, b| {
            a.detector
                .cmp(&b.detector)
                .then_with(|| a.pc.cmp(&b.pc))
                .then_with(|| a.slot.cmp(&b.slot))
                .then_with(|| a.slot_b.cmp(&b.slot_b))
                .then_with(|| a.summary.cmp(&b.summary))
        });
        assert_eq!(report.findings, sorted);
        assert_eq!(report.per_iter_loop_savings, 194); // 2 SLOADs per iteration
    }

    #[test]
    fn unreachable_blocks_do_not_trigger_any_detector() {
        let mut a = Asm::new();
        a.push0().op(0x50);
        a.op(0x00); // STOP
        // Unreachable block: redundant SLOADs, PUSH1 0, masked slots.
        a.push1(0).op(0x54).op(0x50);
        a.push1(0).op(0x54).op(0x50);
        a.push1(0).op(0x50);
        a.push1(3).op(0x54).push20_mask().op(0x16).op(0x50);
        a.push1(4).op(0x54).push_word(&[0xff]).op(0x16).op(0x50);
        a.op(0x00);
        let report = analyze_gas_optimizations(&a.build());
        assert!(report.findings.is_empty());
        assert_eq!(report.reachable_block_count, 1);
    }

    #[test]
    fn cbor_metadata_stripped_even_if_it_contains_candidate_patterns() {
        let mut a = Asm::new();
        a.push0().op(0x50).op(0x00);
        let mut bytecode = a.build();
        // CBOR map {"bzzr0": h'600060006000'} with raw PUSH1 0x00 bytes inside.
        let payload = [0x60, 0x00, 0x60, 0x00, 0x60, 0x00];
        let mut cbor = vec![0xa1, 0x65];
        cbor.extend_from_slice(b"bzzr0");
        cbor.push(0x46);
        cbor.extend_from_slice(&payload);
        let len = cbor.len() as u16;
        bytecode.extend_from_slice(&cbor);
        bytecode.extend_from_slice(&len.to_be_bytes());
        let report = analyze_gas_optimizations(&bytecode);
        assert!(report.findings.is_empty());
        assert_eq!(report.exec_len, 3);
    }

    #[test]
    fn adversarial_24kib_bounded_latency() {
        use std::time::Instant;

        // 24 KiB of PUSH1 0 / POP / SLOAD / AND / JUMPDEST patterns and metadata-like tail.
        let mut a = Asm::new();
        let mut i = 0usize;
        while a.code.len() < 24 * 1024 {
            match i % 8 {
                0 => {
                    a.push1((i % 5) as u8);
                }
                1 => {
                    a.op(0x54);
                }
                2 => {
                    a.push_word(&[0xff; 16]);
                }
                3 => {
                    a.op(0x16);
                }
                4 => {
                    a.op(0x50);
                }
                5 => {
                    a.op(0x5b);
                }
                6 => {
                    a.push1(0);
                }
                _ => {
                    a.op(0x50);
                }
            }
            i += 1;
        }
        a.op(0x00);
        let code = a.build();
        assert!(code.len() >= 24 * 1024);
        let start = Instant::now();
        let report = analyze_gas_optimizations(&code);
        let elapsed = start.elapsed();
        assert!(
            elapsed.as_millis() < 1000,
            "24 KiB adversarial analysis took {elapsed:?}"
        );
        assert!(report.reachable_block_count <= MAX_REACHABLE_BLOCKS + 1);
        // Must be valid deterministic JSON too.
        let _ = serde_json::to_string(&report).unwrap();
    }

    #[test]
    fn adversarial_24kib_many_jumpdests_and_loops_bounded() {
        use std::time::Instant;

        // Dense JUMPDEST flood with PUSH1 0x00 / POP, exercising the block/reachability caps.
        let mut b = Asm::new();
        while b.code.len() < 24 * 1024 {
            b.op(0x5b);
            b.push1(0);
            b.op(0x50);
        }
        b.op(0x00);
        let code = b.build();
        let start = Instant::now();
        let report = analyze_gas_optimizations(&code);
        let elapsed = start.elapsed();
        assert!(
            elapsed.as_millis() < 1000,
            "24 KiB JUMPDEST flood took {elapsed:?}"
        );
        assert_eq!(
            report
                .findings_for(GasDetector::LegacyPush1ZeroUpgradeToPush0)
                .len(),
            1
        );
    }

    #[test]
    fn detector4_bool_with_packed_slot_pair_and_uint32() {
        let code = two_masked_slots(2, &[0xff; 4], 3, &[0xff; 4]);
        let report = analyze_gas_optimizations(&code);
        let f = report.findings_for(GasDetector::UnpackedConsecutiveSmallStorageSlots);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].slot, Some(2));
        assert_eq!(f[0].width_bits_a, Some(32));
    }

    #[test]
    fn detector4_non_contiguous_mask_is_not_treated_as_narrow() {
        // Mask 0x00ff00 is not a low-ones width mask, so it cannot justify packing.
        let mut a = Asm::new();
        a.push1(0)
            .op(0x54)
            .push_word(&[0x00, 0xff, 0x00])
            .op(0x16)
            .op(0x50);
        a.push1(1).op(0x54).push_word(&[0xff]).op(0x16).op(0x50);
        a.op(0x00);
        let report = analyze_gas_optimizations(&a.build());
        assert!(
            report
                .findings_for(GasDetector::UnpackedConsecutiveSmallStorageSlots)
                .is_empty()
        );
    }

    #[test]
    fn bool_pattern_detected_with_double_iszero_and_mask_ff() {
        let report = analyze_gas_optimizations(&bool_slot(0));
        let f = report.findings_for(GasDetector::UnpackedConsecutiveSmallStorageSlots);
        // Needs an adjacent slot too; verify slot 0 is recognized by adding slot 1.
        assert!(f.is_empty());
        let mut a = Asm::new();
        a.push1(0)
            .op(0x54)
            .push_word(&[0xff])
            .op(0x16)
            .op(0x15)
            .op(0x15)
            .op(0x50);
        a.push1(1).op(0x54).push_word(&[0xff; 20]).op(0x16).op(0x50);
        a.op(0x00);
        let report = analyze_gas_optimizations(&a.build());
        let f = report.findings_for(GasDetector::UnpackedConsecutiveSmallStorageSlots);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].width_bits_a, Some(8));
        assert_eq!(f[0].width_bits_b, Some(160));
    }

    #[test]
    fn severity_and_detector_names_are_stable_json_strings() {
        let report = analyze_gas_optimizations(&redundant_three_reads());
        let json = serde_json::to_value(&report).unwrap();
        let detector = json["findings"][0]["detector"].as_str().unwrap();
        let severity = json["findings"][0]["severity"].as_str().unwrap();
        assert_eq!(detector, "RedundantSloadUncachedInFunction");
        assert_eq!(severity, "Medium");
    }
}
