//! Stage-3 inter-procedural reentrancy research prototype (offline, standalone).
//!
//! This test-only module adds a zero-conflict research analyzer on top of the existing
//! `evm_re::{disasm, cfg, cfa, ir, selector}` public APIs. It profiles every recovered
//! selector's storage accesses relative to its external-call window and detects
//! cross-function reentrancy, mismatched reentrancy locks, and read-only reentrancy.
//!
//! Determinism: all outputs are sorted (selectors, slots, lock infos, findings, and
//! certifications), so two runs on identical bytecode produce byte-identical JSON.

use evm_re::cfa::CfaResult;
use evm_re::cfg::{BasicBlock, ControlFlowGraph, EdgeKind};
use evm_re::disasm::{Instruction, disassemble};
use evm_re::ir::SymExpr;
use evm_re::metadata::strip_metadata;
use evm_re::selector::{FunctionEntry, Mutability, analyze_dispatch_and_events};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Instant;

const MAX_FUNCTIONS: usize = 512;
const MAX_BLOCKS_PER_FUNCTION: usize = 512;
const MAX_STATES_PER_FUNCTION: usize = 2_048;
const REPORT_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SlotKind {
    Scalar,
    MappingBase,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum StorageDomain {
    Legacy,
    Transient,
}

/// Canonical storage slot identity (slot number, scalar vs. mapping base, storage domain).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
struct SlotRef {
    slot: String,
    kind: SlotKind,
    domain: StorageDomain,
}

impl SlotRef {
    fn scalar(slot: u64, domain: StorageDomain) -> Self {
        Self {
            slot: format!("0x{slot:x}"),
            kind: SlotKind::Scalar,
            domain,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AccessKind {
    Read,
    Write,
}

#[derive(Debug, Clone)]
struct AccessEvent {
    pc: usize,
    block_pc: usize,
    slot: SlotRef,
    kind: AccessKind,
    value_u64: Option<u64>,
}

/// Semantic shape of a scalar lock guard condition, derived from the branch that reverts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum LockCheckKind {
    /// Reverts when the lock slot equals the given nonzero constant (legacy `EQ(sload, 2)`).
    Equals(u64),
    /// Reverts when the lock slot is nonzero (`sload != 0`, `tload`).
    NonZero,
    /// Reverts unless the lock slot equals the given constant (`slot != k` guard).
    NotEquals(u64),
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct LockCheck {
    slot: SlotRef,
    kind: LockCheckKind,
    pc: usize,
    block_pc: usize,
}

#[derive(Debug, Clone)]
struct BlockLift {
    accesses: Vec<AccessEvent>,
    /// `(pc, block_pc)` for every state-changing external call.
    state_changing_calls: Vec<(usize, usize)>,
    staticcall_count: usize,
    lock_checks: Vec<LockCheck>,
    caller_gated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct LockSlotInfo {
    slot: SlotRef,
    held_during_call: bool,
    acquire_pc: usize,
    release_pc: usize,
    guard_checked: bool,
    locked_value: u64,
    unlocked_value: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct FunctionProfile {
    selector: String,
    entry_pc: usize,
    mutability: String,
    reads: Vec<SlotRef>,
    pre_call_writes: Vec<SlotRef>,
    post_call_writes: Vec<SlotRef>,
    state_changing_call_pcs: Vec<usize>,
    staticcall_count: usize,
    lock_slots: Vec<LockSlotInfo>,
    checked_lock_slots: Vec<SlotRef>,
    lock_checks: Vec<LockCheck>,
    caller_gated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
enum Severity {
    Critical,
    High,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
enum FindingKind {
    CrossFunctionReentrancy,
    MismatchedReentrancyLocks,
    ReadOnlyReentrancy,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct Finding {
    severity: Severity,
    kind: FindingKind,
    entry_selector: String,
    target_selector: String,
    shared_slot: SlotRef,
    entry_lock_slots: Vec<SlotRef>,
    target_lock_slots: Vec<SlotRef>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum CertificationKind {
    SharedLock,
    StrictCei,
    ViewLockChecked,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct Certification {
    kind: CertificationKind,
    selectors: Vec<String>,
    shared_slot: Option<SlotRef>,
    lock_slot: Option<SlotRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ReentrancyReport {
    schema_version: u32,
    codehash: String,
    raw_len: usize,
    function_count: usize,
    functions: Vec<FunctionProfile>,
    stale_window_functions: Vec<String>,
    findings: Vec<Finding>,
    certifications: Vec<Certification>,
    safe: bool,
}

/// Analyze raw runtime bytecode and return a deterministic reentrancy research report.
fn analyze_reentrancy(raw_bytecode: &[u8]) -> ReentrancyReport {
    let codehash = evm_re::keccak256_hex(raw_bytecode);
    let (exec_slice, _metadata) = strip_metadata(raw_bytecode);
    let insns = disassemble(exec_slice);
    let cfg = ControlFlowGraph::build(&insns);
    let dispatch = analyze_dispatch_and_events(&insns, &cfg);

    let mut profiles = Vec::new();
    for func in dispatch.functions.iter().take(MAX_FUNCTIONS) {
        profiles.push(build_profile(func, &insns, &cfg));
    }
    profiles.sort_by(|a, b| a.selector.cmp(&b.selector));

    let stale_window_functions: Vec<String> = profiles
        .iter()
        .filter(|p| !p.post_call_writes.is_empty())
        .map(|p| p.selector.clone())
        .collect();

    let mut findings: BTreeSet<Finding> = BTreeSet::new();
    let mut certifications: BTreeSet<Certification> = BTreeSet::new();

    // Certify strict-CEI functions that perform an external call and writes, yet finish
    // every non-lock write before the first state-changing call.
    for profile in &profiles {
        let has_call = !profile.state_changing_call_pcs.is_empty();
        let has_write = !profile.pre_call_writes.is_empty() || !profile.lock_slots.is_empty();
        if has_call && has_write && profile.post_call_writes.is_empty() {
            certifications.insert(Certification {
                kind: CertificationKind::StrictCei,
                selectors: vec![profile.selector.clone()],
                shared_slot: None,
                lock_slot: None,
            });
        }
    }

    for entry in &profiles {
        if entry.post_call_writes.is_empty() {
            continue;
        }
        let entry_held_locks: Vec<&LockSlotInfo> = entry
            .lock_slots
            .iter()
            .filter(|l| l.held_during_call)
            .collect();
        let entry_lock_vec: Vec<SlotRef> = entry_held_locks
            .iter()
            .map(|l| l.slot.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        for target in &profiles {
            if target.selector == entry.selector {
                continue;
            }
            let target_lock_vec: Vec<SlotRef> = target_lock_refs(target);
            for shared_slot in &entry.post_call_writes {
                if !target_accesses_slot(target, shared_slot) {
                    continue;
                }

                if is_view_like(&target.mutability) {
                    // Read-only reentrancy: entry mutator has a stale window on shared_slot,
                    // target view reads it without checking entry's held reentrancy lock.
                    let view_checked = entry_held_locks
                        .iter()
                        .find(|lock| target_checks_lock(target, lock));
                    if let Some(lock) = view_checked {
                        certifications.insert(Certification {
                            kind: CertificationKind::ViewLockChecked,
                            selectors: vec![entry.selector.clone(), target.selector.clone()],
                            shared_slot: Some(shared_slot.clone()),
                            lock_slot: Some(lock.slot.clone()),
                        });
                    } else {
                        findings.insert(Finding {
                            severity: Severity::High,
                            kind: FindingKind::ReadOnlyReentrancy,
                            entry_selector: entry.selector.clone(),
                            target_selector: target.selector.clone(),
                            shared_slot: shared_slot.clone(),
                            entry_lock_slots: entry_lock_vec.clone(),
                            target_lock_slots: target_lock_vec.clone(),
                        });
                    }
                    continue;
                }

                // Cross-function reentrancy between state-mutating functions.
                if entry_held_locks.is_empty() {
                    findings.insert(Finding {
                        severity: severity_for_target(target),
                        kind: FindingKind::CrossFunctionReentrancy,
                        entry_selector: entry.selector.clone(),
                        target_selector: target.selector.clone(),
                        shared_slot: shared_slot.clone(),
                        entry_lock_slots: Vec::new(),
                        target_lock_slots: target_lock_vec.clone(),
                    });
                    continue;
                }

                let shared_lock = entry_held_locks.iter().find(|lock| {
                    target.lock_slots.iter().any(|l| l.slot == lock.slot)
                        && target_checks_lock(target, lock)
                });
                if let Some(lock) = shared_lock {
                    certifications.insert(Certification {
                        kind: CertificationKind::SharedLock,
                        selectors: vec![entry.selector.clone(), target.selector.clone()],
                        shared_slot: Some(shared_slot.clone()),
                        lock_slot: Some(lock.slot.clone()),
                    });
                } else if !target.lock_slots.is_empty() {
                    findings.insert(Finding {
                        severity: Severity::High,
                        kind: FindingKind::MismatchedReentrancyLocks,
                        entry_selector: entry.selector.clone(),
                        target_selector: target.selector.clone(),
                        shared_slot: shared_slot.clone(),
                        entry_lock_slots: entry_lock_vec.clone(),
                        target_lock_slots: target_lock_vec.clone(),
                    });
                } else {
                    findings.insert(Finding {
                        severity: severity_for_target(target),
                        kind: FindingKind::CrossFunctionReentrancy,
                        entry_selector: entry.selector.clone(),
                        target_selector: target.selector.clone(),
                        shared_slot: shared_slot.clone(),
                        entry_lock_slots: entry_lock_vec.clone(),
                        target_lock_slots: Vec::new(),
                    });
                }
            }
        }
    }

    let findings: Vec<Finding> = findings.into_iter().collect();
    let certifications: Vec<Certification> = certifications.into_iter().collect();
    let safe = findings.is_empty();
    let function_count = profiles.len();

    ReentrancyReport {
        schema_version: REPORT_SCHEMA_VERSION,
        codehash,
        raw_len: raw_bytecode.len(),
        function_count,
        functions: profiles,
        stale_window_functions,
        findings,
        certifications,
        safe,
    }
}

fn render_report_json(report: &ReentrancyReport) -> String {
    serde_json::to_string_pretty(report).expect("reentrancy report serializes to JSON")
}

fn is_view_like(mutability: &str) -> bool {
    matches!(mutability, "view" | "pure")
}

fn target_lock_refs(target: &FunctionProfile) -> Vec<SlotRef> {
    target
        .lock_slots
        .iter()
        .map(|l| l.slot.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn lock_check_reverts_at(kind: LockCheckKind, value: u64) -> bool {
    match kind {
        LockCheckKind::Equals(k) => value == k,
        LockCheckKind::NonZero => value != 0,
        LockCheckKind::NotEquals(k) => value != k,
    }
}

fn target_checks_lock(target: &FunctionProfile, lock: &LockSlotInfo) -> bool {
    target.lock_checks.iter().any(|check| {
        check.slot == lock.slot
            && lock_check_reverts_at(check.kind, lock.locked_value)
            && !lock_check_reverts_at(check.kind, lock.unlocked_value)
    })
}

fn severity_for_target(target: &FunctionProfile) -> Severity {
    // An attacker callback cannot call a `msg.sender == owner` gate directly unless the
    // owner itself is the callback target, so downgrade this class from Critical to High.
    if target.caller_gated {
        Severity::High
    } else {
        Severity::Critical
    }
}

fn target_accesses_slot(target: &FunctionProfile, slot: &SlotRef) -> bool {
    // Lock-slot guard reads/writes are lock management, not shared data access.
    if target.lock_slots.iter().any(|l| &l.slot == slot) {
        return false;
    }
    target.reads.binary_search(slot).is_ok()
        || target.pre_call_writes.binary_search(slot).is_ok()
        || target.post_call_writes.binary_search(slot).is_ok()
}

fn mutability_label(mutability: Mutability) -> &'static str {
    match mutability {
        Mutability::Pure => "pure",
        Mutability::View => "view",
        Mutability::Nonpayable => "nonpayable",
        Mutability::Payable => "payable",
    }
}

/// Control-flow-aware ordering of instruction sites inside one function profile.
///
/// PC order is not execution order: a function may jump backwards to a shared epilogue or
/// write-handler block, so cross-block "after the call" checks follow CFG reachability.
struct BlockOrder<'a> {
    cfg: &'a ControlFlowGraph,
    allowed: &'a BTreeSet<usize>,
    reach_cache: BTreeMap<usize, BTreeSet<usize>>,
}

impl<'a> BlockOrder<'a> {
    fn new(cfg: &'a ControlFlowGraph, allowed: &'a BTreeSet<usize>) -> Self {
        Self {
            cfg,
            allowed,
            reach_cache: BTreeMap::new(),
        }
    }

    fn reaches(&mut self, from: usize, to: usize) -> bool {
        if from == to {
            return true;
        }
        if !self.reach_cache.contains_key(&from) {
            let mut visited = BTreeSet::new();
            let mut queue = VecDeque::new();
            if self.allowed.contains(&from) {
                visited.insert(from);
                queue.push_back(from);
            }
            while let Some(pc) = queue.pop_front() {
                if let Some(block) = self.cfg.blocks.get(&pc) {
                    for edge in &block.edges {
                        if self.allowed.contains(&edge.target_pc) && visited.insert(edge.target_pc)
                        {
                            queue.push_back(edge.target_pc);
                        }
                    }
                }
            }
            self.reach_cache.insert(from, visited);
        }
        self.reach_cache
            .get(&from)
            .is_some_and(|visited| visited.contains(&to))
    }

    /// True when site `a` (pc, block_pc) can execute before site `b`.
    fn precedes(&mut self, a: (usize, usize), b: (usize, usize)) -> bool {
        if a.0 == b.0 {
            return false;
        }
        if a.1 == b.1 {
            a.0 < b.0
        } else {
            self.reaches(a.1, b.1)
        }
    }
}

fn build_profile(
    func: &FunctionEntry,
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
) -> FunctionProfile {
    let (reachable, _unresolved) = CfaResult::reachable_from_context_sensitive(
        insns,
        cfg,
        func.entry_pc,
        MAX_STATES_PER_FUNCTION,
    );
    let allowed: BTreeSet<usize> = reachable
        .into_iter()
        .take(MAX_BLOCKS_PER_FUNCTION)
        .collect();
    let mut accesses: Vec<AccessEvent> = Vec::new();
    let mut call_sites: Vec<(usize, usize)> = Vec::new();
    let mut staticcall_count = 0usize;
    let mut lock_checks: Vec<LockCheck> = Vec::new();
    let mut caller_gated = false;

    for &pc in &allowed {
        let Some(block) = cfg.blocks.get(&pc) else {
            continue;
        };
        let lift = lift_block(insns, cfg, block);
        accesses.extend(lift.accesses);
        call_sites.extend(lift.state_changing_calls);
        staticcall_count += lift.staticcall_count;
        lock_checks.extend(lift.lock_checks);
        caller_gated |= lift.caller_gated;
    }
    accesses.sort_by_key(|a| (a.pc, a.block_pc));
    call_sites.sort();
    call_sites.dedup();
    lock_checks.sort();
    lock_checks.dedup();

    let reads_events: Vec<&AccessEvent> = accesses
        .iter()
        .filter(|a| a.kind == AccessKind::Read)
        .collect();
    let write_events: Vec<&AccessEvent> = accesses
        .iter()
        .filter(|a| a.kind == AccessKind::Write)
        .collect();

    let mut order = BlockOrder::new(cfg, &allowed);
    let lock_slots = detect_lock_slots(&write_events, &call_sites, &lock_checks, &mut order);
    let lock_set: BTreeSet<SlotRef> = lock_slots.iter().map(|l| l.slot.clone()).collect();

    let mut pre_writes: BTreeSet<SlotRef> = BTreeSet::new();
    let mut post_writes: BTreeSet<SlotRef> = BTreeSet::new();
    for write in &write_events {
        let write_site = (write.pc, write.block_pc);
        let after_call = call_sites
            .iter()
            .any(|call_site| order.precedes(*call_site, write_site));
        if after_call {
            // Exclude lock-slot release/unlock writes from the stale-state window.
            if !lock_set.contains(&write.slot) {
                post_writes.insert(write.slot.clone());
            }
        } else {
            pre_writes.insert(write.slot.clone());
        }
    }
    let reads: BTreeSet<SlotRef> = reads_events.iter().map(|e| e.slot.clone()).collect();
    let checked_lock_slots: BTreeSet<SlotRef> =
        lock_checks.iter().map(|c| c.slot.clone()).collect();
    let state_changing_call_pcs: Vec<usize> = call_sites
        .iter()
        .map(|(pc, _)| *pc)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    FunctionProfile {
        selector: func.selector.clone(),
        entry_pc: func.entry_pc,
        mutability: mutability_label(func.mutability).to_string(),
        reads: reads.into_iter().collect(),
        pre_call_writes: pre_writes.into_iter().collect(),
        post_call_writes: post_writes.into_iter().collect(),
        state_changing_call_pcs,
        staticcall_count,
        lock_slots,
        checked_lock_slots: checked_lock_slots.into_iter().collect(),
        lock_checks,
        caller_gated,
    }
}

fn detect_lock_slots(
    writes: &[&AccessEvent],
    call_sites: &[(usize, usize)],
    lock_checks: &[LockCheck],
    order: &mut BlockOrder,
) -> Vec<LockSlotInfo> {
    let mut writes_by_slot: BTreeMap<SlotRef, Vec<&AccessEvent>> = BTreeMap::new();
    for write in writes {
        if write.slot.kind == SlotKind::Scalar {
            writes_by_slot
                .entry(write.slot.clone())
                .or_default()
                .push(write);
        }
    }

    let mut out = Vec::new();
    for (slot, mut slot_writes) in writes_by_slot {
        slot_writes.sort_by_key(|w| (w.pc, w.block_pc));
        let mut found: Option<LockSlotInfo> = None;
        for acquire in &slot_writes {
            let Some(locked_value) = acquire.value_u64.filter(|v| *v != 0) else {
                continue;
            };
            let acquire_site = (acquire.pc, acquire.block_pc);
            let mut guard_kind: Option<LockCheckKind> = None;
            for check in lock_checks.iter().filter(|c| c.slot == slot) {
                if order.precedes((check.pc, check.block_pc), acquire_site)
                    && lock_check_reverts_at(check.kind, locked_value)
                {
                    guard_kind = Some(check.kind);
                    break;
                }
            }
            let Some(kind) = guard_kind else {
                continue;
            };
            let mut release_found: Option<(&AccessEvent, u64)> = None;
            for candidate in &slot_writes {
                let Some(unlocked_value) = candidate.value_u64 else {
                    continue;
                };
                if candidate.pc == acquire.pc || unlocked_value == locked_value {
                    continue;
                }
                if order.precedes(acquire_site, (candidate.pc, candidate.block_pc))
                    && !lock_check_reverts_at(kind, unlocked_value)
                {
                    release_found = Some((candidate, unlocked_value));
                    break;
                }
            }
            let Some((release, unlocked_value)) = release_found else {
                continue;
            };
            let release_site = (release.pc, release.block_pc);
            let held_during_call = call_sites.iter().any(|site| {
                order.precedes(acquire_site, *site) && order.precedes(*site, release_site)
            });
            found = Some(LockSlotInfo {
                slot: slot.clone(),
                held_during_call,
                acquire_pc: acquire.pc,
                release_pc: release.pc,
                guard_checked: true,
                locked_value,
                unlocked_value,
            });
            break;
        }
        if let Some(info) = found {
            out.push(info);
        }
    }
    out.sort();
    out
}

fn lift_block(insns: &[Instruction], cfg: &ControlFlowGraph, block: &BasicBlock) -> BlockLift {
    let mut stack: Vec<SymExpr> = Vec::with_capacity(32);
    let mut mem: BTreeMap<u64, SymExpr> = BTreeMap::new();
    let mut next_input = 0usize;
    let mut accesses = Vec::new();
    let mut state_changing_calls = Vec::new();
    let mut staticcall_count = 0usize;
    let mut lock_checks = Vec::new();
    let mut caller_gated = false;

    for insn in &insns[block.insn_start..block.insn_end] {
        let b = insn.opcode.byte;
        match b {
            0x5f => stack.push(SymExpr::ConstU64(0)),
            0x60..=0x7f => {
                if let Some(v) = insn.imm_as_u64() {
                    stack.push(SymExpr::ConstU64(v));
                } else {
                    stack.push(SymExpr::Const(format!(
                        "0x{}",
                        hex::encode(&insn.immediate)
                    )));
                }
            }
            0x80..=0x8f => {
                let depth = (b - 0x80) as usize;
                if stack.len() > depth {
                    let v = stack[stack.len() - 1 - depth].clone();
                    stack.push(v);
                } else {
                    let id = next_input;
                    next_input += 1;
                    stack.push(SymExpr::StackInput(id));
                }
            }
            0x90..=0x9f => {
                let depth = (b - 0x90 + 1) as usize;
                if stack.len() > depth {
                    let top = stack.len() - 1;
                    stack.swap(top, top - depth);
                }
            }
            0x50 => {
                let _ = sym_pop(&mut stack, &mut next_input);
            }
            0x01 | 0x02 | 0x03 | 0x04 | 0x06 | 0x10 | 0x11 | 0x14 | 0x16 | 0x17 | 0x18 | 0x1b
            | 0x1c => {
                let a = sym_pop(&mut stack, &mut next_input);
                let c = sym_pop(&mut stack, &mut next_input);
                if let Some(v) = fold_binop(b, &a, &c) {
                    stack.push(v);
                } else {
                    stack.push(SymExpr::BinOp {
                        op: insn.opcode.name,
                        lhs: Box::new(a),
                        rhs: Box::new(c),
                    });
                }
            }
            0x15 | 0x19 => {
                let a = sym_pop(&mut stack, &mut next_input);
                stack.push(SymExpr::UnaryOp {
                    op: insn.opcode.name,
                    arg: Box::new(a),
                });
            }
            0x30 => stack.push(SymExpr::Address),
            0x32 => stack.push(SymExpr::Origin),
            0x33 => stack.push(SymExpr::Caller),
            0x34 => stack.push(SymExpr::CallValue),
            0x35 => {
                let off = sym_pop(&mut stack, &mut next_input);
                stack.push(SymExpr::CalldataLoad(Box::new(off)));
            }
            0x36 => stack.push(SymExpr::CalldataSize),
            0x42 => stack.push(SymExpr::Timestamp),
            0x43 => stack.push(SymExpr::BlockNumber),
            0x46 => stack.push(SymExpr::ChainId),
            0x52 => {
                let off = sym_pop(&mut stack, &mut next_input);
                let val = sym_pop(&mut stack, &mut next_input);
                if let Some(o) = off.as_u64() {
                    mem.insert(o, val);
                }
            }
            0x51 => {
                let off = sym_pop(&mut stack, &mut next_input);
                if let Some(o) = off.as_u64()
                    && let Some(v) = mem.get(&o)
                {
                    stack.push(v.clone());
                } else {
                    stack.push(SymExpr::MLoad(Box::new(off)));
                }
            }
            0x20 => {
                let off = sym_pop(&mut stack, &mut next_input);
                let size = sym_pop(&mut stack, &mut next_input);
                let mut mapping = None;
                if off.as_u64() == Some(0) && size.as_u64() == Some(0x40) {
                    let word0 = mem.get(&0x00);
                    let word1 = mem.get(&0x20);
                    // Solidity layout: keccak256(key, slot); Vyper layout: keccak256(slot, key).
                    if let Some(base) = word1.and_then(SymExpr::as_u64) {
                        let key = word0
                            .cloned()
                            .unwrap_or_else(|| SymExpr::Unknown("key".into()));
                        mapping = Some(SymExpr::MappingSlot {
                            base_slot: base,
                            key: Box::new(key),
                        });
                    } else if let Some(base) = word0.and_then(SymExpr::as_u64) {
                        let key = word1
                            .cloned()
                            .unwrap_or_else(|| SymExpr::Unknown("key".into()));
                        mapping = Some(SymExpr::MappingSlot {
                            base_slot: base,
                            key: Box::new(key),
                        });
                    }
                }
                if let Some(mapping_slot) = mapping {
                    stack.push(mapping_slot);
                } else {
                    stack.push(SymExpr::Keccak256 {
                        offset: Box::new(off),
                        size: Box::new(size),
                    });
                }
            }
            0x54 => {
                let slot_expr = sym_pop(&mut stack, &mut next_input);
                if let Some(slot) = slot_ref_from_expr(&slot_expr, StorageDomain::Legacy) {
                    accesses.push(AccessEvent {
                        pc: insn.pc,
                        block_pc: block.start_pc,
                        slot,
                        kind: AccessKind::Read,
                        value_u64: None,
                    });
                }
                stack.push(SymExpr::SLoad(Box::new(slot_expr)));
            }
            0x5c => {
                let slot_expr = sym_pop(&mut stack, &mut next_input);
                if let Some(slot) = slot_ref_from_expr(&slot_expr, StorageDomain::Transient) {
                    accesses.push(AccessEvent {
                        pc: insn.pc,
                        block_pc: block.start_pc,
                        slot,
                        kind: AccessKind::Read,
                        value_u64: None,
                    });
                }
                stack.push(SymExpr::TLoad(Box::new(slot_expr)));
            }
            0x55 => {
                let slot_expr = sym_pop(&mut stack, &mut next_input);
                let value_expr = sym_pop(&mut stack, &mut next_input);
                if let Some(slot) = slot_ref_from_expr(&slot_expr, StorageDomain::Legacy) {
                    accesses.push(AccessEvent {
                        pc: insn.pc,
                        block_pc: block.start_pc,
                        slot,
                        kind: AccessKind::Write,
                        value_u64: const_u64(&value_expr),
                    });
                }
            }
            0x5d => {
                let slot_expr = sym_pop(&mut stack, &mut next_input);
                let value_expr = sym_pop(&mut stack, &mut next_input);
                if let Some(slot) = slot_ref_from_expr(&slot_expr, StorageDomain::Transient) {
                    accesses.push(AccessEvent {
                        pc: insn.pc,
                        block_pc: block.start_pc,
                        slot,
                        kind: AccessKind::Write,
                        value_u64: const_u64(&value_expr),
                    });
                }
            }
            0xf1 | 0xf2 | 0xf4 => {
                state_changing_calls.push((insn.pc, block.start_pc));
                apply_generic_stack(&mut stack, &mut next_input, insn);
            }
            0xfa => {
                staticcall_count += 1;
                apply_generic_stack(&mut stack, &mut next_input, insn);
            }
            0x57 => {
                let _dest = sym_pop(&mut stack, &mut next_input);
                let cond = sym_pop(&mut stack, &mut next_input);
                let true_reverts =
                    edge_target_reverts(cfg, insns, block, EdgeKind::ConditionalJumpTrue);
                let false_reverts =
                    edge_target_reverts(cfg, insns, block, EdgeKind::ConditionalJumpFalse);
                if true_reverts != false_reverts {
                    let reverts_on_true = true_reverts;
                    let mut candidate_slots = BTreeSet::new();
                    collect_direct_load_slots(&cond, &mut candidate_slots);
                    for slot in candidate_slots {
                        if let Some(kind) = classify_lock_check(&cond, &slot, reverts_on_true) {
                            lock_checks.push(LockCheck {
                                slot,
                                kind,
                                pc: insn.pc,
                                block_pc: block.start_pc,
                            });
                        }
                    }
                    if is_caller_equality_guard(&cond, reverts_on_true) {
                        caller_gated = true;
                    }
                }
            }
            _ => apply_generic_stack(&mut stack, &mut next_input, insn),
        }
    }

    BlockLift {
        accesses,
        state_changing_calls,
        staticcall_count,
        lock_checks,
        caller_gated,
    }
}

fn sym_pop(stack: &mut Vec<SymExpr>, next_input: &mut usize) -> SymExpr {
    if let Some(v) = stack.pop() {
        v
    } else {
        let id = *next_input;
        *next_input += 1;
        SymExpr::StackInput(id)
    }
}

fn apply_generic_stack(stack: &mut Vec<SymExpr>, next_input: &mut usize, insn: &Instruction) {
    for _ in 0..insn.opcode.inputs {
        let _ = sym_pop(stack, next_input);
    }
    for _ in 0..insn.opcode.outputs {
        stack.push(SymExpr::Unknown(insn.opcode.name.to_string()));
    }
}

fn const_u64(expr: &SymExpr) -> Option<u64> {
    match expr {
        SymExpr::ConstU64(v) => Some(*v),
        SymExpr::Const(h) => {
            let stripped = h.strip_prefix("0x").unwrap_or(h);
            if stripped.is_empty() || stripped.len() > 16 {
                None
            } else {
                u64::from_str_radix(stripped, 16).ok()
            }
        }
        _ => None,
    }
}

fn slot_ref_from_expr(expr: &SymExpr, domain: StorageDomain) -> Option<SlotRef> {
    match expr {
        SymExpr::ConstU64(v) => Some(SlotRef::scalar(*v, domain)),
        SymExpr::Const(h) => Some(SlotRef {
            slot: h.clone(),
            kind: SlotKind::Scalar,
            domain,
        }),
        SymExpr::MappingSlot { base_slot, .. } => Some(SlotRef {
            slot: format!("0x{base_slot:x}"),
            kind: SlotKind::MappingBase,
            domain,
        }),
        SymExpr::BinOp {
            op: "ADD",
            lhs,
            rhs,
        } => {
            if let SymExpr::MappingSlot { base_slot, .. } = lhs.as_ref() {
                Some(SlotRef {
                    slot: format!("0x{base_slot:x}"),
                    kind: SlotKind::MappingBase,
                    domain,
                })
            } else if let SymExpr::MappingSlot { base_slot, .. } = rhs.as_ref() {
                Some(SlotRef {
                    slot: format!("0x{base_slot:x}"),
                    kind: SlotKind::MappingBase,
                    domain,
                })
            } else {
                None
            }
        }
        _ => None,
    }
}

fn fold_binop(op: u8, lhs: &SymExpr, rhs: &SymExpr) -> Option<SymExpr> {
    let (SymExpr::ConstU64(a), SymExpr::ConstU64(b)) = (lhs, rhs) else {
        return None;
    };
    let res = match op {
        0x01 => a.wrapping_add(*b),
        0x02 => a.wrapping_mul(*b),
        0x03 => a.wrapping_sub(*b),
        0x04 if *b != 0 => a / b,
        0x06 if *b != 0 => a % b,
        0x16 => a & b,
        0x17 => a | b,
        0x18 => a ^ b,
        0x1b if *a < 64 => b.wrapping_shl(*a as u32),
        0x1c if *a < 64 => b.wrapping_shr(*a as u32),
        _ => return None,
    };
    Some(SymExpr::ConstU64(res))
}

fn collect_direct_load_slots(expr: &SymExpr, out: &mut BTreeSet<SlotRef>) {
    match expr {
        SymExpr::SLoad(inner) => {
            if let Some(slot) = slot_ref_from_expr(inner, StorageDomain::Legacy)
                && slot.kind == SlotKind::Scalar
            {
                out.insert(slot);
            }
            collect_direct_load_slots(inner, out);
        }
        SymExpr::TLoad(inner) => {
            if let Some(slot) = slot_ref_from_expr(inner, StorageDomain::Transient)
                && slot.kind == SlotKind::Scalar
            {
                out.insert(slot);
            }
            collect_direct_load_slots(inner, out);
        }
        SymExpr::BinOp { lhs, rhs, .. } => {
            collect_direct_load_slots(lhs, out);
            collect_direct_load_slots(rhs, out);
        }
        SymExpr::UnaryOp { arg, .. } => collect_direct_load_slots(arg, out),
        SymExpr::MappingSlot { key, .. } => collect_direct_load_slots(key, out),
        SymExpr::CalldataLoad(inner) | SymExpr::MLoad(inner) => {
            collect_direct_load_slots(inner, out);
        }
        SymExpr::Keccak256 { offset, size } => {
            collect_direct_load_slots(offset, out);
            collect_direct_load_slots(size, out);
        }
        _ => {}
    }
}

fn direct_load_slot(expr: &SymExpr) -> Option<SlotRef> {
    match expr {
        SymExpr::SLoad(inner) => slot_ref_from_expr(inner, StorageDomain::Legacy),
        SymExpr::TLoad(inner) => slot_ref_from_expr(inner, StorageDomain::Transient),
        _ => None,
    }
}

/// Classify a JUMPI condition as a lock guard for `slot` with a specific polarity.
///
/// `reverts_on_true` is `true` when the taken branch (`cond != 0`) reaches a revert.
/// Conditions that revert only while the lock is *unlocked* (e.g. `ISZERO(sload) -> revert`)
/// are intentionally rejected instead of being misclassified as a valid lock check.
fn classify_lock_check(
    expr: &SymExpr,
    slot: &SlotRef,
    reverts_on_true: bool,
) -> Option<LockCheckKind> {
    match expr {
        SymExpr::UnaryOp { op: "ISZERO", arg } => classify_lock_check(arg, slot, !reverts_on_true),
        SymExpr::SLoad(_) | SymExpr::TLoad(_) => {
            if direct_load_slot(expr).as_ref() != Some(slot) {
                return None;
            }
            if reverts_on_true {
                Some(LockCheckKind::NonZero)
            } else {
                None
            }
        }
        SymExpr::BinOp { op: "EQ", lhs, rhs } => {
            let other = if direct_load_slot(lhs).as_ref() == Some(slot) {
                rhs.as_ref()
            } else if direct_load_slot(rhs).as_ref() == Some(slot) {
                lhs.as_ref()
            } else {
                return None;
            };
            let k = const_u64(other)?;
            if reverts_on_true {
                if k == 0 {
                    None
                } else {
                    Some(LockCheckKind::Equals(k))
                }
            } else if k == 0 {
                Some(LockCheckKind::NonZero)
            } else {
                Some(LockCheckKind::NotEquals(k))
            }
        }
        _ => None,
    }
}

fn is_caller_equality_guard(expr: &SymExpr, reverts_on_true: bool) -> bool {
    match expr {
        SymExpr::UnaryOp { op: "ISZERO", arg } => is_caller_equality_guard(arg, !reverts_on_true),
        SymExpr::BinOp { op: "EQ", lhs, rhs } => {
            let caller_eq = (matches!(lhs.as_ref(), SymExpr::Caller)
                && !matches!(rhs.as_ref(), SymExpr::Caller))
                || (matches!(rhs.as_ref(), SymExpr::Caller)
                    && !matches!(lhs.as_ref(), SymExpr::Caller));
            caller_eq && !reverts_on_true
        }
        _ => false,
    }
}

fn edge_target_reverts(
    cfg: &ControlFlowGraph,
    insns: &[Instruction],
    block: &BasicBlock,
    kind: EdgeKind,
) -> bool {
    block
        .edges
        .iter()
        .find(|e| e.kind == kind)
        .is_some_and(|e| block_reverts_within_one_hop(cfg, insns, e.target_pc))
}

fn block_reverts_within_one_hop(
    cfg: &ControlFlowGraph,
    insns: &[Instruction],
    block_pc: usize,
) -> bool {
    let Some(block) = cfg.blocks.get(&block_pc) else {
        return false;
    };
    if block.ends_with_revert {
        return true;
    }
    let slice = &insns[block.insn_start..block.insn_end];
    if slice
        .iter()
        .any(|i| i.opcode.byte == 0xfd || i.opcode.byte == 0xfe)
    {
        return true;
    }
    block.edges.iter().any(|edge| {
        cfg.blocks
            .get(&edge.target_pc)
            .is_some_and(|next| next.ends_with_revert)
    })
}

// ---------------------------------------------------------------------------
// Tiny bytecode assembler for deterministic synthetic contracts in tests.
// ---------------------------------------------------------------------------

struct Asm {
    code: Vec<u8>,
    labels: Vec<Option<usize>>,
    fixups: Vec<(usize, usize)>,
}

impl Asm {
    fn new() -> Self {
        Self {
            code: Vec::new(),
            labels: Vec::new(),
            fixups: Vec::new(),
        }
    }

    fn new_label(&mut self) -> usize {
        let id = self.labels.len();
        self.labels.push(None);
        id
    }

    fn define(&mut self, id: usize) {
        assert!(self.labels[id].is_none(), "label defined twice");
        self.labels[id] = Some(self.code.len());
    }

    fn op(&mut self, byte: u8) {
        self.code.push(byte);
    }

    fn push0(&mut self) {
        self.op(0x5f);
    }

    fn push1(&mut self, v: u8) {
        self.op(0x60);
        self.code.push(v);
    }

    fn push4_selector(&mut self, sel: [u8; 4]) {
        self.op(0x63);
        self.code.extend_from_slice(&sel);
    }

    fn push2_label(&mut self, id: usize) {
        self.op(0x61);
        let pos = self.code.len();
        self.fixups.push((pos, id));
        self.code.extend_from_slice(&[0, 0]);
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, id) in self.fixups {
            let target = self.labels[id].expect("undefined label") as u16;
            let bytes = target.to_be_bytes();
            self.code[pos] = bytes[0];
            self.code[pos + 1] = bytes[1];
        }
        self.code
    }
}

#[derive(Clone, Copy)]
enum LockFlavor {
    /// OpenZeppelin-style `1`/`2` legacy SSTORE lock.
    Legacy,
    /// Legacy `0`/`1` SSTORE lock checked with bare `SLOAD`.
    LegacyZeroOne,
    /// Vyper-style `2`/`3` legacy SSTORE lock.
    LegacyVyper,
    /// Cancun EIP-1153 `0`/`1` transient TLOAD/TSTORE lock.
    Transient,
}

fn emit_push_const(asm: &mut Asm, v: u64) {
    match v {
        0 => asm.push0(),
        1..=255 => asm.push1(v as u8),
        _ => panic!("synthetic const out of range"),
    }
}

fn emit_nonpayable_guard(asm: &mut Asm) {
    let cont = asm.new_label();
    asm.op(0x34); // CALLVALUE
    asm.op(0x15); // ISZERO
    asm.push2_label(cont);
    asm.op(0x57); // JUMPI to cont if callvalue == 0
    asm.push0();
    asm.push0();
    asm.op(0xfd); // REVERT
    asm.define(cont);
    asm.op(0x5b); // JUMPDEST cont
}

fn emit_call(asm: &mut Asm) {
    for _ in 0..7 {
        asm.push0();
    }
    asm.op(0xf1); // CALL
    asm.op(0x50); // POP success
}

fn emit_staticcall(asm: &mut Asm) {
    for _ in 0..6 {
        asm.push0();
    }
    asm.op(0xfa); // STATICCALL
    asm.op(0x50); // POP success
}

fn emit_scalar_read(asm: &mut Asm, slot: u8) {
    asm.push1(slot);
    asm.op(0x54); // SLOAD
    asm.op(0x50); // POP
}

fn emit_scalar_write(asm: &mut Asm, slot: u8, value: u64) {
    emit_push_const(asm, value);
    asm.push1(slot);
    asm.op(0x55); // SSTORE
}

fn emit_mapping_slot(asm: &mut Asm, base_slot: u8) {
    asm.op(0x33); // CALLER
    asm.push0();
    asm.op(0x52); // MSTORE(0x00, caller)
    asm.push1(base_slot);
    asm.push1(0x20);
    asm.op(0x52); // MSTORE(0x20, base_slot)
    asm.push1(0x40);
    asm.push0();
    asm.op(0x20); // KECCAK256(0x00, 0x40)
}

fn emit_mapping_read(asm: &mut Asm, base_slot: u8) {
    emit_mapping_slot(asm, base_slot);
    asm.op(0x54); // SLOAD
    asm.op(0x50); // POP
}

fn emit_mapping_write(asm: &mut Asm, base_slot: u8, value: u64) {
    emit_push_const(asm, value);
    emit_mapping_slot(asm, base_slot);
    asm.op(0x55); // SSTORE
}

/// Vyper mapping slot order: `keccak256(slot, key)` instead of Solidity's `keccak256(key, slot)`.
fn emit_vyper_mapping_slot(asm: &mut Asm, base_slot: u8) {
    asm.push1(base_slot);
    asm.push0();
    asm.op(0x52); // MSTORE(0x00, base_slot)
    asm.op(0x33); // CALLER
    asm.push1(0x20);
    asm.op(0x52); // MSTORE(0x20, caller)
    asm.push1(0x40);
    asm.push0();
    asm.op(0x20); // KECCAK256(0x00, 0x40)
}

fn emit_vyper_mapping_read(asm: &mut Asm, base_slot: u8) {
    emit_vyper_mapping_slot(asm, base_slot);
    asm.op(0x54); // SLOAD
    asm.op(0x50); // POP
}

fn emit_vyper_mapping_write(asm: &mut Asm, base_slot: u8, value: u64) {
    emit_push_const(asm, value);
    emit_vyper_mapping_slot(asm, base_slot);
    asm.op(0x55); // SSTORE
}

fn emit_lock_guard(asm: &mut Asm, flavor: LockFlavor, slot: u8, revert_label: usize) {
    match flavor {
        LockFlavor::Legacy | LockFlavor::LegacyVyper => {
            asm.push1(slot);
            asm.op(0x54); // SLOAD
            asm.push1(0x02);
            asm.op(0x14); // EQ
        }
        LockFlavor::LegacyZeroOne => {
            asm.push1(slot);
            asm.op(0x54); // SLOAD; jump to revert when nonzero (locked)
        }
        LockFlavor::Transient => {
            asm.push1(slot);
            asm.op(0x5c); // TLOAD
        }
    }
    asm.push2_label(revert_label);
    asm.op(0x57); // JUMPI
}

fn emit_lock_acquire(asm: &mut Asm, flavor: LockFlavor, slot: u8, value: u64) {
    match flavor {
        LockFlavor::Legacy | LockFlavor::LegacyZeroOne | LockFlavor::LegacyVyper => {
            emit_scalar_write(asm, slot, value)
        }
        LockFlavor::Transient => emit_tstore(asm, slot, value),
    }
}

fn emit_lock_release(asm: &mut Asm, flavor: LockFlavor, slot: u8, value: u64) {
    match flavor {
        LockFlavor::Legacy | LockFlavor::LegacyZeroOne | LockFlavor::LegacyVyper => {
            emit_scalar_write(asm, slot, value)
        }
        LockFlavor::Transient => emit_tstore(asm, slot, value),
    }
}

fn emit_tstore(asm: &mut Asm, slot: u8, value: u64) {
    emit_push_const(asm, value);
    asm.push1(slot);
    asm.op(0x5d); // TSTORE
}

fn emit_dispatcher(asm: &mut Asm, entries: &[([u8; 4], usize)], revert_label: usize) {
    asm.op(0x36); // CALLDATASIZE
    asm.push1(0x04);
    asm.op(0x10); // LT
    asm.push2_label(revert_label);
    asm.op(0x57); // JUMPI fallback revert
    asm.push0();
    asm.op(0x35); // CALLDATALOAD
    asm.push1(0xe0);
    asm.op(0x1c); // SHR -> selector
    for (i, (sel, body_label)) in entries.iter().enumerate() {
        let is_last = i + 1 == entries.len();
        if !is_last {
            asm.op(0x80); // DUP1
        }
        asm.push4_selector(*sel);
        asm.op(0x14); // EQ
        asm.push2_label(*body_label);
        asm.op(0x57); // JUMPI
    }
    asm.push0();
    asm.push0();
    asm.op(0xfd); // fallback revert
}

fn emit_revert_block(asm: &mut Asm, revert_label: usize) {
    asm.define(revert_label);
    asm.op(0x5b); // JUMPDEST
    asm.push0();
    asm.push0();
    asm.op(0xfd); // REVERT
}

// ---------------------------------------------------------------------------
// Test contract builders.
// ---------------------------------------------------------------------------

const SEL_WITHDRAW: [u8; 4] = [0x2e, 0x1a, 0x7d, 0x3c];
const SEL_TRANSFER: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];
const SEL_REMOVE_LIQ: [u8; 4] = [0x0f, 0x3d, 0x1a, 0x9e];
const SEL_GET_PRICE: [u8; 4] = [0xbb, 0x7c, 0x0f, 0x8f];
const SEL_APPROVE: [u8; 4] = [0x09, 0x5e, 0xa7, 0xb3];
const SEL_BALANCE_OF: [u8; 4] = [0x70, 0xa0, 0x82, 0x31];
const SEL_TOTAL_SUPPLY: [u8; 4] = [0x18, 0x16, 0x0d, 0xdd];
const SEL_ORACLE_READ: [u8; 4] = [0x6d, 0x4c, 0xe9, 0x9b];

fn selector_hex(sel: [u8; 4]) -> String {
    format!("0x{}", hex::encode(sel))
}

fn lock_values(flavor: LockFlavor) -> (u64, u64) {
    match flavor {
        LockFlavor::Legacy => (2, 1),
        LockFlavor::LegacyZeroOne => (1, 0),
        LockFlavor::LegacyVyper => (2, 3),
        LockFlavor::Transient => (1, 0),
    }
}

fn emit_stale_writes(asm: &mut Asm, stale_mapping: Option<u8>, stale_scalar: Option<u8>) {
    if let Some(base) = stale_mapping {
        emit_mapping_write(asm, base, 0);
    }
    if let Some(slot) = stale_scalar {
        emit_scalar_write(asm, slot, 0);
    }
}

fn emit_mutator_body(
    asm: &mut Asm,
    revert: usize,
    lock: Option<(LockFlavor, u8)>,
    stale_mapping: Option<u8>,
    stale_scalar: Option<u8>,
    strict_cei: bool,
) {
    asm.op(0x5b);
    emit_nonpayable_guard(asm);
    if let Some((flavor, lock_slot)) = lock {
        let (acquire_value, release_value) = lock_values(flavor);
        emit_lock_guard(asm, flavor, lock_slot, revert);
        emit_lock_acquire(asm, flavor, lock_slot, acquire_value);
        if strict_cei {
            emit_stale_writes(asm, stale_mapping, stale_scalar);
        }
        emit_call(asm);
        if !strict_cei {
            emit_stale_writes(asm, stale_mapping, stale_scalar);
        }
        emit_lock_release(asm, flavor, lock_slot, release_value);
    } else {
        emit_call(asm);
        emit_stale_writes(asm, stale_mapping, stale_scalar);
    }
    asm.op(0x00);
}

#[derive(Clone, Copy)]
enum BodySpec {
    Mutator {
        lock: Option<(LockFlavor, u8)>,
        stale_mapping: Option<u8>,
        stale_scalar: Option<u8>,
        strict_cei: bool,
    },
    UnguardedMappingTarget {
        base: u8,
    },
    LockedMappingTarget {
        flavor: LockFlavor,
        lock_slot: u8,
        base: u8,
    },
    ScalarReader {
        slot: u8,
    },
    View {
        check_lock: Option<(LockFlavor, u8)>,
        scalar_slot: u8,
    },
    ViewMapping {
        base: u8,
    },
    MappingWriter {
        base: u8,
    },
    StaticcallWriter {
        slot: u8,
    },
    VyperMutator {
        lock: Option<(LockFlavor, u8)>,
        base: u8,
    },
    VyperMappingTarget {
        base: u8,
    },
    InvertedLockMutator {
        lock_slot: u8,
        base: u8,
    },
    InvertedView {
        lock_slot: u8,
        scalar_slot: u8,
    },
    OnlyOwnerMappingTarget {
        owner_slot: u8,
        base: u8,
    },
    NoRevertGuardMutator {
        lock_slot: u8,
        base: u8,
    },
    ViewRequireNonZero {
        guard_slot: u8,
        scalar_slot: u8,
    },
}

fn emit_body(asm: &mut Asm, revert: usize, spec: BodySpec) {
    match spec {
        BodySpec::Mutator {
            lock,
            stale_mapping,
            stale_scalar,
            strict_cei,
        } => emit_mutator_body(asm, revert, lock, stale_mapping, stale_scalar, strict_cei),
        BodySpec::UnguardedMappingTarget { base } => {
            asm.op(0x5b);
            emit_nonpayable_guard(asm);
            emit_mapping_read(asm, base);
            emit_mapping_write(asm, base, 0);
            asm.op(0x00);
        }
        BodySpec::LockedMappingTarget {
            flavor,
            lock_slot,
            base,
        } => {
            let (acquire_value, release_value) = lock_values(flavor);
            asm.op(0x5b);
            emit_nonpayable_guard(asm);
            emit_lock_guard(asm, flavor, lock_slot, revert);
            emit_lock_acquire(asm, flavor, lock_slot, acquire_value);
            emit_mapping_read(asm, base);
            emit_lock_release(asm, flavor, lock_slot, release_value);
            asm.op(0x00);
        }
        BodySpec::ScalarReader { slot } => {
            asm.op(0x5b);
            emit_nonpayable_guard(asm);
            emit_scalar_read(asm, slot);
            asm.op(0x00);
        }
        BodySpec::View {
            check_lock,
            scalar_slot,
        } => {
            asm.op(0x5b);
            emit_nonpayable_guard(asm);
            if let Some((flavor, lock_slot)) = check_lock {
                emit_lock_guard(asm, flavor, lock_slot, revert);
            }
            emit_scalar_read(asm, scalar_slot);
            asm.op(0x00);
        }
        BodySpec::ViewMapping { base } => {
            asm.op(0x5b);
            emit_nonpayable_guard(asm);
            emit_mapping_read(asm, base);
            asm.op(0x00);
        }
        BodySpec::MappingWriter { base } => {
            asm.op(0x5b);
            emit_nonpayable_guard(asm);
            emit_mapping_write(asm, base, 0);
            asm.op(0x00);
        }
        BodySpec::StaticcallWriter { slot } => {
            asm.op(0x5b);
            emit_nonpayable_guard(asm);
            emit_staticcall(asm);
            emit_scalar_write(asm, slot, 0);
            asm.op(0x00);
        }
        BodySpec::VyperMutator { lock, base } => {
            asm.op(0x5b);
            emit_nonpayable_guard(asm);
            let lock_state = lock.map(|(flavor, lock_slot)| {
                let (acquire_value, release_value) = lock_values(flavor);
                emit_lock_guard(asm, flavor, lock_slot, revert);
                emit_lock_acquire(asm, flavor, lock_slot, acquire_value);
                (flavor, lock_slot, release_value)
            });
            emit_call(asm);
            emit_vyper_mapping_write(asm, base, 0);
            if let Some((flavor, lock_slot, release_value)) = lock_state {
                emit_lock_release(asm, flavor, lock_slot, release_value);
            }
            asm.op(0x00);
        }
        BodySpec::VyperMappingTarget { base } => {
            asm.op(0x5b);
            emit_nonpayable_guard(asm);
            emit_vyper_mapping_read(asm, base);
            emit_vyper_mapping_write(asm, base, 0);
            asm.op(0x00);
        }
        BodySpec::InvertedLockMutator { lock_slot, base } => {
            asm.op(0x5b);
            emit_nonpayable_guard(asm);
            // Broken/inverted guard: ISZERO(SLOAD(slot)) -> revert (reverts while unlocked).
            asm.push1(lock_slot);
            asm.op(0x54); // SLOAD
            asm.op(0x15); // ISZERO
            asm.push2_label(revert);
            asm.op(0x57); // JUMPI
            emit_scalar_write(asm, lock_slot, 1);
            emit_call(asm);
            emit_mapping_write(asm, base, 0);
            emit_scalar_write(asm, lock_slot, 0);
            asm.op(0x00);
        }
        BodySpec::InvertedView {
            lock_slot,
            scalar_slot,
        } => {
            asm.op(0x5b);
            emit_nonpayable_guard(asm);
            asm.push1(lock_slot);
            asm.op(0x54); // SLOAD
            asm.op(0x15); // ISZERO
            asm.push2_label(revert);
            asm.op(0x57); // JUMPI
            emit_scalar_read(asm, scalar_slot);
            asm.op(0x00);
        }
        BodySpec::OnlyOwnerMappingTarget { owner_slot, base } => {
            asm.op(0x5b);
            emit_nonpayable_guard(asm);
            // require(msg.sender == owner): revert when CALLER != SLOAD(owner_slot).
            asm.op(0x33); // CALLER
            asm.push1(owner_slot);
            asm.op(0x54); // SLOAD owner
            asm.op(0x14); // EQ
            asm.op(0x15); // ISZERO
            asm.push2_label(revert);
            asm.op(0x57); // JUMPI
            emit_mapping_read(asm, base);
            emit_mapping_write(asm, base, 0);
            asm.op(0x00);
        }
        BodySpec::NoRevertGuardMutator { lock_slot, base } => {
            asm.op(0x5b);
            emit_nonpayable_guard(asm);
            // Reads the lock slot but never branches to revert: not a real guard.
            asm.push1(lock_slot);
            asm.op(0x54); // SLOAD
            asm.op(0x50); // POP
            emit_scalar_write(asm, lock_slot, 1);
            emit_call(asm);
            emit_mapping_write(asm, base, 0);
            emit_scalar_write(asm, lock_slot, 0);
            asm.op(0x00);
        }
        BodySpec::ViewRequireNonZero {
            guard_slot,
            scalar_slot,
        } => {
            asm.op(0x5b);
            emit_nonpayable_guard(asm);
            // Ordinary business guard require(SLOAD(guard_slot) != 0).
            asm.push1(guard_slot);
            asm.op(0x54); // SLOAD
            asm.op(0x15); // ISZERO
            asm.push2_label(revert);
            asm.op(0x57); // JUMPI
            emit_scalar_read(asm, scalar_slot);
            asm.op(0x00);
        }
    }
}

fn build_contract(specs: &[([u8; 4], BodySpec)]) -> Vec<u8> {
    let mut asm = Asm::new();
    let revert = asm.new_label();
    let labels: Vec<usize> = specs.iter().map(|_| asm.new_label()).collect();
    let entries: Vec<([u8; 4], usize)> = specs
        .iter()
        .zip(labels.iter())
        .map(|((sel, _), label)| (*sel, *label))
        .collect();
    emit_dispatcher(&mut asm, &entries, revert);
    for ((_, spec), label) in specs.iter().zip(labels.iter()) {
        asm.define(*label);
        emit_body(&mut asm, revert, *spec);
    }
    emit_revert_block(&mut asm, revert);
    asm.finish()
}

fn mapping_slot(base: u64, domain: StorageDomain) -> SlotRef {
    SlotRef {
        slot: format!("0x{base:x}"),
        kind: SlotKind::MappingBase,
        domain,
    }
}

fn profile(report: &ReentrancyReport, selector: [u8; 4]) -> &FunctionProfile {
    let sel = selector_hex(selector);
    report
        .functions
        .iter()
        .find(|p| p.selector == sel)
        .expect("function profile exists")
}

// ---------------------------------------------------------------------------
// Offline research tests.
// ---------------------------------------------------------------------------

#[test]
fn classic_cross_function_reentrancy_is_critical() {
    let code = build_contract(&[
        (
            SEL_WITHDRAW,
            BodySpec::Mutator {
                lock: Some((LockFlavor::Legacy, 1)),
                stale_mapping: Some(3),
                stale_scalar: None,
                strict_cei: false,
            },
        ),
        (SEL_TRANSFER, BodySpec::UnguardedMappingTarget { base: 3 }),
    ]);
    let report = analyze_reentrancy(&code);

    assert!(!report.safe);
    assert_eq!(report.findings.len(), 1);
    let finding = &report.findings[0];
    assert_eq!(finding.kind, FindingKind::CrossFunctionReentrancy);
    assert_eq!(finding.severity, Severity::Critical);
    assert_eq!(finding.entry_selector, selector_hex(SEL_WITHDRAW));
    assert_eq!(finding.target_selector, selector_hex(SEL_TRANSFER));
    assert_eq!(finding.shared_slot, mapping_slot(3, StorageDomain::Legacy));
    assert_eq!(
        finding.entry_lock_slots,
        vec![SlotRef::scalar(1, StorageDomain::Legacy)]
    );
    assert!(finding.target_lock_slots.is_empty());

    assert_eq!(
        report.stale_window_functions,
        vec![selector_hex(SEL_WITHDRAW)]
    );
    let withdraw = profile(&report, SEL_WITHDRAW);
    assert!(
        withdraw
            .lock_slots
            .iter()
            .any(|l| l.slot == SlotRef::scalar(1, StorageDomain::Legacy) && l.held_during_call)
    );
    assert_eq!(
        withdraw.post_call_writes,
        vec![mapping_slot(3, StorageDomain::Legacy)]
    );
    let transfer = profile(&report, SEL_TRANSFER);
    assert!(
        transfer
            .reads
            .contains(&mapping_slot(3, StorageDomain::Legacy))
    );
    assert!(transfer.post_call_writes.is_empty());
}

#[test]
fn shared_legacy_lock_certifies_safe() {
    let code = build_contract(&[
        (
            SEL_WITHDRAW,
            BodySpec::Mutator {
                lock: Some((LockFlavor::Legacy, 1)),
                stale_mapping: Some(3),
                stale_scalar: None,
                strict_cei: false,
            },
        ),
        (
            SEL_TRANSFER,
            BodySpec::LockedMappingTarget {
                flavor: LockFlavor::Legacy,
                lock_slot: 1,
                base: 3,
            },
        ),
    ]);
    let report = analyze_reentrancy(&code);

    assert!(report.safe, "findings: {:?}", report.findings);
    assert!(report.findings.is_empty());
    let expected_cert = Certification {
        kind: CertificationKind::SharedLock,
        selectors: vec![selector_hex(SEL_WITHDRAW), selector_hex(SEL_TRANSFER)],
        shared_slot: Some(mapping_slot(3, StorageDomain::Legacy)),
        lock_slot: Some(SlotRef::scalar(1, StorageDomain::Legacy)),
    };
    assert!(report.certifications.contains(&expected_cert));
    let transfer = profile(&report, SEL_TRANSFER);
    assert_eq!(
        transfer
            .lock_slots
            .iter()
            .map(|l| &l.slot)
            .collect::<Vec<_>>(),
        vec![&SlotRef::scalar(1, StorageDomain::Legacy)]
    );
}

#[test]
fn shared_transient_lock_certifies_safe() {
    let code = build_contract(&[
        (
            SEL_WITHDRAW,
            BodySpec::Mutator {
                lock: Some((LockFlavor::Transient, 1)),
                stale_mapping: Some(3),
                stale_scalar: None,
                strict_cei: false,
            },
        ),
        (
            SEL_TRANSFER,
            BodySpec::LockedMappingTarget {
                flavor: LockFlavor::Transient,
                lock_slot: 1,
                base: 3,
            },
        ),
    ]);
    let report = analyze_reentrancy(&code);

    assert!(report.safe, "findings: {:?}", report.findings);
    let expected_cert = Certification {
        kind: CertificationKind::SharedLock,
        selectors: vec![selector_hex(SEL_WITHDRAW), selector_hex(SEL_TRANSFER)],
        shared_slot: Some(mapping_slot(3, StorageDomain::Legacy)),
        lock_slot: Some(SlotRef::scalar(1, StorageDomain::Transient)),
    };
    assert!(report.certifications.contains(&expected_cert));
    let withdraw = profile(&report, SEL_WITHDRAW);
    assert!(
        withdraw
            .lock_slots
            .iter()
            .any(|l| l.slot.domain == StorageDomain::Transient && l.held_during_call)
    );
}

#[test]
fn mismatched_reentrancy_locks_is_high() {
    let code = build_contract(&[
        (
            SEL_WITHDRAW,
            BodySpec::Mutator {
                lock: Some((LockFlavor::Legacy, 1)),
                stale_mapping: Some(3),
                stale_scalar: None,
                strict_cei: false,
            },
        ),
        (
            SEL_TRANSFER,
            BodySpec::LockedMappingTarget {
                flavor: LockFlavor::Legacy,
                lock_slot: 2,
                base: 3,
            },
        ),
    ]);
    let report = analyze_reentrancy(&code);

    assert!(!report.safe);
    assert_eq!(report.findings.len(), 1);
    let finding = &report.findings[0];
    assert_eq!(finding.kind, FindingKind::MismatchedReentrancyLocks);
    assert_eq!(finding.severity, Severity::High);
    assert_eq!(
        finding.entry_lock_slots,
        vec![SlotRef::scalar(1, StorageDomain::Legacy)]
    );
    assert_eq!(
        finding.target_lock_slots,
        vec![SlotRef::scalar(2, StorageDomain::Legacy)]
    );
}

#[test]
fn read_only_reentrancy_curve_style_is_high() {
    let code = build_contract(&[
        (
            SEL_REMOVE_LIQ,
            BodySpec::Mutator {
                lock: Some((LockFlavor::Legacy, 1)),
                stale_mapping: None,
                stale_scalar: Some(4),
                strict_cei: false,
            },
        ),
        (
            SEL_GET_PRICE,
            BodySpec::View {
                check_lock: None,
                scalar_slot: 4,
            },
        ),
    ]);
    let report = analyze_reentrancy(&code);

    assert!(!report.safe);
    assert_eq!(report.findings.len(), 1);
    let finding = &report.findings[0];
    assert_eq!(finding.kind, FindingKind::ReadOnlyReentrancy);
    assert_eq!(finding.severity, Severity::High);
    assert_eq!(finding.entry_selector, selector_hex(SEL_REMOVE_LIQ));
    assert_eq!(finding.target_selector, selector_hex(SEL_GET_PRICE));
    assert_eq!(
        finding.shared_slot,
        SlotRef::scalar(4, StorageDomain::Legacy)
    );
    assert_eq!(profile(&report, SEL_GET_PRICE).mutability, "view");
    assert!(
        profile(&report, SEL_GET_PRICE)
            .checked_lock_slots
            .is_empty()
    );
}

#[test]
fn read_only_reentrancy_view_lock_checked_is_safe() {
    let code = build_contract(&[
        (
            SEL_REMOVE_LIQ,
            BodySpec::Mutator {
                lock: Some((LockFlavor::Legacy, 1)),
                stale_mapping: None,
                stale_scalar: Some(4),
                strict_cei: false,
            },
        ),
        (
            SEL_GET_PRICE,
            BodySpec::View {
                check_lock: Some((LockFlavor::Legacy, 1)),
                scalar_slot: 4,
            },
        ),
    ]);
    let report = analyze_reentrancy(&code);

    assert!(report.safe, "findings: {:?}", report.findings);
    assert!(report.findings.is_empty());
    let expected_cert = Certification {
        kind: CertificationKind::ViewLockChecked,
        selectors: vec![selector_hex(SEL_REMOVE_LIQ), selector_hex(SEL_GET_PRICE)],
        shared_slot: Some(SlotRef::scalar(4, StorageDomain::Legacy)),
        lock_slot: Some(SlotRef::scalar(1, StorageDomain::Legacy)),
    };
    assert!(report.certifications.contains(&expected_cert));
}

#[test]
fn read_only_reentrancy_transient_view_lock_checked_is_safe() {
    let code = build_contract(&[
        (
            SEL_REMOVE_LIQ,
            BodySpec::Mutator {
                lock: Some((LockFlavor::Transient, 1)),
                stale_mapping: None,
                stale_scalar: Some(4),
                strict_cei: false,
            },
        ),
        (
            SEL_GET_PRICE,
            BodySpec::View {
                check_lock: Some((LockFlavor::Transient, 1)),
                scalar_slot: 4,
            },
        ),
    ]);
    let report = analyze_reentrancy(&code);

    assert!(report.safe, "findings: {:?}", report.findings);
    let expected_cert = Certification {
        kind: CertificationKind::ViewLockChecked,
        selectors: vec![selector_hex(SEL_REMOVE_LIQ), selector_hex(SEL_GET_PRICE)],
        shared_slot: Some(SlotRef::scalar(4, StorageDomain::Legacy)),
        lock_slot: Some(SlotRef::scalar(1, StorageDomain::Transient)),
    };
    assert!(report.certifications.contains(&expected_cert));
    let price = profile(&report, SEL_GET_PRICE);
    assert!(
        price
            .checked_lock_slots
            .contains(&SlotRef::scalar(1, StorageDomain::Transient))
    );
}

#[test]
fn strict_cei_mutator_is_safe() {
    let code = build_contract(&[
        (
            SEL_REMOVE_LIQ,
            BodySpec::Mutator {
                lock: Some((LockFlavor::Legacy, 1)),
                stale_mapping: None,
                stale_scalar: Some(4),
                strict_cei: true,
            },
        ),
        (
            SEL_GET_PRICE,
            BodySpec::View {
                check_lock: None,
                scalar_slot: 4,
            },
        ),
    ]);
    let report = analyze_reentrancy(&code);

    assert!(report.safe, "findings: {:?}", report.findings);
    assert!(report.findings.is_empty());
    let remove = profile(&report, SEL_REMOVE_LIQ);
    assert!(remove.post_call_writes.is_empty());
    assert!(
        remove
            .pre_call_writes
            .contains(&SlotRef::scalar(4, StorageDomain::Legacy))
    );
    assert!(report.certifications.iter().any(|c| {
        c.kind == CertificationKind::StrictCei && c.selectors == vec![selector_hex(SEL_REMOVE_LIQ)]
    }));
}

#[test]
fn staticcall_only_is_not_false_positive() {
    let code = build_contract(&[
        (SEL_ORACLE_READ, BodySpec::StaticcallWriter { slot: 5 }),
        (SEL_WITHDRAW, BodySpec::ScalarReader { slot: 5 }),
    ]);
    let report = analyze_reentrancy(&code);

    assert!(report.safe, "findings: {:?}", report.findings);
    assert!(report.findings.is_empty());
    let oracle = profile(&report, SEL_ORACLE_READ);
    assert_eq!(oracle.staticcall_count, 1);
    assert!(oracle.state_changing_call_pcs.is_empty());
    assert!(oracle.post_call_writes.is_empty());
    assert!(
        oracle
            .pre_call_writes
            .contains(&SlotRef::scalar(5, StorageDomain::Legacy))
    );
    assert!(report.stale_window_functions.is_empty());
}

#[test]
fn plain_erc20_has_zero_findings() {
    let code = build_contract(&[
        (SEL_TRANSFER, BodySpec::UnguardedMappingTarget { base: 1 }),
        (SEL_APPROVE, BodySpec::MappingWriter { base: 2 }),
        (SEL_BALANCE_OF, BodySpec::ViewMapping { base: 1 }),
        (
            SEL_TOTAL_SUPPLY,
            BodySpec::View {
                check_lock: None,
                scalar_slot: 0,
            },
        ),
    ]);
    let report = analyze_reentrancy(&code);

    assert!(report.safe, "findings: {:?}", report.findings);
    assert!(report.findings.is_empty());
    assert!(report.stale_window_functions.is_empty());
    assert_eq!(report.function_count, 4);
    assert_eq!(profile(&report, SEL_BALANCE_OF).mutability, "view");
    for fp in &report.functions {
        assert!(fp.lock_slots.is_empty());
        assert!(fp.post_call_writes.is_empty());
    }
}

#[test]
fn empty_bytecode_is_safe_and_deterministic() {
    let report = analyze_reentrancy(&[]);
    assert_eq!(report.schema_version, REPORT_SCHEMA_VERSION);
    assert_eq!(report.raw_len, 0);
    assert_eq!(report.function_count, 0);
    assert!(report.functions.is_empty());
    assert!(report.findings.is_empty());
    assert!(report.safe);
    assert_eq!(render_report_json(&report), render_report_json(&report));
}

#[test]
fn adversarial_24kib_bytecode_terminates_without_panic() {
    // 24 KiB of back-to-back PUSH32 immediates (truncated at EOF): adversarial linear sweep
    // and immediate parsing without producing a huge CFG.
    let code = vec![0x7f_u8; 24 * 1024];
    assert_eq!(code.len(), 24 * 1024);
    let start = Instant::now();
    let report = analyze_reentrancy(&code);
    let elapsed = start.elapsed();
    assert!(
        elapsed.as_secs() < 10,
        "analysis took too long: {elapsed:?}"
    );
    assert_eq!(report.raw_len, 24 * 1024);
    assert!(report.findings.is_empty());
    assert!(report.safe);
    assert_eq!(report, analyze_reentrancy(&code));
}

#[test]
fn deterministic_json_report_is_byte_identical() {
    let code = build_contract(&[
        (
            SEL_WITHDRAW,
            BodySpec::Mutator {
                lock: Some((LockFlavor::Legacy, 1)),
                stale_mapping: Some(3),
                stale_scalar: None,
                strict_cei: false,
            },
        ),
        (SEL_TRANSFER, BodySpec::UnguardedMappingTarget { base: 3 }),
        (
            SEL_REMOVE_LIQ,
            BodySpec::Mutator {
                lock: Some((LockFlavor::Legacy, 2)),
                stale_mapping: None,
                stale_scalar: Some(4),
                strict_cei: false,
            },
        ),
        (
            SEL_GET_PRICE,
            BodySpec::View {
                check_lock: None,
                scalar_slot: 4,
            },
        ),
    ]);
    let first = analyze_reentrancy(&code);
    let second = analyze_reentrancy(&code);
    assert_eq!(first, second);
    let json_first = render_report_json(&first);
    let json_second = render_report_json(&second);
    assert_eq!(json_first, json_second);

    assert_eq!(first.findings.len(), 2);
    assert_eq!(first.findings[0].severity, Severity::Critical);
    assert_eq!(first.findings[1].severity, Severity::High);

    let parsed: serde_json::Value = serde_json::from_str(&json_first).expect("valid JSON");
    assert_eq!(parsed["schema_version"], REPORT_SCHEMA_VERSION);
    assert_eq!(parsed["safe"], serde_json::Value::Bool(false));
    assert_eq!(parsed["findings"].as_array().map(Vec::len), Some(2));
    let stale = parsed["stale_window_functions"]
        .as_array()
        .expect("stale_window_functions array");
    assert!(stale.iter().any(|v| v == &selector_hex(SEL_WITHDRAW)));
    assert!(stale.iter().any(|v| v == &selector_hex(SEL_REMOVE_LIQ)));
}

#[test]
fn mapping_base_slot_vs_scalar_slot_distinguished() {
    // A stale mapping base `0x3` must not match a scalar slot `0x3` reader.
    let scalar_reader_code = build_contract(&[
        (
            SEL_WITHDRAW,
            BodySpec::Mutator {
                lock: Some((LockFlavor::Legacy, 1)),
                stale_mapping: Some(3),
                stale_scalar: None,
                strict_cei: false,
            },
        ),
        (SEL_TRANSFER, BodySpec::ScalarReader { slot: 3 }),
    ]);
    let scalar_report = analyze_reentrancy(&scalar_reader_code);
    assert!(scalar_report.safe, "findings: {:?}", scalar_report.findings);
    let withdraw = profile(&scalar_report, SEL_WITHDRAW);
    assert_eq!(
        withdraw.post_call_writes,
        vec![mapping_slot(3, StorageDomain::Legacy)]
    );
    let scalar_reader = profile(&scalar_report, SEL_TRANSFER);
    assert!(
        scalar_reader
            .reads
            .contains(&SlotRef::scalar(3, StorageDomain::Legacy))
    );

    // A matching mapping-base access does produce a finding.
    let mapping_reader_code = build_contract(&[
        (
            SEL_WITHDRAW,
            BodySpec::Mutator {
                lock: Some((LockFlavor::Legacy, 1)),
                stale_mapping: Some(3),
                stale_scalar: None,
                strict_cei: false,
            },
        ),
        (SEL_TRANSFER, BodySpec::UnguardedMappingTarget { base: 3 }),
    ]);
    let mapping_report = analyze_reentrancy(&mapping_reader_code);
    assert_eq!(mapping_report.findings.len(), 1);
    assert_eq!(
        mapping_report.findings[0].kind,
        FindingKind::CrossFunctionReentrancy
    );
}

#[test]
fn lock_unlock_write_excluded_from_stale_window() {
    // A lock release write after CALL must not be treated as a stale-state window shared
    // with another function that happens to touch the lock slot number.
    let code = build_contract(&[
        (
            SEL_WITHDRAW,
            BodySpec::Mutator {
                lock: Some((LockFlavor::Legacy, 1)),
                stale_mapping: Some(3),
                stale_scalar: None,
                strict_cei: false,
            },
        ),
        (SEL_TRANSFER, BodySpec::ScalarReader { slot: 1 }),
    ]);
    let report = analyze_reentrancy(&code);

    assert!(report.safe, "findings: {:?}", report.findings);
    let withdraw = profile(&report, SEL_WITHDRAW);
    assert_eq!(
        withdraw.post_call_writes,
        vec![mapping_slot(3, StorageDomain::Legacy)]
    );
    assert!(
        !withdraw
            .post_call_writes
            .contains(&SlotRef::scalar(1, StorageDomain::Legacy))
    );
    assert!(
        withdraw
            .pre_call_writes
            .contains(&SlotRef::scalar(1, StorageDomain::Legacy))
    );
}

#[test]
fn cross_block_call_then_sstore_is_post_call_write() {
    // CALL in block A jumps backwards to a lower-PC handler block B holding SSTORE(S).
    // Detection must follow CFG reachability, not raw PC order.
    let mut asm = Asm::new();
    let revert = asm.new_label();
    let handler = asm.new_label();
    let mutator = asm.new_label();
    let reader = asm.new_label();
    emit_dispatcher(
        &mut asm,
        &[(SEL_WITHDRAW, mutator), (SEL_TRANSFER, reader)],
        revert,
    );
    asm.define(handler);
    asm.op(0x5b);
    emit_scalar_write(&mut asm, 4, 0);
    asm.op(0x00);
    asm.define(mutator);
    asm.op(0x5b);
    emit_nonpayable_guard(&mut asm);
    emit_call(&mut asm);
    asm.push2_label(handler);
    asm.op(0x56); // JUMP back to the lower-PC write handler
    asm.define(reader);
    asm.op(0x5b);
    emit_nonpayable_guard(&mut asm);
    emit_scalar_read(&mut asm, 4);
    emit_scalar_write(&mut asm, 6, 0);
    asm.op(0x00);
    emit_revert_block(&mut asm, revert);
    let code = asm.finish();

    let report = analyze_reentrancy(&code);
    let withdraw = profile(&report, SEL_WITHDRAW);
    assert!(
        withdraw
            .post_call_writes
            .contains(&SlotRef::scalar(4, StorageDomain::Legacy)),
        "post_call_writes: {:?}",
        withdraw.post_call_writes
    );
    assert!(!report.safe);
    let finding = report
        .findings
        .iter()
        .find(|f| {
            f.entry_selector == selector_hex(SEL_WITHDRAW)
                && f.target_selector == selector_hex(SEL_TRANSFER)
        })
        .expect("cross-block cross-function finding");
    assert_eq!(finding.kind, FindingKind::CrossFunctionReentrancy);
    assert_eq!(finding.severity, Severity::Critical);
    assert_eq!(
        finding.shared_slot,
        SlotRef::scalar(4, StorageDomain::Legacy)
    );
}

#[test]
fn vyper_mapping_order_cross_function_reentrancy() {
    let code = build_contract(&[
        (
            SEL_WITHDRAW,
            BodySpec::VyperMutator {
                lock: Some((LockFlavor::Legacy, 1)),
                base: 3,
            },
        ),
        (SEL_TRANSFER, BodySpec::VyperMappingTarget { base: 3 }),
    ]);
    let report = analyze_reentrancy(&code);

    assert!(!report.safe);
    let withdraw = profile(&report, SEL_WITHDRAW);
    assert_eq!(
        withdraw.post_call_writes,
        vec![mapping_slot(3, StorageDomain::Legacy)]
    );
    let transfer = profile(&report, SEL_TRANSFER);
    assert!(
        transfer
            .reads
            .contains(&mapping_slot(3, StorageDomain::Legacy))
    );
    assert_eq!(report.findings.len(), 1);
    let finding = &report.findings[0];
    assert_eq!(finding.kind, FindingKind::CrossFunctionReentrancy);
    assert_eq!(finding.severity, Severity::Critical);
    assert_eq!(finding.entry_selector, selector_hex(SEL_WITHDRAW));
    assert_eq!(finding.target_selector, selector_hex(SEL_TRANSFER));
    assert_eq!(finding.shared_slot, mapping_slot(3, StorageDomain::Legacy));
}

#[test]
fn view_reading_unrelated_slot_is_not_read_only_reentrancy() {
    let code = build_contract(&[
        (
            SEL_REMOVE_LIQ,
            BodySpec::Mutator {
                lock: Some((LockFlavor::Legacy, 1)),
                stale_mapping: None,
                stale_scalar: Some(4),
                strict_cei: false,
            },
        ),
        (
            SEL_GET_PRICE,
            BodySpec::View {
                check_lock: None,
                scalar_slot: 5,
            },
        ),
    ]);
    let report = analyze_reentrancy(&code);

    assert!(report.safe, "findings: {:?}", report.findings);
    assert!(report.findings.is_empty());
    let view = profile(&report, SEL_GET_PRICE);
    assert!(
        view.reads
            .contains(&SlotRef::scalar(5, StorageDomain::Legacy))
    );
    assert!(
        !view
            .reads
            .contains(&SlotRef::scalar(4, StorageDomain::Legacy))
    );
    assert!(view.checked_lock_slots.is_empty());
}

#[test]
fn inverted_lock_check_does_not_certify_safety() {
    // Entry uses ISZERO(SLOAD(lock)) -> revert (reverts while unlocked): not a valid lock.
    let code = build_contract(&[
        (
            SEL_WITHDRAW,
            BodySpec::InvertedLockMutator {
                lock_slot: 1,
                base: 3,
            },
        ),
        (
            SEL_TRANSFER,
            BodySpec::LockedMappingTarget {
                flavor: LockFlavor::LegacyZeroOne,
                lock_slot: 1,
                base: 3,
            },
        ),
    ]);
    let report = analyze_reentrancy(&code);

    assert!(!report.safe);
    let withdraw = profile(&report, SEL_WITHDRAW);
    assert!(withdraw.lock_slots.is_empty());
    assert!(withdraw.lock_checks.is_empty());
    assert!(
        !report
            .certifications
            .iter()
            .any(|c| c.kind == CertificationKind::SharedLock)
    );
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].kind,
        FindingKind::CrossFunctionReentrancy
    );
    assert_eq!(report.findings[0].severity, Severity::Critical);
    assert_eq!(
        report.findings[0].shared_slot,
        mapping_slot(3, StorageDomain::Legacy)
    );

    // A view with the same inverted check must not certify ReadOnlyReentrancy as safe.
    let view_code = build_contract(&[
        (
            SEL_REMOVE_LIQ,
            BodySpec::Mutator {
                lock: Some((LockFlavor::Legacy, 1)),
                stale_mapping: None,
                stale_scalar: Some(4),
                strict_cei: false,
            },
        ),
        (
            SEL_GET_PRICE,
            BodySpec::InvertedView {
                lock_slot: 1,
                scalar_slot: 4,
            },
        ),
    ]);
    let view_report = analyze_reentrancy(&view_code);
    assert!(!view_report.safe);
    let view = profile(&view_report, SEL_GET_PRICE);
    assert!(view.checked_lock_slots.is_empty());
    assert_eq!(view_report.findings.len(), 1);
    assert_eq!(
        view_report.findings[0].kind,
        FindingKind::ReadOnlyReentrancy
    );
    assert!(
        !view_report
            .certifications
            .iter()
            .any(|c| c.kind == CertificationKind::ViewLockChecked)
    );
}

#[test]
fn lock_check_without_revert_is_not_certified() {
    let code = build_contract(&[
        (
            SEL_WITHDRAW,
            BodySpec::NoRevertGuardMutator {
                lock_slot: 1,
                base: 3,
            },
        ),
        (
            SEL_TRANSFER,
            BodySpec::LockedMappingTarget {
                flavor: LockFlavor::LegacyZeroOne,
                lock_slot: 1,
                base: 3,
            },
        ),
    ]);
    let report = analyze_reentrancy(&code);

    assert!(!report.safe);
    let withdraw = profile(&report, SEL_WITHDRAW);
    assert!(withdraw.lock_slots.is_empty());
    assert!(withdraw.lock_checks.is_empty());
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        report.findings[0].kind,
        FindingKind::CrossFunctionReentrancy
    );
    assert_eq!(report.findings[0].severity, Severity::Critical);
}

#[test]
fn only_owner_gated_target_severity_distinction() {
    let code = build_contract(&[
        (
            SEL_WITHDRAW,
            BodySpec::Mutator {
                lock: Some((LockFlavor::Legacy, 1)),
                stale_mapping: Some(3),
                stale_scalar: None,
                strict_cei: false,
            },
        ),
        (
            SEL_TRANSFER,
            BodySpec::OnlyOwnerMappingTarget {
                owner_slot: 0,
                base: 3,
            },
        ),
        (SEL_APPROVE, BodySpec::UnguardedMappingTarget { base: 3 }),
    ]);
    let report = analyze_reentrancy(&code);

    assert!(!report.safe);
    assert!(profile(&report, SEL_TRANSFER).caller_gated);
    assert!(!profile(&report, SEL_APPROVE).caller_gated);

    let owner_finding = report
        .findings
        .iter()
        .find(|f| f.target_selector == selector_hex(SEL_TRANSFER))
        .expect("onlyOwner target finding");
    assert_eq!(owner_finding.kind, FindingKind::CrossFunctionReentrancy);
    assert_eq!(owner_finding.severity, Severity::High);

    let public_finding = report
        .findings
        .iter()
        .find(|f| f.target_selector == selector_hex(SEL_APPROVE))
        .expect("public target finding");
    assert_eq!(public_finding.kind, FindingKind::CrossFunctionReentrancy);
    assert_eq!(public_finding.severity, Severity::Critical);
}

#[test]
fn lock_value_flavors_certify_shared_lock_and_exclude_unlock_writes() {
    let flavors = [
        (LockFlavor::Legacy, "oz_1_2"),
        (LockFlavor::LegacyZeroOne, "legacy_0_1"),
        (LockFlavor::LegacyVyper, "vyper_2_3"),
        (LockFlavor::Transient, "transient_0_1"),
    ];
    for (flavor, name) in flavors {
        let (locked, unlocked) = lock_values(flavor);
        let code = build_contract(&[
            (
                SEL_WITHDRAW,
                BodySpec::Mutator {
                    lock: Some((flavor, 1)),
                    stale_mapping: Some(3),
                    stale_scalar: None,
                    strict_cei: false,
                },
            ),
            (
                SEL_TRANSFER,
                BodySpec::LockedMappingTarget {
                    flavor,
                    lock_slot: 1,
                    base: 3,
                },
            ),
        ]);
        let report = analyze_reentrancy(&code);
        assert!(report.safe, "flavor {name} findings: {:?}", report.findings);
        let withdraw = profile(&report, SEL_WITHDRAW);
        assert_eq!(withdraw.lock_slots.len(), 1, "flavor {name}");
        let lock = &withdraw.lock_slots[0];
        assert!(lock.held_during_call, "flavor {name}");
        assert!(lock.guard_checked, "flavor {name}");
        assert_eq!(lock.locked_value, locked, "flavor {name}");
        assert_eq!(lock.unlocked_value, unlocked, "flavor {name}");
        assert_eq!(
            withdraw.post_call_writes,
            vec![mapping_slot(3, StorageDomain::Legacy)],
            "flavor {name} leaked unlock write into stale window"
        );
        assert!(report.certifications.iter().any(|c| {
            c.kind == CertificationKind::SharedLock
                && c.selectors == vec![selector_hex(SEL_WITHDRAW), selector_hex(SEL_TRANSFER)]
        }));
    }
}

#[test]
fn ordinary_sload_business_guard_not_lock_check() {
    let code = build_contract(&[
        (
            SEL_REMOVE_LIQ,
            BodySpec::Mutator {
                lock: Some((LockFlavor::Legacy, 1)),
                stale_mapping: None,
                stale_scalar: Some(4),
                strict_cei: false,
            },
        ),
        (
            SEL_GET_PRICE,
            BodySpec::ViewRequireNonZero {
                guard_slot: 2,
                scalar_slot: 4,
            },
        ),
    ]);
    let report = analyze_reentrancy(&code);

    assert!(!report.safe);
    let view = profile(&report, SEL_GET_PRICE);
    assert!(
        view.checked_lock_slots.is_empty(),
        "ordinary SLOAD misclassified: {:?}",
        view.checked_lock_slots
    );
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].kind, FindingKind::ReadOnlyReentrancy);
    assert_eq!(report.findings[0].severity, Severity::High);
}

#[test]
fn staticcall_in_mutator_does_not_trigger_read_only_reentrancy() {
    let code = build_contract(&[
        (SEL_ORACLE_READ, BodySpec::StaticcallWriter { slot: 5 }),
        (
            SEL_GET_PRICE,
            BodySpec::View {
                check_lock: None,
                scalar_slot: 5,
            },
        ),
    ]);
    let report = analyze_reentrancy(&code);

    assert!(report.safe, "findings: {:?}", report.findings);
    assert!(report.findings.is_empty());
    assert!(report.stale_window_functions.is_empty());
    let oracle = profile(&report, SEL_ORACLE_READ);
    assert_eq!(oracle.staticcall_count, 1);
    assert!(oracle.state_changing_call_pcs.is_empty());
    assert!(oracle.post_call_writes.is_empty());
}

#[test]
fn fifty_selector_24kib_stress_test_is_bounded_and_deterministic() {
    let mut specs: Vec<([u8; 4], BodySpec)> = Vec::new();
    for i in 0..25u8 {
        specs.push((
            [0x10, 0x20, 0x30, i],
            BodySpec::Mutator {
                lock: Some((LockFlavor::Legacy, 1)),
                stale_mapping: Some(3 + (i % 5)),
                stale_scalar: None,
                strict_cei: false,
            },
        ));
    }
    for i in 0..25u8 {
        specs.push((
            [0x40, 0x50, 0x60, i],
            BodySpec::UnguardedMappingTarget { base: 3 + (i % 5) },
        ));
    }
    let mut code = build_contract(&specs);
    let target_len = 24 * 1024;
    assert!(code.len() < target_len);
    // Pad after the terminal REVERT block with unreachable PUSH32 zero words.
    while code.len() + 33 <= target_len {
        code.push(0x7f);
        code.extend_from_slice(&[0u8; 32]);
    }
    while code.len() < target_len {
        code.push(0x00);
    }
    assert_eq!(code.len(), target_len);

    let start = Instant::now();
    let report = analyze_reentrancy(&code);
    let elapsed = start.elapsed();
    assert!(
        elapsed.as_secs() < 10,
        "50-selector stress analysis took too long: {elapsed:?}"
    );
    assert_eq!(report.raw_len, target_len);
    assert_eq!(report.function_count, 50);
    assert!(!report.safe);
    assert!(!report.findings.is_empty());

    let json = render_report_json(&report);
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
    assert_eq!(parsed["schema_version"], REPORT_SCHEMA_VERSION);
    assert_eq!(parsed["function_count"], 50);

    let second = analyze_reentrancy(&code);
    assert_eq!(report, second);
    assert_eq!(json, render_report_json(&second));
}

#[test]
fn stack_underflow_bytecode_does_not_panic() {
    // POP/DUP/SWAP/BINOP/TLOAD/TSTORE/CALL on an empty stack must degrade safely.
    let code = vec![
        0x50, 0x80, 0x90, 0x01, 0x15, 0x57, 0x54, 0x55, 0x5c, 0x5d, 0xf1, 0xfa, 0xfd,
    ];
    let report = analyze_reentrancy(&code);
    assert_eq!(report.raw_len, code.len());
    assert_eq!(report, analyze_reentrancy(&code));
    assert_eq!(
        render_report_json(&report),
        render_report_json(&analyze_reentrancy(&code))
    );
}
