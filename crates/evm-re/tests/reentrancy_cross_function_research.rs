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
use std::collections::{BTreeMap, BTreeSet};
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
    slot: SlotRef,
    kind: AccessKind,
    value_u64: Option<u64>,
}

#[derive(Debug, Clone)]
struct BlockLift {
    accesses: Vec<AccessEvent>,
    state_changing_calls: Vec<usize>,
    staticcall_count: usize,
    checked_lock_slots: BTreeSet<SlotRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct LockSlotInfo {
    slot: SlotRef,
    held_during_call: bool,
    acquire_pc: usize,
    release_pc: usize,
    guard_checked: bool,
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
        let entry_held_locks = held_locks(entry);
        let entry_lock_vec = lock_slot_refs(&entry_held_locks);

        for target in &profiles {
            if target.selector == entry.selector {
                continue;
            }
            for shared_slot in &entry.post_call_writes {
                if !target_accesses_slot(target, shared_slot) {
                    continue;
                }

                if is_view_like(&target.mutability) {
                    // Read-only reentrancy: entry mutator has a stale window on shared_slot,
                    // target view reads it without checking entry's held reentrancy lock.
                    let view_checked = entry_held_locks
                        .iter()
                        .find(|lock| target.checked_lock_slots.binary_search(lock).is_ok());
                    if let Some(lock) = view_checked {
                        certifications.insert(Certification {
                            kind: CertificationKind::ViewLockChecked,
                            selectors: vec![entry.selector.clone(), target.selector.clone()],
                            shared_slot: Some(shared_slot.clone()),
                            lock_slot: Some(lock.clone()),
                        });
                    } else {
                        findings.insert(Finding {
                            severity: Severity::High,
                            kind: FindingKind::ReadOnlyReentrancy,
                            entry_selector: entry.selector.clone(),
                            target_selector: target.selector.clone(),
                            shared_slot: shared_slot.clone(),
                            entry_lock_slots: entry_lock_vec.clone(),
                            target_lock_slots: lock_slot_refs(
                                &target.lock_slots.iter().map(|l| l.slot.clone()).collect(),
                            ),
                        });
                    }
                    continue;
                }

                // Cross-function reentrancy between state-mutating functions.
                if entry_held_locks.is_empty() {
                    findings.insert(Finding {
                        severity: Severity::Critical,
                        kind: FindingKind::CrossFunctionReentrancy,
                        entry_selector: entry.selector.clone(),
                        target_selector: target.selector.clone(),
                        shared_slot: shared_slot.clone(),
                        entry_lock_slots: Vec::new(),
                        target_lock_slots: lock_slot_refs(
                            &target.lock_slots.iter().map(|l| l.slot.clone()).collect(),
                        ),
                    });
                    continue;
                }

                let shared_lock = entry_held_locks
                    .iter()
                    .find(|lock| target.lock_slots.iter().any(|l| &l.slot == *lock));
                if let Some(lock) = shared_lock {
                    certifications.insert(Certification {
                        kind: CertificationKind::SharedLock,
                        selectors: vec![entry.selector.clone(), target.selector.clone()],
                        shared_slot: Some(shared_slot.clone()),
                        lock_slot: Some(lock.clone()),
                    });
                } else if !target.lock_slots.is_empty() {
                    findings.insert(Finding {
                        severity: Severity::High,
                        kind: FindingKind::MismatchedReentrancyLocks,
                        entry_selector: entry.selector.clone(),
                        target_selector: target.selector.clone(),
                        shared_slot: shared_slot.clone(),
                        entry_lock_slots: entry_lock_vec.clone(),
                        target_lock_slots: lock_slot_refs(
                            &target.lock_slots.iter().map(|l| l.slot.clone()).collect(),
                        ),
                    });
                } else {
                    findings.insert(Finding {
                        severity: Severity::Critical,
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

fn held_locks(profile: &FunctionProfile) -> BTreeSet<SlotRef> {
    profile
        .lock_slots
        .iter()
        .filter(|l| l.held_during_call)
        .map(|l| l.slot.clone())
        .collect()
}

fn lock_slot_refs(locks: &BTreeSet<SlotRef>) -> Vec<SlotRef> {
    locks.iter().cloned().collect()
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
    let mut accesses: Vec<AccessEvent> = Vec::new();
    let mut call_pcs: BTreeSet<usize> = BTreeSet::new();
    let mut staticcall_count = 0usize;
    let mut checked_lock_slots: BTreeSet<SlotRef> = BTreeSet::new();

    for pc in reachable.into_iter().take(MAX_BLOCKS_PER_FUNCTION) {
        let Some(block) = cfg.blocks.get(&pc) else {
            continue;
        };
        let lift = lift_block(insns, cfg, block);
        accesses.extend(lift.accesses);
        call_pcs.extend(lift.state_changing_calls);
        staticcall_count += lift.staticcall_count;
        checked_lock_slots.extend(lift.checked_lock_slots);
    }
    accesses.sort_by_key(|a| a.pc);

    let reads_events: Vec<&AccessEvent> = accesses
        .iter()
        .filter(|a| a.kind == AccessKind::Read)
        .collect();
    let write_events: Vec<&AccessEvent> = accesses
        .iter()
        .filter(|a| a.kind == AccessKind::Write)
        .collect();

    let lock_slots =
        detect_lock_slots(&reads_events, &write_events, &call_pcs, &checked_lock_slots);
    let lock_set: BTreeSet<SlotRef> = lock_slots.iter().map(|l| l.slot.clone()).collect();

    let first_call = call_pcs.first().copied();
    let mut pre_writes: BTreeSet<SlotRef> = BTreeSet::new();
    let mut post_writes: BTreeSet<SlotRef> = BTreeSet::new();
    for write in &write_events {
        match first_call {
            Some(call_pc) if write.pc > call_pc => {
                // Exclude lock-slot release/unlock writes from the stale-state window.
                if !lock_set.contains(&write.slot) {
                    post_writes.insert(write.slot.clone());
                }
            }
            _ => {
                pre_writes.insert(write.slot.clone());
            }
        }
    }
    let reads: BTreeSet<SlotRef> = reads_events.iter().map(|e| e.slot.clone()).collect();

    FunctionProfile {
        selector: func.selector.clone(),
        entry_pc: func.entry_pc,
        mutability: mutability_label(func.mutability).to_string(),
        reads: reads.into_iter().collect(),
        pre_call_writes: pre_writes.into_iter().collect(),
        post_call_writes: post_writes.into_iter().collect(),
        state_changing_call_pcs: call_pcs.into_iter().collect(),
        staticcall_count,
        lock_slots,
        checked_lock_slots: checked_lock_slots.into_iter().collect(),
    }
}

fn detect_lock_slots(
    reads: &[&AccessEvent],
    writes: &[&AccessEvent],
    call_pcs: &BTreeSet<usize>,
    checked_lock_slots: &BTreeSet<SlotRef>,
) -> Vec<LockSlotInfo> {
    let mut reads_by_slot: BTreeMap<SlotRef, Vec<usize>> = BTreeMap::new();
    for read in reads {
        reads_by_slot
            .entry(read.slot.clone())
            .or_default()
            .push(read.pc);
    }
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
    for (slot, slot_writes) in writes_by_slot {
        let Some(slot_reads) = reads_by_slot.get(&slot) else {
            continue;
        };
        // Acquire: first constant nonzero store to this scalar slot.
        let Some(acquire) = slot_writes
            .iter()
            .find(|w| matches!(w.value_u64, Some(v) if v != 0))
        else {
            continue;
        };
        // A standard reentrancy lock checks its slot before entering (SLOAD/TLOAD guard).
        if !slot_reads.iter().any(|pc| *pc < acquire.pc) {
            continue;
        }
        // Release: a later constant store with a different lock value (e.g. 2 -> 1 or 1 -> 0).
        let Some(release) = slot_writes.iter().find(|w| {
            w.pc > acquire.pc && matches!(w.value_u64, Some(v) if Some(v) != acquire.value_u64)
        }) else {
            continue;
        };
        let held_during_call = call_pcs
            .iter()
            .any(|call_pc| acquire.pc < *call_pc && *call_pc < release.pc);
        out.push(LockSlotInfo {
            slot: slot.clone(),
            held_during_call,
            acquire_pc: acquire.pc,
            release_pc: release.pc,
            guard_checked: checked_lock_slots.contains(&slot),
        });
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
    let mut checked_lock_slots = BTreeSet::new();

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
                if off.as_u64() == Some(0)
                    && size.as_u64() == Some(0x40)
                    && let Some(base) = mem.get(&0x20).and_then(SymExpr::as_u64)
                {
                    let key = mem
                        .get(&0x00)
                        .cloned()
                        .unwrap_or_else(|| SymExpr::Unknown("key".into()));
                    stack.push(SymExpr::MappingSlot {
                        base_slot: base,
                        key: Box::new(key),
                    });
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
                        slot,
                        kind: AccessKind::Write,
                        value_u64: const_u64(&value_expr),
                    });
                }
            }
            0xf1 | 0xf2 | 0xf4 => {
                state_changing_calls.push(insn.pc);
                apply_generic_stack(&mut stack, &mut next_input, insn);
            }
            0xfa => {
                staticcall_count += 1;
                apply_generic_stack(&mut stack, &mut next_input, insn);
            }
            0x57 => {
                let _dest = sym_pop(&mut stack, &mut next_input);
                let cond = sym_pop(&mut stack, &mut next_input);
                let mut lock_reads = BTreeSet::new();
                collect_slot_reads(&cond, &mut lock_reads);
                if !lock_reads.is_empty() && jumpi_branch_reverts(cfg, insns, block) {
                    checked_lock_slots.extend(lock_reads);
                }
            }
            _ => apply_generic_stack(&mut stack, &mut next_input, insn),
        }
    }

    BlockLift {
        accesses,
        state_changing_calls,
        staticcall_count,
        checked_lock_slots,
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

fn collect_slot_reads(expr: &SymExpr, out: &mut BTreeSet<SlotRef>) {
    match expr {
        SymExpr::SLoad(inner) => {
            if let Some(slot) = slot_ref_from_expr(inner, StorageDomain::Legacy) {
                out.insert(slot);
            }
            collect_slot_reads(inner, out);
        }
        SymExpr::TLoad(inner) => {
            if let Some(slot) = slot_ref_from_expr(inner, StorageDomain::Transient) {
                out.insert(slot);
            }
            collect_slot_reads(inner, out);
        }
        SymExpr::BinOp { lhs, rhs, .. } => {
            collect_slot_reads(lhs, out);
            collect_slot_reads(rhs, out);
        }
        SymExpr::UnaryOp { arg, .. } => collect_slot_reads(arg, out),
        SymExpr::MappingSlot { key, .. } => collect_slot_reads(key, out),
        SymExpr::CalldataLoad(inner) | SymExpr::MLoad(inner) => collect_slot_reads(inner, out),
        SymExpr::Keccak256 { offset, size } => {
            collect_slot_reads(offset, out);
            collect_slot_reads(size, out);
        }
        _ => {}
    }
}

fn jumpi_branch_reverts(cfg: &ControlFlowGraph, insns: &[Instruction], block: &BasicBlock) -> bool {
    let targets: Vec<usize> = block
        .edges
        .iter()
        .filter(|e| {
            matches!(
                e.kind,
                EdgeKind::ConditionalJumpTrue | EdgeKind::ConditionalJumpFalse
            )
        })
        .map(|e| e.target_pc)
        .collect();
    targets
        .into_iter()
        .any(|target| block_reverts_within_one_hop(cfg, insns, target))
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
    Legacy,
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

fn emit_lock_guard(asm: &mut Asm, flavor: LockFlavor, slot: u8, revert_label: usize) {
    match flavor {
        LockFlavor::Legacy => {
            asm.push1(slot);
            asm.op(0x54); // SLOAD
            asm.push1(0x02);
            asm.op(0x14); // EQ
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
        LockFlavor::Legacy => emit_scalar_write(asm, slot, value),
        LockFlavor::Transient => emit_tstore(asm, slot, value),
    }
}

fn emit_lock_release(asm: &mut Asm, flavor: LockFlavor, slot: u8, value: u64) {
    match flavor {
        LockFlavor::Legacy => emit_scalar_write(asm, slot, value),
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
