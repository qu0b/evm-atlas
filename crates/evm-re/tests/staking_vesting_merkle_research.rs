//! Stage-3 research prototype: standalone security auditor for Merkle distributors,
//! staking reward pools, and token vesting schedules.
//!
//! This file intentionally lives under `tests/` and uses only public `evm-re` APIs so it can
//! land without touching any production source file. The analysis is static, offline, bounded,
//! and deterministic.

use evm_re::cfg::{BasicBlock, ControlFlowGraph, EdgeKind};
use evm_re::disasm::{Instruction, disassemble};
use evm_re::keccak256_hex;
use evm_re::metadata::strip_metadata;
use evm_re::selector::analyze_dispatch_and_events;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use tiny_keccak::{Hasher, Keccak};

// Exact 4-byte keccak256 selectors (verified in `selectors_match_keccak256`).
const SEL_CLAIM: &str = "0x2e7ba6ef"; // claim(uint256,address,uint256,bytes32[])
const SEL_SET_MERKLE_ROOT: &str = "0x7cb64759"; // setMerkleRoot(bytes32)
const SEL_STAKE: &str = "0xa694fc3a"; // stake(uint256)
const SEL_WITHDRAW: &str = "0x2e1a7d4d"; // withdraw(uint256)
const SEL_GET_REWARD: &str = "0x3d18b912"; // getReward()
const SEL_EXIT: &str = "0xe9fad8ee"; // exit()
const SEL_RELEASE_ADDRESS: &str = "0x19165587"; // release(address)
const SEL_RELEASE: &str = "0x86d1a69f"; // release()
const SEL_VESTED_AMOUNT_ADDRESS: &str = "0x384711cc"; // vestedAmount(address)
const SEL_VESTED_AMOUNT_TS: &str = "0x810ec23b"; // vestedAmount(address,uint64)

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProtocolKind {
    MerkleDistributor,
    StakingRewards,
    TokenVesting,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Info,
}

impl Severity {
    fn rank(self) -> u8 {
        match self {
            Severity::Critical => 0,
            Severity::High => 1,
            Severity::Medium => 2,
            Severity::Info => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub severity: Severity,
    pub code: String,
    pub message: String,
    pub pc: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum DoubleClaimStatus {
    #[default]
    NotApplicable,
    Safe,
    MissingGuard,
    AfterTransfer,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MerkleSummary {
    pub proof_loops: usize,
    pub root_check: bool,
    pub root_slot: Option<u64>,
    pub double_claim_status: DoubleClaimStatus,
    pub claim_state_before_call: bool,
    pub claim_state_after_call: bool,
    pub mutable_root_setter: bool,
    pub reentrancy_locked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StakingSummary {
    pub timestamp_accrual: bool,
    pub reentrancy_lock: bool,
    pub reward_cei: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VestingSummary {
    pub release_time_check: bool,
    pub cliff_or_linear_check: bool,
    pub vested_amount_present: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityReport {
    pub protocol: ProtocolKind,
    pub codehash: String,
    pub selectors: Vec<String>,
    pub merkle: MerkleSummary,
    pub staking: StakingSummary,
    pub vesting: VestingSummary,
    pub findings: Vec<Finding>,
}

impl SecurityReport {
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("security report is serializable")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum SlotId {
    Static(u64),
    Mapping(u64),
    TransientStatic(u64),
    TransientMapping(u64),
    Dynamic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum TimeKind {
    Timestamp,
    BlockNumber,
}

#[derive(Debug, Clone)]
enum Val {
    ConstU64(u64),
    ConstWord,
    Caller,
    Time(TimeKind),
    TimeExpr(TimeKind),
    TimeCmp(TimeKind),
    Sload(SlotId),
    Tload(SlotId),
    MappingSlot {
        base: u64,
        #[allow(dead_code)]
        key: Box<Val>,
    },
    Keccak,
    Masked(Box<Val>),
    IsZero(Box<Val>),
    Eq(Box<Val>, Box<Val>),
    Unknown,
}

#[derive(Debug, Clone)]
enum Op {
    Sstore { pc: usize, slot: SlotId },
    Tstore { pc: usize, slot: SlotId },
    Call { pc: usize },
    Keccak,
}

struct SimResult {
    ops: Vec<Op>,
    branch_conditions: Vec<(usize, Val)>,
    has_time_math: bool,
}

#[derive(Debug, Clone)]
struct SstoreInfo {
    pc: usize,
    slot: SlotId,
}

fn pop_val(stack: &mut Vec<Val>) -> Val {
    stack.pop().unwrap_or(Val::Unknown)
}

fn slot_from_val(v: &Val) -> SlotId {
    match v {
        Val::ConstU64(n) => SlotId::Static(*n),
        Val::MappingSlot { base, .. } => SlotId::Mapping(*base),
        _ => SlotId::Dynamic,
    }
}

fn transient_slot_from_val(v: &Val) -> SlotId {
    match v {
        Val::ConstU64(n) => SlotId::TransientStatic(*n),
        Val::MappingSlot { base, .. } => SlotId::TransientMapping(*base),
        _ => SlotId::Dynamic,
    }
}

fn time_kind_of(v: &Val) -> Option<TimeKind> {
    match v {
        Val::Time(k) | Val::TimeExpr(k) | Val::TimeCmp(k) => Some(*k),
        Val::IsZero(inner) | Val::Masked(inner) => time_kind_of(inner),
        Val::Eq(a, b) => time_kind_of(a).or_else(|| time_kind_of(b)),
        _ => None,
    }
}

fn contains_time_cmp(v: &Val) -> bool {
    match v {
        Val::TimeCmp(_) => true,
        Val::IsZero(inner) | Val::Masked(inner) => contains_time_cmp(inner),
        Val::Eq(a, b) => contains_time_cmp(a) || contains_time_cmp(b),
        _ => false,
    }
}

fn contains_keccak(v: &Val) -> bool {
    match v {
        Val::Keccak => true,
        Val::IsZero(inner) | Val::Masked(inner) => contains_keccak(inner),
        Val::Eq(a, b) => contains_keccak(a) || contains_keccak(b),
        _ => false,
    }
}

fn direct_slot(v: &Val) -> Option<SlotId> {
    match v {
        Val::Sload(slot) | Val::Tload(slot) => Some(slot.clone()),
        _ => None,
    }
}

fn maskable_source(v: &Val) -> bool {
    matches!(
        v,
        Val::Sload(_)
            | Val::Tload(_)
            | Val::Masked(_)
            | Val::Time(_)
            | Val::TimeExpr(_)
            | Val::TimeCmp(_)
    )
}

fn simulate_block(insns: &[Instruction], blk: &BasicBlock) -> SimResult {
    let mut stack: Vec<Val> = Vec::new();
    let mut mem: BTreeMap<u64, Val> = BTreeMap::new();
    let mut ops = Vec::new();
    let mut branch_conditions = Vec::new();
    let mut has_time_math = false;

    for insn in &insns[blk.insn_start..blk.insn_end] {
        let pc = insn.pc;
        match insn.opcode.byte {
            0x5f => stack.push(Val::ConstU64(0)),
            0x60..=0x7f => {
                let val = if insn.immediate.len() <= 8 {
                    match insn.imm_as_u64() {
                        Some(v) => Val::ConstU64(v),
                        None => Val::ConstWord,
                    }
                } else {
                    Val::ConstWord
                };
                stack.push(val);
            }
            0x80..=0x8f => {
                let depth = (insn.opcode.byte - 0x80) as usize;
                let v = if stack.len() > depth {
                    stack[stack.len() - 1 - depth].clone()
                } else {
                    Val::Unknown
                };
                stack.push(v);
            }
            0x90..=0x9f => {
                let depth = (insn.opcode.byte - 0x90 + 1) as usize;
                if stack.len() > depth {
                    let top = stack.len() - 1;
                    stack.swap(top, top - depth);
                }
            }
            0x50 => {
                let _ = pop_val(&mut stack);
            }
            0x33 => {
                stack.push(Val::Caller);
            }
            0x42 => {
                stack.push(Val::Time(TimeKind::Timestamp));
            }
            0x43 => {
                stack.push(Val::Time(TimeKind::BlockNumber));
            }
            0x15 => {
                let a = pop_val(&mut stack);
                stack.push(Val::IsZero(Box::new(a)));
            }
            0x14 => {
                let a = pop_val(&mut stack);
                let b = pop_val(&mut stack);
                if let Some(kind) = time_kind_of(&a).or_else(|| time_kind_of(&b)) {
                    stack.push(Val::TimeCmp(kind));
                } else {
                    stack.push(Val::Eq(Box::new(a), Box::new(b)));
                }
            }
            0x10..=0x13 => {
                let a = pop_val(&mut stack);
                let b = pop_val(&mut stack);
                if let Some(kind) = time_kind_of(&a).or_else(|| time_kind_of(&b)) {
                    stack.push(Val::TimeCmp(kind));
                } else {
                    stack.push(Val::Unknown);
                }
            }
            0x01 | 0x02 | 0x03 | 0x04 | 0x06 | 0x0a => {
                let a = pop_val(&mut stack);
                let b = pop_val(&mut stack);
                if let Some(kind) = time_kind_of(&a).or_else(|| time_kind_of(&b)) {
                    has_time_math = true;
                    stack.push(Val::TimeExpr(kind));
                } else {
                    stack.push(Val::Unknown);
                }
            }
            0x1b..=0x1d => {
                let a = pop_val(&mut stack);
                let b = pop_val(&mut stack);
                if let Some(kind) = time_kind_of(&a).or_else(|| time_kind_of(&b)) {
                    has_time_math = true;
                    stack.push(Val::TimeExpr(kind));
                } else {
                    stack.push(Val::Unknown);
                }
            }
            0x16 => {
                let a = pop_val(&mut stack);
                let b = pop_val(&mut stack);
                let base = if maskable_source(&a) {
                    Some(a)
                } else if maskable_source(&b) {
                    Some(b)
                } else {
                    None
                };
                stack.push(match base {
                    Some(v) => Val::Masked(Box::new(v)),
                    None => Val::Unknown,
                });
            }
            0x17 | 0x18 => {
                let a = pop_val(&mut stack);
                let b = pop_val(&mut stack);
                if let Some(kind) = time_kind_of(&a).or_else(|| time_kind_of(&b)) {
                    has_time_math = true;
                    stack.push(Val::TimeExpr(kind));
                } else {
                    stack.push(Val::Unknown);
                }
            }
            0x51 => {
                let off = pop_val(&mut stack);
                let v = match off {
                    Val::ConstU64(o) => mem.get(&o).cloned().unwrap_or(Val::Unknown),
                    _ => Val::Unknown,
                };
                stack.push(v);
            }
            0x52 => {
                let off = pop_val(&mut stack);
                let val = pop_val(&mut stack);
                if let Val::ConstU64(o) = off {
                    mem.insert(o, val);
                }
            }
            0x20 => {
                let off = pop_val(&mut stack);
                let size = pop_val(&mut stack);
                ops.push(Op::Keccak);
                let mapping = match (&off, &size) {
                    (Val::ConstU64(0), Val::ConstU64(0x40)) => match mem.get(&0x20) {
                        Some(Val::ConstU64(base)) => Some(Val::MappingSlot {
                            base: *base,
                            key: Box::new(mem.get(&0).cloned().unwrap_or(Val::Unknown)),
                        }),
                        _ => None,
                    },
                    _ => None,
                };
                stack.push(mapping.unwrap_or(Val::Keccak));
            }
            0x54 => {
                let slot_val = pop_val(&mut stack);
                let slot = slot_from_val(&slot_val);
                stack.push(Val::Sload(slot));
            }
            0x55 => {
                let slot_val = pop_val(&mut stack);
                let _value_val = pop_val(&mut stack);
                let slot = slot_from_val(&slot_val);
                ops.push(Op::Sstore { pc, slot });
            }
            0x5c => {
                let slot_val = pop_val(&mut stack);
                let slot = transient_slot_from_val(&slot_val);
                stack.push(Val::Tload(slot));
            }
            0x5d => {
                let slot_val = pop_val(&mut stack);
                let _value_val = pop_val(&mut stack);
                let slot = transient_slot_from_val(&slot_val);
                ops.push(Op::Tstore { pc, slot });
            }
            0x57 => {
                let _dest = pop_val(&mut stack);
                let cond = pop_val(&mut stack);
                branch_conditions.push((pc, cond));
            }
            0x56 => {
                let _dest = pop_val(&mut stack);
            }
            0xf1 | 0xf2 => {
                for _ in 0..7 {
                    let _ = pop_val(&mut stack);
                }
                ops.push(Op::Call { pc });
                stack.push(Val::Unknown);
            }
            0xfa | 0xf4 => {
                for _ in 0..6 {
                    let _ = pop_val(&mut stack);
                }
                stack.push(Val::Unknown);
            }
            _ => {
                for _ in 0..insn.opcode.inputs {
                    let _ = pop_val(&mut stack);
                }
                for _ in 0..insn.opcode.outputs {
                    stack.push(Val::Unknown);
                }
            }
        }
    }

    SimResult {
        ops,
        branch_conditions,
        has_time_math,
    }
}

fn edge_kind_reaches_revert(cfg: &ControlFlowGraph, blk: &BasicBlock, kind: EdgeKind) -> bool {
    blk.edges.iter().filter(|e| e.kind == kind).any(|edge| {
        cfg.blocks.get(&edge.target_pc).is_some_and(|target| {
            target.ends_with_revert
                || (target.edges.len() == 1
                    && target.edges.iter().all(|next| {
                        cfg.blocks
                            .get(&next.target_pc)
                            .is_some_and(|t| t.ends_with_revert)
                    }))
        })
    })
}

fn block_revert_direction(cfg: &ControlFlowGraph, blk: &BasicBlock) -> Option<bool> {
    let true_reverts = edge_kind_reaches_revert(cfg, blk, EdgeKind::ConditionalJumpTrue);
    let false_reverts = edge_kind_reaches_revert(cfg, blk, EdgeKind::ConditionalJumpFalse);
    match (true_reverts, false_reverts) {
        (true, false) => Some(true),
        (false, true) => Some(false),
        _ => None,
    }
}

fn peel_condition(v: &Val) -> (usize, &Val) {
    let mut parity = 0usize;
    let mut cur = v;
    loop {
        match cur {
            Val::IsZero(inner) => {
                parity ^= 1;
                cur = inner;
            }
            Val::Masked(inner) => {
                cur = inner;
            }
            _ => break,
        }
    }
    (parity, cur)
}

fn positive_guard_slot(cond: &Val) -> Option<SlotId> {
    let (parity, base) = peel_condition(cond);
    if let Some(slot) = direct_slot(base) {
        if parity == 0 {
            return Some(slot);
        }
        return None;
    }
    if parity == 1
        && let Val::Eq(a, b) = base
    {
        if let Some(slot) = direct_slot(a.as_ref())
            && matches!(b.as_ref(), Val::ConstU64(0))
        {
            return Some(slot);
        }
        if let Some(slot) = direct_slot(b.as_ref())
            && matches!(a.as_ref(), Val::ConstU64(0))
        {
            return Some(slot);
        }
    }
    None
}

fn collect_condition_slots(v: &Val, out: &mut BTreeSet<SlotId>) {
    match v {
        Val::Sload(slot) | Val::Tload(slot) => {
            out.insert(slot.clone());
        }
        Val::IsZero(inner) | Val::Masked(inner) => collect_condition_slots(inner, out),
        Val::Eq(a, b) => {
            collect_condition_slots(a, out);
            collect_condition_slots(b, out);
        }
        _ => {}
    }
}

fn caller_guard_info(cond: &Val) -> Option<Option<SlotId>> {
    let (parity, base) = peel_condition(cond);
    if parity != 1 {
        return None;
    }
    let Val::Eq(a, b) = base else {
        return None;
    };
    let a_caller = matches!(a.as_ref(), Val::Caller);
    let b_caller = matches!(b.as_ref(), Val::Caller);
    if !a_caller && !b_caller {
        return None;
    }
    let other = if a_caller { b.as_ref() } else { a.as_ref() };
    let slot = match other {
        Val::Sload(slot) | Val::Tload(slot) => Some(slot.clone()),
        _ => None,
    };
    Some(slot)
}

fn root_check_info(cond: &Val) -> Option<Option<SlotId>> {
    let (parity, base) = peel_condition(cond);
    if parity != 1 {
        return None;
    }
    let Val::Eq(a, b) = base else {
        return None;
    };
    let a = a.as_ref();
    let b = b.as_ref();
    let other = if contains_keccak(a) {
        b
    } else if contains_keccak(b) {
        a
    } else {
        return None;
    };
    match other {
        Val::ConstWord | Val::ConstU64(_) => Some(None),
        Val::Sload(slot) | Val::Tload(slot) => Some(Some(slot.clone())),
        _ => None,
    }
}

struct BlockFacts {
    start_pc: usize,
    ops: Vec<Op>,
    has_timestamp: bool,
    has_calldata: bool,
    has_time_math: bool,
    has_time_guard: bool,
    guarded_sloads: Vec<(usize, SlotId)>,
    guard_loaded_slots: Vec<(usize, SlotId)>,
    root_check: bool,
    root_slots: Vec<SlotId>,
    caller_guard: bool,
    caller_guard_slots: Vec<SlotId>,
}

fn analyze_block(insns: &[Instruction], cfg: &ControlFlowGraph, blk: &BasicBlock) -> BlockFacts {
    let sim = simulate_block(insns, blk);
    let slice = &insns[blk.insn_start..blk.insn_end];
    let has_timestamp = slice.iter().any(|i| i.opcode.byte == 0x42);
    let has_calldata = slice.iter().any(|i| matches!(i.opcode.byte, 0x35 | 0x36));
    let has_time_math = sim.has_time_math;

    let mut guarded_sloads = Vec::new();
    let mut guard_loaded_slots = Vec::new();
    let mut root_check = false;
    let mut root_slots = Vec::new();
    let mut caller_guard = false;
    let mut caller_guard_slots = Vec::new();
    let mut has_time_guard = false;

    let ends_jumpi = slice.last().is_some_and(|i| i.opcode.byte == 0x57);
    if ends_jumpi
        && let Some(last_pc) = slice.last().map(|i| i.pc)
        && let Some((_, cond)) = sim
            .branch_conditions
            .iter()
            .rev()
            .find(|(pc, _)| *pc == last_pc)
        && let Some(revert_on_true) = block_revert_direction(cfg, blk)
    {
        let revert_cond = if revert_on_true {
            cond.clone()
        } else {
            Val::IsZero(Box::new(cond.clone()))
        };
        let mut slots = BTreeSet::new();
        collect_condition_slots(&revert_cond, &mut slots);
        for slot in slots {
            guard_loaded_slots.push((last_pc, slot));
        }
        if contains_time_cmp(&revert_cond) {
            has_time_guard = true;
        }
        if let Some(slot) = positive_guard_slot(&revert_cond) {
            guarded_sloads.push((last_pc, slot));
        }
        if let Some(slot_opt) = caller_guard_info(&revert_cond) {
            caller_guard = true;
            if let Some(slot) = slot_opt {
                caller_guard_slots.push(slot);
            }
        } else if let Some(slot_opt) = root_check_info(&revert_cond) {
            root_check = true;
            if let Some(slot) = slot_opt {
                root_slots.push(slot);
            }
        }
    }

    BlockFacts {
        start_pc: blk.start_pc,
        ops: sim.ops,
        has_timestamp,
        has_calldata,
        has_time_math,
        has_time_guard,
        guarded_sloads,
        guard_loaded_slots,
        root_check,
        root_slots,
        caller_guard,
        caller_guard_slots,
    }
}

struct FunctionFacts {
    selector: String,
    entry_pc: usize,
    proof_loops: usize,
    root_check: bool,
    root_slots: BTreeSet<SlotId>,
    guarded_sload_slots: Vec<(usize, SlotId)>,
    owner_slots: BTreeSet<SlotId>,
    caller_guard_pc: Option<usize>,
    calls: Vec<usize>,
    sstores: Vec<SstoreInfo>,
    block_ops: BTreeMap<usize, Vec<Op>>,
    lock_slots: BTreeSet<SlotId>,
    has_timestamp: bool,
    has_time_math: bool,
    has_time_guard: bool,
    has_call: bool,
}

fn block_reaches(
    cfg: &ControlFlowGraph,
    reachable: &BTreeSet<usize>,
    start: usize,
    goal: usize,
) -> bool {
    let mut seen = BTreeSet::new();
    let mut stack = vec![start];
    while let Some(pc) = stack.pop() {
        if pc == goal {
            return true;
        }
        if !seen.insert(pc) || seen.len() > 512 {
            continue;
        }
        let Some(blk) = cfg.blocks.get(&pc) else {
            continue;
        };
        for edge in &blk.edges {
            if reachable.contains(&edge.target_pc) {
                stack.push(edge.target_pc);
            }
        }
    }
    false
}

fn analyze_function(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    entry_pc: usize,
    selector: String,
) -> FunctionFacts {
    let reachable = cfg.reachable_from(entry_pc, 4096);
    let mut facts_by_pc: BTreeMap<usize, BlockFacts> = BTreeMap::new();
    for &pc in &reachable {
        if let Some(blk) = cfg.blocks.get(&pc) {
            facts_by_pc.insert(pc, analyze_block(insns, cfg, blk));
        }
    }

    let ops: Vec<Op> = facts_by_pc
        .values()
        .flat_map(|block| block.ops.iter().cloned())
        .collect();

    let has_calldata = facts_by_pc.values().any(|b| b.has_calldata);
    let mut loop_headers = BTreeSet::new();
    for &pc in &reachable {
        let Some(blk) = cfg.blocks.get(&pc) else {
            continue;
        };
        for edge in &blk.edges {
            if reachable.contains(&edge.target_pc)
                && edge.target_pc <= blk.start_pc
                && (edge.target_pc == blk.start_pc
                    || block_reaches(cfg, &reachable, edge.target_pc, blk.start_pc))
            {
                let has_keccak = facts_by_pc.iter().any(|(&start, facts)| {
                    start >= edge.target_pc
                        && start <= blk.start_pc
                        && facts.ops.iter().any(|op| matches!(op, Op::Keccak))
                });
                if has_keccak {
                    loop_headers.insert(edge.target_pc);
                }
            }
        }
    }
    let proof_loops = if has_calldata { loop_headers.len() } else { 0 };

    let mut root_check = false;
    let mut root_slots = BTreeSet::new();
    let mut guarded_sload_slots = Vec::new();
    let mut guard_loaded_slots = Vec::new();
    let mut owner_slots = BTreeSet::new();
    let mut caller_guard_pc: Option<usize> = None;
    let mut has_timestamp = false;
    let mut has_time_math = false;
    let mut has_time_guard = false;

    for facts in facts_by_pc.values() {
        root_check |= facts.root_check;
        for slot in &facts.root_slots {
            root_slots.insert(slot.clone());
        }
        guarded_sload_slots.extend(facts.guarded_sloads.iter().cloned());
        guard_loaded_slots.extend(facts.guard_loaded_slots.iter().cloned());
        if facts.caller_guard {
            caller_guard_pc = Some(match caller_guard_pc {
                Some(pc) => pc.min(facts.start_pc),
                None => facts.start_pc,
            });
            for slot in &facts.caller_guard_slots {
                owner_slots.insert(slot.clone());
            }
        }
        has_timestamp |= facts.has_timestamp;
        has_time_math |= facts.has_time_math;
        has_time_guard |= facts.has_time_guard;
    }

    let block_ops: BTreeMap<usize, Vec<Op>> = facts_by_pc
        .iter()
        .map(|(&pc, facts)| (pc, facts.ops.clone()))
        .collect();

    let calls: Vec<usize> = ops
        .iter()
        .filter_map(|op| match op {
            Op::Call { pc } => Some(*pc),
            _ => None,
        })
        .collect();
    let mut calls_sorted = calls;
    calls_sorted.sort_unstable();

    let sstores: Vec<SstoreInfo> = ops
        .iter()
        .filter_map(|op| match op {
            Op::Sstore { pc, slot } => Some(SstoreInfo {
                pc: *pc,
                slot: slot.clone(),
            }),
            _ => None,
        })
        .collect();

    let tstores: Vec<SstoreInfo> = ops
        .iter()
        .filter_map(|op| match op {
            Op::Tstore { pc, slot } => Some(SstoreInfo {
                pc: *pc,
                slot: slot.clone(),
            }),
            _ => None,
        })
        .collect();

    let mut lock_slots = BTreeSet::new();
    if let (Some(&first_call), Some(&last_call)) = (calls_sorted.first(), calls_sorted.last()) {
        let guard_slots: BTreeSet<SlotId> = guard_loaded_slots
            .iter()
            .map(|(_, slot)| slot.clone())
            .filter(|slot| *slot != SlotId::Dynamic)
            .collect();
        for slot in guard_slots {
            let has_before = sstores
                .iter()
                .chain(tstores.iter())
                .any(|s| s.slot == slot && s.pc < first_call);
            let has_after = sstores
                .iter()
                .chain(tstores.iter())
                .any(|s| s.slot == slot && s.pc > last_call);
            if has_before && has_after {
                lock_slots.insert(slot);
            }
        }
    }

    let has_call = !calls_sorted.is_empty();
    FunctionFacts {
        selector,
        entry_pc,
        proof_loops,
        root_check,
        root_slots,
        guarded_sload_slots,
        owner_slots,
        caller_guard_pc,
        calls: calls_sorted,
        sstores,
        block_ops,
        lock_slots,
        has_timestamp,
        has_time_math,
        has_time_guard,
        has_call,
    }
}

fn post_call_sstore_pc(
    cfg: &ControlFlowGraph,
    reachable: &BTreeSet<usize>,
    block_ops: &BTreeMap<usize, Vec<Op>>,
    call_pc: usize,
    lock_slots: &BTreeSet<SlotId>,
) -> Option<usize> {
    let (&call_block_pc, call_block_ops) = block_ops.iter().find(|(_, ops)| {
        ops.iter()
            .any(|op| matches!(op, Op::Call { pc } if *pc == call_pc))
    })?;

    let mut best: Option<usize> = None;
    for op in call_block_ops {
        if let Op::Sstore { pc, slot } = op
            && *pc > call_pc
            && !lock_slots.contains(slot)
        {
            best = Some(match best {
                Some(existing) => existing.min(*pc),
                None => *pc,
            });
        }
    }

    let mut seen = BTreeSet::new();
    let mut stack = Vec::new();
    if let Some(blk) = cfg.blocks.get(&call_block_pc) {
        for edge in &blk.edges {
            if reachable.contains(&edge.target_pc) {
                stack.push(edge.target_pc);
            }
        }
    }
    while let Some(bpc) = stack.pop() {
        if !seen.insert(bpc) || seen.len() > 512 {
            continue;
        }
        if let Some(ops) = block_ops.get(&bpc) {
            for op in ops {
                if let Op::Sstore { pc, slot } = op
                    && !lock_slots.contains(slot)
                {
                    best = Some(match best {
                        Some(existing) => existing.min(*pc),
                        None => *pc,
                    });
                }
            }
        }
        if let Some(blk) = cfg.blocks.get(&bpc) {
            for edge in &blk.edges {
                if reachable.contains(&edge.target_pc) {
                    stack.push(edge.target_pc);
                }
            }
        }
    }
    best
}

fn is_staking_selector(selector: &str) -> bool {
    matches!(
        selector,
        SEL_STAKE | SEL_WITHDRAW | SEL_GET_REWARD | SEL_EXIT
    )
}

fn is_release_selector(selector: &str) -> bool {
    matches!(selector, SEL_RELEASE_ADDRESS | SEL_RELEASE)
}

fn is_vesting_selector(selector: &str) -> bool {
    is_release_selector(selector)
        || matches!(selector, SEL_VESTED_AMOUNT_ADDRESS | SEL_VESTED_AMOUNT_TS)
}

/// Analyze runtime bytecode for Merkle-distributor, Synthetix-style staking, and token-vesting
/// security properties. Never panics on malformed/truncated bytecode.
pub fn analyze_security(raw_bytecode: &[u8]) -> SecurityReport {
    let (exec_code, _metadata) = strip_metadata(raw_bytecode);
    let insns = disassemble(exec_code);
    let cfg = ControlFlowGraph::build(&insns);
    let dispatch = analyze_dispatch_and_events(&insns, &cfg);

    let mut selectors: Vec<String> = dispatch
        .functions
        .iter()
        .map(|f| f.selector.clone())
        .collect();
    selectors.sort();
    selectors.dedup();

    let funcs: Vec<FunctionFacts> = dispatch
        .functions
        .iter()
        .map(|f| analyze_function(&insns, &cfg, f.entry_pc, f.selector.clone()))
        .collect();

    let claim_funcs: Vec<&FunctionFacts> = funcs.iter().filter(|f| f.proof_loops > 0).collect();
    let proof_loops: usize = funcs.iter().map(|f| f.proof_loops).sum();

    let mut root_check = false;
    let mut root_slots = BTreeSet::new();
    for func in &claim_funcs {
        root_check |= func.root_check;
        for slot in &func.root_slots {
            root_slots.insert(slot.clone());
        }
    }

    let staking_selector_count = selectors
        .iter()
        .filter(|s| is_staking_selector(s.as_str()))
        .count();
    let has_stake = selectors.iter().any(|s| s == SEL_STAKE);
    let has_get_reward = selectors.iter().any(|s| s == SEL_GET_REWARD);
    let is_staking = staking_selector_count >= 2 && (has_stake || has_get_reward);
    let has_vesting = selectors.iter().any(|s| is_vesting_selector(s.as_str()));

    let protocol = if proof_loops > 0 {
        ProtocolKind::MerkleDistributor
    } else if is_staking {
        ProtocolKind::StakingRewards
    } else if has_vesting {
        ProtocolKind::TokenVesting
    } else {
        ProtocolKind::Other
    };

    let mut findings: Vec<Finding> = Vec::new();
    let mut merkle = MerkleSummary::default();
    let mut staking = StakingSummary::default();
    let mut vesting = VestingSummary::default();

    if protocol == ProtocolKind::MerkleDistributor {
        merkle.proof_loops = proof_loops;
        merkle.root_check = root_check;
        merkle.root_slot = root_slots.iter().find_map(|slot| match slot {
            SlotId::Static(n) => Some(*n),
            _ => None,
        });

        let mut status = DoubleClaimStatus::Safe;
        for func in &claim_funcs {
            let locked = !func.lock_slots.is_empty();
            merkle.reentrancy_locked |= locked;
            let (Some(&first_call), Some(_last_call)) = (func.calls.first(), func.calls.last())
            else {
                continue;
            };

            let mut guard_pcs: BTreeMap<SlotId, usize> = BTreeMap::new();
            for (pc, slot) in &func.guarded_sload_slots {
                if *slot == SlotId::Dynamic
                    || func.root_slots.contains(slot)
                    || func.owner_slots.contains(slot)
                    || func.lock_slots.contains(slot)
                {
                    continue;
                }
                guard_pcs
                    .entry(slot.clone())
                    .and_modify(|existing| *existing = (*existing).min(*pc))
                    .or_insert(*pc);
            }
            let checked_before: BTreeMap<SlotId, usize> = guard_pcs
                .into_iter()
                .filter(|(_, pc)| *pc < first_call)
                .collect();

            let mut set_before = false;
            let mut set_after: Option<usize> = None;
            for (slot, guard_pc) in &checked_before {
                for ss in &func.sstores {
                    if &ss.slot != slot || func.lock_slots.contains(&ss.slot) {
                        continue;
                    }
                    if ss.pc < first_call && ss.pc > *guard_pc {
                        set_before = true;
                    }
                    if ss.pc > first_call {
                        set_after = Some(match set_after {
                            Some(existing) => existing.min(ss.pc),
                            None => ss.pc,
                        });
                    }
                }
            }
            merkle.claim_state_before_call |= set_before;
            merkle.claim_state_after_call |= set_after.is_some();

            let func_status;
            if !checked_before.is_empty() && set_before {
                // Claim state is checked and marked before the outbound transfer.
                func_status = DoubleClaimStatus::Safe;
            } else if !checked_before.is_empty() && set_after.is_some() {
                func_status = DoubleClaimStatus::AfterTransfer;
                if !locked {
                    findings.push(Finding {
                        severity: Severity::High,
                        code: "ClaimStateAfterTransfer".to_string(),
                        message: format!(
                            "claim function {} marks claimed state after outbound CALL without reentrancy lock",
                            func.selector
                        ),
                        pc: set_after,
                    });
                }
            } else {
                func_status = DoubleClaimStatus::MissingGuard;
                findings.push(Finding {
                    severity: Severity::Critical,
                    code: "MissingDoubleClaimGuard".to_string(),
                    message: format!(
                        "claim function {} has no claimed bitmap/mapping SLOAD check + SSTORE before outbound CALL",
                        func.selector
                    ),
                    pc: Some(first_call),
                });
            }
            let rank = |s: DoubleClaimStatus| match s {
                DoubleClaimStatus::NotApplicable => 0u8,
                DoubleClaimStatus::Safe => 1,
                DoubleClaimStatus::AfterTransfer => 2,
                DoubleClaimStatus::MissingGuard => 3,
            };
            if rank(func_status) > rank(status) {
                status = func_status;
            }
        }
        merkle.double_claim_status = status;

        let mut setter_found = false;
        for func in &funcs {
            let writes_root_slot = func
                .sstores
                .iter()
                .any(|ss| matches!(ss.slot, SlotId::Static(_)) && root_slots.contains(&ss.slot));
            let is_setter = func.selector == SEL_SET_MERKLE_ROOT
                || (writes_root_slot && func.proof_loops == 0 && !func.has_call);
            if !is_setter {
                continue;
            }
            setter_found = true;
            let first_sstore = func.sstores.iter().map(|ss| ss.pc).min();
            let owner_guarded = match (func.caller_guard_pc, first_sstore) {
                (Some(guard_pc), Some(sstore_pc)) => guard_pc < sstore_pc,
                _ => false,
            };
            if !owner_guarded {
                let pc = first_sstore.or(Some(func.entry_pc));
                findings.push(Finding {
                    severity: Severity::Critical,
                    code: "UnprotectedSetMerkleRoot".to_string(),
                    message: format!(
                        "setMerkleRoot function {} writes root storage without CALLER owner guard",
                        func.selector
                    ),
                    pc,
                });
            }
        }
        merkle.mutable_root_setter = setter_found;
    }

    if protocol == ProtocolKind::StakingRewards {
        let mut all_cei = true;
        let mut saw_call = false;
        for func in &funcs {
            if !is_staking_selector(&func.selector) {
                continue;
            }
            staking.timestamp_accrual |= func.has_timestamp;
            staking.reentrancy_lock |= !func.lock_slots.is_empty();
            if !func.calls.is_empty() {
                saw_call = true;
                if func.lock_slots.is_empty() {
                    let reachable = cfg.reachable_from(func.entry_pc, 4096);
                    let mut risk_pc: Option<usize> = None;
                    for &call_pc in &func.calls {
                        if let Some(pc) = post_call_sstore_pc(
                            &cfg,
                            &reachable,
                            &func.block_ops,
                            call_pc,
                            &func.lock_slots,
                        ) {
                            risk_pc = Some(match risk_pc {
                                Some(existing) => existing.min(pc),
                                None => pc,
                            });
                        }
                    }
                    if let Some(pc) = risk_pc {
                        all_cei = false;
                        findings.push(Finding {
                            severity: Severity::High,
                            code: "RewardReentrancyRisk".to_string(),
                            message: format!(
                                "staking function {} writes reward/balance storage after outbound CALL without reentrancy lock",
                                func.selector
                            ),
                            pc: Some(pc),
                        });
                    }
                }
            }
        }
        staking.reward_cei = saw_call && all_cei;
    }

    if protocol == ProtocolKind::TokenVesting {
        let release_funcs: Vec<&FunctionFacts> = funcs
            .iter()
            .filter(|f| is_release_selector(&f.selector))
            .collect();
        vesting.vested_amount_present = selectors
            .iter()
            .any(|s| matches!(s.as_str(), SEL_VESTED_AMOUNT_ADDRESS | SEL_VESTED_AMOUNT_TS));
        if !release_funcs.is_empty() {
            vesting.release_time_check = release_funcs
                .iter()
                .all(|f| f.has_time_math || f.has_time_guard);
            vesting.cliff_or_linear_check = release_funcs
                .iter()
                .any(|f| f.has_time_math || f.has_time_guard);
        }
        for func in release_funcs {
            let time_checked = func.has_time_math || func.has_time_guard;
            if func.has_call && !time_checked {
                findings.push(Finding {
                    severity: Severity::High,
                    code: "MissingVestingTimeCheck".to_string(),
                    message: format!(
                        "vesting function {} transfers tokens without a TIMESTAMP/NUMBER cliff or vesting-time check",
                        func.selector
                    ),
                    pc: func.calls.first().copied(),
                });
            }
        }
    }

    findings.sort_by(|a, b| {
        a.severity
            .rank()
            .cmp(&b.severity.rank())
            .then_with(|| a.code.cmp(&b.code))
            .then_with(|| a.pc.cmp(&b.pc))
            .then_with(|| a.message.cmp(&b.message))
    });
    findings.dedup();

    SecurityReport {
        protocol,
        codehash: keccak256_hex(raw_bytecode),
        selectors,
        merkle,
        staking,
        vesting,
        findings,
    }
}

// ---------------------------------------------------------------------------
// Test bytecode assembler
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Asm {
    code: Vec<u8>,
    labels: BTreeMap<String, usize>,
    fixups: Vec<(usize, String)>,
}

impl Asm {
    fn raw(&mut self, bytes: &[u8]) {
        self.code.extend_from_slice(bytes);
    }

    fn op(&mut self, byte: u8) {
        self.code.push(byte);
    }

    fn push_u64(&mut self, value: u64) {
        if value == 0 {
            self.op(0x5f);
            return;
        }
        let bytes = value.to_be_bytes();
        let first = bytes
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(bytes.len() - 1);
        let significant = &bytes[first..];
        self.op(0x60 + significant.len() as u8 - 1);
        self.raw(significant);
    }

    fn push_label(&mut self, label: &str) {
        self.op(0x61);
        let immediate_at = self.code.len();
        self.raw(&[0x00, 0x00]);
        self.fixups.push((immediate_at, label.to_string()));
    }

    fn label(&mut self, name: &str) {
        let pc = self.code.len();
        self.labels.insert(name.to_string(), pc);
        self.op(0x5b);
    }

    fn finish(mut self) -> Vec<u8> {
        for (at, label) in self.fixups {
            let target = *self
                .labels
                .get(&label)
                .unwrap_or_else(|| panic!("undefined label {label}"))
                as u16;
            self.code[at] = (target >> 8) as u8;
            self.code[at + 1] = (target & 0xff) as u8;
        }
        self.code
    }
}

fn emit_dispatcher(asm: &mut Asm, selectors: &[([u8; 4], &str)]) {
    asm.raw(&[0x60, 0x04, 0x36, 0x10]); // 4 < calldatasize? preamble guard
    asm.push_label("revert");
    asm.op(0x57);
    asm.raw(&[0x5f, 0x35, 0x60, 0xe0, 0x1c]); // calldataload(0) >> 224
    for (sel, body) in selectors {
        asm.op(0x80); // DUP1
        asm.op(0x63); // PUSH4
        asm.raw(sel);
        asm.op(0x14); // EQ
        asm.push_label(body);
        asm.op(0x57); // JUMPI
    }
    asm.push_label("revert");
    asm.op(0x56); // JUMP
}

fn emit_revert_block(asm: &mut Asm) {
    asm.label("revert");
    asm.raw(&[0x5f, 0x5f, 0xfd]); // REVERT(0, 0)
}

fn emit_proof_loop(asm: &mut Asm, label: &str) {
    asm.label(label);
    asm.push_u64(4);
    asm.op(0x35); // CALLDATALOAD(4)
    asm.op(0x5f);
    asm.op(0x52); // MSTORE(0, proof_word)
    asm.push_u64(0x20);
    asm.op(0x5f);
    asm.op(0x20); // KECCAK256(0, 0x20)
    asm.op(0x50); // POP hash
    asm.push_u64(1);
    asm.op(0x36); // CALLDATASIZE
    asm.op(0x11); // GT
    asm.push_label(label);
    asm.op(0x57); // JUMPI loop back edge
}

fn emit_hash_word(asm: &mut Asm) {
    asm.push_u64(4);
    asm.op(0x35); // CALLDATALOAD(4)
    asm.op(0x5f);
    asm.op(0x52); // MSTORE(0, word)
    asm.push_u64(0x20);
    asm.op(0x5f);
    asm.op(0x20); // KECCAK256(0, 0x20)
}

fn emit_root_check(asm: &mut Asm, immutable_root: Option<[u8; 32]>, root_slot: Option<u64>) {
    emit_hash_word(asm);
    if let Some(root) = immutable_root {
        asm.op(0x7f);
        asm.raw(&root);
    } else if let Some(slot) = root_slot {
        asm.push_u64(slot);
        asm.op(0x54);
    } else {
        asm.op(0x5f);
    }
    asm.op(0x14); // EQ
    asm.op(0x15); // ISZERO
    asm.push_label("revert");
    asm.op(0x57); // JUMPI revert on mismatch
}

fn emit_mapping_slot(asm: &mut Asm, base: u64) {
    asm.op(0x33);
    asm.op(0x5f);
    asm.op(0x52); // MSTORE(0, msg.sender)
    asm.push_u64(base);
    asm.push_u64(0x20);
    asm.op(0x52); // MSTORE(0x20, base_slot)
    asm.push_u64(0x40);
    asm.op(0x5f);
    asm.op(0x20); // KECCAK256(0, 0x40)
}

fn emit_mapping_guard(asm: &mut Asm, base: u64) {
    emit_mapping_slot(asm, base);
    asm.op(0x54); // SLOAD(claimed[msg.sender])
    asm.push_label("revert");
    asm.op(0x57); // JUMPI revert if non-zero
}

fn emit_mapping_mark(asm: &mut Asm, base: u64) {
    asm.push_u64(1); // value
    emit_mapping_slot(asm, base);
    asm.op(0x55); // SSTORE(claimed[msg.sender], 1)
}

fn emit_call(asm: &mut Asm) {
    for _ in 0..7 {
        asm.op(0x5f);
    }
    asm.op(0xf1); // CALL
    asm.op(0x50); // POP success
}

fn emit_claim_function(
    asm: &mut Asm,
    immutable_root: Option<[u8; 32]>,
    root_slot: Option<u64>,
    guard: bool,
    mark_before_call: bool,
    mark_after_call: bool,
) {
    emit_proof_loop(asm, "proof_loop");
    emit_root_check(asm, immutable_root, root_slot);
    if guard {
        emit_mapping_guard(asm, 3);
    }
    if mark_before_call {
        emit_mapping_mark(asm, 3);
    }
    emit_call(asm);
    if mark_after_call {
        emit_mapping_mark(asm, 3);
    }
    asm.op(0x00); // STOP
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SetterMode {
    None,
    OwnerGuarded,
    Unprotected,
    InvertedOwner,
}

fn build_merkle(
    immutable_root: Option<[u8; 32]>,
    root_slot: Option<u64>,
    guard: bool,
    mark_before_call: bool,
    mark_after_call: bool,
    setter: Option<bool>, // Some(owner_guarded)
) -> Vec<u8> {
    let mode = match setter {
        None => SetterMode::None,
        Some(true) => SetterMode::OwnerGuarded,
        Some(false) => SetterMode::Unprotected,
    };
    build_merkle_with_setter(
        immutable_root,
        root_slot,
        guard,
        mark_before_call,
        mark_after_call,
        mode,
    )
}

fn build_merkle_with_setter(
    immutable_root: Option<[u8; 32]>,
    root_slot: Option<u64>,
    guard: bool,
    mark_before_call: bool,
    mark_after_call: bool,
    setter: SetterMode,
) -> Vec<u8> {
    let mut asm = Asm::default();
    let claim_sel = hex_to_selector(SEL_CLAIM);
    let setter_sel = hex_to_selector(SEL_SET_MERKLE_ROOT);
    let mut sels: Vec<([u8; 4], &str)> = vec![(claim_sel, "body_claim")];
    if setter != SetterMode::None {
        sels.push((setter_sel, "body_set_root"));
    }
    emit_dispatcher(&mut asm, &sels);
    emit_revert_block(&mut asm);

    asm.label("body_claim");
    emit_claim_function(
        &mut asm,
        immutable_root,
        root_slot,
        guard,
        mark_before_call,
        mark_after_call,
    );

    if setter != SetterMode::None {
        asm.label("body_set_root");
        match setter {
            SetterMode::OwnerGuarded => {
                asm.op(0x33); // CALLER
                asm.push_u64(0); // owner slot
                asm.op(0x54); // SLOAD owner
                asm.op(0x14); // EQ
                asm.op(0x15); // ISZERO: caller != owner
                asm.push_label("revert");
                asm.op(0x57); // revert if not owner
            }
            SetterMode::InvertedOwner => {
                asm.op(0x33); // CALLER
                asm.push_u64(0); // owner slot
                asm.op(0x54); // SLOAD owner
                asm.op(0x14); // EQ
                // Missing ISZERO: reverts when caller == owner (inverted guard).
                asm.push_label("revert");
                asm.op(0x57);
            }
            SetterMode::Unprotected | SetterMode::None => {}
        }
        asm.push_u64(4);
        asm.op(0x35); // CALLDATALOAD(4) new root
        asm.push_u64(root_slot.unwrap_or(5));
        asm.op(0x55); // SSTORE(root_slot, new_root)
        asm.op(0x00);
    }
    asm.finish()
}

fn emit_packed_slot(asm: &mut Asm, base: u64) {
    asm.push_u64(4);
    asm.op(0x35); // CALLDATALOAD(4) index
    asm.push_u64(8);
    asm.op(0x1c); // SHR 8 -> wordIndex
    asm.op(0x5f);
    asm.op(0x52); // MSTORE(0, wordIndex)
    asm.push_u64(base);
    asm.push_u64(0x20);
    asm.op(0x52); // MSTORE(0x20, base slot)
    asm.push_u64(0x40);
    asm.op(0x5f);
    asm.op(0x20); // KECCAK256(0, 0x40)
}

fn emit_packed_bitmask(asm: &mut Asm) {
    asm.push_u64(4);
    asm.op(0x35); // index
    asm.push_u64(0xff);
    asm.op(0x16); // AND 0xff
    asm.push_u64(1);
    asm.op(0x1b); // SHL -> 1 << (index & 0xff)
}

fn emit_packed_bitmap_guard(asm: &mut Asm, base: u64, inverted: bool) {
    emit_packed_slot(asm, base);
    asm.op(0x54); // SLOAD(wordIndex slot)
    emit_packed_bitmask(asm);
    asm.op(0x16); // AND bitMask
    if inverted {
        asm.op(0x15); // ISZERO: inverted polarity, reverts when bit is NOT set
    }
    asm.push_label("revert");
    asm.op(0x57); // JUMPI revert if bit already claimed
}

fn emit_packed_bitmap_mark(asm: &mut Asm, base: u64) {
    emit_packed_slot(asm, base);
    asm.op(0x54); // SLOAD word
    emit_packed_bitmask(asm);
    asm.op(0x17); // OR bitMask
    emit_packed_slot(asm, base);
    asm.op(0x55); // SSTORE(slot, word | bitMask)
}

fn build_merkle_packed_bitmap(
    immutable_root: Option<[u8; 32]>,
    root_slot: Option<u64>,
    guard: bool,
    inverted_guard: bool,
    mark_before_call: bool,
    mark_after_call: bool,
) -> Vec<u8> {
    let mut asm = Asm::default();
    let sels = [(hex_to_selector(SEL_CLAIM), "body_claim")];
    emit_dispatcher(&mut asm, &sels);
    emit_revert_block(&mut asm);

    asm.label("body_claim");
    emit_proof_loop(&mut asm, "proof_loop");
    emit_root_check(&mut asm, immutable_root, root_slot);
    if guard {
        emit_packed_bitmap_guard(&mut asm, 2, inverted_guard);
    }
    if mark_before_call {
        emit_packed_bitmap_mark(&mut asm, 2);
    }
    emit_call(&mut asm);
    if mark_after_call {
        emit_packed_bitmap_mark(&mut asm, 2);
    }
    asm.op(0x00);
    asm.finish()
}

fn build_merkle_inverted_mapping_guard() -> Vec<u8> {
    let mut asm = Asm::default();
    let sels = [(hex_to_selector(SEL_CLAIM), "body_claim")];
    emit_dispatcher(&mut asm, &sels);
    emit_revert_block(&mut asm);

    asm.label("body_claim");
    emit_proof_loop(&mut asm, "proof_loop");
    emit_root_check(&mut asm, Some([0x44u8; 32]), None);
    emit_mapping_slot(&mut asm, 3);
    asm.op(0x54); // SLOAD(claimed[msg.sender])
    asm.op(0x15); // ISZERO: inverted polarity
    asm.push_label("revert");
    asm.op(0x57);
    emit_mapping_mark(&mut asm, 3);
    emit_call(&mut asm);
    asm.op(0x00);
    asm.finish()
}

fn build_staking(locked_get_reward: bool, reward_reset_after_call: bool) -> Vec<u8> {
    let mut asm = Asm::default();
    let sels = [
        (hex_to_selector(SEL_STAKE), "body_stake"),
        (hex_to_selector(SEL_WITHDRAW), "body_withdraw"),
        (hex_to_selector(SEL_GET_REWARD), "body_get_reward"),
        (hex_to_selector(SEL_EXIT), "body_exit"),
    ];
    emit_dispatcher(&mut asm, &sels);
    emit_revert_block(&mut asm);

    asm.label("body_stake");
    asm.push_u64(0);
    asm.push_u64(8);
    asm.op(0x55); // update balance before transferFrom
    emit_call(&mut asm);
    asm.op(0x00);

    asm.label("body_withdraw");
    asm.push_u64(0);
    asm.push_u64(9);
    asm.op(0x55); // update balance before transfer
    emit_call(&mut asm);
    asm.op(0x00);

    asm.label("body_get_reward");
    asm.op(0x42); // TIMESTAMP
    asm.push_u64(0);
    asm.op(0x03); // SUB
    asm.op(0x50);
    if locked_get_reward {
        asm.push_u64(11);
        asm.op(0x54); // SLOAD lock
        asm.push_label("revert");
        asm.op(0x57); // JUMPI if already entered
        asm.push_u64(2);
        asm.push_u64(11);
        asm.op(0x55); // lock = 2 before call
    }
    if !reward_reset_after_call {
        asm.push_u64(0);
        asm.push_u64(7);
        asm.op(0x55); // reward reset before call
    }
    emit_call(&mut asm);
    if reward_reset_after_call {
        asm.push_u64(0);
        asm.push_u64(7);
        asm.op(0x55); // reward reset after call
    }
    if locked_get_reward {
        asm.push_u64(1);
        asm.push_u64(11);
        asm.op(0x55); // lock reset after call
    }
    asm.op(0x00);

    asm.label("body_exit");
    asm.push_u64(0);
    asm.push_u64(10);
    asm.op(0x55);
    emit_call(&mut asm);
    asm.op(0x00);

    asm.finish()
}

fn build_staking_transient_locked_get_reward() -> Vec<u8> {
    let mut asm = Asm::default();
    let sels = [
        (hex_to_selector(SEL_STAKE), "body_stake"),
        (hex_to_selector(SEL_WITHDRAW), "body_withdraw"),
        (hex_to_selector(SEL_GET_REWARD), "body_get_reward"),
        (hex_to_selector(SEL_EXIT), "body_exit"),
    ];
    emit_dispatcher(&mut asm, &sels);
    emit_revert_block(&mut asm);

    asm.label("body_stake");
    asm.push_u64(0);
    asm.push_u64(8);
    asm.op(0x55);
    emit_call(&mut asm);
    asm.op(0x00);

    asm.label("body_withdraw");
    asm.push_u64(0);
    asm.push_u64(9);
    asm.op(0x55);
    emit_call(&mut asm);
    asm.op(0x00);

    asm.label("body_get_reward");
    asm.op(0x42); // TIMESTAMP
    asm.push_u64(0);
    asm.op(0x03); // SUB
    asm.op(0x50);
    asm.push_u64(11);
    asm.op(0x5c); // TLOAD transient lock
    asm.push_label("revert");
    asm.op(0x57); // JUMPI if already entered
    asm.push_u64(1);
    asm.push_u64(11);
    asm.op(0x5d); // TSTORE lock = 1 before call
    emit_call(&mut asm);
    asm.push_u64(0);
    asm.push_u64(11);
    asm.op(0x5d); // TSTORE lock = 0 unlock after call
    asm.push_u64(0);
    asm.push_u64(7);
    asm.op(0x55); // reward reset after call
    asm.op(0x00);

    asm.label("body_exit");
    asm.push_u64(0);
    asm.push_u64(10);
    asm.op(0x55);
    emit_call(&mut asm);
    asm.op(0x00);

    asm.finish()
}

fn build_staking_cross_block_reward_reset() -> Vec<u8> {
    let mut asm = Asm::default();
    let sels = [
        (hex_to_selector(SEL_STAKE), "body_stake"),
        (hex_to_selector(SEL_WITHDRAW), "body_withdraw"),
        (hex_to_selector(SEL_GET_REWARD), "body_get_reward"),
        (hex_to_selector(SEL_EXIT), "body_exit"),
    ];
    emit_dispatcher(&mut asm, &sels);
    emit_revert_block(&mut asm);

    asm.label("body_stake");
    asm.push_u64(0);
    asm.push_u64(8);
    asm.op(0x55);
    emit_call(&mut asm);
    asm.op(0x00);

    asm.label("body_withdraw");
    asm.push_u64(0);
    asm.push_u64(9);
    asm.op(0x55);
    emit_call(&mut asm);
    asm.op(0x00);

    asm.label("body_get_reward");
    asm.op(0x42); // TIMESTAMP
    asm.push_u64(0);
    asm.op(0x03); // SUB
    asm.op(0x50);
    emit_call(&mut asm);
    asm.label("after_call");
    asm.push_u64(0);
    asm.push_u64(7);
    asm.op(0x55); // reward reset after CALL in a separate basic block
    asm.op(0x00);

    asm.label("body_exit");
    asm.push_u64(0);
    asm.push_u64(10);
    asm.op(0x55);
    emit_call(&mut asm);
    asm.op(0x00);

    asm.finish()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VestingTimeMode {
    None,
    Timestamp,
    BlockNumber,
    EventOnlyTimestamp,
}

fn build_vesting(release_selector: &str, time_check: bool) -> Vec<u8> {
    build_vesting_with(
        release_selector,
        if time_check {
            VestingTimeMode::Timestamp
        } else {
            VestingTimeMode::None
        },
    )
}

fn build_vesting_with(release_selector: &str, mode: VestingTimeMode) -> Vec<u8> {
    let mut asm = Asm::default();
    let sels = [(hex_to_selector(release_selector), "body_release")];
    emit_dispatcher(&mut asm, &sels);
    emit_revert_block(&mut asm);

    asm.label("body_release");
    match mode {
        VestingTimeMode::None => {}
        VestingTimeMode::Timestamp | VestingTimeMode::BlockNumber => {
            let opcode = if mode == VestingTimeMode::Timestamp {
                0x42
            } else {
                0x43
            };
            asm.op(opcode); // TIMESTAMP or NUMBER
            asm.push_u64(1000); // cliff
            asm.op(0x10); // LT
            asm.push_label("revert");
            asm.op(0x57); // JUMPI before cliff
            asm.op(opcode);
            asm.push_u64(100); // start
            asm.op(0x03); // SUB
            asm.op(0x50);
        }
        VestingTimeMode::EventOnlyTimestamp => {
            asm.op(0x42); // TIMESTAMP
            asm.push_u64(0);
            asm.op(0x52); // MSTORE(0, timestamp)
            asm.push_u64(0x20);
            asm.push_u64(0);
            asm.push_u64(0);
            asm.op(0xa1); // LOG1: timestamp only emitted in an event
        }
    }
    emit_call(&mut asm);
    asm.op(0x00);

    asm.finish()
}

fn build_plain_erc20() -> Vec<u8> {
    let mut asm = Asm::default();
    let sels = [
        (hex_to_selector("0x18160ddd"), "body_total_supply"),
        (hex_to_selector("0x70a08231"), "body_balance_of"),
        (hex_to_selector("0xa9059cbb"), "body_transfer"),
        (hex_to_selector("0x095ea7b3"), "body_approve"),
    ];
    emit_dispatcher(&mut asm, &sels);
    emit_revert_block(&mut asm);

    asm.label("body_total_supply");
    asm.push_u64(0);
    asm.op(0x54);
    asm.op(0x50);
    asm.op(0x00);

    asm.label("body_balance_of");
    asm.push_u64(1);
    asm.op(0x54);
    asm.op(0x50);
    asm.op(0x00);

    asm.label("body_transfer");
    asm.push_u64(0);
    asm.push_u64(2);
    asm.op(0x55);
    emit_call(&mut asm);
    asm.op(0x00);

    asm.label("body_approve");
    asm.push_u64(1);
    asm.push_u64(3);
    asm.op(0x55);
    asm.op(0x00);

    asm.finish()
}

fn build_plain_erc721() -> Vec<u8> {
    let mut asm = Asm::default();
    let sels = [
        (hex_to_selector("0x6352211e"), "body_owner_of"),
        (hex_to_selector("0x70a08231"), "body_balance_of"),
        (hex_to_selector("0x081812fc"), "body_get_approved"),
        (hex_to_selector("0x23b872dd"), "body_transfer_from"),
        (hex_to_selector("0x42842e0e"), "body_safe_transfer_from"),
    ];
    emit_dispatcher(&mut asm, &sels);
    emit_revert_block(&mut asm);

    asm.label("body_owner_of");
    asm.push_u64(0);
    asm.op(0x54);
    asm.op(0x50);
    asm.op(0x00);

    asm.label("body_balance_of");
    asm.push_u64(1);
    asm.op(0x54);
    asm.op(0x50);
    asm.op(0x00);

    asm.label("body_get_approved");
    asm.push_u64(2);
    asm.op(0x54);
    asm.op(0x50);
    asm.op(0x00);

    asm.label("body_transfer_from");
    asm.push_u64(0);
    asm.push_u64(3);
    asm.op(0x55);
    asm.op(0x00);

    asm.label("body_safe_transfer_from");
    asm.push_u64(0);
    asm.push_u64(3);
    asm.op(0x55);
    emit_call(&mut asm);
    asm.op(0x00);

    asm.finish()
}

fn hex_to_selector(hex_selector: &str) -> [u8; 4] {
    let bytes = evm_re::decode_hex_bytecode(hex_selector).expect("valid selector hex");
    assert_eq!(bytes.len(), 4);
    [bytes[0], bytes[1], bytes[2], bytes[3]]
}

fn selector_from_signature(signature: &str) -> [u8; 4] {
    let mut hasher = Keccak::v256();
    let mut out = [0u8; 32];
    hasher.update(signature.as_bytes());
    hasher.finalize(&mut out);
    [out[0], out[1], out[2], out[3]]
}

fn selector_hex(signature: &str) -> String {
    format!("0x{}", hex::encode(selector_from_signature(signature)))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn selectors_match_keccak256() {
    assert_eq!(SEL_CLAIM, "0x2e7ba6ef");
    assert_eq!(SEL_SET_MERKLE_ROOT, "0x7cb64759");
    assert_eq!(SEL_STAKE, "0xa694fc3a");
    assert_eq!(SEL_WITHDRAW, "0x2e1a7d4d");
    assert_eq!(SEL_GET_REWARD, "0x3d18b912");
    assert_eq!(SEL_EXIT, "0xe9fad8ee");
    assert_eq!(SEL_RELEASE_ADDRESS, "0x19165587");
    assert_eq!(SEL_RELEASE, "0x86d1a69f");
    assert_eq!(
        selector_hex("claim(uint256,address,uint256,bytes32[])"),
        SEL_CLAIM
    );
    assert_eq!(selector_hex("setMerkleRoot(bytes32)"), SEL_SET_MERKLE_ROOT);
    assert_eq!(selector_hex("stake(uint256)"), SEL_STAKE);
    assert_eq!(selector_hex("withdraw(uint256)"), SEL_WITHDRAW);
    assert_eq!(selector_hex("getReward()"), SEL_GET_REWARD);
    assert_eq!(selector_hex("exit()"), SEL_EXIT);
    assert_eq!(selector_hex("release(address)"), SEL_RELEASE_ADDRESS);
    assert_eq!(selector_hex("release()"), SEL_RELEASE);
    assert_eq!(
        selector_hex("vestedAmount(address)"),
        SEL_VESTED_AMOUNT_ADDRESS
    );
    assert_eq!(
        selector_hex("vestedAmount(address,uint64)"),
        SEL_VESTED_AMOUNT_TS
    );
}

#[test]
fn sound_merkle_distributor_is_safe() {
    let root = [0x11u8; 32];
    let code = build_merkle(Some(root), None, true, true, false, None);
    let report = analyze_security(&code);

    assert_eq!(report.protocol, ProtocolKind::MerkleDistributor);
    assert_eq!(report.merkle.proof_loops, 1);
    assert!(report.merkle.root_check);
    assert_eq!(report.merkle.root_slot, None);
    assert_eq!(report.merkle.double_claim_status, DoubleClaimStatus::Safe);
    assert!(report.merkle.claim_state_before_call);
    assert!(!report.merkle.claim_state_after_call);
    assert!(report.findings.is_empty());
}

#[test]
fn merkle_missing_double_claim_guard_is_critical() {
    let root = [0x22u8; 32];
    let code = build_merkle(Some(root), None, false, false, false, None);
    let report = analyze_security(&code);

    assert_eq!(report.protocol, ProtocolKind::MerkleDistributor);
    assert_eq!(
        report.merkle.double_claim_status,
        DoubleClaimStatus::MissingGuard
    );
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].severity, Severity::Critical);
    assert_eq!(report.findings[0].code, "MissingDoubleClaimGuard");
}

#[test]
fn merkle_claim_state_after_transfer_is_high() {
    let root = [0x33u8; 32];
    let code = build_merkle(Some(root), None, true, false, true, None);
    let report = analyze_security(&code);

    assert_eq!(report.protocol, ProtocolKind::MerkleDistributor);
    assert_eq!(
        report.merkle.double_claim_status,
        DoubleClaimStatus::AfterTransfer
    );
    assert!(!report.merkle.claim_state_before_call);
    assert!(report.merkle.claim_state_after_call);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].severity, Severity::High);
    assert_eq!(report.findings[0].code, "ClaimStateAfterTransfer");
}

#[test]
fn merkle_unprotected_set_merkle_root_is_critical() {
    let code = build_merkle(None, Some(5), true, true, false, Some(false));
    let report = analyze_security(&code);

    assert_eq!(report.protocol, ProtocolKind::MerkleDistributor);
    assert!(report.merkle.root_check);
    assert_eq!(report.merkle.root_slot, Some(5));
    assert!(report.merkle.mutable_root_setter);
    assert_eq!(report.merkle.double_claim_status, DoubleClaimStatus::Safe);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.severity == Severity::Critical && f.code == "UnprotectedSetMerkleRoot")
    );
}

#[test]
fn merkle_owner_guarded_set_merkle_root_is_safe() {
    let code = build_merkle(None, Some(5), true, true, false, Some(true));
    let report = analyze_security(&code);

    assert_eq!(report.protocol, ProtocolKind::MerkleDistributor);
    assert!(report.merkle.mutable_root_setter);
    assert!(report.findings.is_empty());
}

#[test]
fn sound_staking_rewards_is_safe() {
    let code = build_staking(false, false);
    let report = analyze_security(&code);

    assert_eq!(report.protocol, ProtocolKind::StakingRewards);
    assert!(report.staking.timestamp_accrual);
    assert!(report.staking.reward_cei);
    assert!(!report.staking.reentrancy_lock);
    assert!(report.findings.is_empty());
}

#[test]
fn staking_get_reward_after_call_reset_is_high() {
    let code = build_staking(false, true);
    let report = analyze_security(&code);

    assert_eq!(report.protocol, ProtocolKind::StakingRewards);
    assert!(!report.staking.reward_cei);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].severity, Severity::High);
    assert_eq!(report.findings[0].code, "RewardReentrancyRisk");
}

#[test]
fn staking_nonreentrant_get_reward_not_flagged() {
    let code = build_staking(true, true);
    let report = analyze_security(&code);

    assert_eq!(report.protocol, ProtocolKind::StakingRewards);
    assert!(report.staking.reentrancy_lock);
    assert!(report.findings.is_empty());
}

#[test]
fn sound_token_vesting_is_safe() {
    let code = build_vesting(SEL_RELEASE_ADDRESS, true);
    let report = analyze_security(&code);

    assert_eq!(report.protocol, ProtocolKind::TokenVesting);
    assert!(report.vesting.release_time_check);
    assert!(report.vesting.cliff_or_linear_check);
    assert!(report.findings.is_empty());
}

#[test]
fn vulnerable_token_vesting_missing_time_check_is_high() {
    let code = build_vesting(SEL_RELEASE, false);
    let report = analyze_security(&code);

    assert_eq!(report.protocol, ProtocolKind::TokenVesting);
    assert!(!report.vesting.release_time_check);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].severity, Severity::High);
    assert_eq!(report.findings[0].code, "MissingVestingTimeCheck");
}

#[test]
fn plain_erc20_is_other_with_no_findings() {
    let code = build_plain_erc20();
    let report = analyze_security(&code);

    assert_eq!(report.protocol, ProtocolKind::Other);
    assert!(report.selectors.iter().any(|s| s == "0x18160ddd"));
    assert!(report.selectors.iter().any(|s| s == "0x70a08231"));
    assert!(report.findings.is_empty());
}

#[test]
fn plain_erc721_is_other_with_no_findings() {
    let code = build_plain_erc721();
    let report = analyze_security(&code);

    assert_eq!(report.protocol, ProtocolKind::Other);
    assert!(report.selectors.iter().any(|s| s == "0x6352211e"));
    assert!(report.selectors.iter().any(|s| s == "0x42842e0e"));
    assert!(report.findings.is_empty());
}

#[test]
fn data_section_bytes_do_not_false_positive() {
    let mut code = build_plain_erc20();
    let fake_merkle = build_merkle(Some([0x99u8; 32]), None, false, false, false, None);
    code.extend_from_slice(&fake_merkle);

    let report = analyze_security(&code);
    assert_eq!(report.protocol, ProtocolKind::Other);
    assert!(!report.selectors.iter().any(|s| s == SEL_CLAIM));
    assert!(report.findings.is_empty());
}

#[test]
fn empty_bytecode_is_other_and_deterministic() {
    let first = analyze_security(&[]);
    let second = analyze_security(&[]);

    assert_eq!(first.protocol, ProtocolKind::Other);
    assert!(first.selectors.is_empty());
    assert!(first.findings.is_empty());
    assert_eq!(first.to_json(), second.to_json());
}

#[test]
fn adversarial_24k_bytecode_bounded_and_panics_free() {
    let mut code = vec![0u8; 24 * 1024];
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    for byte in &mut code {
        state ^= state.wrapping_shl(13);
        state ^= state.wrapping_shr(7);
        state ^= state.wrapping_shl(17);
        *byte = (state & 0xff) as u8;
    }
    // Force a truncated PUSH32 at the end to exercise right-padding and malformed tails.
    let last = code.len() - 1;
    code[last] = 0x7f;

    let start = std::time::Instant::now();
    let first = analyze_security(&code);
    let second = analyze_security(&code);
    let elapsed = start.elapsed();

    assert!(elapsed < std::time::Duration::from_secs(10));
    assert_eq!(first.to_json(), second.to_json());
    assert!(first.selectors.windows(2).all(|w| w[0] <= w[1]));
    assert!(first.findings.windows(2).all(|w| {
        w[0].severity
            .rank()
            .cmp(&w[1].severity.rank())
            .then_with(|| w[0].code.cmp(&w[1].code))
            .then_with(|| w[0].pc.cmp(&w[1].pc))
            .is_le()
    }));
}

#[test]
fn truncated_push_and_unknown_opcodes_do_not_panic() {
    let code = [0x7f, 0xde, 0xad, 0xbe, 0xef, 0x0c, 0x5b, 0xfe];
    let report = analyze_security(&code);
    assert_eq!(report.protocol, ProtocolKind::Other);
    assert!(report.findings.is_empty());
    assert_eq!(report.to_json(), analyze_security(&code).to_json());
}

#[test]
fn findings_are_severity_ranked_and_report_is_deterministic() {
    // Unprotected setMerkleRoot (Critical) plus claimed-state-after-transfer (High).
    let code = build_merkle(None, Some(5), true, false, true, Some(false));
    let first = analyze_security(&code);
    let second = analyze_security(&code);

    assert_eq!(first, second);
    assert_eq!(first.to_json(), second.to_json());
    let critical_index = first
        .findings
        .iter()
        .position(|f| f.code == "UnprotectedSetMerkleRoot")
        .expect("critical finding present");
    let high_index = first
        .findings
        .iter()
        .position(|f| f.code == "ClaimStateAfterTransfer")
        .expect("high finding present");
    assert!(critical_index < high_index);
    assert_eq!(first.findings[0].severity, Severity::Critical);
    assert!(
        first
            .findings
            .windows(2)
            .all(|w| w[0].severity <= w[1].severity)
    );

    let json = first.to_json();
    let decoded: SecurityReport = serde_json::from_str(&json).expect("round-trip JSON");
    assert_eq!(decoded, first);
}

#[test]
fn merkle_packed_bitmap_double_claim_is_safe() {
    let code = build_merkle_packed_bitmap(Some([0x55u8; 32]), None, true, false, true, false);
    let report = analyze_security(&code);

    assert_eq!(report.protocol, ProtocolKind::MerkleDistributor);
    assert_eq!(report.merkle.proof_loops, 1);
    assert!(report.merkle.root_check);
    assert_eq!(report.merkle.double_claim_status, DoubleClaimStatus::Safe);
    assert!(report.merkle.claim_state_before_call);
    assert!(!report.merkle.claim_state_after_call);
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {:?}",
        report.findings
    );
}

#[test]
fn merkle_packed_bitmap_inverted_guard_is_missing() {
    let code = build_merkle_packed_bitmap(Some([0x56u8; 32]), None, true, true, true, false);
    let report = analyze_security(&code);

    assert_eq!(report.protocol, ProtocolKind::MerkleDistributor);
    assert_eq!(
        report.merkle.double_claim_status,
        DoubleClaimStatus::MissingGuard
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.severity == Severity::Critical && f.code == "MissingDoubleClaimGuard")
    );
}

#[test]
fn merkle_guard_without_sstore_is_missing_guard() {
    let code = build_merkle(Some([0x57u8; 32]), None, true, false, false, None);
    let report = analyze_security(&code);

    assert_eq!(report.protocol, ProtocolKind::MerkleDistributor);
    assert_eq!(
        report.merkle.double_claim_status,
        DoubleClaimStatus::MissingGuard
    );
    assert!(!report.merkle.claim_state_before_call);
    assert!(!report.merkle.claim_state_after_call);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].severity, Severity::Critical);
    assert_eq!(report.findings[0].code, "MissingDoubleClaimGuard");
}

#[test]
fn merkle_sstore_without_guard_is_missing_guard() {
    let code = build_merkle(Some([0x58u8; 32]), None, false, true, false, None);
    let report = analyze_security(&code);

    assert_eq!(report.protocol, ProtocolKind::MerkleDistributor);
    assert_eq!(
        report.merkle.double_claim_status,
        DoubleClaimStatus::MissingGuard
    );
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].severity, Severity::Critical);
    assert_eq!(report.findings[0].code, "MissingDoubleClaimGuard");
}

#[test]
fn merkle_inverted_mapping_guard_is_missing_guard() {
    let code = build_merkle_inverted_mapping_guard();
    let report = analyze_security(&code);

    assert_eq!(report.protocol, ProtocolKind::MerkleDistributor);
    assert_eq!(
        report.merkle.double_claim_status,
        DoubleClaimStatus::MissingGuard
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.severity == Severity::Critical && f.code == "MissingDoubleClaimGuard")
    );
}

#[test]
fn merkle_inverted_set_merkle_root_guard_is_critical() {
    let code =
        build_merkle_with_setter(None, Some(5), true, true, false, SetterMode::InvertedOwner);
    let report = analyze_security(&code);

    assert_eq!(report.protocol, ProtocolKind::MerkleDistributor);
    assert!(report.merkle.root_check);
    assert_eq!(report.merkle.root_slot, Some(5));
    assert!(report.merkle.mutable_root_setter);
    assert_eq!(report.merkle.double_claim_status, DoubleClaimStatus::Safe);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.severity == Severity::Critical && f.code == "UnprotectedSetMerkleRoot")
    );
}

#[test]
fn staking_transient_locked_get_reward_not_flagged() {
    let code = build_staking_transient_locked_get_reward();
    let report = analyze_security(&code);

    assert_eq!(report.protocol, ProtocolKind::StakingRewards);
    assert!(report.staking.reentrancy_lock);
    assert!(report.staking.reward_cei);
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {:?}",
        report.findings
    );
}

#[test]
fn staking_cross_block_reward_reset_is_high() {
    let code = build_staking_cross_block_reward_reset();
    let report = analyze_security(&code);

    assert_eq!(report.protocol, ProtocolKind::StakingRewards);
    assert!(!report.staking.reward_cei);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].severity, Severity::High);
    assert_eq!(report.findings[0].code, "RewardReentrancyRisk");
}

#[test]
fn vesting_event_only_timestamp_is_missing_time_check() {
    let code = build_vesting_with(SEL_RELEASE_ADDRESS, VestingTimeMode::EventOnlyTimestamp);
    let report = analyze_security(&code);

    assert_eq!(report.protocol, ProtocolKind::TokenVesting);
    assert!(!report.vesting.release_time_check);
    assert!(!report.vesting.cliff_or_linear_check);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].severity, Severity::High);
    assert_eq!(report.findings[0].code, "MissingVestingTimeCheck");
}

#[test]
fn vesting_block_number_check_is_safe() {
    let code = build_vesting_with(SEL_RELEASE, VestingTimeMode::BlockNumber);
    let report = analyze_security(&code);

    assert_eq!(report.protocol, ProtocolKind::TokenVesting);
    assert!(report.vesting.release_time_check);
    assert!(report.vesting.cliff_or_linear_check);
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {:?}",
        report.findings
    );
}
