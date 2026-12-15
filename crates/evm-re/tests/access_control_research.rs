//! Stage-3 research prototype: per-function access-control & privilege-guard classifier.
//!
//! This test target is intentionally self-contained and only consumes the public
//! `evm_re::{disassemble, ControlFlowGraph, analyze_bytecode}` API. It statically
//! traces early guard paths with an abstract stack + scratch-memory model and
//! recognizes common Solidity authorization idioms:
//!
//! - `OwnerSlot`: `EQ(CALLER, Mask160(SLOAD(slot)))` (Solidity `Ownable` / `onlyOwner`)
//! - `AdminSlot`: `EQ(CALLER, Mask160(SLOAD(EIP-1967 admin slot)))`
//! - `RoleMapping`: OpenZeppelin `AccessControl` nested mapping `KECCAK256` slot check,
//!   or a single-level `mapping(address => bool)` allowlist (`role_id: None`)
//! - `ImmutableAdmin`: `EQ(CALLER, PUSH20/PUSH32 const_addr)`
//! - `OnlySelf`: `EQ(CALLER, ADDRESS)` internal callback / `onlySelf` guard
//! - `EoaOnly`: `EQ(ORIGIN, CALLER)` (`require(tx.origin == msg.sender)`)
//! - `TxOriginAuth`: `EQ(ORIGIN, SLOAD(slot) | const_addr)` (tx.origin auth anti-pattern)
//! - `Public`: no dominating caller/origin authorization guard detected
//!
//! Guards are only accepted when the reverting branch is the *failure* arm
//! (polarity is normalized from the branch that leads to `REVERT`/`INVALID`), the
//! predicate is positive authorization (never an inverted blacklist), and the guard
//! block dominates every reachable state-modifying sink and normal exit.
//!
//! `assess_access_control` additionally reports high-severity privilege risks when an
//! unprotected (`Public`) function reaches `SELFDESTRUCT`, `DELEGATECALL`, an EIP-1967
//! slot write, or an owner-slot write.

use evm_re::analyze_bytecode;
use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::{Instruction, disassemble};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const MAX_TRACE_BLOCKS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccessControl {
    /// No dominating caller/origin authorization guard found.
    Public,
    /// `EQ(CALLER, Mask160(SLOAD(slot)))` guarding a reverting failure arm.
    OwnerSlot { slot: [u8; 32] },
    /// `EQ(CALLER, Mask160(SLOAD(EIP-1967 admin slot)))` proxy admin guard.
    AdminSlot { slot: [u8; 32] },
    /// OpenZeppelin `AccessControl` role-mapping membership check. `role_id: None`
    /// denotes a single-level `mapping(address => bool)` allowlist.
    RoleMapping {
        mapping_slot: [u8; 32],
        role_id: Option<[u8; 32]>,
    },
    /// `EQ(CALLER, const_addr)` guarding a reverting failure arm.
    ImmutableAdmin { address: [u8; 20] },
    /// `EQ(CALLER, ADDRESS)` internal callback / `onlySelf` guard.
    OnlySelf,
    /// `EQ(ORIGIN, CALLER)` EOA-only guard.
    EoaOnly,
    /// `EQ(ORIGIN, storage/const address)` authentication anti-pattern.
    TxOriginAuth,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RiskSeverity {
    High,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum PrivilegeSink {
    SelfDestruct,
    DelegateCall,
    Eip1967SlotWrite { slot: [u8; 32] },
    OwnerSlotWrite { slot: [u8; 32] },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivilegeRisk {
    pub pc: usize,
    pub severity: RiskSeverity,
    pub sink: PrivilegeSink,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardAssessment {
    pub access: AccessControl,
    pub risks: Vec<PrivilegeRisk>,
}

const EIP1967_IMPL_SLOT: [u8; 32] = [
    0x36, 0x08, 0x94, 0xa1, 0x3b, 0xa1, 0xa3, 0x21, 0x06, 0x67, 0xc8, 0x28, 0x49, 0x2d, 0xb9, 0x8d,
    0xca, 0x3e, 0x20, 0x76, 0xcc, 0x37, 0x35, 0xa9, 0x20, 0xa3, 0xca, 0x50, 0x5d, 0x38, 0x2b, 0xbc,
];
const EIP1967_ADMIN_SLOT: [u8; 32] = [
    0xb5, 0x31, 0x27, 0x68, 0x4a, 0x56, 0x8b, 0x31, 0x73, 0xae, 0x13, 0xb9, 0xf8, 0xa6, 0x01, 0x6e,
    0x24, 0x3e, 0x63, 0xb6, 0xe8, 0xee, 0x11, 0x78, 0xd6, 0xa7, 0x17, 0x85, 0x0b, 0x5d, 0x61, 0x03,
];
const EIP1967_BEACON_SLOT: [u8; 32] = [
    0xa3, 0xf0, 0xad, 0x74, 0xe5, 0x42, 0x3a, 0xeb, 0xfd, 0x80, 0xd3, 0xef, 0x43, 0x46, 0x57, 0x83,
    0x35, 0xa9, 0xa7, 0x2a, 0xea, 0xee, 0x59, 0xff, 0x6c, 0xb3, 0x58, 0x2b, 0x35, 0x13, 0x3d, 0x50,
];

#[derive(Debug, Clone, PartialEq, Eq)]
enum Value {
    Unknown,
    Const([u8; 32]),
    Caller,
    Origin,
    Address,
    Sload(Box<Value>),
    Mask160(Box<Value>),
    Eq(Box<Value>, Box<Value>),
    IsZero(Box<Value>),
    Keccak(Vec<Value>),
}

#[derive(Debug, Clone, Default)]
struct State {
    stack: Vec<Value>,
    memory: BTreeMap<u64, Value>,
}

/// Classify the authorization/privilege guard enforced on the early guard path
/// of the function rooted at `entry_pc`, and report high-severity privilege risks
/// for sensitive sinks reachable without a dominating guard.
pub fn assess_access_control(
    entry_pc: usize,
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
) -> GuardAssessment {
    if !cfg.blocks.contains_key(&entry_pc) {
        return GuardAssessment {
            access: AccessControl::Public,
            risks: Vec::new(),
        };
    }

    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(entry_pc);
    queue.push_back((entry_pc, State::default()));

    let mut explored = 0usize;
    // (guard block start pc, JUMPI pc, rank, classification)
    let mut candidates: Vec<(usize, usize, u8, AccessControl)> = Vec::new();
    let mut sinks: Vec<PrivilegeRisk> = Vec::new();

    while let Some((block_pc, mut state)) = queue.pop_front() {
        if explored >= MAX_TRACE_BLOCKS {
            break;
        }
        explored += 1;
        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };

        let end = block.insn_end.min(insns.len());
        let start = block.insn_start.min(end);
        let mut jumpi: Option<(usize, Value)> = None;

        for insn in &insns[start..end] {
            let byte = insn.opcode.byte;
            match byte {
                0x5f => push(&mut state, Value::Const([0u8; 32])),
                0x60..=0x7f => {
                    let word = insn.imm_as_word32().unwrap_or([0u8; 32]);
                    push(&mut state, Value::Const(word));
                }
                0x80..=0x8f => {
                    let depth = usize::from(byte - 0x7f);
                    let len = state.stack.len();
                    let value = if len >= depth {
                        state.stack[len - depth].clone()
                    } else {
                        Value::Unknown
                    };
                    push(&mut state, value);
                }
                0x90..=0x9f => {
                    let depth = usize::from(byte - 0x8f);
                    let len = state.stack.len();
                    if len > depth {
                        state.stack.swap(len - 1, len - 1 - depth);
                    }
                }
                0x30 => push(&mut state, Value::Address),
                0x32 => push(&mut state, Value::Origin),
                0x33 => push(&mut state, Value::Caller),
                0x14 => {
                    let a = pop(&mut state);
                    let b = pop(&mut state);
                    push(&mut state, make_eq(a, b));
                }
                0x15 => {
                    let value = pop(&mut state);
                    push(&mut state, make_iszero(value));
                }
                0x16 => {
                    let a = pop(&mut state);
                    let b = pop(&mut state);
                    push(&mut state, and_values(a, b));
                }
                0x1c => {
                    let shift = pop(&mut state);
                    let value = pop(&mut state);
                    push(&mut state, shr_value(shift, value));
                }
                0x20 => {
                    let offset = pop(&mut state);
                    let size = pop(&mut state);
                    let hash = keccak_memory(&state.memory, &offset, &size);
                    push(&mut state, hash);
                }
                0x50 => {
                    let _ = pop(&mut state);
                }
                0x51 => {
                    let offset = pop(&mut state);
                    let value = mload(&state.memory, &offset);
                    push(&mut state, value);
                }
                0x52 => {
                    let offset = pop(&mut state);
                    let value = pop(&mut state);
                    if let Some(off) = const_as_u64(&offset) {
                        state.memory.insert(off, value);
                    }
                }
                0x54 => {
                    let slot = pop(&mut state);
                    push(&mut state, Value::Sload(Box::new(slot)));
                }
                0x55 => {
                    let slot = pop(&mut state);
                    let value = pop(&mut state);
                    record_sstore(insn.pc, &slot, &value, &mut sinks);
                }
                0x56 => {
                    let _ = pop(&mut state);
                    break;
                }
                0x57 => {
                    let _dest = pop(&mut state);
                    let cond = pop(&mut state);
                    jumpi = Some((insn.pc, cond));
                    break;
                }
                0xf4 => {
                    sinks.push(PrivilegeRisk {
                        pc: insn.pc,
                        severity: RiskSeverity::High,
                        sink: PrivilegeSink::DelegateCall,
                    });
                    apply_generic(insn, &mut state);
                }
                0xff => {
                    sinks.push(PrivilegeRisk {
                        pc: insn.pc,
                        severity: RiskSeverity::High,
                        sink: PrivilegeSink::SelfDestruct,
                    });
                    break;
                }
                0x00 | 0xf3 | 0xfd | 0xfe => break,
                _ if insn.opcode.is_state_modifying => apply_generic(insn, &mut state),
                _ if insn.opcode.is_terminator => break,
                _ => apply_generic(insn, &mut state),
            }
        }

        if let Some((pc, cond)) = jumpi {
            let mut true_target = None;
            let mut false_target = None;
            for edge in &block.edges {
                match edge.kind {
                    evm_re::cfg::EdgeKind::ConditionalJumpTrue => {
                        true_target = Some(edge.target_pc);
                    }
                    evm_re::cfg::EdgeKind::ConditionalJumpFalse => {
                        false_target = Some(edge.target_pc);
                    }
                    evm_re::cfg::EdgeKind::Jump | evm_re::cfg::EdgeKind::Fallthrough => {}
                }
            }
            if let (Some(t), Some(f)) = (true_target, false_target) {
                let true_reverts = block_reverts(cfg, t, 0);
                let false_reverts = block_reverts(cfg, f, 0);
                let polarity = match (true_reverts, false_reverts) {
                    // JUMPI taken path is the failure arm: normal execution continues on false.
                    (true, false) => Some(true),
                    // Fallthrough path is the failure arm: normal execution continues on true.
                    (false, true) => Some(false),
                    _ => None,
                };
                if let Some(revert_when_true) = polarity
                    && let Some(ac) = classify_condition(&cond, revert_when_true)
                {
                    candidates.push((block.start_pc, pc, access_rank(&ac), ac));
                }
            }
        }

        for edge in &block.edges {
            if block_reverts(cfg, edge.target_pc, 0) {
                continue;
            }
            if visited.insert(edge.target_pc) {
                queue.push_back((edge.target_pc, state.clone()));
            }
        }
    }

    candidates.retain(|(block_pc, _, _, _)| guard_dominates(entry_pc, *block_pc, insns, cfg));
    candidates.sort_by_key(|(_, pc, rank, _)| (*pc, *rank));
    let access = candidates
        .into_iter()
        .next()
        .map(|(_, _, _, ac)| ac)
        .unwrap_or(AccessControl::Public);

    let mut risks = if access == AccessControl::Public {
        sinks
    } else {
        Vec::new()
    };
    risks.sort_by(|a, b| (a.pc, &a.sink).cmp(&(b.pc, &b.sink)));
    risks.dedup();
    GuardAssessment { access, risks }
}

/// Classify the authorization/privilege guard enforced on the early guard path
/// of the function rooted at `entry_pc`.
pub fn classify_access_control(
    entry_pc: usize,
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
) -> AccessControl {
    assess_access_control(entry_pc, insns, cfg).access
}

/// Return high-severity privilege risks only when the function has no dominating
/// authorization guard.
pub fn privilege_risks(
    entry_pc: usize,
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
) -> Vec<PrivilegeRisk> {
    assess_access_control(entry_pc, insns, cfg).risks
}

fn record_sstore(pc: usize, slot: &Value, value: &Value, sinks: &mut Vec<PrivilegeRisk>) {
    let Some(slot_word) = const_of(slot) else {
        return;
    };
    if slot_word == EIP1967_IMPL_SLOT
        || slot_word == EIP1967_ADMIN_SLOT
        || slot_word == EIP1967_BEACON_SLOT
    {
        sinks.push(PrivilegeRisk {
            pc,
            severity: RiskSeverity::High,
            sink: PrivilegeSink::Eip1967SlotWrite { slot: slot_word },
        });
        return;
    }
    if slot_word == word_u64(0) || is_caller(value) {
        sinks.push(PrivilegeRisk {
            pc,
            severity: RiskSeverity::High,
            sink: PrivilegeSink::OwnerSlotWrite { slot: slot_word },
        });
    }
}

/// A guard is only trusted if its block dominates every reachable state-modifying
/// sink and every normal exit (STOP/RETURN/unknown dynamic jump). Reaching any such
/// sink while avoiding the guard block proves the guard is bypassable (or post-effect).
fn guard_dominates(
    entry_pc: usize,
    guard_block_pc: usize,
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
) -> bool {
    let Some(entry_block) = cfg.blocks.get(&entry_pc) else {
        return false;
    };
    if entry_pc == guard_block_pc {
        // All paths start in the guard block, but a state-modifying/exit operation
        // earlier in the same block (before the guard JUMPI) still bypasses it.
        return !block_has_sink(entry_block, insns);
    }
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(entry_pc);
    queue.push_back(entry_pc);
    while let Some(pc) = queue.pop_front() {
        let Some(block) = cfg.blocks.get(&pc) else {
            continue;
        };
        if block_has_sink(block, insns) || block.has_dynamic_jump {
            return false;
        }
        for edge in &block.edges {
            if edge.target_pc == guard_block_pc {
                continue;
            }
            if visited.insert(edge.target_pc) {
                queue.push_back(edge.target_pc);
            }
        }
    }
    true
}

fn block_has_sink(block: &evm_re::cfg::BasicBlock, insns: &[Instruction]) -> bool {
    let end = block.insn_end.min(insns.len());
    let start = block.insn_start.min(end);
    insns[start..end].iter().any(|insn| {
        matches!(insn.opcode.byte, 0x00 | 0xf3 | 0xff) || insn.opcode.is_state_modifying
    })
}

fn access_rank(ac: &AccessControl) -> u8 {
    match ac {
        AccessControl::OwnerSlot { .. } => 0,
        AccessControl::AdminSlot { .. } => 1,
        AccessControl::RoleMapping { .. } => 2,
        AccessControl::ImmutableAdmin { .. } => 3,
        AccessControl::OnlySelf => 4,
        AccessControl::EoaOnly => 5,
        AccessControl::TxOriginAuth => 6,
        AccessControl::Public => 7,
    }
}

fn push(state: &mut State, value: Value) {
    state.stack.push(value);
}

fn pop(state: &mut State) -> Value {
    state.stack.pop().unwrap_or(Value::Unknown)
}

fn apply_generic(insn: &Instruction, state: &mut State) {
    let inputs = usize::from(insn.opcode.inputs);
    let outputs = usize::from(insn.opcode.outputs);
    for _ in 0..inputs {
        let _ = pop(state);
    }
    for _ in 0..outputs {
        push(state, Value::Unknown);
    }
}

fn block_reverts(cfg: &ControlFlowGraph, pc: usize, depth: usize) -> bool {
    if depth > 4 {
        return false;
    }
    let Some(block) = cfg.blocks.get(&pc) else {
        return false;
    };
    if block.ends_with_revert {
        return true;
    }
    if block.edges.len() == 1 {
        let edge = &block.edges[0];
        if matches!(
            edge.kind,
            evm_re::cfg::EdgeKind::Jump | evm_re::cfg::EdgeKind::Fallthrough
        ) {
            return block_reverts(cfg, edge.target_pc, depth + 1);
        }
    }
    false
}

/// Derive the positive "allowed to proceed" predicate from a JUMPI condition.
///
/// `revert_when_true` says whether the JUMPI taken branch leads to REVERT/INVALID.
/// We normalize the condition so that the returned classification always means
/// "execution continues when this authorization predicate is TRUE". This rejects
/// inverted blacklist guards such as `EQ(CALLER, banned) -> JUMPI(revert)` and
/// `EQ(CALLER, banned) -> ISZERO -> JUMPI(allow)`.
fn classify_condition(cond: &Value, revert_when_true: bool) -> Option<AccessControl> {
    let mut cur = cond;
    let mut negate = revert_when_true;
    for _ in 0..32 {
        if let Value::IsZero(inner) = cur {
            negate = !negate;
            cur = inner.as_ref();
        } else {
            break;
        }
    }
    if negate {
        // Normal execution requires `NOT(cur)`. Only membership tests written as
        // `Eq(0, SLOAD(mapping))` negate into a positive role/allowlist guard.
        match cur {
            Value::Eq(a, b) => classify_negated_eq(a, b),
            _ => None,
        }
    } else {
        match cur {
            Value::Eq(a, b) => classify_eq(a, b),
            Value::Sload(_) | Value::Mask160(_) => role_from_sload(cur),
            _ => None,
        }
    }
}

fn classify_negated_eq(a: &Value, b: &Value) -> Option<AccessControl> {
    if is_const_zero(a) {
        return role_from_sload(b);
    }
    if is_const_zero(b) {
        return role_from_sload(a);
    }
    None
}

fn classify_eq(a: &Value, b: &Value) -> Option<AccessControl> {
    if (is_origin(a) && is_caller(b)) || (is_origin(b) && is_caller(a)) {
        return Some(AccessControl::EoaOnly);
    }
    if (is_origin(a) && (is_storage_address(b) || const_as_address(b).is_some()))
        || (is_origin(b) && (is_storage_address(a) || const_as_address(a).is_some()))
    {
        return Some(AccessControl::TxOriginAuth);
    }
    if (is_caller(a) && is_address(b)) || (is_caller(b) && is_address(a)) {
        return Some(AccessControl::OnlySelf);
    }
    if is_caller(a)
        && let Some(slot) = owner_slot_from(b)
    {
        return Some(storage_slot_guard(slot));
    }
    if is_caller(b)
        && let Some(slot) = owner_slot_from(a)
    {
        return Some(storage_slot_guard(slot));
    }
    if is_caller(a)
        && let Some(address) = const_as_address(b)
    {
        return Some(AccessControl::ImmutableAdmin { address });
    }
    if is_caller(b)
        && let Some(address) = const_as_address(a)
    {
        return Some(AccessControl::ImmutableAdmin { address });
    }
    None
}

fn storage_slot_guard(slot: [u8; 32]) -> AccessControl {
    if slot == EIP1967_ADMIN_SLOT {
        AccessControl::AdminSlot { slot }
    } else {
        AccessControl::OwnerSlot { slot }
    }
}

fn role_from_sload(value: &Value) -> Option<AccessControl> {
    let mut cur = value;
    for _ in 0..8 {
        match cur {
            Value::Mask160(inner) => cur = inner.as_ref(),
            Value::Sload(slot) => {
                let (mapping_slot, role_id) = role_mapping_from_slot(slot)?;
                return Some(AccessControl::RoleMapping {
                    mapping_slot,
                    role_id,
                });
            }
            _ => return None,
        }
    }
    None
}

fn role_mapping_from_slot(slot: &Value) -> Option<([u8; 32], Option<[u8; 32]>)> {
    let Value::Keccak(words) = slot else {
        return None;
    };
    if words.len() != 2 {
        return None;
    }
    let inner = if is_caller(&words[0]) {
        &words[1]
    } else if is_caller(&words[1]) {
        &words[0]
    } else {
        return None;
    };
    match inner {
        Value::Keccak(inner_words) => {
            if inner_words.len() != 2 {
                return None;
            }
            let (role_id, mapping_slot) = role_and_mapping_slot(inner_words)?;
            Some((mapping_slot, Some(role_id)))
        }
        // Single-level mapping(address => bool): keccak(CALLER || slot).
        Value::Const(word) => Some((*word, None)),
        _ => None,
    }
}

fn role_and_mapping_slot(words: &[Value]) -> Option<([u8; 32], [u8; 32])> {
    let a = const_of(&words[0])?;
    let b = const_of(&words[1])?;
    // Solidity hashes key || slot inside the nested role mapping. Accept the
    // reversed word order too when only one word looks like a small slot index.
    if looks_like_small_slot(&a) && !looks_like_small_slot(&b) {
        Some((b, a))
    } else {
        Some((a, b))
    }
}

fn looks_like_small_slot(word: &[u8; 32]) -> bool {
    word[..31].iter().all(|&b| b == 0)
}

fn owner_slot_from(value: &Value) -> Option<[u8; 32]> {
    let mut cur = value;
    for _ in 0..8 {
        match cur {
            Value::Mask160(inner) => cur = inner.as_ref(),
            Value::Sload(slot) => return const_of(slot),
            _ => return None,
        }
    }
    None
}

fn is_caller(value: &Value) -> bool {
    let mut cur = value;
    for _ in 0..8 {
        match cur {
            Value::Caller => return true,
            Value::Mask160(inner) => cur = inner.as_ref(),
            _ => return false,
        }
    }
    false
}

fn is_origin(value: &Value) -> bool {
    let mut cur = value;
    for _ in 0..8 {
        match cur {
            Value::Origin => return true,
            Value::Mask160(inner) => cur = inner.as_ref(),
            _ => return false,
        }
    }
    false
}

fn is_address(value: &Value) -> bool {
    let mut cur = value;
    for _ in 0..8 {
        match cur {
            Value::Address => return true,
            Value::Mask160(inner) => cur = inner.as_ref(),
            _ => return false,
        }
    }
    false
}

fn is_storage_address(value: &Value) -> bool {
    let mut cur = value;
    for _ in 0..8 {
        match cur {
            Value::Mask160(inner) => cur = inner.as_ref(),
            Value::Sload(_) => return true,
            _ => return false,
        }
    }
    false
}

fn make_eq(a: Value, b: Value) -> Value {
    if let (Value::Const(wa), Value::Const(wb)) = (&a, &b) {
        return Value::Const(if wa == wb { word_u64(1) } else { [0u8; 32] });
    }
    Value::Eq(Box::new(a), Box::new(b))
}

fn make_iszero(value: Value) -> Value {
    if let Value::Const(w) = &value {
        return Value::Const(if w.iter().all(|&b| b == 0) {
            word_u64(1)
        } else {
            [0u8; 32]
        });
    }
    Value::IsZero(Box::new(value))
}

fn and_values(a: Value, b: Value) -> Value {
    if let (Value::Const(wa), Value::Const(wb)) = (&a, &b) {
        let mut out = [0u8; 32];
        for (dst, (x, y)) in out.iter_mut().zip(wa.iter().zip(wb.iter())) {
            *dst = x & y;
        }
        return Value::Const(out);
    }
    if let Value::Const(w) = &a {
        if is_mask160_word(w) {
            return mask160(b);
        }
        if w.iter().all(|&byte| byte == 0) {
            return Value::Const([0u8; 32]);
        }
    }
    if let Value::Const(w) = &b {
        if is_mask160_word(w) {
            return mask160(a);
        }
        if w.iter().all(|&byte| byte == 0) {
            return Value::Const([0u8; 32]);
        }
    }
    Value::Unknown
}

fn mask160(value: Value) -> Value {
    match value {
        Value::Const(w) => {
            let mut out = [0u8; 32];
            out[12..].copy_from_slice(&w[12..]);
            Value::Const(out)
        }
        Value::Caller => Value::Caller,
        Value::Origin => Value::Origin,
        Value::Address => Value::Address,
        Value::Mask160(_) => value,
        other => Value::Mask160(Box::new(other)),
    }
}

fn shr_value(shift: Value, value: Value) -> Value {
    let Value::Const(sw) = &shift else {
        return Value::Unknown;
    };
    let Some(amount) = word_as_u64(sw) else {
        return Value::Const([0u8; 32]);
    };
    if amount >= 256 {
        return Value::Const([0u8; 32]);
    }
    if let Value::Const(vw) = &value {
        let sh = usize::try_from(amount).unwrap_or(usize::MAX);
        return Value::Const(shr_word(vw, sh));
    }
    match amount {
        0 => value,
        96 => mask160(value),
        _ => Value::Unknown,
    }
}

fn shr_word(word: &[u8; 32], shift: usize) -> [u8; 32] {
    if shift >= 256 {
        return [0u8; 32];
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let src_lsb = (31 - i) * 8 + shift;
        if src_lsb >= 256 {
            continue;
        }
        let src_byte_lsb = src_lsb / 8;
        let bit = src_lsb % 8;
        let idx = 31 - src_byte_lsb;
        let mut byte = word[idx] >> bit;
        if bit != 0 && idx > 0 {
            byte |= word[idx - 1] << (8 - bit);
        }
        *slot = byte;
    }
    out
}

fn keccak_memory(memory: &BTreeMap<u64, Value>, offset: &Value, size: &Value) -> Value {
    let (Some(offset), Some(size)) = (const_as_u64(offset), const_as_u64(size)) else {
        return Value::Unknown;
    };
    if size == 0 || size % 32 != 0 || size > 1024 {
        return Value::Unknown;
    }
    let Ok(count) = usize::try_from(size / 32) else {
        return Value::Unknown;
    };
    let mut words = Vec::with_capacity(count);
    for i in 0..count {
        let Some(off) = offset.checked_add((i as u64) * 32) else {
            return Value::Unknown;
        };
        let Some(word) = memory.get(&off) else {
            return Value::Unknown;
        };
        words.push(word.clone());
    }
    Value::Keccak(words)
}

fn mload(memory: &BTreeMap<u64, Value>, offset: &Value) -> Value {
    const_as_u64(offset)
        .and_then(|off| memory.get(&off))
        .cloned()
        .unwrap_or(Value::Unknown)
}

fn const_of(value: &Value) -> Option<[u8; 32]> {
    if let Value::Const(word) = value {
        Some(*word)
    } else {
        None
    }
}

fn word_as_u64(word: &[u8; 32]) -> Option<u64> {
    if word[..24].iter().any(|&b| b != 0) {
        return None;
    }
    let mut tail = [0u8; 8];
    tail.copy_from_slice(&word[24..]);
    Some(u64::from_be_bytes(tail))
}

fn const_as_u64(value: &Value) -> Option<u64> {
    if let Value::Const(word) = value {
        word_as_u64(word)
    } else {
        None
    }
}

fn const_as_address(value: &Value) -> Option<[u8; 20]> {
    let Value::Const(word) = value else {
        return None;
    };
    if word[..12].iter().any(|&b| b != 0) {
        return None;
    }
    let mut address = [0u8; 20];
    address.copy_from_slice(&word[12..]);
    if address.iter().all(|&b| b == 0) {
        return None;
    }
    Some(address)
}

fn is_const_zero(value: &Value) -> bool {
    matches!(value, Value::Const(word) if word.iter().all(|&b| b == 0))
}

fn is_mask160_word(word: &[u8; 32]) -> bool {
    word[..12].iter().all(|&b| b == 0) && word[12..].iter().all(|&b| b == 0xff)
}

fn word_u64(value: u64) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[24..].copy_from_slice(&value.to_be_bytes());
    word
}

// ---------------------------------------------------------------------------
// Deterministic test assembler (labels + PUSH2 fixups, no external crates)
// ---------------------------------------------------------------------------

const MINTER_ROLE: [u8; 32] = [0x11; 32];

const ADMIN_ADDRESS: [u8; 20] = [
    0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
    0x0d, 0x0e, 0x0f, 0x10,
];

const BANNED_ADDRESS: [u8; 20] = [
    0xba, 0xad, 0xf0, 0x0d, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc,
    0xdd, 0xee, 0xff, 0x01,
];

const SEL_VIEW: [u8; 4] = [0xaa, 0x00, 0x00, 0x01];
const SEL_OWNER: [u8; 4] = [0xaa, 0x00, 0x00, 0x02];
const SEL_MINT: [u8; 4] = [0xaa, 0x00, 0x00, 0x03];

struct Asm {
    code: Vec<u8>,
    labels: BTreeMap<String, usize>,
    fixups: Vec<(usize, String)>,
}

impl Asm {
    fn new() -> Self {
        Self {
            code: Vec::new(),
            labels: BTreeMap::new(),
            fixups: Vec::new(),
        }
    }

    fn label(&mut self, name: &str) {
        self.labels.insert(name.to_string(), self.code.len());
    }

    fn op(&mut self, byte: u8) {
        self.code.push(byte);
    }

    fn push0(&mut self) {
        self.code.push(0x5f);
    }

    fn push1(&mut self, value: u8) {
        self.code.push(0x60);
        self.code.push(value);
    }

    fn push4(&mut self, value: [u8; 4]) {
        self.code.push(0x63);
        self.code.extend_from_slice(&value);
    }

    fn push20(&mut self, value: [u8; 20]) {
        self.code.push(0x73);
        self.code.extend_from_slice(&value);
    }

    fn push32(&mut self, value: [u8; 32]) {
        self.code.push(0x7f);
        self.code.extend_from_slice(&value);
    }

    fn push_label(&mut self, name: &str) {
        self.code.push(0x61);
        let pos = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((pos, name.to_string()));
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, name) in self.fixups {
            let target = *self
                .labels
                .get(&name)
                .unwrap_or_else(|| panic!("missing label {name}"));
            assert!(target <= usize::from(u16::MAX), "label out of PUSH2 range");
            let bytes = (target as u16).to_be_bytes();
            self.code[pos] = bytes[0];
            self.code[pos + 1] = bytes[1];
        }
        self.code
    }
}

fn emit_revert(asmb: &mut Asm) {
    asmb.push0();
    asmb.push0();
    asmb.op(0xfd);
}

fn emit_sload_masked(asmb: &mut Asm, slot: u8) {
    asmb.push1(slot);
    asmb.op(0x54); // SLOAD
    asmb.push20([0xff; 20]);
    asmb.op(0x16); // AND -> address mask
}

fn emit_owner_guard(asmb: &mut Asm, slot: u8, ok_label: &str) {
    emit_sload_masked(asmb, slot);
    asmb.op(0x33); // CALLER
    asmb.op(0x14); // EQ
    asmb.push_label(ok_label);
    asmb.op(0x57); // JUMPI -> ok on equality
}

fn emit_role_check(asmb: &mut Asm, mapping_slot: u8, role: [u8; 32], revert_label: &str) {
    // inner = keccak256(role || mapping_slot)
    asmb.push32(role);
    asmb.push1(0x00);
    asmb.op(0x52); // MSTORE
    asmb.push1(mapping_slot);
    asmb.push1(0x20);
    asmb.op(0x52); // MSTORE
    asmb.push1(0x40);
    asmb.push1(0x00);
    asmb.op(0x20); // KECCAK256
    // outer = keccak256(CALLER || inner)
    asmb.push1(0x20);
    asmb.op(0x52); // MSTORE inner at 0x20
    asmb.op(0x33); // CALLER
    asmb.push1(0x00);
    asmb.op(0x52); // MSTORE caller at 0x00
    asmb.push1(0x40);
    asmb.push1(0x00);
    asmb.op(0x20); // KECCAK256
    asmb.op(0x54); // SLOAD
    asmb.op(0x15); // ISZERO
    asmb.push_label(revert_label);
    asmb.op(0x57); // JUMPI -> revert when membership is zero
}

fn classify_code(code: &[u8]) -> AccessControl {
    let insns = disassemble(code);
    let cfg = ControlFlowGraph::build(&insns);
    classify_access_control(0, &insns, &cfg)
}

fn assess_code(code: &[u8]) -> GuardAssessment {
    let insns = disassemble(code);
    let cfg = ControlFlowGraph::build(&insns);
    assess_access_control(0, &insns, &cfg)
}

fn owner_slot_contract(slot: u8) -> Vec<u8> {
    let mut asmb = Asm::new();
    asmb.label("entry");
    asmb.op(0x5b); // JUMPDEST
    emit_owner_guard(&mut asmb, slot, "ok");
    emit_revert(&mut asmb);
    asmb.label("ok");
    asmb.op(0x5b); // JUMPDEST
    asmb.push1(0x01);
    asmb.push1(0x00);
    asmb.op(0x55); // SSTORE
    asmb.op(0x00); // STOP
    asmb.finish()
}

fn role_mapping_contract(mapping_slot: u8, role: [u8; 32]) -> Vec<u8> {
    let mut asmb = Asm::new();
    asmb.label("entry");
    asmb.op(0x5b); // JUMPDEST
    emit_role_check(&mut asmb, mapping_slot, role, "revert");
    asmb.push1(0x01);
    asmb.push1(0x00);
    asmb.op(0x55); // SSTORE
    asmb.op(0x00); // STOP
    asmb.label("revert");
    asmb.op(0x5b); // JUMPDEST
    emit_revert(&mut asmb);
    asmb.finish()
}

fn multi_function_contract() -> Vec<u8> {
    let mut asmb = Asm::new();
    asmb.push0();
    asmb.op(0x35); // CALLDATALOAD
    asmb.push1(0xe0);
    asmb.op(0x1c); // SHR -> 4-byte selector
    for (selector, body) in [
        (SEL_VIEW, "view_body"),
        (SEL_OWNER, "owner_body"),
        (SEL_MINT, "mint_body"),
    ] {
        asmb.op(0x80); // DUP1
        asmb.push4(selector);
        asmb.op(0x14); // EQ
        asmb.push_label(body);
        asmb.op(0x57); // JUMPI
    }
    emit_revert(&mut asmb);

    // public view body: SLOAD slot 1, MSTORE, RETURN
    asmb.label("view_body");
    asmb.op(0x5b); // JUMPDEST
    asmb.push1(0x01);
    asmb.op(0x54); // SLOAD
    asmb.push1(0x00);
    asmb.op(0x52); // MSTORE
    asmb.push1(0x20);
    asmb.push1(0x00);
    asmb.op(0xf3); // RETURN

    // onlyOwner setter body
    asmb.label("owner_body");
    asmb.op(0x5b); // JUMPDEST
    emit_owner_guard(&mut asmb, 0, "owner_ok");
    emit_revert(&mut asmb);
    asmb.label("owner_ok");
    asmb.op(0x5b); // JUMPDEST
    asmb.push1(0x01);
    asmb.push1(0x00);
    asmb.op(0x55); // SSTORE
    asmb.op(0x00); // STOP

    // onlyRole(MINTER_ROLE) mint body
    asmb.label("mint_body");
    asmb.op(0x5b); // JUMPDEST
    emit_role_check(&mut asmb, 0, MINTER_ROLE, "mint_revert");
    asmb.push1(0x01);
    asmb.push1(0x00);
    asmb.op(0x55); // SSTORE
    asmb.op(0x00); // STOP
    asmb.label("mint_revert");
    asmb.op(0x5b); // JUMPDEST
    emit_revert(&mut asmb);
    asmb.finish()
}

#[test]
fn unprotected_public_function_is_public() {
    let mut asmb = Asm::new();
    asmb.label("entry");
    asmb.op(0x5b); // JUMPDEST
    asmb.push1(0x01);
    asmb.push1(0x00);
    asmb.op(0x55); // SSTORE
    asmb.op(0x00); // STOP
    let code = asmb.finish();

    assert_eq!(classify_code(&code), AccessControl::Public);
}

#[test]
fn standard_ownable_slot_zero_classified() {
    let code = owner_slot_contract(0);
    assert_eq!(
        classify_code(&code),
        AccessControl::OwnerSlot { slot: word_u64(0) }
    );
}

#[test]
fn packed_owner_slot_five_classified() {
    let code = owner_slot_contract(5);
    assert_eq!(
        classify_code(&code),
        AccessControl::OwnerSlot { slot: word_u64(5) }
    );
}

#[test]
fn access_control_role_mapping_classified() {
    let code = role_mapping_contract(0, MINTER_ROLE);
    assert_eq!(
        classify_code(&code),
        AccessControl::RoleMapping {
            mapping_slot: word_u64(0),
            role_id: Some(MINTER_ROLE),
        }
    );

    let code_slot_three = role_mapping_contract(3, MINTER_ROLE);
    assert_eq!(
        classify_code(&code_slot_three),
        AccessControl::RoleMapping {
            mapping_slot: word_u64(3),
            role_id: Some(MINTER_ROLE),
        }
    );
}

#[test]
fn immutable_admin_address_classified() {
    for use_push32 in [false, true] {
        let mut asmb = Asm::new();
        asmb.label("entry");
        asmb.op(0x5b); // JUMPDEST
        if use_push32 {
            let mut word = [0u8; 32];
            word[12..].copy_from_slice(&ADMIN_ADDRESS);
            asmb.push32(word);
        } else {
            asmb.push20(ADMIN_ADDRESS);
        }
        asmb.op(0x33); // CALLER
        asmb.op(0x14); // EQ
        asmb.push_label("ok");
        asmb.op(0x57); // JUMPI
        emit_revert(&mut asmb);
        asmb.label("ok");
        asmb.op(0x5b); // JUMPDEST
        asmb.op(0x00); // STOP
        let code = asmb.finish();

        assert_eq!(
            classify_code(&code),
            AccessControl::ImmutableAdmin {
                address: ADMIN_ADDRESS
            }
        );
    }
}

#[test]
fn tx_origin_eoa_only_classified() {
    let mut asmb = Asm::new();
    asmb.label("entry");
    asmb.op(0x5b); // JUMPDEST
    asmb.op(0x32); // ORIGIN
    asmb.op(0x33); // CALLER
    asmb.op(0x14); // EQ
    asmb.push_label("ok");
    asmb.op(0x57); // JUMPI
    emit_revert(&mut asmb);
    asmb.label("ok");
    asmb.op(0x5b); // JUMPDEST
    asmb.op(0x00); // STOP
    let code = asmb.finish();

    assert_eq!(classify_code(&code), AccessControl::EoaOnly);
}

#[test]
fn tx_origin_auth_storage_and_const_classified() {
    // require(tx.origin == owner) with owner from storage slot 0
    let mut asmb = Asm::new();
    asmb.label("entry");
    asmb.op(0x5b); // JUMPDEST
    emit_sload_masked(&mut asmb, 0);
    asmb.op(0x32); // ORIGIN
    asmb.op(0x14); // EQ
    asmb.push_label("ok");
    asmb.op(0x57); // JUMPI
    emit_revert(&mut asmb);
    asmb.label("ok");
    asmb.op(0x5b); // JUMPDEST
    asmb.op(0x00); // STOP
    assert_eq!(classify_code(&asmb.finish()), AccessControl::TxOriginAuth);

    // require(tx.origin == immutable admin)
    let mut asmb = Asm::new();
    asmb.label("entry");
    asmb.op(0x5b); // JUMPDEST
    asmb.push20(ADMIN_ADDRESS);
    asmb.op(0x32); // ORIGIN
    asmb.op(0x14); // EQ
    asmb.push_label("ok");
    asmb.op(0x57); // JUMPI
    emit_revert(&mut asmb);
    asmb.label("ok");
    asmb.op(0x5b); // JUMPDEST
    asmb.op(0x00); // STOP
    assert_eq!(classify_code(&asmb.finish()), AccessControl::TxOriginAuth);
}

#[test]
fn owner_slot_shr_and_direct_sload_variants() {
    // Packed owner extracted with SHR 96 from storage slot 7.
    let mut asmb = Asm::new();
    asmb.label("entry");
    asmb.op(0x5b); // JUMPDEST
    asmb.push1(0x07);
    asmb.op(0x54); // SLOAD
    asmb.push1(0x60);
    asmb.op(0x1c); // SHR 96 -> address projection
    asmb.op(0x33); // CALLER
    asmb.op(0x14); // EQ
    asmb.push_label("ok");
    asmb.op(0x57); // JUMPI
    emit_revert(&mut asmb);
    asmb.label("ok");
    asmb.op(0x5b); // JUMPDEST
    asmb.op(0x00); // STOP
    assert_eq!(
        classify_code(&asmb.finish()),
        AccessControl::OwnerSlot { slot: word_u64(7) }
    );

    // Direct SLOAD(slot 9) == CALLER without an explicit mask.
    let mut asmb = Asm::new();
    asmb.label("entry");
    asmb.op(0x5b); // JUMPDEST
    asmb.push1(0x09);
    asmb.op(0x54); // SLOAD
    asmb.op(0x33); // CALLER
    asmb.op(0x14); // EQ
    asmb.push_label("ok");
    asmb.op(0x57); // JUMPI
    emit_revert(&mut asmb);
    asmb.label("ok");
    asmb.op(0x5b); // JUMPDEST
    asmb.op(0x00); // STOP
    assert_eq!(
        classify_code(&asmb.finish()),
        AccessControl::OwnerSlot { slot: word_u64(9) }
    );
}

#[test]
fn multi_function_contract_per_selector_classification() {
    let code = multi_function_contract();
    let (analysis, insns, cfg) = analyze_bytecode(&code);
    assert_eq!(analysis.dispatch.functions.len(), 3);

    let mut by_selector = BTreeMap::new();
    for function in &analysis.dispatch.functions {
        by_selector.insert(
            function.selector.clone(),
            classify_access_control(function.entry_pc, &insns, &cfg),
        );
    }

    let sel_view = format!("0x{}", hex4(SEL_VIEW));
    let sel_owner = format!("0x{}", hex4(SEL_OWNER));
    let sel_mint = format!("0x{}", hex4(SEL_MINT));

    assert_eq!(by_selector.get(&sel_view), Some(&AccessControl::Public));
    assert_eq!(
        by_selector.get(&sel_owner),
        Some(&AccessControl::OwnerSlot { slot: word_u64(0) })
    );
    assert_eq!(
        by_selector.get(&sel_mint),
        Some(&AccessControl::RoleMapping {
            mapping_slot: word_u64(0),
            role_id: Some(MINTER_ROLE),
        })
    );
}

#[test]
fn blacklist_guards_are_not_misclassified_as_access_control() {
    // Variant 1: EQ(CALLER, banned) -> JUMPI(revert) reverts when caller IS banned.
    let mut asmb = Asm::new();
    asmb.label("entry");
    asmb.op(0x5b); // JUMPDEST
    asmb.push20(BANNED_ADDRESS);
    asmb.op(0x33); // CALLER
    asmb.op(0x14); // EQ
    asmb.push_label("revert");
    asmb.op(0x57); // JUMPI -> revert when caller == banned
    asmb.op(0x00); // STOP
    asmb.label("revert");
    asmb.op(0x5b);
    emit_revert(&mut asmb);
    assert_eq!(
        classify_code(&asmb.finish()),
        AccessControl::Public,
        "blacklist revert branch must not be classified as an immutable admin guard"
    );

    // Variant 2: require(msg.sender != banned): EQ; ISZERO; JUMPI(ok); REVERT.
    let mut asmb = Asm::new();
    asmb.label("entry");
    asmb.op(0x5b);
    asmb.push20(BANNED_ADDRESS);
    asmb.op(0x33);
    asmb.op(0x14);
    asmb.op(0x15); // ISZERO
    asmb.push_label("ok");
    asmb.op(0x57);
    emit_revert(&mut asmb);
    asmb.label("ok");
    asmb.op(0x5b);
    asmb.op(0x00);
    assert_eq!(classify_code(&asmb.finish()), AccessControl::Public);

    // Variant 3: inverted storage owner check (revert when caller IS owner).
    let mut asmb = Asm::new();
    asmb.label("entry");
    asmb.op(0x5b);
    emit_sload_masked(&mut asmb, 0);
    asmb.op(0x33);
    asmb.op(0x14);
    asmb.push_label("revert");
    asmb.op(0x57);
    asmb.op(0x00);
    asmb.label("revert");
    asmb.op(0x5b);
    emit_revert(&mut asmb);
    assert_eq!(
        classify_code(&asmb.finish()),
        AccessControl::Public,
        "reverting when caller == owner is a blocklist, not an onlyOwner guard"
    );
}

#[test]
fn tx_origin_auth_iszero_polarity_remains_distinct_warning() {
    // require(tx.origin == owner) compiled with ISZERO -> JUMPI(revert).
    let mut asmb = Asm::new();
    asmb.label("entry");
    asmb.op(0x5b);
    emit_sload_masked(&mut asmb, 0);
    asmb.op(0x32); // ORIGIN
    asmb.op(0x14); // EQ
    asmb.op(0x15); // ISZERO
    asmb.push_label("revert");
    asmb.op(0x57);
    asmb.op(0x00);
    asmb.label("revert");
    asmb.op(0x5b);
    emit_revert(&mut asmb);
    let assessment = assess_code(&asmb.finish());
    assert_eq!(assessment.access, AccessControl::TxOriginAuth);
    assert_ne!(
        assessment.access,
        AccessControl::OwnerSlot { slot: word_u64(0) }
    );
    assert!(assessment.risks.is_empty());
}

#[test]
fn single_level_allowlist_and_oz_role_mapping_variants() {
    // mapping(address => bool) allowlist at slot 5: SLOAD(keccak(CALLER || slot)).
    let mut asmb = Asm::new();
    asmb.label("entry");
    asmb.op(0x5b);
    asmb.push1(0x05);
    asmb.push1(0x20);
    asmb.op(0x52); // mem[0x20] = mapping slot
    asmb.op(0x33); // CALLER
    asmb.push1(0x00);
    asmb.op(0x52); // mem[0x00] = caller
    asmb.push1(0x40);
    asmb.push1(0x00);
    asmb.op(0x20); // KECCAK256
    asmb.op(0x54); // SLOAD
    asmb.op(0x15); // ISZERO
    asmb.push_label("revert");
    asmb.op(0x57);
    asmb.op(0x00);
    asmb.label("revert");
    asmb.op(0x5b);
    emit_revert(&mut asmb);
    assert_eq!(
        classify_code(&asmb.finish()),
        AccessControl::RoleMapping {
            mapping_slot: word_u64(5),
            role_id: None,
        }
    );

    // Nested OZ role mapping checked via `SLOAD(...); PUSH0; EQ; ISZERO; JUMPI(ok)`.
    let mut asmb = Asm::new();
    asmb.label("entry");
    asmb.op(0x5b);
    asmb.push32(MINTER_ROLE);
    asmb.push1(0x00);
    asmb.op(0x52);
    asmb.push1(0x02);
    asmb.push1(0x20);
    asmb.op(0x52);
    asmb.push1(0x40);
    asmb.push1(0x00);
    asmb.op(0x20); // inner = keccak(role || slot)
    asmb.push1(0x20);
    asmb.op(0x52);
    asmb.op(0x33); // CALLER
    asmb.push1(0x00);
    asmb.op(0x52);
    asmb.push1(0x40);
    asmb.push1(0x00);
    asmb.op(0x20); // outer = keccak(caller || inner)
    asmb.op(0x54); // SLOAD
    asmb.push0();
    asmb.op(0x14); // EQ(membership, 0)
    asmb.op(0x15); // ISZERO -> membership != 0
    asmb.push_label("ok");
    asmb.op(0x57);
    emit_revert(&mut asmb);
    asmb.label("ok");
    asmb.op(0x5b);
    asmb.op(0x00);
    assert_eq!(
        classify_code(&asmb.finish()),
        AccessControl::RoleMapping {
            mapping_slot: word_u64(2),
            role_id: Some(MINTER_ROLE),
        }
    );
}

#[test]
fn only_self_eip1967_admin_and_push20_admin_variants() {
    // CALLER == ADDRESS (onlySelf / internal callback guard).
    let mut asmb = Asm::new();
    asmb.label("entry");
    asmb.op(0x5b);
    asmb.op(0x30); // ADDRESS
    asmb.op(0x33); // CALLER
    asmb.op(0x14); // EQ
    asmb.push_label("ok");
    asmb.op(0x57);
    emit_revert(&mut asmb);
    asmb.label("ok");
    asmb.op(0x5b);
    asmb.op(0x00);
    assert_eq!(classify_code(&asmb.finish()), AccessControl::OnlySelf);

    // CALLER == SLOAD(EIP-1967 admin slot) with ISZERO -> JUMPI(revert).
    let mut asmb = Asm::new();
    asmb.label("entry");
    asmb.op(0x5b);
    asmb.push32(EIP1967_ADMIN_SLOT);
    asmb.op(0x54);
    asmb.op(0x33);
    asmb.op(0x14);
    asmb.op(0x15);
    asmb.push_label("revert");
    asmb.op(0x57);
    asmb.op(0x00);
    asmb.label("revert");
    asmb.op(0x5b);
    emit_revert(&mut asmb);
    assert_eq!(
        classify_code(&asmb.finish()),
        AccessControl::AdminSlot {
            slot: EIP1967_ADMIN_SLOT,
        }
    );

    // CALLER == PUSH20 immutable admin with ISZERO -> JUMPI(revert).
    let mut asmb = Asm::new();
    asmb.label("entry");
    asmb.op(0x5b);
    asmb.push20(ADMIN_ADDRESS);
    asmb.op(0x33);
    asmb.op(0x14);
    asmb.op(0x15);
    asmb.push_label("revert");
    asmb.op(0x57);
    asmb.op(0x00);
    asmb.label("revert");
    asmb.op(0x5b);
    emit_revert(&mut asmb);
    assert_eq!(
        classify_code(&asmb.finish()),
        AccessControl::ImmutableAdmin {
            address: ADMIN_ADDRESS
        }
    );
}

#[test]
fn unprotected_privileged_sinks_flagged_high_severity() {
    // Unprotected setOwner-style write: SSTORE(slot 0, CALLER).
    let mut asmb = Asm::new();
    asmb.label("entry");
    asmb.op(0x5b);
    asmb.op(0x33); // CALLER value
    asmb.push0(); // slot 0
    asmb.op(0x55);
    asmb.op(0x00);
    let assessment = assess_code(&asmb.finish());
    assert_eq!(assessment.access, AccessControl::Public);
    assert!(assessment.risks.iter().any(|risk| {
        risk.severity == RiskSeverity::High
            && matches!(risk.sink, PrivilegeSink::OwnerSlotWrite { .. })
    }));

    // Unprotected SELFDESTRUCT.
    let mut asmb = Asm::new();
    asmb.label("entry");
    asmb.op(0x5b);
    asmb.op(0x33);
    asmb.op(0xff);
    let assessment = assess_code(&asmb.finish());
    assert_eq!(assessment.access, AccessControl::Public);
    assert!(assessment.risks.iter().any(|risk| {
        risk.severity == RiskSeverity::High && matches!(risk.sink, PrivilegeSink::SelfDestruct)
    }));

    // Unprotected DELEGATECALL.
    let mut asmb = Asm::new();
    asmb.label("entry");
    asmb.op(0x5b);
    for _ in 0..6 {
        asmb.push0();
    }
    asmb.op(0xf4);
    asmb.op(0x00);
    let assessment = assess_code(&asmb.finish());
    assert_eq!(assessment.access, AccessControl::Public);
    assert!(assessment.risks.iter().any(|risk| {
        risk.severity == RiskSeverity::High && matches!(risk.sink, PrivilegeSink::DelegateCall)
    }));

    // Unprotected EIP-1967 slot writes.
    for slot in [EIP1967_IMPL_SLOT, EIP1967_ADMIN_SLOT, EIP1967_BEACON_SLOT] {
        let mut asmb = Asm::new();
        asmb.label("entry");
        asmb.op(0x5b);
        asmb.push1(0x01);
        asmb.push32(slot);
        asmb.op(0x55);
        asmb.op(0x00);
        let assessment = assess_code(&asmb.finish());
        assert_eq!(assessment.access, AccessControl::Public);
        assert!(assessment.risks.iter().any(|risk| {
            risk.severity == RiskSeverity::High
                && risk.sink == PrivilegeSink::Eip1967SlotWrite { slot }
        }));
    }

    // A dominating owner guard suppresses the unprotected-sink risk.
    let guarded = assess_code(&owner_slot_contract(0));
    assert_eq!(
        guarded.access,
        AccessControl::OwnerSlot { slot: word_u64(0) }
    );
    assert!(guarded.risks.is_empty());
}

#[test]
fn post_effect_guard_is_not_certified_and_risk_is_flagged() {
    let mut asmb = Asm::new();
    asmb.label("entry");
    asmb.op(0x5b);
    asmb.op(0x33); // CALLER
    asmb.push0();
    asmb.op(0x55); // SSTORE slot 0 = CALLER
    emit_owner_guard(&mut asmb, 0, "ok");
    emit_revert(&mut asmb);
    asmb.label("ok");
    asmb.op(0x5b);
    asmb.op(0x00);
    let assessment = assess_code(&asmb.finish());
    assert_eq!(
        assessment.access,
        AccessControl::Public,
        "a guard after a state-modifying sink must not certify the function"
    );
    assert!(assessment.risks.iter().any(|risk| {
        risk.severity == RiskSeverity::High
            && matches!(risk.sink, PrivilegeSink::OwnerSlotWrite { .. })
    }));
}

#[test]
fn guard_on_only_one_branch_is_not_dominating() {
    let mut asmb = Asm::new();
    asmb.label("entry");
    asmb.op(0x5b);
    asmb.op(0x36); // CALLDATASIZE (non-auth branch condition)
    asmb.push_label("guarded");
    asmb.op(0x57); // JUMPI
    // Unguarded fallthrough sink.
    asmb.push1(0x01);
    asmb.push0();
    asmb.op(0x55);
    asmb.op(0x00);
    // Guarded branch.
    asmb.label("guarded");
    asmb.op(0x5b);
    emit_owner_guard(&mut asmb, 0, "guarded_ok");
    emit_revert(&mut asmb);
    asmb.label("guarded_ok");
    asmb.op(0x5b);
    asmb.push1(0x01);
    asmb.push0();
    asmb.op(0x55);
    asmb.op(0x00);

    let assessment = assess_code(&asmb.finish());
    assert_eq!(
        assessment.access,
        AccessControl::Public,
        "a guard present on only one branch does not dominate every path"
    );
    assert!(assessment.risks.iter().any(|risk| {
        risk.severity == RiskSeverity::High
            && matches!(risk.sink, PrivilegeSink::OwnerSlotWrite { .. })
    }));
}

#[test]
fn adversarial_sizes_pure_view_and_deep_diamonds_are_safe_and_deterministic() {
    // Pure view function returns storage slot 0.
    let mut asmb = Asm::new();
    asmb.label("entry");
    asmb.op(0x5b);
    asmb.push0();
    asmb.op(0x54);
    asmb.push0();
    asmb.op(0x52);
    asmb.push1(0x20);
    asmb.push0();
    asmb.op(0xf3); // RETURN
    let assessment = assess_code(&asmb.finish());
    assert_eq!(assessment.access, AccessControl::Public);
    assert!(assessment.risks.is_empty());

    // 24 KiB contract of chained JUMPDESTs terminates deterministically.
    let mut big = vec![0x5b; 24 * 1024 - 1];
    big.push(0x00);
    let insns = disassemble(&big);
    let cfg = ControlFlowGraph::build(&insns);
    let first = classify_access_control(0, &insns, &cfg);
    let second = classify_access_control(0, &insns, &cfg);
    assert_eq!(first, AccessControl::Public);
    assert_eq!(first, second);

    // Deep diamond chain behind an entry owner guard.
    let mut asmb = Asm::new();
    asmb.label("entry");
    asmb.op(0x5b);
    emit_owner_guard(&mut asmb, 0, "body");
    emit_revert(&mut asmb);
    asmb.label("body");
    asmb.op(0x5b);
    for i in 0..120 {
        let next = format!("branch_{i}");
        asmb.op(0x36); // CALLDATASIZE
        asmb.push_label(&next);
        asmb.op(0x57);
        asmb.op(0x00); // STOP fallthrough
        asmb.label(&next);
        asmb.op(0x5b);
    }
    asmb.op(0x00);
    let code = asmb.finish();
    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let first = classify_access_control(0, &insns, &cfg);
    let second = classify_access_control(0, &insns, &cfg);
    assert_eq!(first, AccessControl::OwnerSlot { slot: word_u64(0) });
    assert_eq!(first, second);
}

fn hex4(bytes: [u8; 4]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn malformed_cyclic_and_empty_bytecode_are_safe_and_deterministic() {
    let cases: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![0x7f, 0xde, 0xad],             // truncated PUSH32 immediate
        vec![0x5b, 0x60, 0x00, 0x56],       // cyclic JUMP to JUMPDEST at 0
        vec![0x5b, 0x60, 0x00, 0x57],       // cyclic JUMPI with missing condition
        vec![0x5f, 0x5f, 0xfe, 0xff, 0x0f], // INVALID, SELFDESTRUCT, unknown
    ];

    for code in &cases {
        let insns = disassemble(code);
        let cfg = ControlFlowGraph::build(&insns);
        let first = classify_access_control(0, &insns, &cfg);
        let second = classify_access_control(0, &insns, &cfg);
        assert_eq!(first, second);
        assert_eq!(
            classify_access_control(usize::MAX, &insns, &cfg),
            AccessControl::Public
        );

        let (_, analyzed_insns, analyzed_cfg) = analyze_bytecode(code);
        let third = classify_access_control(0, &analyzed_insns, &analyzed_cfg);
        let fourth = classify_access_control(0, &analyzed_insns, &analyzed_cfg);
        assert_eq!(third, fourth);
    }

    assert_eq!(classify_code(&[]), AccessControl::Public);
    assert_eq!(
        classify_code(&[0xfe]),
        AccessControl::Public,
        "INVALID-only bytecode must not panic or invent a guard"
    );
}
