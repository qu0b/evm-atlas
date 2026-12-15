//! Stage-3 research prototype: per-function access-control & privilege-guard classifier.
//!
//! This test target is intentionally self-contained and only consumes the public
//! `evm_re::{disassemble, ControlFlowGraph, analyze_bytecode}` API. It statically
//! traces early guard paths with an abstract stack + scratch-memory model and
//! recognizes common Solidity authorization idioms:
//!
//! - `OwnerSlot`: `EQ(CALLER, Mask160(SLOAD(slot)))` (Solidity `Ownable` / `onlyOwner`)
//! - `RoleMapping`: OpenZeppelin `AccessControl` nested mapping `KECCAK256` slot check
//! - `ImmutableAdmin`: `EQ(CALLER, PUSH20/PUSH32 const_addr)`
//! - `EoaOnly`: `EQ(ORIGIN, CALLER)` (`require(tx.origin == msg.sender)`)
//! - `TxOriginAuth`: `EQ(ORIGIN, SLOAD(slot) | const_addr)` (tx.origin auth anti-pattern)
//! - `Public`: no dominating caller/origin authorization guard detected

use evm_re::analyze_bytecode;
use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::{Instruction, disassemble};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const MAX_TRACE_BLOCKS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccessControl {
    /// No early caller/origin authorization guard found.
    Public,
    /// `EQ(CALLER, Mask160(SLOAD(slot)))` guarding a reverting failure arm.
    OwnerSlot { slot: [u8; 32] },
    /// OpenZeppelin `AccessControl` role-mapping membership check.
    RoleMapping {
        mapping_slot: [u8; 32],
        role_id: Option<[u8; 32]>,
    },
    /// `EQ(CALLER, const_addr)` guarding a reverting failure arm.
    ImmutableAdmin { address: [u8; 20] },
    /// `EQ(ORIGIN, CALLER)` EOA-only guard.
    EoaOnly,
    /// `EQ(ORIGIN, storage/const address)` authentication anti-pattern.
    TxOriginAuth,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Value {
    Unknown,
    Const([u8; 32]),
    Caller,
    Origin,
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
/// of the function rooted at `entry_pc`.
pub fn classify_access_control(
    entry_pc: usize,
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
) -> AccessControl {
    if !cfg.blocks.contains_key(&entry_pc) {
        return AccessControl::Public;
    }

    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(entry_pc);
    queue.push_back((entry_pc, State::default()));

    let mut explored = 0usize;
    let mut findings: Vec<(usize, u8, AccessControl)> = Vec::new();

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
        let mut stopped = false;
        let mut jumpi: Option<(usize, Value)> = None;

        for insn in &insns[start..end] {
            let byte = insn.opcode.byte;
            if insn.opcode.is_state_modifying {
                stopped = true;
                break;
            }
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
                0x00 | 0xf3 | 0xfd | 0xfe => break,
                _ if insn.opcode.is_terminator => break,
                _ => apply_generic(insn, &mut state),
            }
        }

        if let Some((pc, cond)) = jumpi
            && block
                .edges
                .iter()
                .any(|edge| block_reverts(cfg, edge.target_pc, 0))
            && let Some(ac) = classify_condition(&cond)
        {
            findings.push((pc, access_rank(&ac), ac));
        }

        if stopped {
            continue;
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

    findings.sort_by_key(|(pc, rank, _)| (*pc, *rank));
    findings
        .into_iter()
        .next()
        .map(|(_, _, ac)| ac)
        .unwrap_or(AccessControl::Public)
}

fn access_rank(ac: &AccessControl) -> u8 {
    match ac {
        AccessControl::OwnerSlot { .. } => 0,
        AccessControl::RoleMapping { .. } => 1,
        AccessControl::ImmutableAdmin { .. } => 2,
        AccessControl::EoaOnly => 3,
        AccessControl::TxOriginAuth => 4,
        AccessControl::Public => 5,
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

fn classify_condition(cond: &Value) -> Option<AccessControl> {
    let mut cur = cond;
    for _ in 0..32 {
        if let Value::IsZero(inner) = cur {
            cur = inner.as_ref();
        } else {
            break;
        }
    }
    match cur {
        Value::Eq(a, b) => classify_eq(a, b),
        Value::Sload(_) | Value::Mask160(_) => role_from_sload(cur),
        _ => None,
    }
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
    if is_caller(a)
        && let Some(slot) = owner_slot_from(b)
    {
        return Some(AccessControl::OwnerSlot { slot });
    }
    if is_caller(b)
        && let Some(slot) = owner_slot_from(a)
    {
        return Some(AccessControl::OwnerSlot { slot });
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
    if is_const_zero(a)
        && let Some(ac) = role_from_sload(b)
    {
        return Some(ac);
    }
    if is_const_zero(b)
        && let Some(ac) = role_from_sload(a)
    {
        return Some(ac);
    }
    None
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
    let Value::Keccak(inner_words) = inner else {
        return None;
    };
    if inner_words.len() != 2 {
        return None;
    }
    let mapping_slot = const_of(&inner_words[1])?;
    let role_id = const_of(&inner_words[0]);
    Some((mapping_slot, role_id))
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
