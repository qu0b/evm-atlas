//! Stage-3 research prototype: Gnosis Safe Module, Zodiac Avatar/Modifier &
//! Transaction-Guard security analyzer.
//!
//! This integration test is intentionally self-contained (zero edits to
//! `crates/evm-re/src/`). It reuses `evm_re::analyze_bytecode` (metadata
//! stripping + dispatcher recovery + CFG/disassembly) and runs a bounded,
//! reachable-only, polarity-aware symbolic path analyzer implementing:
//!
//! 1. `UnprotectedModuleExecution` (Critical)
//! 2. `ModuleDelegatecallOperationEscalation` (Critical)
//! 3. `UncheckedModuleExecReturnValue` (High)
//! 4. `BrickableOrUnrestrictedSafeGuard` (High)
//!
//! Public repo hygiene: synthetic bytecode, no local paths or hostnames.

use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::disasm::{Instruction, disassemble};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Instant;

// ---------------------------------------------------------------------------
// Self-contained Keccak-256 (for selector verification without external deps)
// ---------------------------------------------------------------------------

const KECCAK_RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const KECCAK_ROT: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const KECCAK_PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

fn keccak_f1600(state: &mut [u64; 25]) {
    let mut bc = [0u64; 5];
    for &rc in &KECCAK_RC {
        // Theta
        for i in 0..5 {
            bc[i] = state[i] ^ state[i + 5] ^ state[i + 10] ^ state[i + 15] ^ state[i + 20];
        }
        for i in 0..5 {
            let t = bc[(i + 4) % 5] ^ bc[(i + 1) % 5].rotate_left(1);
            for j in (0..25).step_by(5) {
                state[j + i] ^= t;
            }
        }
        // Rho and pi
        let mut t = state[1];
        for i in 0..24 {
            let j = KECCAK_PI[i];
            let tmp = state[j];
            state[j] = t.rotate_left(KECCAK_ROT[i]);
            t = tmp;
        }
        // Chi
        for j in (0..25).step_by(5) {
            bc.copy_from_slice(&state[j..j + 5]);
            for i in 0..5 {
                state[j + i] = bc[i] ^ ((!bc[(i + 1) % 5]) & bc[(i + 2) % 5]);
            }
        }
        // Iota
        state[0] ^= rc;
    }
}

fn keccak256(bytes: &[u8]) -> [u8; 32] {
    let rate = 136usize;
    let mut state = [0u64; 25];
    let mut chunks = bytes.chunks_exact(rate);
    for chunk in &mut chunks {
        for (i, word) in chunk.chunks_exact(8).enumerate() {
            let mut buf = [0u8; 8];
            buf.copy_from_slice(word);
            state[i] ^= u64::from_le_bytes(buf);
        }
        keccak_f1600(&mut state);
    }
    let rem = chunks.remainder();
    let mut block = [0u8; 136];
    block[..rem.len()].copy_from_slice(rem);
    block[rem.len()] = 0x01; // Keccak padding (not SHA3 domain byte)
    block[rate - 1] |= 0x80;
    for (i, word) in block.chunks_exact(8).enumerate() {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(word);
        state[i] ^= u64::from_le_bytes(buf);
    }
    keccak_f1600(&mut state);
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

fn selector_of(signature: &str) -> [u8; 4] {
    let hash = keccak256(signature.as_bytes());
    [hash[0], hash[1], hash[2], hash[3]]
}

const EXEC_FROM_MODULE: [u8; 4] = [0x46, 0x87, 0x21, 0xa7];
const EXEC_FROM_MODULE_RETURN_DATA: [u8; 4] = [0x52, 0x29, 0x07, 0x3f];
const CHECK_TRANSACTION: [u8; 4] = [0x75, 0xf0, 0xbb, 0x52];
const CHECK_AFTER_EXECUTION: [u8; 4] = [0x93, 0x27, 0x13, 0x68];
const ENABLE_MODULE: [u8; 4] = [0x61, 0x0b, 0x59, 0x25];
const DISABLE_MODULE: [u8; 4] = [0xe0, 0x09, 0xcf, 0xde];
const SET_AVATAR: [u8; 4] = [0x08, 0x6c, 0xfc, 0xa8];
const SET_AVATAR_ISSUE_ALIAS: [u8; 4] = [0x1b, 0x37, 0x06, 0x3d];
const SET_TARGET: [u8; 4] = [0x77, 0x6d, 0x1a, 0x01];

const SEL_EXEC_SIG: &str = "execTransactionFromModule(address,uint256,bytes,uint8)";
const SEL_EXEC_RET_SIG: &str = "execTransactionFromModuleReturnData(address,uint256,bytes,uint8)";
const SEL_CHECK_TX_SIG: &str = "checkTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes,address)";
const SEL_CHECK_AFTER_SIG: &str = "checkAfterExecution(bytes32,bool)";
const SEL_ENABLE_SIG: &str = "enableModule(address)";
const SEL_DISABLE_SIG: &str = "disableModule(address,address)";
const SEL_SET_AVATAR_SIG: &str = "setAvatar(address)";
const SEL_SET_TARGET_SIG: &str = "setTarget(address)";

// ---------------------------------------------------------------------------
// Tiny 256-bit word helpers
// ---------------------------------------------------------------------------

type Word = [u8; 32];

fn w_zero() -> Word {
    [0u8; 32]
}

fn w_from_u64(n: u64) -> Word {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&n.to_be_bytes());
    w
}

fn w_to_u64(w: &Word) -> Option<u64> {
    if w[..24].iter().any(|&b| b != 0) {
        return None;
    }
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&w[24..]);
    Some(u64::from_be_bytes(buf))
}

fn w_is_zero(w: &Word) -> bool {
    w.iter().all(|&b| b == 0)
}

fn w_shl(w: &Word, shift: u32) -> Word {
    if shift >= 256 {
        return w_zero();
    }
    let byte = (shift / 8) as usize;
    let bit = shift % 8;
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let idx = i + byte;
        let hi = if idx < 32 { w[idx] } else { 0 };
        let lo = if bit > 0 && idx + 1 < 32 {
            w[idx + 1]
        } else {
            0
        };
        *slot = if bit == 0 {
            hi
        } else {
            (hi << bit) | (lo >> (8 - bit))
        };
    }
    out
}

fn w_shr(w: &Word, shift: u32) -> Word {
    if shift >= 256 {
        return w_zero();
    }
    let byte = (shift / 8) as usize;
    let bit = shift % 8;
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let idx = i as isize - byte as isize;
        let hi = if idx >= 0 && (idx as usize) < 32 {
            w[idx as usize]
        } else {
            0
        };
        let prev = if bit > 0 && idx > 0 && ((idx - 1) as usize) < 32 {
            w[(idx - 1) as usize]
        } else {
            0
        };
        *slot = if bit == 0 {
            hi
        } else {
            (hi >> bit) | (prev << (8 - bit))
        };
    }
    out
}

fn w_bitop(a: &Word, b: &Word, op: u8) -> Word {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = match op {
            0 => a[i] & b[i],
            1 => a[i] | b[i],
            2 => a[i] ^ b[i],
            _ => 0,
        };
    }
    out
}

fn w_not(a: &Word) -> Word {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = !a[i];
    }
    out
}

fn w_add(a: &Word, b: &Word) -> Word {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let s = a[i] as u16 + b[i] as u16 + carry;
        out[i] = s as u8;
        carry = s >> 8;
    }
    out
}

fn w_sub(a: &Word, b: &Word) -> Word {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let mut d = a[i] as i16 - b[i] as i16 - borrow;
        if d < 0 {
            d += 256;
            borrow = 1;
        } else {
            borrow = 0;
        }
        out[i] = d as u8;
    }
    out
}

// ---------------------------------------------------------------------------
// Abstract values, memory, path state
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum AVal {
    Const(Word),
    Caller,
    Origin,
    Address,
    CallValue,
    Timestamp,
    Calldata(Box<AVal>),
    CalldataSize,
    MappingSlot { slot: Word, key: Box<AVal> },
    SLoad(Box<AVal>),
    Keccak { off: Box<AVal>, size: Box<AVal> },
    CallStatus(usize),
    AbiBool(usize),
    Ecrecover(usize),
    CallReturn(usize),
    RetSize,
    Bin(&'static str, Box<AVal>, Box<AVal>),
    Unary(&'static str, Box<AVal>),
    Unknown,
}

impl AVal {
    fn as_u64(&self) -> Option<u64> {
        match self {
            AVal::Const(w) => w_to_u64(w),
            _ => None,
        }
    }

    fn as_const(&self) -> Option<&Word> {
        match self {
            AVal::Const(w) => Some(w),
            _ => None,
        }
    }
}

fn contains_calldata(v: &AVal) -> bool {
    match v {
        AVal::Calldata(_) | AVal::CalldataSize => true,
        AVal::MappingSlot { key, .. } => contains_calldata(key),
        AVal::SLoad(x) | AVal::Unary(_, x) => contains_calldata(x),
        AVal::Keccak { off, size } => contains_calldata(off) || contains_calldata(size),
        AVal::Bin(_, a, b) => contains_calldata(a) || contains_calldata(b),
        _ => false,
    }
}

fn contains_caller(v: &AVal) -> bool {
    match v {
        AVal::Caller => true,
        AVal::MappingSlot { key, .. } => contains_caller(key),
        AVal::SLoad(x) | AVal::Unary(_, x) | AVal::Calldata(x) => contains_caller(x),
        AVal::Keccak { off, size } => contains_caller(off) || contains_caller(size),
        AVal::Bin(_, a, b) => contains_caller(a) || contains_caller(b),
        _ => false,
    }
}

fn contains_origin(v: &AVal) -> bool {
    match v {
        AVal::Origin => true,
        AVal::MappingSlot { key, .. } => contains_origin(key),
        AVal::SLoad(x) | AVal::Unary(_, x) | AVal::Calldata(x) => contains_origin(x),
        AVal::Keccak { off, size } => contains_origin(off) || contains_origin(size),
        AVal::Bin(_, a, b) => contains_origin(a) || contains_origin(b),
        _ => false,
    }
}

fn is_caller_side(v: &AVal) -> bool {
    contains_caller(v) && !contains_origin(v) && !contains_calldata(v)
}

fn is_owner_or_storage(v: &AVal) -> bool {
    match v {
        AVal::Const(w) => !w_is_zero(w),
        AVal::SLoad(_) => true,
        _ => false,
    }
}

fn is_ecrecover(v: &AVal) -> bool {
    matches!(v, AVal::Ecrecover(_))
}

fn is_caller_mapping_slot(v: &AVal) -> bool {
    matches!(v, AVal::MappingSlot { key, .. } if is_caller_side(key))
}

/// Returns `Some(authorized_when_truthy)` if `cond` is a CALLER authorization
/// predicate (onlyOwner / allowedOperators[CALLER] / CALLER == avatar/storage /
/// timelock owner equality / ecrecover recovered signer comparison).
fn classify_auth(cond: &AVal) -> Option<bool> {
    if contains_origin(cond) {
        return None;
    }
    match cond {
        AVal::Unary("ISZERO", inner) => classify_auth(inner).map(|b| !b),
        AVal::SLoad(slot) => {
            if is_caller_mapping_slot(slot) {
                Some(true)
            } else {
                None
            }
        }
        AVal::Bin("EQ", a, b) => {
            let caller_eq = (is_caller_side(a) && is_owner_or_storage(b))
                || (is_caller_side(b) && is_owner_or_storage(a));
            let ecrecover_eq = (is_ecrecover(a) && (is_owner_or_storage(b) || is_caller_side(b)))
                || (is_ecrecover(b) && (is_owner_or_storage(a) || is_caller_side(a)));
            if caller_eq || ecrecover_eq {
                return Some(true);
            }
            // Normalize `(mappingValue == 0)` / `(mappingValue != 0)` boolean style.
            if b.as_const().is_some_and(w_is_zero) {
                return classify_auth(a).map(|v| !v);
            }
            if a.as_const().is_some_and(w_is_zero) {
                return classify_auth(b).map(|v| !v);
            }
            None
        }
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CallCheckKind {
    Status,
    AbiBool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CallCheck {
    call_pc: usize,
    kind: CallCheckKind,
    success_when_truthy: bool,
}

fn direct_call_pred(v: &AVal) -> Option<(usize, CallCheckKind)> {
    match v {
        AVal::CallStatus(pc) => Some((*pc, CallCheckKind::Status)),
        AVal::AbiBool(pc) => Some((*pc, CallCheckKind::AbiBool)),
        _ => None,
    }
}

fn classify_call_check(cond: &AVal) -> Option<CallCheck> {
    match cond {
        AVal::Unary("ISZERO", inner) => {
            let cc = classify_call_check(inner)?;
            Some(CallCheck {
                success_when_truthy: !cc.success_when_truthy,
                ..cc
            })
        }
        AVal::Bin("EQ", a, b) => {
            if b.as_const().is_some_and(w_is_zero) {
                let cc = classify_call_check(a)?;
                return Some(CallCheck {
                    success_when_truthy: !cc.success_when_truthy,
                    ..cc
                });
            }
            if a.as_const().is_some_and(w_is_zero) {
                let cc = classify_call_check(b)?;
                return Some(CallCheck {
                    success_when_truthy: !cc.success_when_truthy,
                    ..cc
                });
            }
            if b.as_u64() == Some(1) {
                return classify_call_check(a);
            }
            if a.as_u64() == Some(1) {
                return classify_call_check(b);
            }
            None
        }
        _ => direct_call_pred(cond).map(|(pc, kind)| CallCheck {
            call_pc: pc,
            kind,
            success_when_truthy: true,
        }),
    }
}

#[derive(Clone, Debug, Default)]
struct Memory {
    bytes: BTreeMap<u64, u8>,
    sym_words: BTreeMap<u64, AVal>,
}

impl Memory {
    fn clear_range(&mut self, off: u64, len: u64) {
        let end = off.saturating_add(len);
        self.bytes.retain(|&k, _| k < off || k >= end);
        self.sym_words.retain(|&k, _| k + 32 <= off || k >= end);
    }

    fn store_word(&mut self, off: u64, val: AVal) {
        self.clear_range(off, 32);
        if let AVal::Const(w) = &val {
            for i in 0..32u64 {
                self.bytes.insert(off + i, w[i as usize]);
            }
        } else {
            self.sym_words.insert(off, val);
        }
    }

    fn store_byte(&mut self, off: u64, val: &AVal) {
        if let AVal::Const(w) = val {
            self.clear_range(off, 1);
            self.bytes.insert(off, w[31]);
        }
    }

    fn load_word(&self, off: u64) -> AVal {
        if let Some(v) = self.sym_words.get(&off) {
            return v.clone();
        }
        let mut w = [0u8; 32];
        for i in 0..32u64 {
            w[i as usize] = self.bytes.get(&(off + i)).copied().unwrap_or(0);
        }
        AVal::Const(w)
    }

    fn load_selector4(&self, off: u64) -> [u8; 4] {
        let mut out = [0u8; 4];
        for i in 0..4u64 {
            out[i as usize] = self.bytes.get(&(off + i)).copied().unwrap_or(0);
        }
        out
    }
}

#[derive(Clone, Debug, Default)]
struct PendingCall {
    status_ok: bool,
    abi_ok: bool,
}

#[derive(Clone, Debug, Default)]
struct PathState {
    stack: Vec<AVal>,
    mem: Memory,
    authorized: bool,
    pending: BTreeMap<usize, PendingCall>,
    /// Calldata word offsets proven to equal a constant on the current path
    /// (e.g. a dominating `require(operation == 0)` guard).
    calldata_facts: BTreeMap<u64, Word>,
    /// PC of the most recent CALL-like opcode, used to model RETURNDATACOPY.
    last_call: Option<usize>,
}

impl PathState {
    fn pop(&mut self) -> AVal {
        self.stack.pop().unwrap_or(AVal::Unknown)
    }

    fn push(&mut self, v: AVal) {
        if self.stack.len() < 1024 {
            self.stack.push(v);
        }
    }
}

// ---------------------------------------------------------------------------
// Analyzer report types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct FindingKey {
    detector: String,
    selector: String,
    function_entry_pc: usize,
    pc: usize,
    detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ResearchFinding {
    detector: String,
    severity: String,
    selector: String,
    function_entry_pc: usize,
    pc: usize,
    detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ResearchReport {
    codehash: String,
    raw_len: usize,
    exec_len: usize,
    function_count: usize,
    findings: Vec<ResearchFinding>,
}

#[derive(Clone, Debug)]
struct CallEvent {
    pc: usize,
    selector: [u8; 4],
    operation: AVal,
    authorized: bool,
}

#[derive(Clone, Debug, Default)]
struct SimOutcome {
    call_events: Vec<CallEvent>,
    unchecked_calls: BTreeSet<usize>,
    sstore_events: Vec<(usize, bool)>,
    has_revert_terminal: bool,
    has_non_revert_terminal: bool,
    truncated: bool,
}

#[derive(Clone, Copy, Debug, Default)]
struct Budget {
    steps: usize,
    exhausted: bool,
}

const MAX_STATES_PER_FUNCTION: usize = 2048;
const MAX_STEPS_PER_FUNCTION: usize = 40_000;
const MAX_TOTAL_STEPS: usize = 120_000;

// ---------------------------------------------------------------------------
// Symbolic path simulator
// ---------------------------------------------------------------------------

fn fold_binop_str(op: &'static str, a: &AVal, b: &AVal) -> Option<AVal> {
    let (AVal::Const(wa), AVal::Const(wb)) = (a, b) else {
        return None;
    };
    let out = match op {
        "ADD" => w_add(wa, wb),
        "SUB" => w_sub(wa, wb),
        "AND" => w_bitop(wa, wb, 0),
        "OR" => w_bitop(wa, wb, 1),
        "XOR" => w_bitop(wa, wb, 2),
        "SHL" => {
            let s = w_to_u64(wa)?;
            if s > u32::MAX as u64 {
                w_zero()
            } else {
                w_shl(wb, s as u32)
            }
        }
        "SHR" => {
            let s = w_to_u64(wa)?;
            if s > u32::MAX as u64 {
                w_zero()
            } else {
                w_shr(wb, s as u32)
            }
        }
        "EQ" => w_from_u64(u64::from(wa == wb)),
        "LT" => {
            let (x, y) = (w_to_u64(wa)?, w_to_u64(wb)?);
            w_from_u64(u64::from(x < y))
        }
        "GT" => {
            let (x, y) = (w_to_u64(wa)?, w_to_u64(wb)?);
            w_from_u64(u64::from(x > y))
        }
        _ => return None,
    };
    Some(AVal::Const(out))
}

fn eval_binop(op: &'static str, a: AVal, b: AVal) -> AVal {
    // Commutative opcodes where operand order does not matter for symbolic folding.
    if let Some(v) = fold_binop_str(op, &a, &b) {
        return v;
    }
    // For commutative ops try the mirrored constant fold.
    let symmetric = matches!(op, "ADD" | "AND" | "OR" | "XOR" | "EQ");
    if symmetric && let Some(v) = fold_binop_str(op, &b, &a) {
        return v;
    }
    AVal::Bin(op, Box::new(a), Box::new(b))
}

fn pop2(state: &mut PathState) -> (AVal, AVal) {
    let a = state.pop();
    let b = state.pop();
    (a, b)
}

/// Substitute calldata words that a dominating branch guard has pinned to a
/// constant, folding simple masked/negated expressions so that e.g.
/// `require(operation == 0)` removes the user-controlled taint from the
/// operation word.
fn resolve_value(v: &AVal, facts: &BTreeMap<u64, Word>) -> AVal {
    match v {
        AVal::Calldata(inner) => {
            if let Some(off) = inner.as_u64()
                && let Some(w) = facts.get(&off)
            {
                return AVal::Const(*w);
            }
            AVal::Calldata(Box::new(resolve_value(inner, facts)))
        }
        AVal::Unary(op, inner) => {
            let r = resolve_value(inner, facts);
            match (*op, &r) {
                ("ISZERO", AVal::Const(w)) => AVal::Const(w_from_u64(u64::from(w_is_zero(w)))),
                ("NOT", AVal::Const(w)) => AVal::Const(w_not(w)),
                _ => AVal::Unary(op, Box::new(r)),
            }
        }
        AVal::Bin(op, a, b) => {
            let ra = resolve_value(a, facts);
            let rb = resolve_value(b, facts);
            if matches!(
                *op,
                "ADD" | "SUB" | "AND" | "OR" | "XOR" | "EQ" | "LT" | "GT" | "SHL" | "SHR"
            ) {
                eval_binop(op, ra, rb)
            } else {
                AVal::Bin(op, Box::new(ra), Box::new(rb))
            }
        }
        AVal::MappingSlot { slot, key } => AVal::MappingSlot {
            slot: *slot,
            key: Box::new(resolve_value(key, facts)),
        },
        AVal::SLoad(inner) => AVal::SLoad(Box::new(resolve_value(inner, facts))),
        AVal::Keccak { off, size } => AVal::Keccak {
            off: Box::new(resolve_value(off, facts)),
            size: Box::new(resolve_value(size, facts)),
        },
        other => other.clone(),
    }
}

fn calldata_word_offset(v: &AVal) -> Option<u64> {
    match v {
        AVal::Calldata(inner) => inner.as_u64(),
        _ => None,
    }
}

/// Extract a `(calldata_offset, constant_value)` fact implied by taking the
/// `truthy` or `!truthy` edge of a conditional jump.
fn branch_calldata_fact(cond: &AVal, truthy: bool) -> Option<(u64, Word)> {
    match cond {
        AVal::Calldata(inner) if !truthy => Some((inner.as_u64()?, w_zero())),
        // ISZERO inverts the sense of the branch: a truthful ISZERO means the
        // inner predicate is false, and vice versa (handles double negation).
        AVal::Unary("ISZERO", inner) => branch_calldata_fact(inner, !truthy),
        AVal::Bin("EQ", a, b) if truthy => {
            if let (Some(off), Some(w)) = (calldata_word_offset(a), b.as_const()) {
                Some((off, *w))
            } else if let (Some(off), Some(w)) = (calldata_word_offset(b), a.as_const()) {
                Some((off, *w))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn apply_branch_facts(state: &mut PathState, cond: &AVal, truthy: bool) {
    if let Some((off, w)) = branch_calldata_fact(cond, truthy) {
        state.calldata_facts.insert(off, w);
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_call_opcode(
    opcode: u8,
    insn: &Instruction,
    state: &mut PathState,
    outcome: &mut SimOutcome,
) {
    let call_pc = insn.pc;
    let (to, args_off, _args_size, ret_off, ret_size) = match opcode {
        0xf1 | 0xf2 => {
            let _gas = state.pop();
            let to = state.pop();
            let _value = state.pop();
            let args_off = state.pop();
            let args_size = state.pop();
            let ret_off = state.pop();
            let ret_size = state.pop();
            (to, args_off, args_size, ret_off, ret_size)
        }
        _ => {
            let _gas = state.pop();
            let to = state.pop();
            let args_off = state.pop();
            let args_size = state.pop();
            let ret_off = state.pop();
            let ret_size = state.pop();
            (to, args_off, args_size, ret_off, ret_size)
        }
    };

    let args_u64 = args_off.as_u64();
    let ret_u64 = ret_off.as_u64();
    let ret_size_u64 = ret_size.as_u64();
    state.last_call = Some(call_pc);

    let mut exec_sel = None;
    if let Some(off) = args_u64 {
        let sel = state.mem.load_selector4(off);
        if is_exec_selector(sel) {
            exec_sel = Some(sel);
            // `value` sits at +36; `operation` is the 4th head word at +100.
            let raw_operation = state.mem.load_word(off.saturating_add(100));
            let operation = resolve_value(&raw_operation, &state.calldata_facts);
            outcome.call_events.push(CallEvent {
                pc: call_pc,
                selector: sel,
                operation,
                authorized: state.authorized,
            });
            state.pending.insert(call_pc, PendingCall::default());
        }
    }

    // EVM call pushes 1 on success, 0 on failure.
    state.push(AVal::CallStatus(call_pc));

    if let Some(roff) = ret_u64 {
        let rsize = ret_size_u64.unwrap_or(32);
        if rsize >= 32 {
            let val = if exec_sel.is_some() {
                AVal::AbiBool(call_pc)
            } else if to.as_u64() == Some(1) {
                AVal::Ecrecover(call_pc)
            } else {
                AVal::CallReturn(call_pc)
            };
            state.mem.store_word(roff, val);
        }
    }
}

fn classify_call_check_mark(state: &mut PathState, cc: CallCheck, success: bool) {
    if success && let Some(p) = state.pending.get_mut(&cc.call_pc) {
        match cc.kind {
            CallCheckKind::Status => p.status_ok = true,
            CallCheckKind::AbiBool => p.abi_ok = true,
        }
    }
}

fn mark_continuation_checks(state: &PathState, outcome: &mut SimOutcome) {
    for (&pc, p) in &state.pending {
        if !(p.status_ok && p.abi_ok) {
            outcome.unchecked_calls.insert(pc);
        }
    }
}

fn exec_instruction(
    insn: &Instruction,
    state: &mut PathState,
    outcome: &mut SimOutcome,
) -> Option<()> {
    // Returns `None` if the instruction is a terminator handled by the block loop.
    let b = insn.opcode.byte;
    match b {
        // PUSH0..PUSH32
        0x5f..=0x7f => {
            let w = insn.imm_as_word32().unwrap_or_else(w_zero);
            state.push(AVal::Const(w));
        }
        // DUP1..DUP16
        0x80..=0x8f => {
            let depth = (b - 0x80) as usize;
            let idx = state.stack.len().checked_sub(1 + depth);
            let v = idx
                .and_then(|i| state.stack.get(i).cloned())
                .unwrap_or(AVal::Unknown);
            state.push(v);
        }
        // SWAP1..SWAP16
        0x90..=0x9f => {
            let depth = (b - 0x90 + 1) as usize;
            let len = state.stack.len();
            if len > depth {
                state.stack.swap(len - 1, len - 1 - depth);
            }
        }
        // Arithmetic / bitwise / comparisons
        0x01 => {
            let (a, c) = pop2(state);
            let v = eval_binop("ADD", a, c);
            state.push(v);
        }
        0x02 | 0x03 | 0x04 | 0x06 | 0x10 | 0x11 | 0x14 | 0x16 | 0x17 | 0x18 | 0x1b | 0x1c => {
            let (a, c) = pop2(state);
            let name = match b {
                0x02 => "MUL",
                0x03 => "SUB",
                0x04 => "DIV",
                0x06 => "MOD",
                0x10 => "LT",
                0x11 => "GT",
                0x14 => "EQ",
                0x16 => "AND",
                0x17 => "OR",
                0x18 => "XOR",
                0x1b => "SHL",
                0x1c => "SHR",
                _ => "UNK",
            };
            if matches!(b, 0x02 | 0x04 | 0x06)
                && !matches!((&a, &c), (AVal::Const(_), AVal::Const(_)))
            {
                state.push(AVal::Bin(name, Box::new(a), Box::new(c)));
            } else {
                let v = eval_binop(name, a, c);
                state.push(v);
            }
        }
        0x15 => {
            let a = state.pop();
            match a {
                AVal::Const(w) => state.push(AVal::Const(w_from_u64(u64::from(w_is_zero(&w))))),
                other => state.push(AVal::Unary("ISZERO", Box::new(other))),
            }
        }
        0x19 => {
            let a = state.pop();
            match a {
                AVal::Const(w) => state.push(AVal::Const(w_not(&w))),
                other => state.push(AVal::Unary("NOT", Box::new(other))),
            }
        }
        0x20 => {
            let (off, size) = pop2(state);
            let val = if let (Some(o), Some(s)) = (off.as_u64(), size.as_u64())
                && (64..=512).contains(&s)
            {
                let first = state.mem.load_word(o);
                let second = state.mem.load_word(o + 32);
                // Solidity hashes keccak(key . slot); Vyper hashes
                // keccak(slot . key). Track whichever word is the constant slot
                // so CALLER-keyed mappings are recognized in both layouts.
                let mapping = match (&first, &second) {
                    (key, AVal::Const(slot)) => Some(AVal::MappingSlot {
                        slot: *slot,
                        key: Box::new(key.clone()),
                    }),
                    (AVal::Const(slot), key) if !matches!(key, AVal::Const(_)) => {
                        Some(AVal::MappingSlot {
                            slot: *slot,
                            key: Box::new(key.clone()),
                        })
                    }
                    _ => None,
                };
                if let Some(mapping) = mapping {
                    mapping
                } else {
                    AVal::Keccak {
                        off: Box::new(off.clone()),
                        size: Box::new(size.clone()),
                    }
                }
            } else {
                AVal::Keccak {
                    off: Box::new(off),
                    size: Box::new(size),
                }
            };
            state.push(val);
        }
        0x30 => state.push(AVal::Address),
        0x32 => state.push(AVal::Origin),
        0x33 => state.push(AVal::Caller),
        0x34 => state.push(AVal::CallValue),
        0x35 => {
            let off = state.pop();
            state.push(AVal::Calldata(Box::new(off)));
        }
        0x36 => state.push(AVal::CalldataSize),
        0x37 => {
            // CALLDATACOPY(destOffset, offset, size)
            let (dest, src, len) = {
                let a = state.pop();
                let b = state.pop();
                let c = state.pop();
                (a, b, c)
            };
            if let (Some(doff), Some(soff), Some(sz)) = (dest.as_u64(), src.as_u64(), len.as_u64())
                && sz <= 512
            {
                let mut copied = 0u64;
                while copied < sz {
                    let chunk = (sz - copied).min(32);
                    state.mem.clear_range(doff + copied, chunk);
                    state.mem.sym_words.insert(
                        doff + copied,
                        AVal::Calldata(Box::new(AVal::Const(w_from_u64(soff + copied)))),
                    );
                    copied += 32;
                }
            }
        }
        0x3d => state.push(AVal::RetSize), // RETURNDATASIZE
        0x3e => {
            // RETURNDATACOPY(destOffset, offset, size) with destOffset on top.
            let dest = state.pop();
            let offset = state.pop();
            let size = state.pop();
            let dest_u64 = dest.as_u64();
            if let Some(doff) = dest_u64
                && let Some(sz) = size.as_u64()
            {
                state.mem.clear_range(doff, sz.min(4096));
            }
            if let (Some(doff), Some(off)) = (dest_u64, offset.as_u64()) {
                // A symbolic size (e.g. RETURNDATASIZE) is assumed large
                // enough to include the leading ABI word.
                let copies_word = match size.as_u64() {
                    Some(sz) => sz >= 32,
                    None => true,
                };
                if copies_word && let Some(call_pc) = state.last_call {
                    // Only the leading returndata word (offset 0) is the ABI
                    // bool success flag; later words are dynamic-bytes metadata.
                    let val = if off == 0 && state.pending.contains_key(&call_pc) {
                        AVal::AbiBool(call_pc)
                    } else {
                        AVal::CallReturn(call_pc)
                    };
                    state.mem.store_word(doff, val);
                }
            }
        }
        0x42 => state.push(AVal::Timestamp),
        0x50 => {
            let _ = state.pop();
        }
        0x51 => {
            let off = state.pop();
            if let Some(o) = off.as_u64() {
                let v = state.mem.load_word(o);
                state.push(v);
            } else {
                state.push(AVal::Unknown);
            }
        }
        0x52 => {
            let (off, val) = pop2(state);
            if let Some(o) = off.as_u64() {
                state.mem.store_word(o, val);
            }
        }
        0x53 => {
            let (off, val) = pop2(state);
            if let Some(o) = off.as_u64() {
                state.mem.store_byte(o, &val);
            }
        }
        0x54 => {
            let slot = state.pop();
            state.push(AVal::SLoad(Box::new(slot)));
        }
        0x55 => {
            let (_key, _val) = pop2(state);
            outcome.sstore_events.push((insn.pc, state.authorized));
        }
        0x5a => state.push(AVal::Unknown), // GAS
        0x5b => {}
        0x5c => {
            let slot = state.pop();
            state.push(AVal::SLoad(Box::new(slot)));
        }
        0x5d => {
            let (_slot, _val) = pop2(state);
        }
        // CALL-like opcodes
        0xf0 | 0xf5 => {
            let (_v, _a, _c) = (state.pop(), state.pop(), state.pop());
            state.last_call = None;
            state.push(AVal::Unknown);
        }
        0xf1 | 0xf2 | 0xf4 | 0xfa => {
            handle_call_opcode(b, insn, state, outcome);
        }
        0xff => {}
        // Generic stack effect for remaining opcodes (LOG, memory, env, etc.)
        _ => {
            let inputs = insn.opcode.inputs as usize;
            for _ in 0..inputs {
                let _ = state.pop();
            }
            for _ in 0..insn.opcode.outputs {
                state.push(AVal::Unknown);
            }
        }
    }
    Some(())
}

fn simulate_function(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    entry_pc: usize,
    budget: &mut Budget,
) -> SimOutcome {
    let mut outcome = SimOutcome::default();
    let mut queue: VecDeque<(usize, PathState)> = VecDeque::new();
    queue.push_back((entry_pc, PathState::default()));
    let mut explored_states = 0usize;
    let mut steps_left = MAX_STEPS_PER_FUNCTION;

    while let Some((block_pc, mut state)) = queue.pop_front() {
        if explored_states >= MAX_STATES_PER_FUNCTION || steps_left == 0 || budget.steps == 0 {
            outcome.truncated = true;
            budget.exhausted = true;
            break;
        }
        explored_states += 1;
        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };

        let mut terminated = false;
        let mut successors: Vec<(usize, PathState)> = Vec::new();

        for insn in &insns[block.insn_start..block.insn_end] {
            if steps_left == 0 || budget.steps == 0 {
                outcome.truncated = true;
                budget.exhausted = true;
                break;
            }
            steps_left -= 1;
            budget.steps -= 1;
            let byte = insn.opcode.byte;
            match byte {
                0x00 | 0xf3 => {
                    mark_continuation_checks(&state, &mut outcome);
                    outcome.has_non_revert_terminal = true;
                    terminated = true;
                    break;
                }
                0xfd | 0xfe => {
                    outcome.has_revert_terminal = true;
                    terminated = true;
                    break;
                }
                0x56 => {
                    // JUMP
                    let _dest = state.pop();
                    for edge in &block.edges {
                        if edge.kind == EdgeKind::Jump {
                            successors.push((edge.target_pc, state.clone()));
                        }
                    }
                    terminated = true;
                    break;
                }
                0x57 => {
                    // JUMPI: JUMPI pops destination (top) then condition.
                    let _dest = state.pop();
                    let cond = state.pop();
                    let auth_when_truthy = classify_auth(&cond);
                    let call_check = classify_call_check(&cond);

                    let true_target = block
                        .edges
                        .iter()
                        .find(|e| e.kind == EdgeKind::ConditionalJumpTrue)
                        .map(|e| e.target_pc);
                    let false_target = block
                        .edges
                        .iter()
                        .find(|e| e.kind == EdgeKind::ConditionalJumpFalse)
                        .map(|e| e.target_pc);

                    if let Some(target) = true_target {
                        let mut next = state.clone();
                        if auth_when_truthy == Some(true) {
                            next.authorized = true;
                        }
                        if let Some(cc) = call_check {
                            classify_call_check_mark(&mut next, cc, cc.success_when_truthy);
                        }
                        apply_branch_facts(&mut next, &cond, true);
                        successors.push((target, next));
                    }
                    if let Some(target) = false_target {
                        let mut next = state.clone();
                        if auth_when_truthy == Some(false) {
                            next.authorized = true;
                        }
                        if let Some(cc) = call_check {
                            classify_call_check_mark(&mut next, cc, !cc.success_when_truthy);
                        }
                        apply_branch_facts(&mut next, &cond, false);
                        successors.push((target, next));
                    }
                    terminated = true;
                    break;
                }
                _ => {
                    exec_instruction(insn, &mut state, &mut outcome);
                }
            }
        }

        if !terminated {
            if block.edges.is_empty() {
                // Implicit STOP at end of code segment.
                mark_continuation_checks(&state, &mut outcome);
                outcome.has_non_revert_terminal = true;
            } else {
                for edge in &block.edges {
                    successors.push((edge.target_pc, state.clone()));
                }
            }
        }
        for (pc, next) in successors {
            if cfg.blocks.contains_key(&pc) {
                queue.push_back((pc, next));
            }
        }
    }
    outcome
}

// ---------------------------------------------------------------------------
// Detector driver
// ---------------------------------------------------------------------------

fn selector_hex(sel: [u8; 4]) -> String {
    format!("0x{}", hex::encode(sel))
}

fn selector_from_hex(s: &str) -> Option<[u8; 4]> {
    let stripped = s.strip_prefix("0x")?;
    if stripped.len() != 8 {
        return None;
    }
    let bytes = hex::decode(stripped).ok()?;
    if bytes.len() == 4 {
        Some([bytes[0], bytes[1], bytes[2], bytes[3]])
    } else {
        None
    }
}

fn add_finding(
    findings: &mut BTreeMap<FindingKey, ResearchFinding>,
    detector: &str,
    severity: &str,
    selector: String,
    function_entry_pc: usize,
    pc: usize,
    detail: String,
) {
    let key = FindingKey {
        detector: detector.to_string(),
        selector: selector.clone(),
        function_entry_pc,
        pc,
        detail: detail.clone(),
    };
    findings.entry(key).or_insert_with(|| ResearchFinding {
        detector: detector.to_string(),
        severity: severity.to_string(),
        selector,
        function_entry_pc,
        pc,
        detail,
    });
}

fn is_admin_selector(sel: [u8; 4]) -> bool {
    sel == SET_AVATAR || sel == SET_TARGET || sel == SET_AVATAR_ISSUE_ALIAS
}

fn is_exec_selector(sel: [u8; 4]) -> bool {
    sel == EXEC_FROM_MODULE || sel == EXEC_FROM_MODULE_RETURN_DATA
}

fn analyze_contract(bytecode: &[u8]) -> ResearchReport {
    let (analysis, insns, cfg) = evm_re::analyze_bytecode(bytecode);
    let mut findings: BTreeMap<FindingKey, ResearchFinding> = BTreeMap::new();

    let mut funcs: Vec<(String, [u8; 4], usize)> = Vec::new();
    for f in &analysis.dispatch.functions {
        if let Some(sel) = selector_from_hex(&f.selector) {
            funcs.push((f.selector.clone(), sel, f.entry_pc));
        }
    }
    let has_guard_entry = funcs
        .iter()
        .any(|(_, sel, _)| *sel == CHECK_TRANSACTION || *sel == CHECK_AFTER_EXECUTION);

    let mut budget = Budget {
        steps: MAX_TOTAL_STEPS,
        exhausted: false,
    };

    for (sel_hex, sel, entry_pc) in &funcs {
        let sim = simulate_function(&insns, &cfg, *entry_pc, &mut budget);

        // 1. UnprotectedModuleExecution + 2. ModuleDelegatecallOperationEscalation
        for ev in &sim.call_events {
            if !is_exec_selector(ev.selector) {
                continue;
            }
            if !ev.authorized {
                add_finding(
                    &mut findings,
                    "UnprotectedModuleExecution",
                    "Critical",
                    sel_hex.clone(),
                    *entry_pc,
                    ev.pc,
                    format!(
                        "unauthorized caller reaches {} on {}",
                        selector_hex(ev.selector),
                        "module execution path"
                    ),
                );
            }

            let const_delegate = ev
                .operation
                .as_const()
                .and_then(w_to_u64)
                .is_some_and(|v| v == 1);
            if const_delegate {
                add_finding(
                    &mut findings,
                    "ModuleDelegatecallOperationEscalation",
                    "Critical",
                    sel_hex.clone(),
                    *entry_pc,
                    ev.pc,
                    format!(
                        "{} receives hardcoded operation=1 (DelegateCall)",
                        selector_hex(ev.selector)
                    ),
                );
            } else if contains_calldata(&ev.operation) {
                add_finding(
                    &mut findings,
                    "ModuleDelegatecallOperationEscalation",
                    "Critical",
                    sel_hex.clone(),
                    *entry_pc,
                    ev.pc,
                    format!(
                        "{} receives user-controlled calldata operation word",
                        selector_hex(ev.selector)
                    ),
                );
            }
        }

        // 3. UncheckedModuleExecReturnValue
        for &call_pc in &sim.unchecked_calls {
            add_finding(
                &mut findings,
                "UncheckedModuleExecReturnValue",
                "High",
                sel_hex.clone(),
                *entry_pc,
                call_pc,
                "module continues without checking both CALL status and ABI bool return"
                    .to_string(),
            );
        }

        // 4a. BrickableOrUnrestrictedSafeGuard: either guard entrypoint
        // unconditionally reverts, bricking every Safe transaction.
        if (*sel == CHECK_TRANSACTION || *sel == CHECK_AFTER_EXECUTION)
            && sim.has_revert_terminal
            && !sim.has_non_revert_terminal
            && !sim.truncated
        {
            let which = if *sel == CHECK_TRANSACTION {
                "checkTransaction"
            } else {
                "checkAfterExecution"
            };
            add_finding(
                &mut findings,
                "BrickableOrUnrestrictedSafeGuard",
                "High",
                sel_hex.clone(),
                *entry_pc,
                *entry_pc,
                format!("{which} unconditionally reverts on every reachable path"),
            );
        }

        // 4b. BrickableOrUnrestrictedSafeGuard: unauthorized guard/Zodiac admin setter.
        let has_sstore = !sim.sstore_events.is_empty();
        let admin = is_admin_selector(*sel)
            || (has_guard_entry
                && has_sstore
                && !is_exec_selector(*sel)
                && *sel != CHECK_TRANSACTION
                && *sel != CHECK_AFTER_EXECUTION);
        if admin && has_sstore {
            for &(pc, authorized) in &sim.sstore_events {
                if !authorized {
                    add_finding(
                        &mut findings,
                        "BrickableOrUnrestrictedSafeGuard",
                        "High",
                        sel_hex.clone(),
                        *entry_pc,
                        pc,
                        "admin guard/Zodiac setter mutates configuration without dominating CALLER auth"
                            .to_string(),
                    );
                }
            }
        }
    }

    let mut findings_vec: Vec<ResearchFinding> = findings.into_values().collect();
    findings_vec.sort_by(|a, b| {
        (
            &a.detector,
            &a.selector,
            a.function_entry_pc,
            a.pc,
            &a.detail,
        )
            .cmp(&(
                &b.detector,
                &b.selector,
                b.function_entry_pc,
                b.pc,
                &b.detail,
            ))
    });

    ResearchReport {
        codehash: analysis.codehash,
        raw_len: analysis.raw_len,
        exec_len: analysis.exec_len,
        function_count: funcs.len(),
        findings: findings_vec,
    }
}

fn report_json(report: &ResearchReport) -> String {
    serde_json::to_string_pretty(report).expect("report serializes")
}

// ---------------------------------------------------------------------------
// Bytecode assembler / synthetic contract builders
// ---------------------------------------------------------------------------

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

    fn op(&mut self, b: u8) {
        self.code.push(b);
    }

    fn push0(&mut self) {
        self.op(0x5f);
    }

    fn push1(&mut self, v: u8) {
        self.op(0x60);
        self.code.push(v);
    }

    fn push_u64(&mut self, n: u64) {
        if n == 0 {
            self.push0();
            return;
        }
        let bytes = n.to_be_bytes();
        let start = bytes.iter().position(|&b| b != 0).unwrap_or(7);
        let len = 8 - start;
        self.op(0x60 + (len as u8 - 1));
        self.code.extend_from_slice(&bytes[start..]);
    }

    fn push_word(&mut self, w: &Word) {
        if w_is_zero(w) {
            self.push0();
            return;
        }
        let start = w.iter().position(|&b| b != 0).unwrap_or(31);
        let len = 32 - start;
        self.op(0x5f + len as u8);
        self.code.extend_from_slice(&w[start..]);
    }

    fn push4(&mut self, sel: [u8; 4]) {
        self.op(0x63);
        self.code.extend_from_slice(&sel);
    }

    fn label(&mut self, name: &str) {
        self.labels.insert(name.to_string(), self.code.len());
        self.op(0x5b);
    }

    fn ref2(&mut self, name: &str) {
        self.op(0x61);
        let pos = self.code.len();
        self.code.push(0);
        self.code.push(0);
        self.fixups.push((pos, name.to_string()));
    }

    fn jump(&mut self, name: &str) {
        self.ref2(name);
        self.op(0x56);
    }

    fn jumpi(&mut self, name: &str) {
        self.ref2(name);
        self.op(0x57);
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, name) in self.fixups {
            let target = *self
                .labels
                .get(&name)
                .unwrap_or_else(|| panic!("undeclared label {name}"));
            let bytes = (target as u16).to_be_bytes();
            self.code[pos] = bytes[0];
            self.code[pos + 1] = bytes[1];
        }
        self.code
    }
}

/// Builds a Solidity-style dispatcher over the listed `(selector, body_label)`
/// functions plus a shared `revert` label. The closure emits function bodies
/// (each starting with `label(name)`).
fn build_contract(funcs: &[([u8; 4], &str)], body: impl FnOnce(&mut Asm)) -> Vec<u8> {
    let mut a = Asm::new();
    // if calldatasize < 4 revert
    a.op(0x36);
    a.push1(4);
    a.op(0x10);
    a.jumpi("revert");
    // selector = calldataload(0) >> 224
    a.push0();
    a.op(0x35);
    a.push1(0xe0);
    a.op(0x1c);
    for (sel, label) in funcs {
        a.op(0x80); // DUP1
        a.push4(*sel);
        a.op(0x14); // EQ
        a.jumpi(label);
    }
    a.jump("revert");
    body(&mut a);
    a.label("revert");
    a.push0();
    a.push0();
    a.op(0xfd);
    a.finish()
}

fn addr_word(byte: u8) -> Word {
    let mut w = [0u8; 32];
    for b in &mut w[12..] {
        *b = byte;
    }
    w
}

fn body_prologue(a: &mut Asm, name: &str) {
    a.label(name);
    a.op(0x50); // POP dispatcher selector
}

fn emit_require_caller_eq_owner(a: &mut Asm, owner: &Word, revert: &str) {
    a.op(0x33); // CALLER
    a.push_word(owner);
    a.op(0x14); // EQ
    a.op(0x15); // ISZERO
    a.jumpi(revert);
}

fn emit_selector_to_memory(a: &mut Asm, sel: [u8; 4], ptr: u64) {
    // PUSH4 sel; PUSH1 0xe0; SHL; PUSH ptr; MSTORE
    a.push4(sel);
    a.push1(0xe0);
    a.op(0x1b); // SHL
    a.push_u64(ptr);
    a.op(0x52);
}

fn emit_store_word_at(a: &mut Asm, ptr: u64, val: &Word) {
    a.push_word(val);
    a.push_u64(ptr);
    a.op(0x52);
}

#[derive(Clone, Copy, Debug)]
enum OpSource {
    Call,
    Delegate,
    Calldata(u64),
    MaskedCalldata(u64),
}

fn emit_operation(a: &mut Asm, ptr: u64, op: OpSource) {
    match op {
        OpSource::Call => {
            a.push0();
            a.push_u64(ptr);
            a.op(0x52);
        }
        OpSource::Delegate => {
            a.push1(1);
            a.push_u64(ptr);
            a.op(0x52);
        }
        OpSource::Calldata(off) => {
            a.push_u64(off);
            a.op(0x35); // CALLDATALOAD
            a.push_u64(ptr);
            a.op(0x52);
        }
        OpSource::MaskedCalldata(off) => {
            a.push_u64(off);
            a.op(0x35);
            a.push1(0xff);
            a.op(0x16); // AND
            a.push_u64(ptr);
            a.op(0x52);
        }
    }
}

struct ExecCallSpec {
    selector: [u8; 4],
    ptr: u64,
    ret_off: u64,
    ret_size: u64,
    operation: OpSource,
    to: Word,
}

fn emit_exec_call(a: &mut Asm, spec: &ExecCallSpec) {
    emit_exec_call_with_value(a, spec, &w_zero());
}

fn emit_exec_call_with_value(a: &mut Asm, spec: &ExecCallSpec, value: &Word) {
    // ABI buffer: selector at ptr, to at ptr+4, value at ptr+36,
    // bytes offset at ptr+68, operation at ptr+100.
    emit_selector_to_memory(a, spec.selector, spec.ptr);
    emit_store_word_at(a, spec.ptr + 4, &spec.to);
    emit_store_word_at(a, spec.ptr + 36, value);
    emit_store_word_at(a, spec.ptr + 68, &w_from_u64(0x80));
    emit_operation(a, spec.ptr + 100, spec.operation);

    // CALL(gas, to, value, argsOffset, argsSize, retOffset, retSize)
    a.push_u64(spec.ret_size);
    a.push_u64(spec.ret_off);
    a.push_u64(164);
    a.push_u64(spec.ptr);
    a.push0(); // call value
    a.push_word(&spec.to);
    a.op(0x5a); // GAS
    a.op(0xf1); // CALL
}

fn emit_check_call_status_revert(a: &mut Asm, revert: &str) {
    // CALL success flag: ISZERO -> revert on failure.
    a.op(0x15);
    a.jumpi(revert);
}

fn emit_check_abi_bool_revert(a: &mut Asm, ret_off: u64, revert: &str) {
    // MLOAD(ret_off); ISZERO -> revert on false.
    a.push_u64(ret_off);
    a.op(0x51);
    a.op(0x15);
    a.jumpi(revert);
}

fn emit_sstore_const(a: &mut Asm, slot: u8, value: u8) {
    a.push1(value);
    a.push1(slot);
    a.op(0x55); // SSTORE
}

fn findings_for<'a>(report: &'a ResearchReport, detector: &str) -> Vec<&'a ResearchFinding> {
    report
        .findings
        .iter()
        .filter(|f| f.detector == detector)
        .collect()
}

fn all_detector_names(report: &ResearchReport) -> Vec<&str> {
    let mut names: Vec<&str> = report
        .findings
        .iter()
        .map(|f| f.detector.as_str())
        .collect();
    names.sort_unstable();
    names.dedup();
    names
}

// ---------------------------------------------------------------------------
// Tests: selector verification
// ---------------------------------------------------------------------------

#[test]
fn keccak_self_test_known_vectors() {
    assert_eq!(
        hex::encode(keccak256(b"")),
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
    assert_eq!(
        hex::encode(keccak256(b"transfer(address,uint256)")),
        "a9059cbb2ab09eb219583f4a59a5d0623ade346d962bcd4e46b11da047c9049b"
    );
    // Cross-check against the engine's keccak helper.
    assert_eq!(
        format!(
            "0x{}",
            hex::encode(keccak256(b"Transfer(address,address,uint256)"))
        ),
        evm_re::keccak256_hex(b"Transfer(address,address,uint256)")
    );
}

#[test]
fn disasm_reuse_lists_dispatcher_selector_pushes() {
    let code = build_contract(&[(SET_AVATAR, "f")], |a| {
        body_prologue(a, "f");
        a.op(0x00);
    });
    let insns = disassemble(&code);
    let pushed: Vec<[u8; 4]> = insns
        .iter()
        .filter_map(|i| i.imm_as_selector4())
        .filter(|s| *s == EXEC_FROM_MODULE || *s == SET_AVATAR)
        .collect();
    assert!(pushed.contains(&SET_AVATAR));
}

#[test]
fn every_required_selectors_matches_self_contained_keccak() {
    let expected: [(&str, [u8; 4]); 8] = [
        (SEL_EXEC_SIG, EXEC_FROM_MODULE),
        (SEL_EXEC_RET_SIG, EXEC_FROM_MODULE_RETURN_DATA),
        (SEL_CHECK_TX_SIG, CHECK_TRANSACTION),
        (SEL_CHECK_AFTER_SIG, CHECK_AFTER_EXECUTION),
        (SEL_ENABLE_SIG, ENABLE_MODULE),
        (SEL_DISABLE_SIG, DISABLE_MODULE),
        (SEL_SET_AVATAR_SIG, SET_AVATAR),
        (SEL_SET_TARGET_SIG, SET_TARGET),
    ];
    for (sig, sel) in expected {
        assert_eq!(selector_of(sig), sel, "selector mismatch for {sig}");
    }
    assert_eq!(hex::encode(EXEC_FROM_MODULE), "468721a7");
    assert_eq!(hex::encode(EXEC_FROM_MODULE_RETURN_DATA), "5229073f");
    assert_eq!(hex::encode(CHECK_TRANSACTION), "75f0bb52");
    assert_eq!(hex::encode(CHECK_AFTER_EXECUTION), "93271368");
    assert_eq!(hex::encode(ENABLE_MODULE), "610b5925");
    assert_eq!(hex::encode(DISABLE_MODULE), "e009cfde");
    // Canonical Keccak of `setAvatar(address)` is 0x086cfca8. The historical
    // issue text listed 0x1b37063d; the analyzer accepts that alias too.
    assert_eq!(hex::encode(SET_AVATAR), "086cfca8");
    assert_eq!(hex::encode(SET_AVATAR_ISSUE_ALIAS), "1b37063d");
    assert_eq!(hex::encode(SET_TARGET), "776d1a01");
}

#[test]
fn dispatcher_recovers_all_required_selectors() {
    let funcs = [
        (EXEC_FROM_MODULE, "f_exec"),
        (EXEC_FROM_MODULE_RETURN_DATA, "f_exec_ret"),
        (CHECK_TRANSACTION, "f_check"),
        (CHECK_AFTER_EXECUTION, "f_after"),
        (ENABLE_MODULE, "f_enable"),
        (DISABLE_MODULE, "f_disable"),
        (SET_AVATAR, "f_avatar"),
        (SET_TARGET, "f_target"),
    ];
    let code = build_contract(&funcs, |a| {
        for (_, label) in funcs {
            body_prologue(a, label);
            a.op(0x00);
        }
    });
    let (analysis, _, _) = evm_re::analyze_bytecode(&code);
    let found: BTreeSet<String> = analysis
        .dispatch
        .functions
        .iter()
        .map(|f| f.selector.clone())
        .collect();
    for (sel, _) in funcs {
        assert!(found.contains(&selector_hex(sel)), "missing {sel:?}");
    }
    let report = analyze_contract(&code);
    assert_eq!(report.function_count, 8);
    assert!(report.findings.is_empty());
}

// ---------------------------------------------------------------------------
// Tests: UnprotectedModuleExecution
// ---------------------------------------------------------------------------

#[test]
fn detects_unprotected_exec_transaction_from_module() {
    let code = build_contract(&[(EXEC_FROM_MODULE, "f")], |a| {
        body_prologue(a, "f");
        emit_exec_call(
            a,
            &ExecCallSpec {
                selector: EXEC_FROM_MODULE,
                ptr: 0x80,
                ret_off: 0x140,
                ret_size: 32,
                operation: OpSource::Call,
                to: addr_word(0x22),
            },
        );
        emit_check_call_status_revert(a, "revert");
        emit_check_abi_bool_revert(a, 0x140, "revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    let f = findings_for(&report, "UnprotectedModuleExecution");
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].severity, "Critical");
    assert_eq!(f[0].selector, selector_hex(EXEC_FROM_MODULE));
}

#[test]
fn detects_unprotected_exec_return_data_variant() {
    let code = build_contract(&[(EXEC_FROM_MODULE_RETURN_DATA, "f")], |a| {
        body_prologue(a, "f");
        emit_exec_call(
            a,
            &ExecCallSpec {
                selector: EXEC_FROM_MODULE_RETURN_DATA,
                ptr: 0x80,
                ret_off: 0x140,
                ret_size: 32,
                operation: OpSource::Call,
                to: addr_word(0x22),
            },
        );
        a.op(0x50);
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    let f = findings_for(&report, "UnprotectedModuleExecution");
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].severity, "Critical");
    // The return-data variant also returns a bool success flag; an unchecked
    // call must still be reported.
    assert_eq!(
        findings_for(&report, "UncheckedModuleExecReturnValue").len(),
        1
    );
}

#[test]
fn origin_based_auth_is_rejected() {
    let owner = addr_word(0x33);
    let code = build_contract(&[(EXEC_FROM_MODULE, "f")], |a| {
        body_prologue(a, "f");
        a.op(0x32); // ORIGIN instead of CALLER
        a.push_word(&owner);
        a.op(0x14);
        a.op(0x15);
        a.jumpi("revert");
        emit_exec_call(
            a,
            &ExecCallSpec {
                selector: EXEC_FROM_MODULE,
                ptr: 0x80,
                ret_off: 0x140,
                ret_size: 32,
                operation: OpSource::Call,
                to: addr_word(0x22),
            },
        );
        emit_check_call_status_revert(a, "revert");
        emit_check_abi_bool_revert(a, 0x140, "revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_eq!(findings_for(&report, "UnprotectedModuleExecution").len(), 1);
}

#[test]
fn inverted_polarity_auth_is_rejected() {
    let owner = addr_word(0x44);
    let code = build_contract(&[(EXEC_FROM_MODULE, "f")], |a| {
        body_prologue(a, "f");
        // Inverted: jump to body when CALLER != owner.
        a.op(0x33);
        a.push_word(&owner);
        a.op(0x14);
        a.op(0x15); // ISZERO => true for non-owner
        a.jumpi("body");
        a.jump("revert");
        body_prologue(a, "body");
        emit_exec_call(
            a,
            &ExecCallSpec {
                selector: EXEC_FROM_MODULE,
                ptr: 0x80,
                ret_off: 0x140,
                ret_size: 32,
                operation: OpSource::Call,
                to: addr_word(0x22),
            },
        );
        emit_check_call_status_revert(a, "revert");
        emit_check_abi_bool_revert(a, 0x140, "revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_eq!(findings_for(&report, "UnprotectedModuleExecution").len(), 1);
}

#[test]
fn non_dominating_auth_check_is_rejected() {
    let owner = addr_word(0x55);
    let code = build_contract(&[(EXEC_FROM_MODULE, "f")], |a| {
        body_prologue(a, "f");
        // Only one branch checks owner; the fallthrough reaches the call.
        a.push1(1);
        a.jumpi("checked");
        emit_exec_call(
            a,
            &ExecCallSpec {
                selector: EXEC_FROM_MODULE,
                ptr: 0x80,
                ret_off: 0x140,
                ret_size: 32,
                operation: OpSource::Call,
                to: addr_word(0x22),
            },
        );
        emit_check_call_status_revert(a, "revert");
        emit_check_abi_bool_revert(a, 0x140, "revert");
        a.op(0x00);
        body_prologue(a, "checked");
        emit_require_caller_eq_owner(a, &owner, "revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_eq!(findings_for(&report, "UnprotectedModuleExecution").len(), 1);
}

#[test]
fn clean_only_owner_module_with_call_operation_and_both_checks() {
    let owner = addr_word(0x66);
    let code = build_contract(&[(EXEC_FROM_MODULE, "f")], |a| {
        body_prologue(a, "f");
        emit_require_caller_eq_owner(a, &owner, "revert");
        emit_exec_call(
            a,
            &ExecCallSpec {
                selector: EXEC_FROM_MODULE,
                ptr: 0x80,
                ret_off: 0x140,
                ret_size: 32,
                operation: OpSource::Call,
                to: addr_word(0x22),
            },
        );
        emit_check_call_status_revert(a, "revert");
        emit_check_abi_bool_revert(a, 0x140, "revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert!(
        report.findings.is_empty(),
        "unexpected: {:?}",
        report.findings
    );
}

#[test]
fn clean_allowed_operators_mapping_auth_is_accepted() {
    let code = build_contract(&[(EXEC_FROM_MODULE, "f")], |a| {
        body_prologue(a, "f");
        // allowedOperators[CALLER] mapping at slot 5.
        a.op(0x33); // CALLER
        a.push0();
        a.op(0x52); // mem[0] = CALLER
        a.push1(5);
        a.push1(0x20);
        a.op(0x52); // mem[0x20] = slot 5
        a.push1(0x40);
        a.push0();
        a.op(0x20); // KECCAK256
        a.op(0x54); // SLOAD
        a.op(0x15); // ISZERO
        a.jumpi("revert");
        emit_exec_call(
            a,
            &ExecCallSpec {
                selector: EXEC_FROM_MODULE,
                ptr: 0x80,
                ret_off: 0x140,
                ret_size: 32,
                operation: OpSource::Call,
                to: addr_word(0x22),
            },
        );
        emit_check_call_status_revert(a, "revert");
        emit_check_abi_bool_revert(a, 0x140, "revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert!(
        report.findings.is_empty(),
        "unexpected: {:?}",
        report.findings
    );
}

#[test]
fn clean_caller_equals_avatar_storage_auth_is_accepted() {
    let code = build_contract(&[(EXEC_FROM_MODULE, "f")], |a| {
        body_prologue(a, "f");
        a.push1(0); // avatar slot
        a.op(0x54); // SLOAD
        a.op(0x33); // CALLER
        a.op(0x14); // EQ
        a.op(0x15);
        a.jumpi("revert");
        emit_exec_call(
            a,
            &ExecCallSpec {
                selector: EXEC_FROM_MODULE,
                ptr: 0x80,
                ret_off: 0x140,
                ret_size: 32,
                operation: OpSource::Call,
                to: addr_word(0x22),
            },
        );
        emit_check_call_status_revert(a, "revert");
        emit_check_abi_bool_revert(a, 0x140, "revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert!(
        report.findings.is_empty(),
        "unexpected: {:?}",
        report.findings
    );
}

#[test]
fn clean_timelock_caller_auth_is_accepted() {
    let timelock = addr_word(0x77);
    let code = build_contract(&[(EXEC_FROM_MODULE, "f")], |a| {
        body_prologue(a, "f");
        emit_require_caller_eq_owner(a, &timelock, "revert");
        emit_exec_call(
            a,
            &ExecCallSpec {
                selector: EXEC_FROM_MODULE,
                ptr: 0x80,
                ret_off: 0x140,
                ret_size: 32,
                operation: OpSource::Call,
                to: addr_word(0x22),
            },
        );
        emit_check_call_status_revert(a, "revert");
        emit_check_abi_bool_revert(a, 0x140, "revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert!(
        report.findings.is_empty(),
        "unexpected: {:?}",
        report.findings
    );
}

#[test]
fn clean_ecrecover_signature_auth_is_accepted() {
    let owner = addr_word(0x88);
    let code = build_contract(&[(EXEC_FROM_MODULE, "f")], |a| {
        body_prologue(a, "f");
        // STATICCALL(gas, 0x01, 0, 128, 0x140, 32)
        a.push1(32);
        a.push_u64(0x140);
        a.push1(0x80);
        a.push0();
        a.push1(1); // ecrecover precompile
        a.op(0x5a); // GAS
        a.op(0xfa); // STATICCALL
        emit_check_call_status_revert(a, "revert");
        a.push_u64(0x140);
        a.op(0x51); // MLOAD recovered signer
        a.push_word(&owner);
        a.op(0x14); // EQ
        a.op(0x15);
        a.jumpi("revert");
        emit_exec_call(
            a,
            &ExecCallSpec {
                selector: EXEC_FROM_MODULE,
                ptr: 0x80,
                ret_off: 0x180,
                ret_size: 32,
                operation: OpSource::Call,
                to: addr_word(0x22),
            },
        );
        emit_check_call_status_revert(a, "revert");
        emit_check_abi_bool_revert(a, 0x180, "revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert!(
        report.findings.is_empty(),
        "unexpected: {:?}",
        report.findings
    );
}

#[test]
fn clean_vyper_key_order_allowed_operators_mapping_auth_is_accepted() {
    let code = build_contract(&[(EXEC_FROM_MODULE, "f")], |a| {
        body_prologue(a, "f");
        // Vyper HashMap layout: keccak(slot . key), slot word first.
        a.push1(5);
        a.push0();
        a.op(0x52); // mem[0] = slot 5
        a.op(0x33); // CALLER
        a.push1(0x20);
        a.op(0x52); // mem[0x20] = CALLER
        a.push1(0x40);
        a.push0();
        a.op(0x20); // KECCAK256
        a.op(0x54); // SLOAD
        a.op(0x15);
        a.jumpi("revert");
        emit_exec_call(
            a,
            &ExecCallSpec {
                selector: EXEC_FROM_MODULE,
                ptr: 0x80,
                ret_off: 0x140,
                ret_size: 32,
                operation: OpSource::Call,
                to: addr_word(0x22),
            },
        );
        emit_check_call_status_revert(a, "revert");
        emit_check_abi_bool_revert(a, 0x140, "revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert!(
        report.findings.is_empty(),
        "Vyper key order must be recognized as auth: {:?}",
        report.findings
    );
}

#[test]
fn decoy_guard_in_unrelated_function_does_not_protect_exec() {
    let owner = addr_word(0xa3);
    let funcs = [(EXEC_FROM_MODULE, "exec"), (SET_TARGET, "decoy")];
    let code = build_contract(&funcs, |a| {
        body_prologue(a, "exec");
        emit_exec_call(
            a,
            &ExecCallSpec {
                selector: EXEC_FROM_MODULE,
                ptr: 0x80,
                ret_off: 0x140,
                ret_size: 32,
                operation: OpSource::Call,
                to: addr_word(0x22),
            },
        );
        emit_check_call_status_revert(a, "revert");
        emit_check_abi_bool_revert(a, 0x140, "revert");
        a.op(0x00);

        body_prologue(a, "decoy");
        emit_require_caller_eq_owner(a, &owner, "revert");
        emit_sstore_const(a, 1, 1);
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_eq!(findings_for(&report, "UnprotectedModuleExecution").len(), 1);
}

#[test]
fn auth_check_after_module_call_does_not_protect() {
    let owner = addr_word(0xa4);
    let code = build_contract(&[(EXEC_FROM_MODULE, "f")], |a| {
        body_prologue(a, "f");
        emit_exec_call(
            a,
            &ExecCallSpec {
                selector: EXEC_FROM_MODULE,
                ptr: 0x80,
                ret_off: 0x140,
                ret_size: 32,
                operation: OpSource::Call,
                to: addr_word(0x22),
            },
        );
        emit_check_call_status_revert(a, "revert");
        emit_check_abi_bool_revert(a, 0x140, "revert");
        // Non-dominating auth check placed after the sensitive CALL.
        emit_require_caller_eq_owner(a, &owner, "revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_eq!(findings_for(&report, "UnprotectedModuleExecution").len(), 1);
}

// ---------------------------------------------------------------------------
// Tests: ModuleDelegatecallOperationEscalation
// ---------------------------------------------------------------------------

#[test]
fn detects_delegatecall_constant_operation_one() {
    let owner = addr_word(0x99);
    let code = build_contract(&[(EXEC_FROM_MODULE, "f")], |a| {
        body_prologue(a, "f");
        emit_require_caller_eq_owner(a, &owner, "revert");
        emit_exec_call(
            a,
            &ExecCallSpec {
                selector: EXEC_FROM_MODULE,
                ptr: 0x80,
                ret_off: 0x140,
                ret_size: 32,
                operation: OpSource::Delegate,
                to: addr_word(0x22),
            },
        );
        emit_check_call_status_revert(a, "revert");
        emit_check_abi_bool_revert(a, 0x140, "revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    let f = findings_for(&report, "ModuleDelegatecallOperationEscalation");
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].severity, "Critical");
    assert!(findings_for(&report, "UnprotectedModuleExecution").is_empty());
}

#[test]
fn detects_delegatecall_user_controlled_calldata_operation() {
    let owner = addr_word(0x9a);
    let code = build_contract(&[(EXEC_FROM_MODULE, "f")], |a| {
        body_prologue(a, "f");
        emit_require_caller_eq_owner(a, &owner, "revert");
        emit_exec_call(
            a,
            &ExecCallSpec {
                selector: EXEC_FROM_MODULE,
                ptr: 0x80,
                ret_off: 0x140,
                ret_size: 32,
                operation: OpSource::Calldata(100),
                to: addr_word(0x22),
            },
        );
        emit_check_call_status_revert(a, "revert");
        emit_check_abi_bool_revert(a, 0x140, "revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    let f = findings_for(&report, "ModuleDelegatecallOperationEscalation");
    assert_eq!(f.len(), 1);
    assert!(f[0].detail.contains("calldata"));
}

#[test]
fn detects_masked_calldata_operation_escalation() {
    let owner = addr_word(0x9b);
    let code = build_contract(&[(EXEC_FROM_MODULE, "f")], |a| {
        body_prologue(a, "f");
        emit_require_caller_eq_owner(a, &owner, "revert");
        emit_exec_call(
            a,
            &ExecCallSpec {
                selector: EXEC_FROM_MODULE,
                ptr: 0x80,
                ret_off: 0x140,
                ret_size: 32,
                operation: OpSource::MaskedCalldata(164),
                to: addr_word(0x22),
            },
        );
        emit_check_call_status_revert(a, "revert");
        emit_check_abi_bool_revert(a, 0x140, "revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_eq!(
        findings_for(&report, "ModuleDelegatecallOperationEscalation").len(),
        1
    );
}

#[test]
fn hardcoded_operation_zero_is_not_delegatecall() {
    let owner = addr_word(0x9c);
    let code = build_contract(&[(EXEC_FROM_MODULE, "f")], |a| {
        body_prologue(a, "f");
        emit_require_caller_eq_owner(a, &owner, "revert");
        // Explicit PUSH1 0 store at operation word.
        emit_selector_to_memory(a, EXEC_FROM_MODULE, 0x80);
        emit_store_word_at(a, 0x84, &addr_word(0x22));
        emit_store_word_at(a, 0xa4, &w_zero());
        emit_store_word_at(a, 0xc4, &w_from_u64(0x80));
        a.push1(0);
        a.push_u64(0x80 + 100);
        a.op(0x52);
        a.push1(32);
        a.push_u64(0x140);
        a.push_u64(164);
        a.push_u64(0x80);
        a.push0();
        a.push_word(&addr_word(0x22));
        a.op(0x5a);
        a.op(0xf1);
        emit_check_call_status_revert(a, "revert");
        emit_check_abi_bool_revert(a, 0x140, "revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert!(
        report.findings.is_empty(),
        "unexpected: {:?}",
        report.findings
    );
}

#[test]
fn value_one_with_operation_zero_is_not_delegatecall() {
    let owner = addr_word(0x9e);
    let spec = ExecCallSpec {
        selector: EXEC_FROM_MODULE,
        ptr: 0x80,
        ret_off: 0x140,
        ret_size: 32,
        operation: OpSource::Call,
        to: addr_word(0x22),
    };
    let code = build_contract(&[(EXEC_FROM_MODULE, "f")], |a| {
        body_prologue(a, "f");
        emit_require_caller_eq_owner(a, &owner, "revert");
        // value (word 1) at argsOffset + 36 is 1 wei; operation at +100 is 0.
        emit_selector_to_memory(a, EXEC_FROM_MODULE, 0x80);
        emit_store_word_at(a, 0x84, &addr_word(0x22));
        emit_store_word_at(a, 0x80 + 36, &w_from_u64(1));
        emit_store_word_at(a, 0x80 + 68, &w_from_u64(0x80));
        a.push1(0);
        a.push_u64(0x80 + 100);
        a.op(0x52); // explicit PUSH1 0 operation word
        a.push_u64(spec.ret_size);
        a.push_u64(spec.ret_off);
        a.push_u64(164);
        a.push_u64(spec.ptr);
        a.push0();
        a.push_word(&spec.to);
        a.op(0x5a);
        a.op(0xf1);
        emit_check_call_status_revert(a, "revert");
        emit_check_abi_bool_revert(a, 0x140, "revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert!(
        report.findings.is_empty(),
        "value=1 must not be mistaken for operation=1: {:?}",
        report.findings
    );
}

#[test]
fn push0_operation_word_is_not_delegatecall() {
    let owner = addr_word(0x9f);
    let code = build_contract(&[(EXEC_FROM_MODULE, "f")], |a| {
        body_prologue(a, "f");
        emit_require_caller_eq_owner(a, &owner, "revert");
        emit_exec_call(
            a,
            &ExecCallSpec {
                selector: EXEC_FROM_MODULE,
                ptr: 0x80,
                ret_off: 0x140,
                ret_size: 32,
                operation: OpSource::Call, // MSTORE(ptr+100, PUSH0, 0) via PUSH0
                to: addr_word(0x22),
            },
        );
        emit_check_call_status_revert(a, "revert");
        emit_check_abi_bool_revert(a, 0x140, "revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert!(
        report.findings.is_empty(),
        "unexpected: {:?}",
        report.findings
    );
}

#[test]
fn guarded_calldata_operation_zero_is_not_delegatecall() {
    let owner = addr_word(0xa0);
    let code = build_contract(&[(EXEC_FROM_MODULE, "f")], |a| {
        body_prologue(a, "f");
        emit_require_caller_eq_owner(a, &owner, "revert");
        // ISZERO(operation) -> OK; otherwise REVERT.
        a.push_u64(100);
        a.op(0x35); // CALLDATALOAD(100) = operation
        a.op(0x15); // ISZERO(operation)
        a.jumpi("ok");
        a.jump("revert");
        a.label("ok");
        emit_exec_call(
            a,
            &ExecCallSpec {
                selector: EXEC_FROM_MODULE,
                ptr: 0x80,
                ret_off: 0x140,
                ret_size: 32,
                operation: OpSource::Calldata(100),
                to: addr_word(0x22),
            },
        );
        emit_check_call_status_revert(a, "revert");
        emit_check_abi_bool_revert(a, 0x140, "revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert!(
        report.findings.is_empty(),
        "guarded calldata operation=0 must be clean: {:?}",
        report.findings
    );
}

#[test]
fn solidity_style_require_operation_zero_is_not_delegatecall() {
    let owner = addr_word(0xa5);
    let code = build_contract(&[(EXEC_FROM_MODULE, "f")], |a| {
        body_prologue(a, "f");
        emit_require_caller_eq_owner(a, &owner, "revert");
        // require(operation == 0): ISZERO(EQ(CALLDATALOAD(100), 0)) -> revert.
        a.push_u64(100);
        a.op(0x35);
        a.push0();
        a.op(0x14); // EQ(operation, 0)
        a.op(0x15); // ISZERO
        a.jumpi("revert");
        emit_exec_call(
            a,
            &ExecCallSpec {
                selector: EXEC_FROM_MODULE,
                ptr: 0x80,
                ret_off: 0x140,
                ret_size: 32,
                operation: OpSource::Calldata(100),
                to: addr_word(0x22),
            },
        );
        emit_check_call_status_revert(a, "revert");
        emit_check_abi_bool_revert(a, 0x140, "revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert!(
        report.findings.is_empty(),
        "require(operation == 0) must be clean: {:?}",
        report.findings
    );
}

#[test]
fn selector_packing_push32_left_aligned_is_detected() {
    let owner = addr_word(0xa1);
    let code = build_contract(&[(EXEC_FROM_MODULE, "f")], |a| {
        body_prologue(a, "f");
        emit_require_caller_eq_owner(a, &owner, "revert");
        // MSTORE(argsOffset, PUSH32 <sel00..00>)
        let mut sel_word = [0u8; 32];
        sel_word[..4].copy_from_slice(&EXEC_FROM_MODULE);
        a.push_word(&sel_word);
        a.push_u64(0x80);
        a.op(0x52);
        emit_store_word_at(a, 0x84, &addr_word(0x22));
        emit_store_word_at(a, 0x80 + 36, &w_zero());
        emit_store_word_at(a, 0x80 + 68, &w_from_u64(0x80));
        emit_operation(a, 0x80 + 100, OpSource::Delegate);
        a.push_u64(32);
        a.push_u64(0x140);
        a.push_u64(164);
        a.push_u64(0x80);
        a.push0();
        a.push_word(&addr_word(0x22));
        a.op(0x5a);
        a.op(0xf1);
        emit_check_call_status_revert(a, "revert");
        emit_check_abi_bool_revert(a, 0x140, "revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_eq!(
        findings_for(&report, "ModuleDelegatecallOperationEscalation").len(),
        1
    );
    assert!(findings_for(&report, "UnprotectedModuleExecution").is_empty());
}

#[test]
fn selector_packing_push4_at_offset_minus_28_is_detected() {
    let owner = addr_word(0xa2);
    let code = build_contract(&[(EXEC_FROM_MODULE, "f")], |a| {
        body_prologue(a, "f");
        emit_require_caller_eq_owner(a, &owner, "revert");
        // MSTORE(argsOffset - 28, PUSH4 <sel>)
        a.push4(EXEC_FROM_MODULE);
        a.push_u64(0x80 - 28);
        a.op(0x52);
        emit_store_word_at(a, 0x84, &addr_word(0x22));
        emit_store_word_at(a, 0x80 + 36, &w_zero());
        emit_store_word_at(a, 0x80 + 68, &w_from_u64(0x80));
        emit_operation(a, 0x80 + 100, OpSource::Delegate);
        a.push_u64(32);
        a.push_u64(0x140);
        a.push_u64(164);
        a.push_u64(0x80);
        a.push0();
        a.push_word(&addr_word(0x22));
        a.op(0x5a);
        a.op(0xf1);
        emit_check_call_status_revert(a, "revert");
        emit_check_abi_bool_revert(a, 0x140, "revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_eq!(
        findings_for(&report, "ModuleDelegatecallOperationEscalation").len(),
        1
    );
    assert!(findings_for(&report, "UnprotectedModuleExecution").is_empty());
}

#[test]
fn return_data_variant_delegatecall_operation_one_detected() {
    let owner = addr_word(0x9d);
    let code = build_contract(&[(EXEC_FROM_MODULE_RETURN_DATA, "f")], |a| {
        body_prologue(a, "f");
        emit_require_caller_eq_owner(a, &owner, "revert");
        emit_exec_call(
            a,
            &ExecCallSpec {
                selector: EXEC_FROM_MODULE_RETURN_DATA,
                ptr: 0x80,
                ret_off: 0x140,
                ret_size: 32,
                operation: OpSource::Delegate,
                to: addr_word(0x22),
            },
        );
        a.op(0x50);
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_eq!(
        findings_for(&report, "ModuleDelegatecallOperationEscalation").len(),
        1
    );
}

// ---------------------------------------------------------------------------
// Tests: UncheckedModuleExecReturnValue
// ---------------------------------------------------------------------------

#[test]
fn detects_unchecked_module_exec_without_any_check() {
    let owner = addr_word(0xb1);
    let code = build_contract(&[(EXEC_FROM_MODULE, "f")], |a| {
        body_prologue(a, "f");
        emit_require_caller_eq_owner(a, &owner, "revert");
        emit_exec_call(
            a,
            &ExecCallSpec {
                selector: EXEC_FROM_MODULE,
                ptr: 0x80,
                ret_off: 0x140,
                ret_size: 32,
                operation: OpSource::Call,
                to: addr_word(0x22),
            },
        );
        a.op(0x50); // POP CALL status
        a.push1(1);
        a.push1(1);
        a.op(0x55); // SSTORE accounting
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    let f = findings_for(&report, "UncheckedModuleExecReturnValue");
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].severity, "High");
}

#[test]
fn detects_missing_abi_bool_check_even_when_call_status_checked() {
    let owner = addr_word(0xb2);
    let code = build_contract(&[(EXEC_FROM_MODULE, "f")], |a| {
        body_prologue(a, "f");
        emit_require_caller_eq_owner(a, &owner, "revert");
        emit_exec_call(
            a,
            &ExecCallSpec {
                selector: EXEC_FROM_MODULE,
                ptr: 0x80,
                ret_off: 0x140,
                ret_size: 32,
                operation: OpSource::Call,
                to: addr_word(0x22),
            },
        );
        emit_check_call_status_revert(a, "revert");
        a.push1(1);
        a.push1(1);
        a.op(0x55); // SSTORE
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_eq!(
        findings_for(&report, "UncheckedModuleExecReturnValue").len(),
        1
    );
}

#[test]
fn detects_missing_call_status_check_even_when_abi_bool_checked() {
    let owner = addr_word(0xb3);
    let code = build_contract(&[(EXEC_FROM_MODULE, "f")], |a| {
        body_prologue(a, "f");
        emit_require_caller_eq_owner(a, &owner, "revert");
        emit_exec_call(
            a,
            &ExecCallSpec {
                selector: EXEC_FROM_MODULE,
                ptr: 0x80,
                ret_off: 0x140,
                ret_size: 32,
                operation: OpSource::Call,
                to: addr_word(0x22),
            },
        );
        a.op(0x50); // discard CALL status
        emit_check_abi_bool_revert(a, 0x140, "revert");
        a.push0();
        a.push0();
        a.op(0xf3); // RETURN
    });
    let report = analyze_contract(&code);
    assert_eq!(
        findings_for(&report, "UncheckedModuleExecReturnValue").len(),
        1
    );
}

#[test]
fn inverted_call_status_polarity_is_flagged() {
    let owner = addr_word(0xb4);
    let code = build_contract(&[(EXEC_FROM_MODULE, "f")], |a| {
        body_prologue(a, "f");
        emit_require_caller_eq_owner(a, &owner, "revert");
        emit_exec_call(
            a,
            &ExecCallSpec {
                selector: EXEC_FROM_MODULE,
                ptr: 0x80,
                ret_off: 0x140,
                ret_size: 32,
                operation: OpSource::Call,
                to: addr_word(0x22),
            },
        );
        // Inverted: ISZERO(status) true (failure) jumps to continuation.
        a.op(0x15);
        a.jumpi("cont");
        a.jump("revert");
        body_prologue(a, "cont");
        emit_check_abi_bool_revert(a, 0x140, "revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_eq!(
        findings_for(&report, "UncheckedModuleExecReturnValue").len(),
        1
    );
}

#[test]
fn inverted_abi_bool_polarity_is_flagged() {
    let owner = addr_word(0xb5);
    let code = build_contract(&[(EXEC_FROM_MODULE, "f")], |a| {
        body_prologue(a, "f");
        emit_require_caller_eq_owner(a, &owner, "revert");
        emit_exec_call(
            a,
            &ExecCallSpec {
                selector: EXEC_FROM_MODULE,
                ptr: 0x80,
                ret_off: 0x140,
                ret_size: 32,
                operation: OpSource::Call,
                to: addr_word(0x22),
            },
        );
        emit_check_call_status_revert(a, "revert");
        // Inverted bool check: ISZERO(MLOAD) true (failure) jumps to continuation.
        a.push_u64(0x140);
        a.op(0x51);
        a.op(0x15);
        a.jumpi("cont");
        a.jump("revert");
        body_prologue(a, "cont");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_eq!(
        findings_for(&report, "UncheckedModuleExecReturnValue").len(),
        1
    );
}

#[test]
fn module_call_followed_by_revert_does_not_trigger_unchecked_return() {
    let owner = addr_word(0xb6);
    let code = build_contract(&[(EXEC_FROM_MODULE, "f")], |a| {
        body_prologue(a, "f");
        emit_require_caller_eq_owner(a, &owner, "revert");
        emit_exec_call(
            a,
            &ExecCallSpec {
                selector: EXEC_FROM_MODULE,
                ptr: 0x80,
                ret_off: 0x140,
                ret_size: 32,
                operation: OpSource::Call,
                to: addr_word(0x22),
            },
        );
        a.op(0x50);
        a.jump("revert");
    });
    let report = analyze_contract(&code);
    assert!(
        report.findings.is_empty(),
        "unexpected: {:?}",
        report.findings
    );
}

#[test]
fn detects_unchecked_return_data_variant() {
    let code = build_contract(&[(EXEC_FROM_MODULE_RETURN_DATA, "f")], |a| {
        body_prologue(a, "f");
        emit_exec_call(
            a,
            &ExecCallSpec {
                selector: EXEC_FROM_MODULE_RETURN_DATA,
                ptr: 0x80,
                ret_off: 0x140,
                ret_size: 32,
                operation: OpSource::Call,
                to: addr_word(0x22),
            },
        );
        a.op(0x50);
        a.push1(1);
        a.push1(1);
        a.op(0x55);
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_eq!(
        findings_for(&report, "UncheckedModuleExecReturnValue").len(),
        1
    );
}

#[test]
fn clean_returndatacopy_mload_exec_return_data() {
    let owner = addr_word(0xb7);
    let code = build_contract(&[(EXEC_FROM_MODULE_RETURN_DATA, "f")], |a| {
        body_prologue(a, "f");
        emit_require_caller_eq_owner(a, &owner, "revert");
        emit_exec_call(
            a,
            &ExecCallSpec {
                selector: EXEC_FROM_MODULE_RETURN_DATA,
                ptr: 0x80,
                ret_off: 0,
                ret_size: 0,
                operation: OpSource::Call,
                to: addr_word(0x22),
            },
        );
        emit_check_call_status_revert(a, "revert");
        // RETURNDATACOPY(dest=0x140, offset=0, size=32)
        a.push_u64(32);
        a.push0();
        a.push_u64(0x140);
        a.op(0x3e);
        // MLOAD(0x140) != 0
        a.push_u64(0x140);
        a.op(0x51);
        a.op(0x15);
        a.jumpi("revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert!(
        report.findings.is_empty(),
        "unexpected: {:?}",
        report.findings
    );
}

#[test]
fn clean_returndatacopy_returndatasize_mload_exec_return_data() {
    let owner = addr_word(0xb8);
    let code = build_contract(&[(EXEC_FROM_MODULE_RETURN_DATA, "f")], |a| {
        body_prologue(a, "f");
        emit_require_caller_eq_owner(a, &owner, "revert");
        emit_exec_call(
            a,
            &ExecCallSpec {
                selector: EXEC_FROM_MODULE_RETURN_DATA,
                ptr: 0x80,
                ret_off: 0,
                ret_size: 0,
                operation: OpSource::Call,
                to: addr_word(0x22),
            },
        );
        emit_check_call_status_revert(a, "revert");
        // RETURNDATACOPY(dest=0x140, offset=0, size=RETURNDATASIZE)
        a.op(0x3d);
        a.push0();
        a.push_u64(0x140);
        a.op(0x3e);
        a.push_u64(0x140);
        a.op(0x51);
        a.op(0x15);
        a.jumpi("revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert!(
        report.findings.is_empty(),
        "unexpected: {:?}",
        report.findings
    );
}

#[test]
fn return_data_variant_status_only_check_flags_unchecked() {
    let owner = addr_word(0xb9);
    let code = build_contract(&[(EXEC_FROM_MODULE_RETURN_DATA, "f")], |a| {
        body_prologue(a, "f");
        emit_require_caller_eq_owner(a, &owner, "revert");
        emit_exec_call(
            a,
            &ExecCallSpec {
                selector: EXEC_FROM_MODULE_RETURN_DATA,
                ptr: 0x80,
                ret_off: 0,
                ret_size: 0,
                operation: OpSource::Call,
                to: addr_word(0x22),
            },
        );
        emit_check_call_status_revert(a, "revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_eq!(
        findings_for(&report, "UncheckedModuleExecReturnValue").len(),
        1
    );
}

#[test]
fn return_data_variant_bool_only_check_flags_unchecked() {
    let owner = addr_word(0xba);
    let code = build_contract(&[(EXEC_FROM_MODULE_RETURN_DATA, "f")], |a| {
        body_prologue(a, "f");
        emit_require_caller_eq_owner(a, &owner, "revert");
        emit_exec_call(
            a,
            &ExecCallSpec {
                selector: EXEC_FROM_MODULE_RETURN_DATA,
                ptr: 0x80,
                ret_off: 0,
                ret_size: 0,
                operation: OpSource::Call,
                to: addr_word(0x22),
            },
        );
        a.op(0x50); // discard CALL status
        a.push_u64(32);
        a.push0();
        a.push_u64(0x140);
        a.op(0x3e); // RETURNDATACOPY
        a.push_u64(0x140);
        a.op(0x51);
        a.op(0x15);
        a.jumpi("revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_eq!(
        findings_for(&report, "UncheckedModuleExecReturnValue").len(),
        1
    );
}

#[test]
fn returndatacopy_nonzero_offset_does_not_clear_unchecked() {
    let owner = addr_word(0xbc);
    let code = build_contract(&[(EXEC_FROM_MODULE_RETURN_DATA, "f")], |a| {
        body_prologue(a, "f");
        emit_require_caller_eq_owner(a, &owner, "revert");
        emit_exec_call(
            a,
            &ExecCallSpec {
                selector: EXEC_FROM_MODULE_RETURN_DATA,
                ptr: 0x80,
                ret_off: 0,
                ret_size: 0,
                operation: OpSource::Call,
                to: addr_word(0x22),
            },
        );
        emit_check_call_status_revert(a, "revert");
        // Copy only word 1 (dynamic-bytes offset metadata), not the bool word.
        a.push_u64(32);
        a.push_u64(32);
        a.push_u64(0x140);
        a.op(0x3e);
        a.push_u64(0x140);
        a.op(0x51);
        a.op(0x15);
        a.jumpi("revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_eq!(
        findings_for(&report, "UncheckedModuleExecReturnValue").len(),
        1
    );
}

#[test]
fn ret_size_zero_without_returndatacopy_still_flags_unchecked() {
    let owner = addr_word(0xbb);
    let code = build_contract(&[(EXEC_FROM_MODULE, "f")], |a| {
        body_prologue(a, "f");
        emit_require_caller_eq_owner(a, &owner, "revert");
        emit_exec_call(
            a,
            &ExecCallSpec {
                selector: EXEC_FROM_MODULE,
                ptr: 0x80,
                ret_off: 0x140,
                ret_size: 0,
                operation: OpSource::Call,
                to: addr_word(0x22),
            },
        );
        emit_check_call_status_revert(a, "revert");
        // Bogus bool check against stale/zero memory: no RETURNDATACOPY happened.
        emit_check_abi_bool_revert(a, 0x140, "revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_eq!(
        findings_for(&report, "UncheckedModuleExecReturnValue").len(),
        1
    );
}

// ---------------------------------------------------------------------------
// Tests: BrickableOrUnrestrictedSafeGuard
// ---------------------------------------------------------------------------

#[test]
fn detects_unconditionally_reverting_check_transaction() {
    let code = build_contract(&[(CHECK_TRANSACTION, "f")], |a| {
        body_prologue(a, "f");
        a.jump("revert");
    });
    let report = analyze_contract(&code);
    let f = findings_for(&report, "BrickableOrUnrestrictedSafeGuard");
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].severity, "High");
    assert!(f[0].detail.contains("unconditionally reverts"));
}

#[test]
fn check_after_execution_unconditional_revert_is_brickable() {
    let code = build_contract(&[(CHECK_AFTER_EXECUTION, "f")], |a| {
        body_prologue(a, "f");
        a.jump("revert");
    });
    let report = analyze_contract(&code);
    let f = findings_for(&report, "BrickableOrUnrestrictedSafeGuard");
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].severity, "High");
    assert!(
        f[0].detail
            .contains("checkAfterExecution unconditionally reverts")
    );
}

#[test]
fn conditional_revert_check_transaction_is_clean_working_guard() {
    let code = build_contract(&[(CHECK_TRANSACTION, "f")], |a| {
        body_prologue(a, "f");
        // Revert only when operation == 1 (DelegateCall); STOP otherwise.
        a.push_u64(100);
        a.op(0x35);
        a.push1(1);
        a.op(0x14);
        a.jumpi("revert");
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert!(
        report.findings.is_empty(),
        "conditional working guard must not be brickable: {:?}",
        report.findings
    );
}

#[test]
fn brick_detection_ignores_unreachable_stop_after_revert() {
    let code = build_contract(&[(CHECK_TRANSACTION, "f")], |a| {
        body_prologue(a, "f");
        a.push0();
        a.push0();
        a.op(0xfd); // REVERT
        // Unreachable block after REVERT (must not spoof a non-bricking path).
        a.label("dead");
        a.op(0x00); // STOP
    });
    let report = analyze_contract(&code);
    assert_eq!(
        findings_for(&report, "BrickableOrUnrestrictedSafeGuard").len(),
        1
    );
}

#[test]
fn both_branches_reverting_check_transaction_is_brickable() {
    let code = build_contract(&[(CHECK_TRANSACTION, "f")], |a| {
        body_prologue(a, "f");
        a.push0();
        a.jumpi("r1");
        a.jump("r2");
        body_prologue(a, "r1");
        a.jump("revert");
        body_prologue(a, "r2");
        a.jump("revert");
    });
    let report = analyze_contract(&code);
    assert_eq!(
        findings_for(&report, "BrickableOrUnrestrictedSafeGuard").len(),
        1
    );
}

#[test]
fn clean_non_bricking_guard_with_allowlist_and_only_owner_config() {
    let owner = addr_word(0xc1);
    let set_blocked = selector_of("setBlocked(address,bool)");
    let funcs = [(CHECK_TRANSACTION, "check"), (set_blocked, "set_blocked")];
    let code = build_contract(&funcs, |a| {
        body_prologue(a, "check");
        // blocked[to] check: load blocked mapping; if nonzero revert else STOP.
        a.push1(4);
        a.op(0x35); // CALLDATALOAD(to arg)
        a.push0();
        a.op(0x52); // mem[0] = to
        a.push1(3);
        a.push1(0x20);
        a.op(0x52); // mem[0x20] = slot 3
        a.push1(0x40);
        a.push0();
        a.op(0x20);
        a.op(0x54); // SLOAD blocked[to]
        a.jumpi("revert");
        a.op(0x00);

        body_prologue(a, "set_blocked");
        emit_require_caller_eq_owner(a, &owner, "revert");
        emit_sstore_const(a, 9, 1);
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert!(
        report.findings.is_empty(),
        "unexpected: {:?}",
        report.findings
    );
}

#[test]
fn detects_unrestricted_guard_set_blocked_mutator() {
    let _owner = addr_word(0xc2);
    let set_blocked = selector_of("setBlocked(address,bool)");
    let funcs = [(CHECK_TRANSACTION, "check"), (set_blocked, "set_blocked")];
    let code = build_contract(&funcs, |a| {
        body_prologue(a, "check");
        a.op(0x00);
        body_prologue(a, "set_blocked");
        // No CALLER guard.
        emit_sstore_const(a, 9, 1);
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    let f = findings_for(&report, "BrickableOrUnrestrictedSafeGuard");
    assert_eq!(f.len(), 1);
    assert!(f[0].detail.contains("admin"));
}

#[test]
fn detects_unrestricted_zodiac_set_avatar() {
    let code = build_contract(&[(SET_AVATAR, "f")], |a| {
        body_prologue(a, "f");
        emit_sstore_const(a, 0, 1);
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    let f = findings_for(&report, "BrickableOrUnrestrictedSafeGuard");
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].selector, selector_hex(SET_AVATAR));
}

#[test]
fn detects_unrestricted_zodiac_set_target() {
    let code = build_contract(&[(SET_TARGET, "f")], |a| {
        body_prologue(a, "f");
        emit_sstore_const(a, 1, 1);
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    let f = findings_for(&report, "BrickableOrUnrestrictedSafeGuard");
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].selector, selector_hex(SET_TARGET));
}

#[test]
fn recognizes_historical_set_avatar_alias_selector() {
    let code = build_contract(&[(SET_AVATAR_ISSUE_ALIAS, "f")], |a| {
        body_prologue(a, "f");
        emit_sstore_const(a, 0, 1);
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    let f = findings_for(&report, "BrickableOrUnrestrictedSafeGuard");
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].selector, selector_hex(SET_AVATAR_ISSUE_ALIAS));
}

#[test]
fn clean_zodiac_only_owner_set_avatar_and_set_target() {
    let owner = addr_word(0xd1);
    let funcs = [(SET_AVATAR, "avatar"), (SET_TARGET, "target")];
    let code = build_contract(&funcs, |a| {
        body_prologue(a, "avatar");
        emit_require_caller_eq_owner(a, &owner, "revert");
        emit_sstore_const(a, 0, 1);
        a.op(0x00);
        body_prologue(a, "target");
        emit_require_caller_eq_owner(a, &owner, "revert");
        emit_sstore_const(a, 1, 2);
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert!(
        report.findings.is_empty(),
        "unexpected: {:?}",
        report.findings
    );
}

#[test]
fn rejects_origin_auth_on_guard_admin_setter() {
    let owner = addr_word(0xd2);
    let code = build_contract(&[(SET_AVATAR, "f")], |a| {
        body_prologue(a, "f");
        a.op(0x32); // ORIGIN
        a.push_word(&owner);
        a.op(0x14);
        a.op(0x15);
        a.jumpi("revert");
        emit_sstore_const(a, 0, 1);
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_eq!(
        findings_for(&report, "BrickableOrUnrestrictedSafeGuard").len(),
        1
    );
}

#[test]
fn rejects_inverted_auth_on_guard_admin_setter() {
    let owner = addr_word(0xd3);
    let code = build_contract(&[(SET_TARGET, "f")], |a| {
        body_prologue(a, "f");
        a.op(0x33);
        a.push_word(&owner);
        a.op(0x14);
        a.op(0x15); // ISZERO: true for non-owner
        a.jumpi("body");
        a.jump("revert");
        body_prologue(a, "body");
        emit_sstore_const(a, 1, 1);
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert_eq!(
        findings_for(&report, "BrickableOrUnrestrictedSafeGuard").len(),
        1
    );
}

// ---------------------------------------------------------------------------
// Tests: anti-spoof, determinism, adversarial bounds
// ---------------------------------------------------------------------------

fn solidity_cbor_metadata(payload_tag: &[u8]) -> Vec<u8> {
    // CBOR map {"ipfs": h'1220...', "solc": h'00081a'}
    let mut cbor = Vec::new();
    cbor.push(0xa2);
    cbor.extend_from_slice(&[0x64]); // text(4)
    cbor.extend_from_slice(b"ipfs");
    cbor.push(0x58); // bytes(34)
    cbor.push(0x22);
    cbor.push(0x12);
    cbor.push(0x20);
    let mut digest = [0u8; 32];
    for (i, b) in payload_tag.iter().take(32).enumerate() {
        digest[i] = *b;
    }
    cbor.extend_from_slice(&digest);
    cbor.push(0x64); // text(4)
    cbor.extend_from_slice(b"solc");
    cbor.push(0x43); // bytes(3)
    cbor.extend_from_slice(&[0x00, 0x08, 0x1a]);
    let len = cbor.len() as u16;
    cbor.extend_from_slice(&len.to_be_bytes());
    cbor
}

#[test]
fn cbor_metadata_payload_does_not_trigger_detectors() {
    let mut code = build_contract(&[(SET_TARGET, "f")], |a| {
        body_prologue(a, "f");
        a.op(0x00);
    });
    // Metadata embeds selector bytes and vulnerable-body-looking bytes.
    let mut payload = Vec::new();
    payload.extend_from_slice(&EXEC_FROM_MODULE);
    payload.extend_from_slice(&CHECK_TRANSACTION);
    payload.extend_from_slice(&CHECK_AFTER_EXECUTION);
    payload.extend_from_slice(&SET_AVATAR_ISSUE_ALIAS);
    payload.extend_from_slice(&[0x60, 0x01, 0x60, 0x64, 0x52, 0x00]);
    let metadata = solidity_cbor_metadata(&payload);
    code.extend_from_slice(&metadata);

    let (analysis, _, _) = evm_re::analyze_bytecode(&code);
    assert!(analysis.metadata.is_some());
    assert_eq!(analysis.exec_len + metadata.len(), code.len());
    let report = analyze_contract(&code);
    assert!(report.findings.is_empty(), "spoofed: {:?}", report.findings);
}

#[test]
fn unreachable_trailing_data_section_is_not_analyzed() {
    let mut code = build_contract(&[(SET_TARGET, "f")], |a| {
        body_prologue(a, "f");
        a.op(0x00);
    });
    // Append raw bytes that look like an unprotected delegatecall module call.
    let mut spoof = Vec::new();
    let mut a = Asm::new();
    emit_exec_call(
        &mut a,
        &ExecCallSpec {
            selector: EXEC_FROM_MODULE,
            ptr: 0x80,
            ret_off: 0x140,
            ret_size: 32,
            operation: OpSource::Delegate,
            to: addr_word(0x22),
        },
    );
    a.push0();
    a.push0();
    a.op(0xf3);
    spoof.extend_from_slice(&a.finish());
    // Include all critical selector bytes in unreachable trailing data.
    spoof.extend_from_slice(&CHECK_TRANSACTION);
    spoof.extend_from_slice(&SET_AVATAR_ISSUE_ALIAS);
    spoof.extend_from_slice(&CHECK_AFTER_EXECUTION);
    code.extend_from_slice(&spoof);

    let report = analyze_contract(&code);
    assert!(report.findings.is_empty(), "spoofed: {:?}", report.findings);
}

#[test]
fn deterministic_json_report_is_stable() {
    let owner = addr_word(0xe1);
    let code = build_contract(&[(EXEC_FROM_MODULE, "f")], |a| {
        body_prologue(a, "f");
        emit_require_caller_eq_owner(a, &owner, "revert");
        emit_exec_call(
            a,
            &ExecCallSpec {
                selector: EXEC_FROM_MODULE,
                ptr: 0x80,
                ret_off: 0x140,
                ret_size: 32,
                operation: OpSource::Delegate,
                to: addr_word(0x22),
            },
        );
        // no status/bool check -> multiple findings
        a.push1(1);
        a.push1(1);
        a.op(0x55);
        a.op(0x00);
    });
    let r1 = analyze_contract(&code);
    let r2 = analyze_contract(&code);
    let j1 = report_json(&r1);
    let j2 = report_json(&r2);
    assert_eq!(j1, j2);
    let parsed: ResearchReport = serde_json::from_str(&j1).expect("valid JSON");
    assert_eq!(parsed, r1);
    assert_eq!(all_detector_names(&r1).len(), 2);
    assert!(findings_for(&r1, "ModuleDelegatecallOperationEscalation").len() == 1);
    assert!(findings_for(&r1, "UncheckedModuleExecReturnValue").len() == 1);
}

#[test]
fn adversarial_24kib_contract_analyzes_under_one_second() {
    // Build a >=24 KiB contract: a dispatcher with one function whose body has
    // nested conditional diamonds plus a long linear padding run and trailing
    // junk. This exercises CFG/disasm + bounded path exploration.
    let code = build_contract(&[(EXEC_FROM_MODULE, "f")], |a| {
        body_prologue(a, "f");
        // 12 sequential diamonds -> up to 2^12 paths without state bounds.
        for i in 0..12 {
            let yes = format!("d{i}_yes");
            let no = format!("d{i}_no");
            let join = format!("d{i}_join");
            a.push1((i & 1) as u8);
            a.jumpi(&yes);
            a.jump(&no);
            body_prologue(a, &yes);
            a.jump(&join);
            body_prologue(a, &no);
            a.jump(&join);
            body_prologue(a, &join);
        }
        // Long reachable padding run to reach >= 24 KiB total code.
        for _ in 0..8400u32 {
            a.push1(1);
            a.op(0x50); // POP
        }
        a.op(0x00);
    });
    assert!(code.len() >= 24 * 1024, "len was {}", code.len());

    let start = Instant::now();
    let report = analyze_contract(&code);
    let elapsed = start.elapsed();
    assert!(
        elapsed.as_millis() < 1000,
        "analysis exceeded 1s bound: {elapsed:?}"
    );
    // Bounded exploration must still return a deterministic, serializable report.
    let j1 = report_json(&report);
    let j2 = report_json(&analyze_contract(&code));
    assert_eq!(j1, j2);
}

#[test]
fn empty_and_malformed_bytecode_are_safe() {
    let report = analyze_contract(&[]);
    assert!(report.findings.is_empty());
    let report = analyze_contract(&[0xfe, 0xff, 0x00, 0x60]);
    assert!(report.findings.is_empty());
}

#[test]
fn report_schema_and_severity_mapping() {
    let owner = addr_word(0xf1);
    let code = build_contract(&[(EXEC_FROM_MODULE, "f")], |a| {
        body_prologue(a, "f");
        emit_require_caller_eq_owner(a, &owner, "revert");
        emit_exec_call(
            a,
            &ExecCallSpec {
                selector: EXEC_FROM_MODULE,
                ptr: 0x80,
                ret_off: 0x140,
                ret_size: 32,
                operation: OpSource::Delegate,
                to: addr_word(0x22),
            },
        );
        a.op(0x50);
        a.op(0x00);
    });
    let report = analyze_contract(&code);
    assert!(report.codehash.starts_with("0x"));
    assert!(report.exec_len <= report.raw_len);
    assert!(!report.findings.is_empty());
    for finding in &report.findings {
        let expected = match finding.detector.as_str() {
            "UnprotectedModuleExecution" | "ModuleDelegatecallOperationEscalation" => "Critical",
            "UncheckedModuleExecReturnValue" | "BrickableOrUnrestrictedSafeGuard" => "High",
            other => panic!("unexpected detector {other}"),
        };
        assert_eq!(finding.severity, expected);
    }
}
