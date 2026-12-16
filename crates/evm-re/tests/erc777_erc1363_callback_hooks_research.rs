//! Stage-3 research prototype: Token-Callback Hook Security Analyzer.
//!
//! Scope: standalone, bounded, reachable-only, polarity-aware analysis for four
//! token-callback vulnerability classes (ERC-777, ERC-1363, ERC-1820, and
//! zero-value ERC-20 callback reentrancy). Zero changes to `crates/evm-re/src/`.

use evm_re::analyze_bytecode;
use evm_re::cfg::{BasicBlock, ControlFlowGraph, EdgeKind};
use evm_re::disasm::Instruction;
use serde::Serialize;
use std::cmp::Ordering;
use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::hash::{Hash, Hasher};
use tiny_keccak::{Hasher as KeccakHasher, Keccak};

// ---------------------------------------------------------------------------
// Keccak-verified selectors and canonical ERC-1820 registry address
// ---------------------------------------------------------------------------

const SEL_TOKENS_RECEIVED: [u8; 4] = [0x00, 0x23, 0xde, 0x29];
const SEL_TOKENS_TO_SEND: [u8; 4] = [0x75, 0xab, 0x97, 0x82];
const SEL_ON_TRANSFER_RECEIVED: [u8; 4] = [0x88, 0xa7, 0xca, 0x5c];
const SEL_ON_APPROVAL_RECEIVED: [u8; 4] = [0x7b, 0x04, 0xa2, 0xd0];
const SEL_ON_TOKEN_TRANSFER: [u8; 4] = [0xa4, 0xc0, 0xed, 0x36];
const SEL_SET_INTERFACE_IMPLEMENTER: [u8; 4] = [0x29, 0x96, 0x5a, 0x1d];
const SEL_TRANSFER_FROM: [u8; 4] = [0x23, 0xb8, 0x72, 0xdd];
const SEL_TRANSFER: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];
const SEL_TRANSFER_AND_CALL: [u8; 4] = [0x12, 0x96, 0xee, 0x62];
const SEL_TRANSFER_FROM_AND_CALL: [u8; 4] = [0xd8, 0xfb, 0xe9, 0x94];

const ERC1820_REGISTRY: [u8; 20] = [
    0x18, 0x20, 0xa4, 0xb7, 0x61, 0x8b, 0xde, 0x71, 0xdc, 0xe8, 0xcd, 0xc7, 0x3a, 0xab, 0x6c, 0x95,
    0x90, 0x5f, 0xad, 0x24,
];

// ---------------------------------------------------------------------------
// Analyzer report types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
enum Detector {
    UnprotectedTokenCallbackReceiver,
    Erc777TokenCallbackReentrancy,
    Erc1363MagicReturnMismatch,
    UnprotectedErc1820RegistryHookSet,
}

impl Detector {
    fn sort_key(self) -> u8 {
        match self {
            Detector::UnprotectedTokenCallbackReceiver => 0,
            Detector::Erc777TokenCallbackReentrancy => 1,
            Detector::Erc1363MagicReturnMismatch => 2,
            Detector::UnprotectedErc1820RegistryHookSet => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
enum Severity {
    Critical,
    High,
    Medium,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct Finding {
    detector: Detector,
    severity: Severity,
    selector: Option<String>,
    entry_pc: usize,
    pc: usize,
    detail: String,
}

#[derive(Debug, Clone, Serialize)]
struct AnalysisReport {
    codehash: String,
    raw_len: usize,
    exec_len: usize,
    analyzed_functions: usize,
    truncated: bool,
    findings: Vec<Finding>,
}

fn callback_selector_name(sel: [u8; 4]) -> Option<&'static str> {
    match sel {
        SEL_TOKENS_RECEIVED => Some("tokensReceived"),
        SEL_TOKENS_TO_SEND => Some("tokensToSend"),
        SEL_ON_TRANSFER_RECEIVED => Some("onTransferReceived"),
        SEL_ON_APPROVAL_RECEIVED => Some("onApprovalReceived"),
        SEL_ON_TOKEN_TRANSFER => Some("onTokenTransfer"),
        _ => None,
    }
}

fn erc1363_magic(sel: [u8; 4]) -> Option<[u8; 4]> {
    match sel {
        SEL_ON_TRANSFER_RECEIVED => Some(SEL_ON_TRANSFER_RECEIVED),
        SEL_ON_APPROVAL_RECEIVED => Some(SEL_ON_APPROVAL_RECEIVED),
        _ => None,
    }
}

fn token_transfer_name(sel: [u8; 4]) -> Option<&'static str> {
    match sel {
        SEL_TRANSFER_FROM => Some("transferFrom"),
        SEL_TRANSFER => Some("transfer"),
        SEL_TRANSFER_AND_CALL => Some("transferAndCall"),
        SEL_TRANSFER_FROM_AND_CALL => Some("transferFromAndCall"),
        _ => None,
    }
}

fn is_token_transfer_selector(sel: [u8; 4]) -> bool {
    token_transfer_name(sel).is_some()
}

fn selector_from_hex(sel: &str) -> Option<[u8; 4]> {
    let bytes = hex::decode(sel.strip_prefix("0x")?).ok()?;
    if bytes.len() != 4 {
        return None;
    }
    Some([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn hex_selector(sel: [u8; 4]) -> String {
    format!("0x{:02x}{:02x}{:02x}{:02x}", sel[0], sel[1], sel[2], sel[3])
}

// ---------------------------------------------------------------------------
// Lightweight symbolic expression domain
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Eq,
    Lt,
    Gt,
    Other(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum UnaryOp {
    IsZero,
    Not,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Val {
    Const([u8; 32]),
    Address([u8; 20]),
    Caller,
    Origin,
    SLoad(Box<Val>),
    TLoad(Box<Val>),
    Mapping { base: u64, key: Box<Val> },
    Bin(BinOp, Box<Val>, Box<Val>),
    Unary(UnaryOp, Box<Val>),
    Unknown,
}

impl Val {
    fn const_u64(v: u64) -> Self {
        let mut w = [0u8; 32];
        w[24..32].copy_from_slice(&v.to_be_bytes());
        Val::Const(w)
    }

    fn const_word(w: [u8; 32]) -> Self {
        Val::Const(w)
    }

    fn as_word(&self) -> Option<[u8; 32]> {
        match self {
            Val::Const(w) => Some(*w),
            Val::Address(a) => {
                let mut w = [0u8; 32];
                w[12..32].copy_from_slice(a);
                Some(w)
            }
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            Val::Const(w) => word_as_u64_exact(w),
            _ => None,
        }
    }

    fn as_address(&self) -> Option<[u8; 20]> {
        match self {
            Val::Address(a) => Some(*a),
            Val::Const(w) => {
                if w[..12].iter().any(|&b| b != 0) {
                    return None;
                }
                let mut a = [0u8; 20];
                a.copy_from_slice(&w[12..32]);
                Some(a)
            }
            _ => None,
        }
    }
}

fn word_as_u64_exact(w: &[u8; 32]) -> Option<u64> {
    if w[..24].iter().any(|&b| b != 0) {
        return None;
    }
    let mut b = [0u8; 8];
    b.copy_from_slice(&w[24..32]);
    Some(u64::from_be_bytes(b))
}

fn word_is_zero(w: &[u8; 32]) -> bool {
    w.iter().all(|&b| b == 0)
}

fn word_add(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let sum = a[i] as u16 + b[i] as u16 + carry;
        out[i] = sum as u8;
        carry = sum >> 8;
    }
    out
}

fn word_sub(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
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

fn word_add_small(w: &[u8; 32], add: u64) -> [u8; 32] {
    let mut out = *w;
    let mut carry = add as u128;
    for i in (0..32).rev() {
        let sum = out[i] as u128 + (carry & 0xff);
        out[i] = sum as u8;
        carry = (carry >> 8) + (sum >> 8);
    }
    out
}

fn word_bit_op(a: &[u8; 32], b: &[u8; 32], op: BinOp) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = match op {
            BinOp::And => a[i] & b[i],
            BinOp::Or => a[i] | b[i],
            BinOp::Xor => a[i] ^ b[i],
            _ => 0,
        };
    }
    out
}

fn word_not(a: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = !a[i];
    }
    out
}

fn word_shl(a: &[u8; 32], shift: u32) -> [u8; 32] {
    if shift >= 256 {
        return [0u8; 32];
    }
    let mut out = [0u8; 32];
    let sh = shift as usize;
    for bit in 0..256usize {
        let src_byte = 31 - bit / 8;
        let src_bit = bit % 8;
        if (a[src_byte] >> src_bit) & 1 == 1 {
            let dst = bit + sh;
            if dst < 256 {
                let dst_byte = 31 - dst / 8;
                let dst_bit = dst % 8;
                out[dst_byte] |= 1 << dst_bit;
            }
        }
    }
    out
}

fn word_shr(a: &[u8; 32], shift: u32) -> [u8; 32] {
    if shift >= 256 {
        return [0u8; 32];
    }
    let mut out = [0u8; 32];
    let sh = shift as usize;
    for bit in sh..256usize {
        let src_byte = 31 - bit / 8;
        let src_bit = bit % 8;
        if (a[src_byte] >> src_bit) & 1 == 1 {
            let dst = bit - sh;
            let dst_byte = 31 - dst / 8;
            let dst_bit = dst % 8;
            out[dst_byte] |= 1 << dst_bit;
        }
    }
    out
}

fn word_cmp_unsigned(a: &[u8; 32], b: &[u8; 32]) -> Ordering {
    a.as_slice().cmp(b.as_slice())
}

fn bin_op_from_byte(b: u8) -> Option<BinOp> {
    match b {
        0x01 => Some(BinOp::Add),
        0x02 => Some(BinOp::Mul),
        0x03 => Some(BinOp::Sub),
        0x04 => Some(BinOp::Div),
        0x06 => Some(BinOp::Mod),
        0x10 => Some(BinOp::Lt),
        0x11 => Some(BinOp::Gt),
        0x14 => Some(BinOp::Eq),
        0x16 => Some(BinOp::And),
        0x17 => Some(BinOp::Or),
        0x18 => Some(BinOp::Xor),
        0x1b => Some(BinOp::Shl),
        0x1c => Some(BinOp::Shr),
        _ => None,
    }
}

/// Evaluate a binary opcode in EVM stack order (`top` was popped first).
fn fold_binop(op_byte: u8, op: BinOp, top: &Val, next: &Val) -> Val {
    if let (Some(a), Some(b)) = (top.as_word(), next.as_word()) {
        let folded = match op {
            BinOp::Add => Some(Val::Const(word_add(&a, &b))),
            BinOp::Sub => Some(Val::Const(word_sub(&a, &b))),
            BinOp::And => Some(Val::Const(word_bit_op(&a, &b, BinOp::And))),
            BinOp::Or => Some(Val::Const(word_bit_op(&a, &b, BinOp::Or))),
            BinOp::Xor => Some(Val::Const(word_bit_op(&a, &b, BinOp::Xor))),
            BinOp::Eq => Some(if a == b {
                Val::const_u64(1)
            } else {
                Val::const_u64(0)
            }),
            BinOp::Lt => Some(if word_cmp_unsigned(&a, &b) == Ordering::Less {
                Val::const_u64(1)
            } else {
                Val::const_u64(0)
            }),
            BinOp::Gt => Some(if word_cmp_unsigned(&a, &b) == Ordering::Greater {
                Val::const_u64(1)
            } else {
                Val::const_u64(0)
            }),
            BinOp::Shl => word_as_u64_exact(&a)
                .and_then(|v| u32::try_from(v).ok())
                .map(|sh| Val::Const(word_shl(&b, sh))),
            BinOp::Shr => word_as_u64_exact(&a)
                .and_then(|v| u32::try_from(v).ok())
                .map(|sh| Val::Const(word_shr(&b, sh))),
            BinOp::Mul | BinOp::Div | BinOp::Mod => {
                if let (Some(x), Some(y)) = (word_as_u64_exact(&a), word_as_u64_exact(&b)) {
                    match op {
                        BinOp::Mul => Some(Val::const_u64(x.wrapping_mul(y))),
                        BinOp::Div if b != [0u8; 32] && y != 0 => Some(Val::const_u64(x / y)),
                        BinOp::Mod if b != [0u8; 32] && y != 0 => Some(Val::const_u64(x % y)),
                        _ => None,
                    }
                } else {
                    None
                }
            }
            BinOp::Other(_) => None,
        };
        if let Some(v) = folded {
            return v;
        }
    }
    Val::Bin(
        if matches!(op, BinOp::Other(_)) {
            BinOp::Other(op_byte)
        } else {
            op
        },
        Box::new(top.clone()),
        Box::new(next.clone()),
    )
}

// ---------------------------------------------------------------------------
// Polarity-aware guard recognition
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthPolarity {
    /// Condition being true implies `CALLER` is authorized.
    TrueAuthorized,
    /// Condition being false implies `CALLER` is authorized.
    FalseAuthorized,
}

impl AuthPolarity {
    fn invert(self) -> Self {
        match self {
            AuthPolarity::TrueAuthorized => AuthPolarity::FalseAuthorized,
            AuthPolarity::FalseAuthorized => AuthPolarity::TrueAuthorized,
        }
    }
}

fn is_allowlist_mapping_read(v: &Val) -> bool {
    matches!(
        v,
        Val::SLoad(inner)
            if matches!(
                inner.as_ref(),
                Val::Mapping { key, .. } if matches!(key.as_ref(), Val::Caller)
            )
    )
}

fn is_expected_authority_value(v: &Val) -> bool {
    // Immutable address (PUSH20 or a shorter leading-zero PUSH15..19 / padded
    // PUSH32 constant) or a storage-loaded owner/token address.
    matches!(v, Val::SLoad(_)) || v.as_address().is_some()
}

fn caller_authorization_polarity(cond: &Val) -> Option<AuthPolarity> {
    match cond {
        Val::Unary(UnaryOp::IsZero, inner) => {
            caller_authorization_polarity(inner).map(AuthPolarity::invert)
        }
        Val::Bin(BinOp::Eq, a, b) => {
            let caller_eq_expected = (matches!(a.as_ref(), Val::Caller)
                && is_expected_authority_value(b))
                || (matches!(b.as_ref(), Val::Caller) && is_expected_authority_value(a));
            if caller_eq_expected {
                return Some(AuthPolarity::TrueAuthorized);
            }
            let allowlist_eq_zero = (is_allowlist_mapping_read(a)
                && b.as_word().is_some_and(|w| word_is_zero(&w)))
                || (is_allowlist_mapping_read(b) && a.as_word().is_some_and(|w| word_is_zero(&w)));
            if allowlist_eq_zero {
                return Some(AuthPolarity::FalseAuthorized);
            }
            None
        }
        _ if is_allowlist_mapping_read(cond) => Some(AuthPolarity::TrueAuthorized),
        _ => None,
    }
}

fn cond_implies_authorized(cond: &Val, branch_true: bool) -> bool {
    match caller_authorization_polarity(cond) {
        Some(AuthPolarity::TrueAuthorized) => branch_true,
        Some(AuthPolarity::FalseAuthorized) => !branch_true,
        None => false,
    }
}

/// Extract mutex slot checks from a comparison involving a storage/transient read.
fn extract_lock_checks(v: &Val, out: &mut BTreeSet<(LockKind, u64)>) {
    match v {
        Val::SLoad(inner) => {
            if let Some(slot) = inner.as_u64() {
                out.insert((LockKind::Storage, slot));
            }
        }
        Val::TLoad(inner) => {
            if let Some(slot) = inner.as_u64() {
                out.insert((LockKind::Transient, slot));
            }
        }
        Val::Unary(UnaryOp::IsZero, inner) | Val::Unary(UnaryOp::Not, inner) => {
            extract_lock_checks(inner, out);
        }
        Val::Bin(BinOp::Eq, a, b) | Val::Bin(BinOp::Lt, a, b) | Val::Bin(BinOp::Gt, a, b) => {
            if a.as_word().is_some() {
                extract_lock_checks(b, out);
            } else if b.as_word().is_some() {
                extract_lock_checks(a, out);
            }
        }
        Val::Bin(BinOp::And, a, b) | Val::Bin(BinOp::Or, a, b) => {
            extract_lock_checks(a, out);
            extract_lock_checks(b, out);
        }
        _ => {}
    }
}

/// Evaluate a symbolic guard expression with one lock slot substituted by a
/// concrete 32-byte value. Returns `None` when the expression still depends on
/// unknown values.
fn eval_lock_word(v: &Val, kind: LockKind, slot: u64, value: [u8; 32]) -> Option<[u8; 32]> {
    match v {
        Val::Const(w) => Some(*w),
        Val::Address(a) => {
            let mut w = [0u8; 32];
            w[12..32].copy_from_slice(a);
            Some(w)
        }
        Val::SLoad(inner) => {
            if kind == LockKind::Storage && inner.as_u64() == Some(slot) {
                Some(value)
            } else {
                None
            }
        }
        Val::TLoad(inner) => {
            if kind == LockKind::Transient && inner.as_u64() == Some(slot) {
                Some(value)
            } else {
                None
            }
        }
        Val::Unary(UnaryOp::IsZero, inner) => {
            let w = eval_lock_word(inner, kind, slot, value)?;
            Some(if word_is_zero(&w) {
                bool_word(true)
            } else {
                bool_word(false)
            })
        }
        Val::Unary(UnaryOp::Not, inner) => {
            let w = eval_lock_word(inner, kind, slot, value)?;
            Some(word_not(&w))
        }
        Val::Bin(op, a, b) => {
            if *op == BinOp::And {
                let wa = eval_lock_word(a, kind, slot, value);
                let wb = eval_lock_word(b, kind, slot, value);
                if wa.as_ref().is_some_and(word_is_zero) || wb.as_ref().is_some_and(word_is_zero) {
                    return Some([0u8; 32]);
                }
                let wa = wa?;
                let wb = wb?;
                return Some(word_bit_op(&wa, &wb, BinOp::And));
            }
            let wa = eval_lock_word(a, kind, slot, value)?;
            let wb = eval_lock_word(b, kind, slot, value)?;
            let folded = fold_binop(0, *op, &Val::Const(wa), &Val::Const(wb));
            folded.as_word()
        }
        _ => None,
    }
}

fn bool_word(b: bool) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[31] = u8::from(b);
    w
}

fn eval_lock_truth(v: &Val, kind: LockKind, slot: u64, value: [u8; 32]) -> Option<bool> {
    eval_lock_word(v, kind, slot, value).map(|w| !word_is_zero(&w))
}

/// A real reentrancy lock guard must reject the locked value and accept the
/// released value. Inverted guards (e.g. `require(lock != 0)` or
/// `require(lock == lockedVal)`) fail this check.
fn lock_guard_is_valid(
    guard_pass: &Val,
    kind: LockKind,
    slot: u64,
    acquire: [u8; 32],
    release: [u8; 32],
) -> bool {
    if acquire == release {
        return false;
    }
    let acquire_ok = eval_lock_truth(guard_pass, kind, slot, acquire);
    let release_ok = eval_lock_truth(guard_pass, kind, slot, release);
    match (acquire_ok, release_ok) {
        (Some(true), _) | (_, Some(false)) => false,
        (Some(false), Some(true)) => true,
        // Undecidable combined predicates: do not introduce false positives.
        _ => true,
    }
}

fn block_is_revert_sink(cfg: &ControlFlowGraph, pc: usize, depth: usize) -> bool {
    let Some(blk) = cfg.blocks.get(&pc) else {
        return false;
    };
    if blk.ends_with_revert {
        return true;
    }
    if depth == 0 || blk.has_dynamic_jump || blk.edges.len() != 1 {
        return false;
    }
    block_is_revert_sink(cfg, blk.edges[0].target_pc, depth - 1)
}

// ---------------------------------------------------------------------------
// Path-sensitive, bounded abstract interpreter
// ---------------------------------------------------------------------------

const MAX_FUNCTIONS_ANALYZED: usize = 256;
const MAX_FUEL: usize = 200_000;
const MAX_MEM_ADDR: u64 = 0x400;
const MAX_STACK: usize = 128;

struct Fuel {
    remaining: usize,
    truncated: bool,
}

impl Fuel {
    fn new() -> Self {
        Self {
            remaining: MAX_FUEL,
            truncated: false,
        }
    }

    fn spend(&mut self) -> bool {
        if self.remaining == 0 {
            self.truncated = true;
            false
        } else {
            self.remaining -= 1;
            true
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum LockKind {
    Storage,
    Transient,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ActiveLock {
    kind: LockKind,
    slot: u64,
    acquire_val: [u8; 32],
    /// Truthiness predicate for the guard's non-reverting path, expressed over
    /// the lock slot read. Used to validate lock polarity on release.
    guard_pass: Val,
    token_call_pc: Option<usize>,
    post_call_sstore_pc: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PathState {
    stack: Vec<Val>,
    mem: BTreeMap<u64, u8>,
    mem_sym: BTreeMap<u64, Val>,
    caller_authorized: bool,
    storage_checks: BTreeMap<u64, Val>,
    transient_checks: BTreeMap<u64, Val>,
    active_lock: Option<ActiveLock>,
    unlocked_token_call: Option<usize>,
    saw_transfer_selector: bool,
    saw_set_interface_selector: bool,
}

impl PathState {
    fn new() -> Self {
        Self {
            stack: Vec::new(),
            mem: BTreeMap::new(),
            mem_sym: BTreeMap::new(),
            caller_authorized: false,
            storage_checks: BTreeMap::new(),
            transient_checks: BTreeMap::new(),
            active_lock: None,
            unlocked_token_call: None,
            saw_transfer_selector: false,
            saw_set_interface_selector: false,
        }
    }

    fn pop(&mut self) -> Val {
        self.stack.pop().unwrap_or(Val::Unknown)
    }

    fn push(&mut self, v: Val) {
        if self.stack.len() >= MAX_STACK {
            self.stack.remove(0);
        }
        self.stack.push(v);
    }
}

#[derive(Debug, Default)]
struct FunctionOutcome {
    callback_hazard: Option<(usize, &'static str)>,
    reentrancy_hazard: Option<(usize, usize)>,
    erc1820_hazard: Option<usize>,
    saw_normal_return: bool,
    saw_good_magic_return: bool,
    bad_magic_return_pc: Option<usize>,
}

impl FunctionOutcome {
    fn record_callback_hazard(&mut self, pc: usize, kind: &'static str) {
        if self
            .callback_hazard
            .as_ref()
            .is_none_or(|(existing, _)| pc < *existing)
        {
            self.callback_hazard = Some((pc, kind));
        }
    }

    fn record_reentrancy_hazard(&mut self, call_pc: usize, sstore_pc: usize) {
        if self
            .reentrancy_hazard
            .as_ref()
            .is_none_or(|(existing, _)| (call_pc, sstore_pc) < (*existing, sstore_pc))
        {
            self.reentrancy_hazard = Some((call_pc, sstore_pc));
        }
    }

    fn record_erc1820_hazard(&mut self, pc: usize) {
        if self.erc1820_hazard.is_none_or(|existing| pc < existing) {
            self.erc1820_hazard = Some(pc);
        }
    }
}

struct FuncAnalyzer<'a> {
    insns: &'a [Instruction],
    cfg: &'a ControlFlowGraph,
    callback_sel: Option<[u8; 4]>,
    magic_sel: Option<[u8; 4]>,
    fuel: &'a mut Fuel,
    outcome: FunctionOutcome,
}

impl<'a> FuncAnalyzer<'a> {
    fn run(&mut self, entry_pc: usize) {
        if !self.cfg.blocks.contains_key(&entry_pc) {
            return;
        }
        let mut queue: VecDeque<(usize, PathState)> = VecDeque::new();
        let mut visited: HashSet<(usize, u64)> = HashSet::new();
        queue.push_back((entry_pc, PathState::new()));

        while let Some((block_pc, mut state)) = queue.pop_front() {
            let Some(blk) = self.cfg.blocks.get(&block_pc) else {
                continue;
            };
            if blk.insn_start >= blk.insn_end || blk.insn_end > self.insns.len() {
                continue;
            }
            let slice = &self.insns[blk.insn_start..blk.insn_end];
            let mut exhausted = false;
            for insn in &slice[..slice.len() - 1] {
                if !self.fuel.spend() {
                    exhausted = true;
                    break;
                }
                self.step_non_control(&mut state, insn);
            }
            if exhausted {
                return;
            }
            if !self.fuel.spend() {
                return;
            }
            let last = &slice[slice.len() - 1];
            match last.opcode.byte {
                0x56 => {
                    let dest = state.pop();
                    let target = dest
                        .as_u64()
                        .and_then(|v| usize::try_from(v).ok())
                        .filter(|pc| self.cfg.valid_jumpdests.contains(pc))
                        .or_else(|| {
                            if blk.edges.len() == 1 {
                                Some(blk.edges[0].target_pc)
                            } else {
                                None
                            }
                        });
                    if let Some(pc) = target {
                        enqueue_state(&mut queue, &mut visited, self.cfg, pc, state);
                    }
                }
                0x57 => {
                    let dest = state.pop();
                    let cond = state.pop();
                    let true_pc = dest
                        .as_u64()
                        .and_then(|v| usize::try_from(v).ok())
                        .filter(|pc| self.cfg.valid_jumpdests.contains(pc))
                        .or_else(|| edge_target(blk, EdgeKind::ConditionalJumpTrue));
                    let false_pc = edge_target(blk, EdgeKind::ConditionalJumpFalse);
                    self.enqueue_branch(&mut queue, &mut visited, state, &cond, true_pc, false_pc);
                }
                0x00 => {
                    self.finish_normal_path(&state);
                }
                0xf3 => {
                    let off = state.pop();
                    let size = state.pop();
                    self.outcome.saw_normal_return = true;
                    if let Some(magic) = self.magic_sel {
                        if is_magic_return(&off, &size, &state.mem, magic) {
                            self.outcome.saw_good_magic_return = true;
                        } else if self
                            .outcome
                            .bad_magic_return_pc
                            .is_none_or(|existing| last.pc < existing)
                        {
                            self.outcome.bad_magic_return_pc = Some(last.pc);
                        }
                    }
                    self.finish_normal_path(&state);
                }
                0xfd | 0xfe => {
                    // Revert/invalid unwinds state; no normal-return or lock balance checks.
                }
                0xff => {
                    let _beneficiary = state.pop();
                    self.finish_normal_path(&state);
                }
                _ => {
                    self.step_non_control(&mut state, last);
                    for edge in &blk.edges {
                        enqueue_state(
                            &mut queue,
                            &mut visited,
                            self.cfg,
                            edge.target_pc,
                            state.clone(),
                        );
                    }
                }
            }
        }
    }

    fn enqueue_branch(
        &self,
        queue: &mut VecDeque<(usize, PathState)>,
        visited: &mut HashSet<(usize, u64)>,
        state: PathState,
        cond: &Val,
        true_pc: Option<usize>,
        false_pc: Option<usize>,
    ) {
        let mut true_state = state.clone();
        let mut false_state = state;
        if cond_implies_authorized(cond, true) {
            true_state.caller_authorized = true;
        }
        if cond_implies_authorized(cond, false) {
            false_state.caller_authorized = true;
        }

        let mut checks = BTreeSet::new();
        extract_lock_checks(cond, &mut checks);
        let true_reverts = true_pc.is_some_and(|pc| block_is_revert_sink(self.cfg, pc, 3));
        let false_reverts = false_pc.is_some_and(|pc| block_is_revert_sink(self.cfg, pc, 3));
        if true_reverts != false_reverts {
            let pass_branch_true = !true_reverts;
            let pass = if pass_branch_true {
                &mut true_state
            } else {
                &mut false_state
            };
            // The non-reverting branch continues when this predicate is truthy.
            let pass_expr = if pass_branch_true {
                cond.clone()
            } else {
                Val::Unary(UnaryOp::IsZero, Box::new(cond.clone()))
            };
            for (kind, slot) in checks {
                match kind {
                    LockKind::Storage => {
                        pass.storage_checks
                            .entry(slot)
                            .or_insert_with(|| pass_expr.clone());
                    }
                    LockKind::Transient => {
                        pass.transient_checks
                            .entry(slot)
                            .or_insert_with(|| pass_expr.clone());
                    }
                }
            }
        }

        let const_cond = cond.as_word();
        match const_cond {
            Some(w) if word_is_zero(&w) => {
                if let Some(pc) = false_pc {
                    enqueue_state(queue, visited, self.cfg, pc, false_state);
                }
            }
            Some(_) => {
                if let Some(pc) = true_pc {
                    enqueue_state(queue, visited, self.cfg, pc, true_state);
                }
            }
            None => {
                if let Some(pc) = true_pc {
                    enqueue_state(queue, visited, self.cfg, pc, true_state);
                }
                if let Some(pc) = false_pc {
                    enqueue_state(queue, visited, self.cfg, pc, false_state);
                }
            }
        }
    }

    fn finish_normal_path(&mut self, state: &PathState) {
        if let Some(lock) = &state.active_lock
            && let (Some(call_pc), Some(sstore_pc)) = (lock.token_call_pc, lock.post_call_sstore_pc)
        {
            self.outcome.record_reentrancy_hazard(call_pc, sstore_pc);
        }
    }

    fn step_non_control(&mut self, state: &mut PathState, insn: &Instruction) {
        let b = insn.opcode.byte;
        match b {
            0x5f => state.push(Val::const_u64(0)),
            0x60..=0x7f => {
                note_selector_hints(insn, state);
                let pushed = if insn.immediate.len() == 20 {
                    let mut a = [0u8; 20];
                    a.copy_from_slice(&insn.immediate);
                    Val::Address(a)
                } else {
                    let word = insn.imm_as_word32().unwrap_or([0u8; 32]);
                    Val::const_word(word)
                };
                state.push(pushed);
            }
            0x80..=0x8f => {
                let depth = (b - 0x80) as usize;
                let v = if state.stack.len() > depth {
                    state.stack[state.stack.len() - 1 - depth].clone()
                } else {
                    Val::Unknown
                };
                state.push(v);
            }
            0x90..=0x9f => {
                let depth = (b - 0x90 + 1) as usize;
                if state.stack.len() > depth {
                    let top = state.stack.len() - 1;
                    state.stack.swap(top, top - depth);
                }
            }
            0x50 => {
                let _ = state.pop();
            }
            0x30 => state.push(Val::Unknown),
            0x32 => state.push(Val::Origin),
            0x33 => state.push(Val::Caller),
            0x34 => state.push(Val::Unknown),
            0x35 => {
                let _off = state.pop();
                state.push(Val::Unknown);
            }
            0x36 => state.push(Val::Unknown),
            0x38 | 0x3d | 0x3e => state.push(Val::Unknown),
            0x58 => state.push(Val::const_u64(insn.pc as u64)),
            0x5a => state.push(Val::Unknown),
            0x01 | 0x02 | 0x03 | 0x04 | 0x06 | 0x10 | 0x11 | 0x14 | 0x16 | 0x17 | 0x18 | 0x1b
            | 0x1c => {
                let top = state.pop();
                let next = state.pop();
                let op = bin_op_from_byte(b).unwrap_or(BinOp::Other(b));
                let folded = fold_binop(b, op, &top, &next);
                state.push(folded);
            }
            0x15 => {
                let a = state.pop();
                if let Some(w) = a.as_word() {
                    state.push(Val::const_u64(if word_is_zero(&w) { 1 } else { 0 }));
                } else {
                    state.push(Val::Unary(UnaryOp::IsZero, Box::new(a)));
                }
            }
            0x19 => {
                let a = state.pop();
                if let Some(w) = a.as_word() {
                    state.push(Val::Const(word_not(&w)));
                } else {
                    state.push(Val::Unary(UnaryOp::Not, Box::new(a)));
                }
            }
            0x20 => {
                let off = state.pop();
                let size = state.pop();
                let mapping = if off.as_u64() == Some(0) && size.as_u64() == Some(0x40) {
                    let key0 = state.mem_sym.get(&0).cloned();
                    let val1 = state.mem_sym.get(&0x20).cloned();
                    match (key0, val1) {
                        // Solidity: keccak256(key, slot)
                        (Some(key), Some(base_val))
                            if matches!(key, Val::Caller) && base_val.as_u64().is_some() =>
                        {
                            base_val.as_u64().map(|base| Val::Mapping {
                                base,
                                key: Box::new(Val::Caller),
                            })
                        }
                        // Vyper: keccak256(slot, key)
                        (Some(base_val), Some(key))
                            if matches!(key, Val::Caller) && base_val.as_u64().is_some() =>
                        {
                            base_val.as_u64().map(|base| Val::Mapping {
                                base,
                                key: Box::new(Val::Caller),
                            })
                        }
                        _ => None,
                    }
                } else {
                    None
                };
                state.push(mapping.unwrap_or(Val::Unknown));
            }
            0x51 => {
                let _off = state.pop();
                state.push(Val::Unknown);
            }
            0x52 => {
                let off = state.pop();
                let val = state.pop();
                store_memory(state, &off, &val);
            }
            0x54 => {
                let slot = state.pop();
                state.push(Val::SLoad(Box::new(slot)));
            }
            0x5c => {
                let slot = state.pop();
                state.push(Val::TLoad(Box::new(slot)));
            }
            0x55 => {
                let slot = state.pop();
                let val = state.pop();
                self.process_store(state, LockKind::Storage, slot, val, insn.pc);
            }
            0x5d => {
                let slot = state.pop();
                let val = state.pop();
                self.process_store(state, LockKind::Transient, slot, val, insn.pc);
            }
            0xf1 => {
                let _gas = state.pop();
                let to = state.pop();
                let _value = state.pop();
                let in_off = state.pop();
                let in_size = state.pop();
                let out_off = state.pop();
                let out_size = state.pop();
                state.push(Val::Unknown);
                self.process_call(state, &to, &in_off, &in_size, insn.pc);
                let _ = (out_off, out_size);
            }
            0xfa => {
                let _gas = state.pop();
                let _to = state.pop();
                let _in_off = state.pop();
                let _in_size = state.pop();
                let _out_off = state.pop();
                let _out_size = state.pop();
                state.push(Val::Unknown);
            }
            0xf2 => {
                for _ in 0..7 {
                    let _ = state.pop();
                }
                state.push(Val::Unknown);
            }
            0xf4 => {
                for _ in 0..6 {
                    let _ = state.pop();
                }
                state.push(Val::Unknown);
            }
            _ => {
                for _ in 0..insn.opcode.inputs {
                    let _ = state.pop();
                }
                for _ in 0..insn.opcode.outputs {
                    state.push(Val::Unknown);
                }
            }
        }
    }

    fn process_call(
        &mut self,
        state: &mut PathState,
        to: &Val,
        in_off: &Val,
        in_size: &Val,
        pc: usize,
    ) {
        let mem_selector = call_selector_from_memory(state, in_off, in_size);
        let (token_transfer, set_interface) = match mem_selector {
            Some(sel) => (
                is_token_transfer_selector(sel),
                sel == SEL_SET_INTERFACE_IMPLEMENTER,
            ),
            None => (
                state.saw_transfer_selector,
                state.saw_set_interface_selector,
            ),
        };

        // Detector 1: any CALL hazard in an unprotected token callback.
        if self.callback_sel.is_some() && !state.caller_authorized {
            self.outcome.record_callback_hazard(pc, "CALL");
        }

        // Detector 2: token-transfer CALL before later storage mutation without lock.
        if token_transfer {
            if let Some(lock) = &mut state.active_lock {
                if lock.token_call_pc.is_none() {
                    lock.token_call_pc = Some(pc);
                }
            } else if state.unlocked_token_call.is_none() {
                state.unlocked_token_call = Some(pc);
            }
        }

        // Detector 4: unprotected ERC-1820 setInterfaceImplementer call.
        if set_interface && is_registry_target(to) && !state.caller_authorized {
            self.outcome.record_erc1820_hazard(pc);
        }
    }

    fn process_store(
        &mut self,
        state: &mut PathState,
        kind: LockKind,
        slot: Val,
        val: Val,
        pc: usize,
    ) {
        let slot_u64 = slot.as_u64();

        // Any storage/transient write inside an unguarded callback is a hazard,
        // including lock bookkeeping writes.
        if self.callback_sel.is_some() && !state.caller_authorized {
            self.outcome.record_callback_hazard(
                pc,
                if kind == LockKind::Storage {
                    "SSTORE"
                } else {
                    "TSTORE"
                },
            );
        }

        // Lock-slot write while lock is active: release or redundant write.
        if let Some(lock) = state.active_lock.clone()
            && lock.kind == kind
            && slot_u64 == Some(lock.slot)
        {
            match val.as_word() {
                Some(w) if w == lock.acquire_val => {
                    // Redundant acquisition write; not a user-state mutation.
                }
                Some(release_val) => {
                    let valid = lock_guard_is_valid(
                        &lock.guard_pass,
                        lock.kind,
                        lock.slot,
                        lock.acquire_val,
                        release_val,
                    );
                    if !valid {
                        // Inverted/broken lock must not suppress the CEI hazard.
                        if let Some(call_pc) = lock.token_call_pc {
                            if let Some(sstore_pc) = lock.post_call_sstore_pc {
                                self.outcome.record_reentrancy_hazard(call_pc, sstore_pc);
                            } else if state.unlocked_token_call.is_none() {
                                state.unlocked_token_call = Some(call_pc);
                            }
                        }
                    }
                    state.active_lock = None;
                }
                None => {
                    // Non-constant release cannot validate lock polarity.
                    if let Some(call_pc) = lock.token_call_pc {
                        if let Some(sstore_pc) = lock.post_call_sstore_pc {
                            self.outcome.record_reentrancy_hazard(call_pc, sstore_pc);
                        } else if state.unlocked_token_call.is_none() {
                            state.unlocked_token_call = Some(call_pc);
                        }
                    }
                    state.active_lock = None;
                }
            }
            return;
        }

        let acquire_word = val.as_word().filter(|w| !word_is_zero(w));
        let checked_pass = slot_u64.and_then(|s| match kind {
            LockKind::Storage => state.storage_checks.get(&s).cloned(),
            LockKind::Transient => state.transient_checks.get(&s).cloned(),
        });

        if let (Some(slot_num), Some(guard_pass), Some(acquire_val)) =
            (slot_u64, checked_pass, acquire_word)
        {
            // Balanced lock acquisition candidate.
            if let Some(call_pc) = state.unlocked_token_call {
                self.outcome.record_reentrancy_hazard(call_pc, pc);
            }
            state.active_lock = Some(ActiveLock {
                kind,
                slot: slot_num,
                acquire_val,
                guard_pass,
                token_call_pc: None,
                post_call_sstore_pc: None,
            });
            return;
        }

        // User state mutation.
        if let Some(call_pc) = state.unlocked_token_call {
            self.outcome.record_reentrancy_hazard(call_pc, pc);
        } else if let Some(lock) = &mut state.active_lock
            && lock.token_call_pc.is_some()
            && lock.post_call_sstore_pc.is_none()
        {
            lock.post_call_sstore_pc = Some(pc);
        }
    }
}

fn edge_target(blk: &BasicBlock, kind: EdgeKind) -> Option<usize> {
    blk.edges
        .iter()
        .find(|e| e.kind == kind)
        .map(|e| e.target_pc)
}

fn enqueue_state(
    queue: &mut VecDeque<(usize, PathState)>,
    visited: &mut HashSet<(usize, u64)>,
    cfg: &ControlFlowGraph,
    pc: usize,
    state: PathState,
) {
    if !cfg.blocks.contains_key(&pc) {
        return;
    }
    let mut hasher = DefaultHasher::new();
    pc.hash(&mut hasher);
    state.hash(&mut hasher);
    let key = (pc, hasher.finish());
    if visited.insert(key) {
        queue.push_back((pc, state));
    }
}

fn note_selector_hints(insn: &Instruction, state: &mut PathState) {
    let imm = &insn.immediate;
    let sel = if imm.len() == 4 || (imm.len() == 32 && imm[4..].iter().all(|&b| b == 0)) {
        Some([imm[0], imm[1], imm[2], imm[3]])
    } else if imm.len() == 32 && imm[..28].iter().all(|&b| b == 0) {
        Some([imm[28], imm[29], imm[30], imm[31]])
    } else {
        None
    };
    if let Some(s) = sel {
        if is_token_transfer_selector(s) {
            state.saw_transfer_selector = true;
        }
        if s == SEL_SET_INTERFACE_IMPLEMENTER {
            state.saw_set_interface_selector = true;
        }
    }
}

fn store_memory(state: &mut PathState, off: &Val, val: &Val) {
    let Some(off_word) = off.as_word() else {
        state.mem.clear();
        state.mem_sym.clear();
        return;
    };
    let val_word = val.as_word();
    let mut touched = Vec::with_capacity(32);
    for i in 0..32u64 {
        let addr_word = word_add_small(&off_word, i);
        if let Some(addr) = word_as_u64_exact(&addr_word)
            && addr < MAX_MEM_ADDR
        {
            touched.push(addr);
            match val_word {
                Some(w) => {
                    state.mem.insert(addr, w[i as usize]);
                }
                None => {
                    state.mem.remove(&addr);
                }
            }
        }
    }
    if let Some(off_u64) = word_as_u64_exact(&off_word)
        && off_u64 <= 0x200
    {
        if state.mem_sym.len() >= 128 && !state.mem_sym.contains_key(&off_u64) {
            state.mem_sym.clear();
        }
        state.mem_sym.insert(off_u64, val.clone());
    } else if touched.is_empty() {
        // Huge non-wrapping offset: no relevant scratch memory changed.
    }
}

fn call_selector_from_memory(state: &PathState, in_off: &Val, in_size: &Val) -> Option<[u8; 4]> {
    let off = in_off.as_u64()?;
    if let Some(size) = in_size.as_u64()
        && size < 4
    {
        return None;
    }
    if off.checked_add(4)? > MAX_MEM_ADDR {
        return None;
    }
    let mut out = [0u8; 4];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = *state.mem.get(&(off + i as u64))?;
    }
    Some(out)
}

fn is_registry_target(v: &Val) -> bool {
    v.as_address().is_some_and(|a| a == ERC1820_REGISTRY)
}

fn is_magic_return(off: &Val, size: &Val, mem: &BTreeMap<u64, u8>, magic: [u8; 4]) -> bool {
    let Some(size_u64) = size.as_u64() else {
        return false;
    };
    if size_u64 < 4 {
        return false;
    }
    let Some(off_u64) = off.as_u64() else {
        return false;
    };
    for (i, expected) in magic.iter().enumerate() {
        let addr = off_u64.checked_add(i as u64);
        if addr.and_then(|a| mem.get(&a).copied()) != Some(*expected) {
            return false;
        }
    }
    true
}

// ---------------------------------------------------------------------------
// Top-level analyzer
// ---------------------------------------------------------------------------

fn analyze_token_callbacks(raw_bytecode: &[u8]) -> AnalysisReport {
    let (analysis, insns, cfg) = analyze_bytecode(raw_bytecode);
    let mut fuel = Fuel::new();
    let mut findings = Vec::new();
    let mut analyzed_functions = 0usize;

    for func in analysis
        .dispatch
        .functions
        .iter()
        .take(MAX_FUNCTIONS_ANALYZED)
    {
        analyzed_functions += 1;
        let selector_bytes = selector_from_hex(&func.selector);
        let callback_sel = selector_bytes.filter(|s| callback_selector_name(*s).is_some());
        let magic_sel = selector_bytes.and_then(erc1363_magic);

        let mut analyzer = FuncAnalyzer {
            insns: &insns,
            cfg: &cfg,
            callback_sel,
            magic_sel,
            fuel: &mut fuel,
            outcome: FunctionOutcome::default(),
        };
        analyzer.run(func.entry_pc);
        let outcome = std::mem::take(&mut analyzer.outcome);

        let selector = Some(func.selector.clone());
        if let Some((pc, hazard_kind)) = outcome.callback_hazard {
            let sel_name = callback_sel
                .and_then(callback_selector_name)
                .unwrap_or("tokenCallback");
            findings.push(Finding {
                detector: Detector::UnprotectedTokenCallbackReceiver,
                severity: Severity::Critical,
                selector: selector.clone(),
                entry_pc: func.entry_pc,
                pc,
                detail: format!(
                    "{} executes {} without a dominating CALLER == token or allowlist[CALLER] != 0 guard",
                    sel_name, hazard_kind
                ),
            });
        }
        if let Some((call_pc, sstore_pc)) = outcome.reentrancy_hazard {
            findings.push(Finding {
                detector: Detector::Erc777TokenCallbackReentrancy,
                severity: Severity::High,
                selector: selector.clone(),
                entry_pc: func.entry_pc,
                pc: call_pc,
                detail: format!(
                    "token callback-capable transfer CALL at pc 0x{:x} precedes user-state write at pc 0x{:x} without a balanced reentrancy lock",
                    call_pc, sstore_pc
                ),
            });
        }
        if let Some(magic) = magic_sel
            && (!outcome.saw_normal_return
                || outcome.bad_magic_return_pc.is_some()
                || !outcome.saw_good_magic_return)
        {
            let pc = outcome.bad_magic_return_pc.unwrap_or(func.entry_pc);
            let detail = if !outcome.saw_normal_return {
                "ERC-1363 receiver/spender function has no normal RETURN returning its magic selector"
                    .to_string()
            } else {
                format!(
                    "normal RETURN does not return left-aligned 4-byte magic selector {}",
                    hex_selector(magic)
                )
            };
            findings.push(Finding {
                detector: Detector::Erc1363MagicReturnMismatch,
                severity: Severity::Medium,
                selector: selector.clone(),
                entry_pc: func.entry_pc,
                pc,
                detail,
            });
        }
        if let Some(pc) = outcome.erc1820_hazard {
            findings.push(Finding {
                detector: Detector::UnprotectedErc1820RegistryHookSet,
                severity: Severity::High,
                selector: selector.clone(),
                entry_pc: func.entry_pc,
                pc,
                detail: format!(
                    "node calls ERC-1820 setInterfaceImplementer at canonical registry without a dominating CALLER admin guard (call pc 0x{:x})",
                    pc
                ),
            });
        }
    }

    if analysis.dispatch.functions.len() > MAX_FUNCTIONS_ANALYZED {
        fuel.truncated = true;
    }

    findings.sort_by(|a, b| {
        (
            a.detector.sort_key(),
            a.entry_pc,
            a.pc,
            a.selector.as_deref(),
            a.detail.as_str(),
        )
            .cmp(&(
                b.detector.sort_key(),
                b.entry_pc,
                b.pc,
                b.selector.as_deref(),
                b.detail.as_str(),
            ))
    });
    findings.dedup_by(|a, b| a == b);

    AnalysisReport {
        codehash: analysis.codehash,
        raw_len: analysis.raw_len,
        exec_len: analysis.exec_len,
        analyzed_functions,
        truncated: fuel.truncated,
        findings,
    }
}

// ---------------------------------------------------------------------------
// Test-only EVM assembler helpers
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Asm {
    code: Vec<u8>,
    labels: BTreeMap<String, usize>,
    fixups: Vec<(usize, String)>,
}

impl Asm {
    fn new() -> Self {
        Self::default()
    }

    fn op(&mut self, byte: u8) {
        self.code.push(byte);
    }

    fn push0(&mut self) {
        self.code.push(0x5f);
    }

    fn push1(&mut self, v: u8) {
        self.code.push(0x60);
        self.code.push(v);
    }

    fn push4(&mut self, v: [u8; 4]) {
        self.code.push(0x63);
        self.code.extend_from_slice(&v);
    }

    fn push20(&mut self, v: [u8; 20]) {
        self.code.push(0x73);
        self.code.extend_from_slice(&v);
    }

    fn push32(&mut self, v: [u8; 32]) {
        self.code.push(0x7f);
        self.code.extend_from_slice(&v);
    }

    fn push_bytes(&mut self, v: &[u8]) {
        assert!(!v.is_empty() && v.len() <= 32);
        self.code.push(0x5f + v.len() as u8);
        self.code.extend_from_slice(v);
    }

    fn push_label(&mut self, label: &str) {
        self.code.push(0x61);
        let pos = self.code.len();
        self.code.extend_from_slice(&[0x00, 0x00]);
        self.fixups.push((pos, label.to_string()));
    }

    fn jumpdest(&mut self, label: &str) {
        self.labels.insert(label.to_string(), self.code.len());
        self.code.push(0x5b);
    }

    fn build(mut self) -> Vec<u8> {
        for (pos, label) in self.fixups {
            let target = self.labels.get(&label).copied().unwrap_or(0);
            let bytes = (target as u16).to_be_bytes();
            self.code[pos] = bytes[0];
            self.code[pos + 1] = bytes[1];
        }
        self.code
    }
}

fn build_contract(selectors: &[[u8; 4]], bodies: &[&dyn Fn(&mut Asm)]) -> Vec<u8> {
    assert_eq!(selectors.len(), bodies.len());
    let mut asm = Asm::new();
    // CALLDATASIZE; PUSH1 4; LT; PUSH2 revert; JUMPI
    asm.op(0x36);
    asm.push1(4);
    asm.op(0x10);
    asm.push_label("revert");
    asm.op(0x57);
    // PUSH0; CALLDATALOAD; PUSH1 0xe0; SHR
    asm.push0();
    asm.op(0x35);
    asm.push1(0xe0);
    asm.op(0x1c);
    for (i, sel) in selectors.iter().enumerate() {
        asm.op(0x80); // DUP1
        asm.push4(*sel);
        asm.op(0x14); // EQ
        asm.push_label(&format!("body{i}"));
        asm.op(0x57); // JUMPI
    }
    asm.push_label("revert");
    asm.op(0x56); // JUMP
    for (i, body) in bodies.iter().enumerate() {
        asm.jumpdest(&format!("body{i}"));
        asm.op(0x50); // POP leftover selector
        body(&mut asm);
    }
    asm.jumpdest("revert");
    asm.push0();
    asm.push0();
    asm.op(0xfd); // REVERT
    asm.build()
}

fn single_function_contract<F: Fn(&mut Asm)>(sel: [u8; 4], body: F) -> Vec<u8> {
    build_contract(&[sel], &[&body])
}

fn emit_selector_to_memory(asm: &mut Asm, sel: [u8; 4], offset: u8) {
    asm.push4(sel);
    asm.push1(0xe0);
    asm.op(0x1b); // SHL(224, sel)
    if offset == 0 {
        asm.push0();
    } else {
        asm.push1(offset);
    }
    asm.op(0x52); // MSTORE
}

fn emit_caller_eq_push20_guard(asm: &mut Asm, expected: [u8; 20]) {
    asm.op(0x33); // CALLER
    asm.push20(expected);
    asm.op(0x14); // EQ
    asm.op(0x15); // ISZERO (not equal?)
    asm.push_label("revert");
    asm.op(0x57); // JUMPI -> revert if not equal
}

fn emit_caller_eq_sload_guard(asm: &mut Asm, slot: u8) {
    asm.op(0x33); // CALLER
    asm.push1(slot);
    asm.op(0x54); // SLOAD
    asm.op(0x14); // EQ
    asm.op(0x15); // ISZERO
    asm.push_label("revert");
    asm.op(0x57);
}

fn emit_mapping_allowlist_guard(asm: &mut Asm, base_slot: u8) {
    // MSTORE(0x00, CALLER); MSTORE(0x20, base_slot); KECCAK256(0x00, 0x40); SLOAD
    asm.op(0x33); // CALLER
    asm.push0();
    asm.op(0x52); // MSTORE(0, caller)
    asm.push1(base_slot);
    asm.push1(0x20);
    asm.op(0x52); // MSTORE(0x20, slot)
    asm.push1(0x40);
    asm.push0();
    asm.op(0x20); // KECCAK256(0, 0x40)
    asm.op(0x54); // SLOAD
    asm.op(0x15); // ISZERO (allowlist[caller] == 0?)
    asm.push_label("revert");
    asm.op(0x57); // revert if zero
}

fn emit_mapping_allowlist_guard_vyper(asm: &mut Asm, base_slot: u8) {
    // Vyper mapping key order: keccak256(slot, CALLER)
    asm.push1(base_slot);
    asm.push0();
    asm.op(0x52); // MSTORE(0, slot)
    asm.op(0x33); // CALLER
    asm.push1(0x20);
    asm.op(0x52); // MSTORE(0x20, caller)
    asm.push1(0x40);
    asm.push0();
    asm.op(0x20); // KECCAK256(0, 0x40)
    asm.op(0x54); // SLOAD
    asm.op(0x15); // ISZERO (allowlist[caller] == 0?)
    asm.push_label("revert");
    asm.op(0x57);
}

fn emit_storage_lock_check_ne(asm: &mut Asm, slot: u8, locked_val: u8) {
    // require(sload(slot) != locked_val): JUMPI reverts when sload == locked_val.
    asm.push1(slot);
    asm.op(0x54);
    asm.push1(locked_val);
    asm.op(0x14); // EQ
    asm.push_label("revert");
    asm.op(0x57);
}

fn emit_storage_lock_check_eq(asm: &mut Asm, slot: u8, unlocked_val: u8) {
    // require(sload(slot) == unlocked_val): JUMPI reverts when sload != unlocked_val.
    asm.push1(slot);
    asm.op(0x54);
    asm.push1(unlocked_val);
    asm.op(0x14); // EQ
    asm.op(0x15); // ISZERO
    asm.push_label("revert");
    asm.op(0x57);
}

fn emit_storage_lock_check_inverted_zero(asm: &mut Asm, slot: u8) {
    // Inverted lock polarity: require(sload(slot) != 0), rejecting fresh state.
    asm.push1(slot);
    asm.op(0x54);
    asm.op(0x15); // sload == 0?
    asm.push_label("revert");
    asm.op(0x57);
}

fn emit_magic_return_push32(asm: &mut Asm, magic: [u8; 4]) {
    let mut word = [0u8; 32];
    word[..4].copy_from_slice(&magic);
    asm.push32(word);
    asm.push0();
    asm.op(0x52); // MSTORE(0, word)
    asm.push1(4);
    asm.push0();
    asm.op(0xf3); // RETURN(0, 4)
}

fn emit_magic_return_shl(asm: &mut Asm, magic: [u8; 4]) {
    asm.push4(magic);
    asm.push1(0xe0);
    asm.op(0x1b);
    asm.push0();
    asm.op(0x52);
    asm.push1(4);
    asm.push0();
    asm.op(0xf3);
}

fn emit_magic_return_wrapped_mstore(asm: &mut Asm, magic: [u8; 4]) {
    asm.push4(magic);
    asm.push1(0x1b);
    asm.op(0x19); // NOT -> 2^256 - 28
    asm.op(0x52); // MSTORE(-28, sel) writes sel into memory[0..4]
    asm.push1(4);
    asm.push0();
    asm.op(0xf3);
}

fn emit_sstore(asm: &mut Asm, slot: u8, value: u8) {
    asm.push1(value);
    asm.push1(slot);
    asm.op(0x55);
}

fn emit_token_transfer_call(asm: &mut Asm, sel: [u8; 4], token: [u8; 20]) {
    emit_selector_to_memory(asm, sel, 0);
    // Reverse push order for CALL(gas, to, value, in_off, in_size, out_off, out_size).
    asm.push1(0x20); // out_size
    asm.push0(); // out_off
    asm.push1(0x64); // in_size
    asm.push0(); // in_off
    asm.push0(); // value == 0 (zero-value token CALL still triggers callbacks!)
    asm.push20(token);
    asm.op(0x5a); // GAS
    asm.op(0xf1); // CALL
    asm.op(0x50); // POP success
}

fn emit_staticcall(asm: &mut Asm, in_size: u8) {
    emit_staticcall_to(asm, [0x11; 20], in_size);
}

fn emit_staticcall_to(asm: &mut Asm, target: [u8; 20], in_size: u8) {
    asm.push1(0x20); // out_size
    asm.push0(); // out_off
    asm.push1(in_size); // in_size
    asm.push0(); // in_off
    asm.push20(target);
    asm.op(0x5a);
    asm.op(0xfa); // STATICCALL
    asm.op(0x50);
}

fn emit_erc1820_call(asm: &mut Asm, sel: [u8; 4], target: [u8; 20]) {
    emit_selector_to_memory(asm, sel, 0);
    asm.push1(0x20); // out_size
    asm.push0(); // out_off
    asm.push1(0x64); // in_size
    asm.push0(); // in_off
    asm.push0(); // value
    asm.push20(target);
    asm.op(0x5a);
    asm.op(0xf1);
    asm.op(0x50);
}

fn emit_storage_lock_check(asm: &mut Asm, slot: u8) {
    asm.push1(slot);
    asm.op(0x54); // SLOAD
    asm.op(0x15); // ISZERO
    asm.op(0x15); // ISZERO (status != 0?)
    asm.push_label("revert");
    asm.op(0x57);
}

fn emit_transient_lock_check(asm: &mut Asm, slot: u8) {
    asm.push1(slot);
    asm.op(0x5c); // TLOAD
    asm.op(0x15);
    asm.op(0x15);
    asm.push_label("revert");
    asm.op(0x57);
}

fn emit_transient_lock_check_inverted_zero(asm: &mut Asm, slot: u8) {
    asm.push1(slot);
    asm.op(0x5c); // TLOAD
    asm.op(0x15); // tload == 0?
    asm.push_label("revert");
    asm.op(0x57);
}

fn emit_storage_lock_acquire(asm: &mut Asm, slot: u8) {
    asm.push1(1);
    asm.push1(slot);
    asm.op(0x55);
}

fn emit_storage_lock_release(asm: &mut Asm, slot: u8) {
    asm.push0();
    asm.push1(slot);
    asm.op(0x55);
}

fn emit_transient_lock_acquire(asm: &mut Asm, slot: u8) {
    asm.push1(1);
    asm.push1(slot);
    asm.op(0x5d);
}

fn emit_transient_lock_release(asm: &mut Asm, slot: u8) {
    asm.push0();
    asm.push1(slot);
    asm.op(0x5d);
}

fn detect_all(report: &AnalysisReport, detector: Detector) -> usize {
    report
        .findings
        .iter()
        .filter(|f| f.detector == detector)
        .count()
}

fn has_detector(report: &AnalysisReport, detector: Detector) -> bool {
    detect_all(report, detector) > 0
}

fn append_cbor_metadata(mut code: Vec<u8>, payload: &[u8]) -> Vec<u8> {
    let mut cbor = Vec::new();
    cbor.push(0xa2); // map(2)
    cbor.extend_from_slice(&[0x64, b'i', b'p', b'f', b's']);
    // byte string with 16-bit length if necessary
    let n = payload.len();
    if n <= 23 {
        cbor.push(0x40 | n as u8);
    } else if n <= 0xff {
        cbor.push(0x58);
        cbor.push(n as u8);
    } else {
        cbor.push(0x59);
        cbor.extend_from_slice(&(n as u16).to_be_bytes());
    }
    cbor.extend_from_slice(payload);
    cbor.extend_from_slice(&[0x64, b's', b'o', b'l', b'c']);
    cbor.extend_from_slice(&[0x43, 0x00, 0x08, 0x14]);
    let len = cbor.len() as u16;
    code.extend_from_slice(&cbor);
    code.extend_from_slice(&len.to_be_bytes());
    code
}

// ---------------------------------------------------------------------------
// Offline tests
// ---------------------------------------------------------------------------

#[test]
fn keccak_verifies_callback_selectors() {
    fn keccak(sig: &str) -> [u8; 4] {
        let mut hasher = Keccak::v256();
        let mut out = [0u8; 32];
        hasher.update(sig.as_bytes());
        hasher.finalize(&mut out);
        [out[0], out[1], out[2], out[3]]
    }
    assert_eq!(
        keccak("tokensReceived(address,address,address,uint256,bytes,bytes)"),
        SEL_TOKENS_RECEIVED
    );
    assert_eq!(
        keccak("tokensToSend(address,address,address,uint256,bytes,bytes)"),
        SEL_TOKENS_TO_SEND
    );
    assert_eq!(
        keccak("onTransferReceived(address,address,uint256,bytes)"),
        SEL_ON_TRANSFER_RECEIVED
    );
    assert_eq!(
        keccak("onApprovalReceived(address,uint256,bytes)"),
        SEL_ON_APPROVAL_RECEIVED
    );
    assert_eq!(
        keccak("onTokenTransfer(address,uint256,bytes)"),
        SEL_ON_TOKEN_TRANSFER
    );
    assert_eq!(hex_selector(SEL_TOKENS_RECEIVED), "0x0023de29");
    assert_eq!(hex_selector(SEL_TOKENS_TO_SEND), "0x75ab9782");
    assert_eq!(hex_selector(SEL_ON_TRANSFER_RECEIVED), "0x88a7ca5c");
    assert_eq!(hex_selector(SEL_ON_APPROVAL_RECEIVED), "0x7b04a2d0");
    assert_eq!(hex_selector(SEL_ON_TOKEN_TRANSFER), "0xa4c0ed36");
}

#[test]
fn keccak_verifies_erc20_erc1363_erc1820_selectors_and_registry() {
    fn keccak(sig: &str) -> [u8; 4] {
        let mut hasher = Keccak::v256();
        let mut out = [0u8; 32];
        hasher.update(sig.as_bytes());
        hasher.finalize(&mut out);
        [out[0], out[1], out[2], out[3]]
    }
    assert_eq!(
        keccak("setInterfaceImplementer(address,bytes32,address)"),
        SEL_SET_INTERFACE_IMPLEMENTER
    );
    assert_eq!(
        keccak("transferFrom(address,address,uint256)"),
        SEL_TRANSFER_FROM
    );
    assert_eq!(keccak("transfer(address,uint256)"), SEL_TRANSFER);
    assert_eq!(
        keccak("transferAndCall(address,uint256)"),
        SEL_TRANSFER_AND_CALL
    );
    assert_eq!(
        keccak("transferFromAndCall(address,address,uint256)"),
        SEL_TRANSFER_FROM_AND_CALL
    );
    assert_eq!(hex_selector(SEL_SET_INTERFACE_IMPLEMENTER), "0x29965a1d");
    assert_eq!(hex_selector(SEL_TRANSFER_FROM), "0x23b872dd");
    assert_eq!(hex_selector(SEL_TRANSFER), "0xa9059cbb");
    let registry_hex = hex::encode(ERC1820_REGISTRY);
    assert_eq!(registry_hex, "1820a4b7618bde71dce8cdc73aab6c95905fad24");
    assert_eq!(
        "0x1820a4B7618BdE71Dce8cdc73aAB6C95905faD24".to_lowercase(),
        format!("0x{registry_hex}")
    );
}

#[test]
fn detects_unprotected_on_transfer_received_sstore_critical() {
    let code = single_function_contract(SEL_ON_TRANSFER_RECEIVED, |asm| {
        emit_sstore(asm, 5, 1);
        emit_magic_return_push32(asm, SEL_ON_TRANSFER_RECEIVED);
    });
    let report = analyze_token_callbacks(&code);
    assert_eq!(
        detect_all(&report, Detector::UnprotectedTokenCallbackReceiver),
        1
    );
    assert!(!has_detector(&report, Detector::Erc1363MagicReturnMismatch));
    let finding = report
        .findings
        .iter()
        .find(|f| f.detector == Detector::UnprotectedTokenCallbackReceiver)
        .unwrap();
    assert_eq!(finding.severity, Severity::Critical);
    assert_eq!(finding.selector.as_deref(), Some("0x88a7ca5c"));
}

#[test]
fn detects_all_five_callback_selectors_unprotected() {
    let selectors = [
        SEL_TOKENS_RECEIVED,
        SEL_TOKENS_TO_SEND,
        SEL_ON_TRANSFER_RECEIVED,
        SEL_ON_APPROVAL_RECEIVED,
        SEL_ON_TOKEN_TRANSFER,
    ];
    let bodies: Vec<&dyn Fn(&mut Asm)> = vec![
        &|asm| {
            emit_sstore(asm, 1, 1);
            emit_magic_return_push32(asm, SEL_ON_TRANSFER_RECEIVED);
        },
        &|asm| {
            emit_sstore(asm, 1, 1);
        },
        &|asm| {
            emit_sstore(asm, 1, 1);
            emit_magic_return_push32(asm, SEL_ON_TRANSFER_RECEIVED);
        },
        &|asm| {
            emit_sstore(asm, 1, 1);
            emit_magic_return_push32(asm, SEL_ON_APPROVAL_RECEIVED);
        },
        &|asm| {
            emit_sstore(asm, 1, 1);
        },
    ];
    let code = build_contract(&selectors, &bodies);
    let report = analyze_token_callbacks(&code);
    assert_eq!(
        detect_all(&report, Detector::UnprotectedTokenCallbackReceiver),
        5
    );
}

#[test]
fn detects_unprotected_callback_external_call() {
    let code = single_function_contract(SEL_ON_TOKEN_TRANSFER, |asm| {
        // External CALL without token guard, non-transfer selector.
        emit_erc1820_call(asm, [0xde, 0xad, 0xbe, 0xef], [0x22; 20]);
    });
    let report = analyze_token_callbacks(&code);
    assert!(has_detector(
        &report,
        Detector::UnprotectedTokenCallbackReceiver
    ));
}

#[test]
fn caller_eq_immutable_token_guard_is_clean() {
    let code = single_function_contract(SEL_ON_TRANSFER_RECEIVED, |asm| {
        emit_caller_eq_push20_guard(asm, [0xaa; 20]);
        emit_sstore(asm, 5, 1);
        emit_magic_return_push32(asm, SEL_ON_TRANSFER_RECEIVED);
    });
    let report = analyze_token_callbacks(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn caller_eq_sload_token_guard_is_clean() {
    let code = single_function_contract(SEL_ON_TRANSFER_RECEIVED, |asm| {
        emit_caller_eq_sload_guard(asm, 9);
        emit_sstore(asm, 5, 1);
        emit_magic_return_shl(asm, SEL_ON_TRANSFER_RECEIVED);
    });
    let report = analyze_token_callbacks(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn mapping_allowlist_on_transfer_received_returns_magic_clean() {
    let code = single_function_contract(SEL_ON_TRANSFER_RECEIVED, |asm| {
        emit_mapping_allowlist_guard(asm, 7);
        emit_sstore(asm, 5, 1);
        emit_magic_return_push32(asm, SEL_ON_TRANSFER_RECEIVED);
    });
    let report = analyze_token_callbacks(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn origin_guard_rejected_as_unprotected() {
    let code = single_function_contract(SEL_ON_TRANSFER_RECEIVED, |asm| {
        asm.op(0x32); // ORIGIN (wrong: tx.origin, not msg.sender)
        asm.push20([0xaa; 20]);
        asm.op(0x14);
        asm.op(0x15);
        asm.push_label("revert");
        asm.op(0x57);
        emit_sstore(asm, 5, 1);
        emit_magic_return_push32(asm, SEL_ON_TRANSFER_RECEIVED);
    });
    let report = analyze_token_callbacks(&code);
    assert!(has_detector(
        &report,
        Detector::UnprotectedTokenCallbackReceiver
    ));
}

#[test]
fn inverted_polarity_caller_not_token_rejected() {
    let code = single_function_contract(SEL_ON_TRANSFER_RECEIVED, |asm| {
        // Body only runs when CALLER != token (inverted polarity).
        asm.op(0x33);
        asm.push20([0xaa; 20]);
        asm.op(0x14);
        asm.op(0x15); // CALLER != token
        asm.push_label("inverted_body");
        asm.op(0x57);
        asm.push0();
        asm.push0();
        asm.op(0xfd);
        asm.jumpdest("inverted_body");
        emit_sstore(asm, 5, 1);
        emit_magic_return_push32(asm, SEL_ON_TRANSFER_RECEIVED);
    });
    let report = analyze_token_callbacks(&code);
    assert!(has_detector(
        &report,
        Detector::UnprotectedTokenCallbackReceiver
    ));
}

#[test]
fn non_dominating_guard_after_sstore_rejected() {
    let code = single_function_contract(SEL_ON_TRANSFER_RECEIVED, |asm| {
        emit_sstore(asm, 5, 1);
        emit_caller_eq_push20_guard(asm, [0xaa; 20]);
        emit_magic_return_push32(asm, SEL_ON_TRANSFER_RECEIVED);
    });
    let report = analyze_token_callbacks(&code);
    assert!(has_detector(
        &report,
        Detector::UnprotectedTokenCallbackReceiver
    ));
}

#[test]
fn staticcall_only_callback_not_flagged_as_external_call() {
    let code = single_function_contract(SEL_ON_TRANSFER_RECEIVED, |asm| {
        emit_staticcall(asm, 4);
        emit_magic_return_push32(asm, SEL_ON_TRANSFER_RECEIVED);
    });
    let report = analyze_token_callbacks(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn detects_missing_erc1363_magic_return_plain() {
    let code = single_function_contract(SEL_ON_TRANSFER_RECEIVED, |asm| {
        emit_caller_eq_push20_guard(asm, [0xaa; 20]);
        // Right-aligned PUSH4 at MSTORE(0) leaves memory[0..4] zero.
        asm.push4(SEL_ON_TRANSFER_RECEIVED);
        asm.push0();
        asm.op(0x52);
        asm.push1(4);
        asm.push0();
        asm.op(0xf3);
    });
    let report = analyze_token_callbacks(&code);
    assert_eq!(detect_all(&report, Detector::Erc1363MagicReturnMismatch), 1);
    let finding = report
        .findings
        .iter()
        .find(|f| f.detector == Detector::Erc1363MagicReturnMismatch)
        .unwrap();
    assert_eq!(finding.severity, Severity::Medium);
}

#[test]
fn detects_erc1363_magic_return_no_return() {
    let code = single_function_contract(SEL_ON_APPROVAL_RECEIVED, |asm| {
        emit_caller_eq_push20_guard(asm, [0xaa; 20]);
        asm.op(0x00); // STOP
    });
    let report = analyze_token_callbacks(&code);
    assert_eq!(detect_all(&report, Detector::Erc1363MagicReturnMismatch), 1);
}

#[test]
fn detects_erc1363_magic_return_wrong_selector() {
    let code = single_function_contract(SEL_ON_APPROVAL_RECEIVED, |asm| {
        emit_caller_eq_push20_guard(asm, [0xaa; 20]);
        emit_magic_return_push32(asm, SEL_ON_TRANSFER_RECEIVED);
    });
    let report = analyze_token_callbacks(&code);
    assert_eq!(detect_all(&report, Detector::Erc1363MagicReturnMismatch), 1);
}

#[test]
fn accepts_erc1363_magic_return_push32_and_shl() {
    let selectors = [SEL_ON_TRANSFER_RECEIVED, SEL_ON_APPROVAL_RECEIVED];
    let bodies: Vec<&dyn Fn(&mut Asm)> = vec![
        &|asm| {
            emit_caller_eq_push20_guard(asm, [0xaa; 20]);
            emit_magic_return_push32(asm, SEL_ON_TRANSFER_RECEIVED);
        },
        &|asm| {
            emit_caller_eq_push20_guard(asm, [0xbb; 20]);
            emit_magic_return_shl(asm, SEL_ON_APPROVAL_RECEIVED);
        },
    ];
    let code = build_contract(&selectors, &bodies);
    let report = analyze_token_callbacks(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn accepts_erc1363_magic_return_via_wrapped_mstore() {
    let code = single_function_contract(SEL_ON_TRANSFER_RECEIVED, |asm| {
        emit_caller_eq_push20_guard(asm, [0xaa; 20]);
        emit_magic_return_wrapped_mstore(asm, SEL_ON_TRANSFER_RECEIVED);
    });
    let report = analyze_token_callbacks(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn detects_transfer_from_before_balance_sstore_zero_value() {
    let code = single_function_contract([0x11, 0x22, 0x33, 0x44], |asm| {
        emit_token_transfer_call(asm, SEL_TRANSFER_FROM, [0x77; 20]);
        emit_sstore(asm, 5, 1);
        asm.op(0x00);
    });
    let report = analyze_token_callbacks(&code);
    assert_eq!(
        detect_all(&report, Detector::Erc777TokenCallbackReentrancy),
        1
    );
    let finding = report
        .findings
        .iter()
        .find(|f| f.detector == Detector::Erc777TokenCallbackReentrancy)
        .unwrap();
    assert_eq!(finding.severity, Severity::High);
}

#[test]
fn detects_transfer_before_share_sstore() {
    let code = single_function_contract([0x11, 0x22, 0x33, 0x44], |asm| {
        emit_token_transfer_call(asm, SEL_TRANSFER, [0x77; 20]);
        emit_sstore(asm, 8, 1);
        asm.op(0x00);
    });
    let report = analyze_token_callbacks(&code);
    assert_eq!(
        detect_all(&report, Detector::Erc777TokenCallbackReentrancy),
        1
    );
}

#[test]
fn cei_sstore_before_transfer_call_is_clean() {
    let code = single_function_contract([0x11, 0x22, 0x33, 0x44], |asm| {
        emit_sstore(asm, 5, 1);
        emit_token_transfer_call(asm, SEL_TRANSFER_FROM, [0x77; 20]);
        asm.op(0x00);
    });
    let report = analyze_token_callbacks(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn storage_reentrancy_lock_balanced_is_clean() {
    let code = single_function_contract([0x11, 0x22, 0x33, 0x44], |asm| {
        emit_storage_lock_check(asm, 0);
        emit_storage_lock_acquire(asm, 0);
        emit_token_transfer_call(asm, SEL_TRANSFER_FROM, [0x77; 20]);
        emit_sstore(asm, 5, 1); // user state write after CALL but inside lock
        emit_storage_lock_release(asm, 0);
        asm.op(0x00);
    });
    let report = analyze_token_callbacks(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn transient_reentrancy_lock_balanced_is_clean() {
    let code = single_function_contract([0x11, 0x22, 0x33, 0x44], |asm| {
        emit_transient_lock_check(asm, 3);
        emit_transient_lock_acquire(asm, 3);
        emit_token_transfer_call(asm, SEL_TRANSFER_FROM, [0x77; 20]);
        emit_sstore(asm, 5, 1);
        emit_transient_lock_release(asm, 3);
        asm.op(0x00);
    });
    let report = analyze_token_callbacks(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn detects_transfer_and_call_before_sstore() {
    for sel in [SEL_TRANSFER_AND_CALL, SEL_TRANSFER_FROM_AND_CALL] {
        let code = single_function_contract([0x11, 0x22, 0x33, 0x44], |asm| {
            emit_token_transfer_call(asm, sel, [0x77; 20]);
            emit_sstore(asm, 5, 1);
            asm.op(0x00);
        });
        let report = analyze_token_callbacks(&code);
        assert_eq!(
            detect_all(&report, Detector::Erc777TokenCallbackReentrancy),
            1
        );
    }
}

#[test]
fn staticcall_transfer_selector_is_not_flagged() {
    let code = single_function_contract([0x11, 0x22, 0x33, 0x44], |asm| {
        emit_selector_to_memory(asm, SEL_TRANSFER_FROM, 0);
        emit_staticcall(asm, 0x64);
        emit_sstore(asm, 5, 1);
        asm.op(0x00);
    });
    let report = analyze_token_callbacks(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn lock_released_before_transfer_call_still_flags_unprotected_call() {
    let code = single_function_contract([0x11, 0x22, 0x33, 0x44], |asm| {
        emit_storage_lock_check(asm, 0);
        emit_storage_lock_acquire(asm, 0);
        emit_storage_lock_release(asm, 0);
        emit_token_transfer_call(asm, SEL_TRANSFER, [0x77; 20]);
        emit_sstore(asm, 5, 1);
        asm.op(0x00);
    });
    let report = analyze_token_callbacks(&code);
    assert_eq!(
        detect_all(&report, Detector::Erc777TokenCallbackReentrancy),
        1
    );
}

#[test]
fn unbalanced_storage_lock_is_not_treated_as_protection() {
    let code = single_function_contract([0x11, 0x22, 0x33, 0x44], |asm| {
        emit_storage_lock_check(asm, 0);
        emit_storage_lock_acquire(asm, 0);
        emit_token_transfer_call(asm, SEL_TRANSFER_FROM, [0x77; 20]);
        emit_sstore(asm, 5, 1);
        asm.op(0x00); // missing release
    });
    let report = analyze_token_callbacks(&code);
    assert_eq!(
        detect_all(&report, Detector::Erc777TokenCallbackReentrancy),
        1
    );
}

#[test]
fn detects_unprotected_erc1820_set_interface_implementer() {
    let code = single_function_contract([0xaa, 0xbb, 0xcc, 0xdd], |asm| {
        emit_erc1820_call(asm, SEL_SET_INTERFACE_IMPLEMENTER, ERC1820_REGISTRY);
        asm.op(0x00);
    });
    let report = analyze_token_callbacks(&code);
    assert_eq!(
        detect_all(&report, Detector::UnprotectedErc1820RegistryHookSet),
        1
    );
    let finding = report
        .findings
        .iter()
        .find(|f| f.detector == Detector::UnprotectedErc1820RegistryHookSet)
        .unwrap();
    assert_eq!(finding.severity, Severity::High);
}

#[test]
fn erc1820_owner_sload_guard_is_clean() {
    let code = single_function_contract([0xaa, 0xbb, 0xcc, 0xdd], |asm| {
        emit_caller_eq_sload_guard(asm, 0);
        emit_erc1820_call(asm, SEL_SET_INTERFACE_IMPLEMENTER, ERC1820_REGISTRY);
        asm.op(0x00);
    });
    let report = analyze_token_callbacks(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn erc1820_immutable_admin_guard_is_clean() {
    let code = single_function_contract([0xaa, 0xbb, 0xcc, 0xdd], |asm| {
        emit_caller_eq_push20_guard(asm, [0x55; 20]);
        emit_erc1820_call(asm, SEL_SET_INTERFACE_IMPLEMENTER, ERC1820_REGISTRY);
        asm.op(0x00);
    });
    let report = analyze_token_callbacks(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn erc1820_origin_guard_rejected() {
    let code = single_function_contract([0xaa, 0xbb, 0xcc, 0xdd], |asm| {
        asm.op(0x32); // ORIGIN
        asm.push20([0x55; 20]);
        asm.op(0x14);
        asm.op(0x15);
        asm.push_label("revert");
        asm.op(0x57);
        emit_erc1820_call(asm, SEL_SET_INTERFACE_IMPLEMENTER, ERC1820_REGISTRY);
        asm.op(0x00);
    });
    let report = analyze_token_callbacks(&code);
    assert_eq!(
        detect_all(&report, Detector::UnprotectedErc1820RegistryHookSet),
        1
    );
}

#[test]
fn erc1820_inverted_admin_guard_rejected() {
    let code = single_function_contract([0xaa, 0xbb, 0xcc, 0xdd], |asm| {
        asm.op(0x33);
        asm.push20([0x55; 20]);
        asm.op(0x14);
        asm.op(0x15);
        asm.push_label("admin_body");
        asm.op(0x57);
        asm.push0();
        asm.push0();
        asm.op(0xfd);
        asm.jumpdest("admin_body");
        emit_erc1820_call(asm, SEL_SET_INTERFACE_IMPLEMENTER, ERC1820_REGISTRY);
        asm.op(0x00);
    });
    let report = analyze_token_callbacks(&code);
    assert_eq!(
        detect_all(&report, Detector::UnprotectedErc1820RegistryHookSet),
        1
    );
}

#[test]
fn erc1820_non_dominating_guard_after_call_rejected() {
    let code = single_function_contract([0xaa, 0xbb, 0xcc, 0xdd], |asm| {
        emit_erc1820_call(asm, SEL_SET_INTERFACE_IMPLEMENTER, ERC1820_REGISTRY);
        emit_caller_eq_push20_guard(asm, [0x55; 20]);
        asm.op(0x00);
    });
    let report = analyze_token_callbacks(&code);
    assert_eq!(
        detect_all(&report, Detector::UnprotectedErc1820RegistryHookSet),
        1
    );
}

#[test]
fn erc1820_wrong_target_or_selector_is_clean() {
    let wrong_target = single_function_contract([0xaa, 0xbb, 0xcc, 0xdd], |asm| {
        emit_erc1820_call(asm, SEL_SET_INTERFACE_IMPLEMENTER, [0x99; 20]);
        asm.op(0x00);
    });
    let report = analyze_token_callbacks(&wrong_target);
    assert!(!has_detector(
        &report,
        Detector::UnprotectedErc1820RegistryHookSet
    ));

    let wrong_selector = single_function_contract([0xaa, 0xbb, 0xcc, 0xdd], |asm| {
        emit_erc1820_call(asm, [0xde, 0xad, 0xbe, 0xef], ERC1820_REGISTRY);
        asm.op(0x00);
    });
    let report = analyze_token_callbacks(&wrong_selector);
    assert!(!has_detector(
        &report,
        Detector::UnprotectedErc1820RegistryHookSet
    ));
}

#[test]
fn unreachable_blocks_are_not_analyzed() {
    let code = single_function_contract(SEL_ON_TRANSFER_RECEIVED, |asm| {
        // Revert immediately; everything after is unreachable from entry.
        asm.push0();
        asm.push0();
        asm.op(0xfd);
        asm.jumpdest("dead");
        emit_sstore(asm, 5, 1);
        asm.op(0x00);
    });
    let report = analyze_token_callbacks(&code);
    // No reachable mutating hazard; only missing magic return from revert-only path.
    assert!(!has_detector(
        &report,
        Detector::UnprotectedTokenCallbackReceiver
    ));
    assert!(has_detector(&report, Detector::Erc1363MagicReturnMismatch));
}

#[test]
fn cbor_metadata_anti_spoof() {
    let mut payload = Vec::new();
    // Fake vulnerable callback/reentrancy bytes embedded in CBOR metadata.
    for _ in 0..8 {
        payload.extend_from_slice(&[0x60, 0x01, 0x60, 0x02, 0x55, 0x00]);
        payload.extend_from_slice(&[0x60, 0x01, 0x60, 0x00, 0x52, 0x50]);
        payload.extend_from_slice(&SEL_TRANSFER_FROM);
    }
    let code = append_cbor_metadata(vec![0x00], &payload);
    let report = analyze_token_callbacks(&code);
    assert!(report.raw_len > report.exec_len);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn deterministic_json_report() {
    let code = single_function_contract(SEL_ON_TRANSFER_RECEIVED, |asm| {
        emit_sstore(asm, 5, 1);
        emit_magic_return_push32(asm, SEL_ON_TRANSFER_RECEIVED);
    });
    let report_a = analyze_token_callbacks(&code);
    let report_b = analyze_token_callbacks(&code);
    let json_a = serde_json::to_string(&report_a).unwrap();
    let json_b = serde_json::to_string(&report_b).unwrap();
    assert_eq!(json_a, json_b);
    let value: serde_json::Value = serde_json::from_str(&json_a).unwrap();
    assert_eq!(
        value["findings"][0]["detector"],
        "UnprotectedTokenCallbackReceiver"
    );
    assert_eq!(value["findings"][0]["severity"], "Critical");
    assert_eq!(value["truncated"], false);
}

#[test]
fn leading_zero_push15_to_19_caller_token_guard_is_clean() {
    for len in 15..=19usize {
        let mut addr = [0u8; 20];
        addr[20 - len..].fill(0xaa);
        let imm = vec![0xaa; len];
        let code = single_function_contract(SEL_ON_TRANSFER_RECEIVED, |asm| {
            asm.op(0x33); // CALLER
            asm.push_bytes(&imm);
            asm.op(0x14); // EQ
            asm.op(0x15); // ISZERO
            asm.push_label("revert");
            asm.op(0x57);
            emit_sstore(asm, 5, 1);
            emit_magic_return_push32(asm, SEL_ON_TRANSFER_RECEIVED);
        });
        let report = analyze_token_callbacks(&code);
        assert!(
            report.findings.is_empty(),
            "PUSH{len}: {:?}",
            report.findings
        );
    }
}

#[test]
fn vyper_mapping_allowlist_on_transfer_received_is_clean() {
    let code = single_function_contract(SEL_ON_TRANSFER_RECEIVED, |asm| {
        emit_mapping_allowlist_guard_vyper(asm, 7);
        emit_sstore(asm, 5, 1);
        emit_magic_return_push32(asm, SEL_ON_TRANSFER_RECEIVED);
    });
    let report = analyze_token_callbacks(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn passive_view_only_on_transfer_received_not_critical() {
    // Pure return-magic stub, and a read-only variant with a STATICCALL.
    for with_staticcall in [false, true] {
        let code = single_function_contract(SEL_ON_TRANSFER_RECEIVED, |asm| {
            if with_staticcall {
                emit_selector_to_memory(asm, [0x70, 0xa0, 0x82, 0x31], 0); // balanceOf
                emit_staticcall(asm, 0x24);
            }
            emit_magic_return_push32(asm, SEL_ON_TRANSFER_RECEIVED);
        });
        let report = analyze_token_callbacks(&code);
        assert!(
            !has_detector(&report, Detector::UnprotectedTokenCallbackReceiver),
            "{:?}",
            report.findings
        );
        assert!(report.findings.is_empty(), "{:?}", report.findings);
    }
}

#[test]
fn cross_block_transfer_from_status_check_then_sstore_flags_reentrancy() {
    let code = single_function_contract([0x11, 0x22, 0x33, 0x44], |asm| {
        emit_selector_to_memory(asm, SEL_TRANSFER_FROM, 0);
        asm.push1(0x20); // out_size
        asm.push0(); // out_off
        asm.push1(0x64); // in_size
        asm.push0(); // in_off
        asm.push0(); // value
        asm.push20([0x77; 20]);
        asm.op(0x5a); // GAS
        asm.op(0xf1); // CALL leaves status on stack
        asm.push_label("status_check");
        asm.op(0x56); // JUMP to next block carrying status
        asm.jumpdest("status_check");
        asm.op(0x15); // ISZERO(status)
        asm.push_label("revert");
        asm.op(0x57); // JUMPI to revert when CALL failed
        emit_sstore(asm, 5, 1); // next block: CEI violation
        asm.op(0x00);
    });
    let report = analyze_token_callbacks(&code);
    assert_eq!(
        detect_all(&report, Detector::Erc777TokenCallbackReentrancy),
        1,
        "{:?}",
        report.findings
    );
}

#[test]
fn oz_1_2_lock_release_is_clean_and_not_stale_sstore() {
    let code = single_function_contract([0x11, 0x22, 0x33, 0x44], |asm| {
        emit_storage_lock_check_ne(asm, 0, 2);
        emit_sstore(asm, 0, 2); // acquire (OZ _ENTERED = 2)
        emit_token_transfer_call(asm, SEL_TRANSFER_FROM, [0x77; 20]);
        emit_sstore(asm, 5, 1); // user state inside lock
        emit_sstore(asm, 0, 1); // release (OZ _NOT_ENTERED = 1)
        asm.op(0x00);
    });
    let report = analyze_token_callbacks(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn vyper_2_3_lock_is_clean() {
    let code = single_function_contract([0x11, 0x22, 0x33, 0x44], |asm| {
        emit_storage_lock_check_eq(asm, 0, 2);
        emit_sstore(asm, 0, 3); // acquire (Vyper locked = 3)
        emit_token_transfer_call(asm, SEL_TRANSFER_FROM, [0x77; 20]);
        emit_sstore(asm, 5, 1);
        emit_sstore(asm, 0, 2); // release (Vyper unlocked = 2)
        asm.op(0x00);
    });
    let report = analyze_token_callbacks(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn inverted_storage_lock_checks_still_flag_reentrancy() {
    // Case 1: require(lock != 0) with legacy 1/0 lock.
    let legacy_inverted = single_function_contract([0x11, 0x22, 0x33, 0x44], |asm| {
        emit_storage_lock_check_inverted_zero(asm, 0);
        emit_sstore(asm, 0, 1);
        emit_token_transfer_call(asm, SEL_TRANSFER_FROM, [0x77; 20]);
        emit_sstore(asm, 5, 1);
        emit_sstore(asm, 0, 0);
        asm.op(0x00);
    });
    let report = analyze_token_callbacks(&legacy_inverted);
    assert_eq!(
        detect_all(&report, Detector::Erc777TokenCallbackReentrancy),
        1,
        "{:?}",
        report.findings
    );

    // Case 2: inverted OZ-style require(lock == 2) with 2/1 values.
    let oz_inverted = single_function_contract([0x11, 0x22, 0x33, 0x44], |asm| {
        emit_storage_lock_check_eq(asm, 0, 2);
        emit_sstore(asm, 0, 2);
        emit_token_transfer_call(asm, SEL_TRANSFER_FROM, [0x77; 20]);
        emit_sstore(asm, 5, 1);
        emit_sstore(asm, 0, 1);
        asm.op(0x00);
    });
    let report = analyze_token_callbacks(&oz_inverted);
    assert_eq!(
        detect_all(&report, Detector::Erc777TokenCallbackReentrancy),
        1,
        "{:?}",
        report.findings
    );
}

#[test]
fn mismatched_lock_slots_still_flag_reentrancy() {
    // Release on a different slot than the checked/acquired lock.
    let mismatched_release = single_function_contract([0x11, 0x22, 0x33, 0x44], |asm| {
        emit_storage_lock_check(asm, 0);
        emit_sstore(asm, 0, 1);
        emit_token_transfer_call(asm, SEL_TRANSFER_FROM, [0x77; 20]);
        emit_sstore(asm, 5, 1);
        emit_sstore(asm, 1, 0);
        asm.op(0x00);
    });
    let report = analyze_token_callbacks(&mismatched_release);
    assert_eq!(
        detect_all(&report, Detector::Erc777TokenCallbackReentrancy),
        1,
        "{:?}",
        report.findings
    );

    // Check on slot 0 but acquire on slot 1.
    let mismatched_acquire = single_function_contract([0x11, 0x22, 0x33, 0x44], |asm| {
        emit_storage_lock_check(asm, 0);
        emit_sstore(asm, 1, 1);
        emit_token_transfer_call(asm, SEL_TRANSFER_FROM, [0x77; 20]);
        emit_sstore(asm, 5, 1);
        emit_sstore(asm, 1, 0);
        asm.op(0x00);
    });
    let report = analyze_token_callbacks(&mismatched_acquire);
    assert_eq!(
        detect_all(&report, Detector::Erc777TokenCallbackReentrancy),
        1,
        "{:?}",
        report.findings
    );
}

#[test]
fn inverted_transient_lock_check_still_flags_reentrancy() {
    let code = single_function_contract([0x11, 0x22, 0x33, 0x44], |asm| {
        emit_transient_lock_check_inverted_zero(asm, 3);
        emit_transient_lock_acquire(asm, 3);
        emit_token_transfer_call(asm, SEL_TRANSFER_FROM, [0x77; 20]);
        emit_sstore(asm, 5, 1);
        emit_transient_lock_release(asm, 3);
        asm.op(0x00);
    });
    let report = analyze_token_callbacks(&code);
    assert_eq!(
        detect_all(&report, Detector::Erc777TokenCallbackReentrancy),
        1,
        "{:?}",
        report.findings
    );
}

#[test]
fn write_only_lock_without_sload_check_still_flags_reentrancy() {
    let code = single_function_contract([0x11, 0x22, 0x33, 0x44], |asm| {
        emit_sstore(asm, 0, 1); // acquire without SLOAD/TLOAD guard
        emit_token_transfer_call(asm, SEL_TRANSFER_FROM, [0x77; 20]);
        emit_sstore(asm, 5, 1);
        emit_sstore(asm, 0, 0);
        asm.op(0x00);
    });
    let report = analyze_token_callbacks(&code);
    assert_eq!(
        detect_all(&report, Detector::Erc777TokenCallbackReentrancy),
        1,
        "{:?}",
        report.findings
    );
}

#[test]
fn non_erc20_call_and_staticcall_balance_before_sstore_not_flagged() {
    let unrelated_call = single_function_contract([0x11, 0x22, 0x33, 0x44], |asm| {
        emit_token_transfer_call(asm, [0xde, 0xad, 0xbe, 0xef], [0x77; 20]);
        emit_sstore(asm, 5, 1);
        asm.op(0x00);
    });
    let report = analyze_token_callbacks(&unrelated_call);
    assert!(report.findings.is_empty(), "{:?}", report.findings);

    let static_balance = single_function_contract([0x11, 0x22, 0x33, 0x44], |asm| {
        emit_selector_to_memory(asm, [0x70, 0xa0, 0x82, 0x31], 0); // balanceOf
        emit_staticcall(asm, 0x24);
        emit_sstore(asm, 5, 1);
        asm.op(0x00);
    });
    let report = analyze_token_callbacks(&static_balance);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn erc1820_get_interface_implementer_staticcall_not_flagged() {
    let sel = [0xaa, 0xbb, 0xb8, 0xca];
    let code = single_function_contract([0xaa, 0xbb, 0xcc, 0xdd], |asm| {
        emit_selector_to_memory(asm, sel, 0);
        emit_staticcall_to(asm, ERC1820_REGISTRY, 0x44);
        emit_sstore(asm, 5, 1);
        asm.op(0x00);
    });
    let report = analyze_token_callbacks(&code);
    assert!(!has_detector(
        &report,
        Detector::UnprotectedErc1820RegistryHookSet
    ));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn erc1820_padded_push32_registry_target_is_detected() {
    let code = single_function_contract([0xaa, 0xbb, 0xcc, 0xdd], |asm| {
        emit_selector_to_memory(asm, SEL_SET_INTERFACE_IMPLEMENTER, 0);
        asm.push1(0x20); // out_size
        asm.push0(); // out_off
        asm.push1(0x64); // in_size
        asm.push0(); // in_off
        asm.push0(); // value
        let mut word = [0u8; 32];
        word[12..].copy_from_slice(&ERC1820_REGISTRY);
        asm.push32(word);
        asm.op(0x5a);
        asm.op(0xf1);
        asm.op(0x50);
        asm.op(0x00);
    });
    let report = analyze_token_callbacks(&code);
    assert_eq!(
        detect_all(&report, Detector::UnprotectedErc1820RegistryHookSet),
        1,
        "{:?}",
        report.findings
    );
}

#[test]
fn right_aligned_non_shifted_magic_return_flagged() {
    let code = single_function_contract(SEL_ON_TRANSFER_RECEIVED, |asm| {
        emit_caller_eq_push20_guard(asm, [0xaa; 20]);
        asm.push4(SEL_ON_TRANSFER_RECEIVED);
        asm.push0();
        asm.op(0x52); // MSTORE(0, right-aligned 0x88a7ca5c)
        asm.push1(4);
        asm.push0();
        asm.op(0xf3); // RETURN(0, 4) -> memory[0..4] is zero
    });
    let report = analyze_token_callbacks(&code);
    assert_eq!(detect_all(&report, Detector::Erc1363MagicReturnMismatch), 1);
}

#[test]
fn swapped_magic_return_flagged_for_both_erc1363_callbacks() {
    for (entry_sel, wrong_magic) in [
        (SEL_ON_TRANSFER_RECEIVED, SEL_ON_APPROVAL_RECEIVED),
        (SEL_ON_APPROVAL_RECEIVED, SEL_ON_TRANSFER_RECEIVED),
    ] {
        let code = single_function_contract(entry_sel, |asm| {
            emit_caller_eq_push20_guard(asm, [0xaa; 20]);
            emit_magic_return_push32(asm, wrong_magic);
        });
        let report = analyze_token_callbacks(&code);
        assert_eq!(
            detect_all(&report, Detector::Erc1363MagicReturnMismatch),
            1,
            "{:?}",
            report.findings
        );
    }
}

#[test]
fn short_return_and_bool_true_return_flagged_as_magic_mismatch() {
    // RETURN(0, 0)
    let short = single_function_contract(SEL_ON_TRANSFER_RECEIVED, |asm| {
        emit_caller_eq_push20_guard(asm, [0xaa; 20]);
        asm.push1(0);
        asm.push0();
        asm.op(0xf3);
    });
    let report = analyze_token_callbacks(&short);
    assert_eq!(detect_all(&report, Detector::Erc1363MagicReturnMismatch), 1);

    // Returning bool true (1) instead of bytes4 magic.
    let bool_return = single_function_contract(SEL_ON_APPROVAL_RECEIVED, |asm| {
        emit_caller_eq_push20_guard(asm, [0xaa; 20]);
        asm.push1(1);
        asm.push0();
        asm.op(0x52); // MSTORE(0, 1)
        asm.push1(0x20);
        asm.push0();
        asm.op(0xf3);
    });
    let report = analyze_token_callbacks(&bool_return);
    assert_eq!(detect_all(&report, Detector::Erc1363MagicReturnMismatch), 1);
}

#[test]
fn cbor_and_unreachable_callback_constants_never_fp() {
    let mut payload = Vec::new();
    for _ in 0..4 {
        payload.extend_from_slice(&SEL_TOKENS_RECEIVED);
        payload.extend_from_slice(&SEL_ON_TRANSFER_RECEIVED);
        payload.extend_from_slice(&ERC1820_REGISTRY);
        payload.extend_from_slice(&[0x60, 0x01, 0x60, 0x02, 0x55]);
        payload.extend_from_slice(&[0x60, 0x01, 0x60, 0x00, 0x52]);
        payload.extend_from_slice(&SEL_TRANSFER_FROM);
    }
    let cbor_code = append_cbor_metadata(vec![0x00], &payload);
    let report = analyze_token_callbacks(&cbor_code);
    assert!(report.raw_len > report.exec_len);
    assert!(report.findings.is_empty(), "{:?}", report.findings);

    // Dead block after RETURN inside an otherwise clean callback.
    let dead_code = single_function_contract(SEL_ON_TRANSFER_RECEIVED, |asm| {
        emit_caller_eq_push20_guard(asm, [0xaa; 20]);
        emit_magic_return_push32(asm, SEL_ON_TRANSFER_RECEIVED);
        // Unreachable new block after RETURN terminator.
        emit_sstore(asm, 5, 1);
        asm.push4(SEL_TOKENS_RECEIVED);
        asm.push4(SEL_ON_APPROVAL_RECEIVED);
        asm.push32({
            let mut w = [0u8; 32];
            w[12..].copy_from_slice(&ERC1820_REGISTRY);
            w
        });
        asm.op(0x00);
    });
    let report = analyze_token_callbacks(&dead_code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn adversarial_24kib_latency_bound() {
    type BodyFn = Box<dyn Fn(&mut Asm)>;
    let mut selectors = Vec::new();
    let mut bodies: Vec<BodyFn> = Vec::new();
    for i in 0..48u16 {
        let sel = [0x10, (i >> 8) as u8, (i & 0xff) as u8, 0x7f];
        selectors.push(sel);
        let mode = i % 4;
        bodies.push(Box::new(move |asm: &mut Asm| {
            // Dense straight-line filler plus a couple of static branches.
            for j in 0..110u16 {
                asm.push1((j & 0x7f) as u8);
                asm.push1((j.wrapping_mul(3) & 0x7f) as u8);
                asm.op(0x01); // ADD
                asm.op(0x50); // POP
            }
            match mode {
                0 => {
                    emit_selector_to_memory(asm, SEL_TRANSFER_FROM, 0);
                    emit_staticcall(asm, 0x64);
                    emit_sstore(asm, 5, 1);
                }
                1 => {
                    emit_caller_eq_push20_guard(asm, [0x33; 20]);
                    emit_magic_return_push32(asm, SEL_ON_TRANSFER_RECEIVED);
                }
                2 => {
                    emit_mapping_allowlist_guard(asm, 7);
                    emit_storage_lock_check(asm, 0);
                    emit_storage_lock_acquire(asm, 0);
                    emit_transient_lock_check(asm, 2);
                    emit_transient_lock_acquire(asm, 2);
                    emit_sstore(asm, 5, 1);
                    emit_transient_lock_release(asm, 2);
                    emit_storage_lock_release(asm, 0);
                }
                _ => {
                    asm.push1(0x40);
                    asm.push1(0x01);
                    asm.op(0x57); // JUMPI to revert? fallthrough dense
                    emit_sstore(asm, 5, 1);
                }
            }
            asm.op(0x00);
        }));
    }
    let body_refs: Vec<&dyn Fn(&mut Asm)> = bodies.iter().map(|b| b.as_ref()).collect();
    let mut code = build_contract(&selectors, &body_refs);
    let target_len = 24 * 1024;
    assert!(
        code.len() >= target_len,
        "adversarial fixture too small: {}",
        code.len()
    );
    // Pad with unreachable STOP bytes to exactly 24 KiB if needed (kept >= 24 KiB).
    if code.len() % 2 == 1 {
        code.push(0x00);
    }
    let start = std::time::Instant::now();
    let report = analyze_token_callbacks(&code);
    let elapsed = start.elapsed();
    assert!(report.raw_len >= target_len);
    assert!(
        elapsed < std::time::Duration::from_secs(1),
        "24 KiB adversarial analysis took {elapsed:?}"
    );
    let report2 = analyze_token_callbacks(&code);
    assert_eq!(
        serde_json::to_string(&report).unwrap(),
        serde_json::to_string(&report2).unwrap()
    );
}

#[test]
fn empty_and_malformed_bytecode_do_not_panic() {
    for code in [
        Vec::new(),
        vec![0x60],
        vec![0x7f, 0x01, 0x02],
        vec![0xfe, 0xfe, 0x5b, 0x00],
        vec![0x63, 0x88, 0xa7],
    ] {
        let report = analyze_token_callbacks(&code);
        assert!(report.findings.is_empty());
    }
}
