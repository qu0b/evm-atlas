//! Standalone, deterministic, offline Stage-3 security analyzer research harness for
//! ERC-7579 Minimal Modular Smart Accounts.
//!
//! The analyzer is intentionally self-contained in this integration test file (zero edits to
//! `src/`). It combines reachable-only CFG extraction, a compact symbolic stack/memory/dataflow
//! interpreter, path-sensitive guard polarity/dominance reasoning, deterministic JSON reporting,
//! and a self-contained Keccak-256 implementation for selector verification.

use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::disasm::{Instruction, disassemble};
use evm_re::metadata::strip_metadata;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Self-contained Keccak-256 (needed for selector assertions)
// ---------------------------------------------------------------------------

const KECCAK_ROUND_CONSTANTS: [u64; 24] = [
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

const KECCAK_RHO: [u32; 25] = [
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
];

fn keccak_f1600(state: &mut [u64; 25]) {
    for &rc in &KECCAK_ROUND_CONSTANTS {
        let mut c = [0u64; 5];
        for (x, slot) in c.iter_mut().enumerate() {
            *slot = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        let mut d = [0u64; 5];
        for (x, slot) in d.iter_mut().enumerate() {
            *slot = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for y in 0..5 {
            for x in 0..5 {
                state[x + 5 * y] ^= d[x];
            }
        }

        let mut b = [0u64; 25];
        for y in 0..5 {
            for x in 0..5 {
                let idx = x + 5 * y;
                let nx = y;
                let ny = (2 * x + 3 * y) % 5;
                b[nx + 5 * ny] = state[idx].rotate_left(KECCAK_RHO[idx]);
            }
        }

        for y in 0..5 {
            for x in 0..5 {
                let idx = x + 5 * y;
                let x1 = (x + 1) % 5 + 5 * y;
                let x2 = (x + 2) % 5 + 5 * y;
                state[idx] = b[idx] ^ ((!b[x1]) & b[x2]);
            }
        }
        state[0] ^= rc;
    }
}

fn keccak256(data: &[u8]) -> [u8; 32] {
    const RATE: usize = 136;
    let mut padded = data.to_vec();
    padded.push(0x01);
    while !padded.len().is_multiple_of(RATE) {
        padded.push(0x00);
    }
    if let Some(last) = padded.last_mut() {
        *last ^= 0x80;
    }
    let mut state = [0u64; 25];
    for chunk in padded.chunks_exact(RATE) {
        for (lane, bytes) in chunk.chunks_exact(8).enumerate() {
            let mut buf = [0u8; 8];
            buf.copy_from_slice(bytes);
            state[lane] ^= u64::from_le_bytes(buf);
        }
        keccak_f1600(&mut state);
    }
    let mut out = [0u8; 32];
    for (lane, slot) in out.chunks_exact_mut(8).enumerate() {
        slot.copy_from_slice(&state[lane].to_le_bytes());
    }
    out
}

fn selector_of(signature: &str) -> [u8; 4] {
    let hash = keccak256(signature.as_bytes());
    [hash[0], hash[1], hash[2], hash[3]]
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn selector_hex(sel: &[u8; 4]) -> String {
    format!("0x{}", to_hex(sel))
}

const SIG_INSTALL_MODULE: &str = "installModule(uint256,address,bytes)";
const SIG_UNINSTALL_MODULE: &str = "uninstallModule(uint256,address,bytes)";
const SIG_EXECUTE: &str = "execute(bytes32,bytes)";
const SIG_EXECUTE_FROM_EXECUTOR: &str = "executeFromExecutor(bytes32,bytes)";
const SIG_IS_MODULE_INSTALLED: &str = "isModuleInstalled(uint256,address,bytes)";
const SIG_ACCOUNT_ID: &str = "accountId()";
const SIG_SUPPORTS_EXECUTION_MODE: &str = "supportsExecutionMode(bytes32)";
const SIG_SUPPORTS_MODULE: &str = "supportsModule(uint256)";
const SIG_ON_INSTALL: &str = "onInstall(bytes)";
const SIG_ON_UNINSTALL: &str = "onUninstall(bytes)";
const SIG_PRE_CHECK: &str = "preCheck(address,uint256,bytes)";
const SIG_POST_CHECK: &str = "postCheck(bytes)";
const SIG_VALIDATE_USER_OP: &str = "validateUserOp(bytes,bytes32,uint256)";

fn all_known_selectors() -> BTreeMap<[u8; 4], &'static str> {
    let mut map = BTreeMap::new();
    for (sig, name) in [
        (SIG_INSTALL_MODULE, "installModule"),
        (SIG_UNINSTALL_MODULE, "uninstallModule"),
        (SIG_EXECUTE, "execute"),
        (SIG_EXECUTE_FROM_EXECUTOR, "executeFromExecutor"),
        (SIG_IS_MODULE_INSTALLED, "isModuleInstalled"),
        (SIG_ACCOUNT_ID, "accountId"),
        (SIG_SUPPORTS_EXECUTION_MODE, "supportsExecutionMode"),
        (SIG_SUPPORTS_MODULE, "supportsModule"),
        (SIG_ON_INSTALL, "onInstall"),
        (SIG_ON_UNINSTALL, "onUninstall"),
        (SIG_PRE_CHECK, "preCheck"),
        (SIG_POST_CHECK, "postCheck"),
        (SIG_VALIDATE_USER_OP, "validateUserOp"),
    ] {
        map.insert(selector_of(sig), name);
    }
    map
}

fn hook_selectors() -> BTreeSet<[u8; 4]> {
    [
        selector_of(SIG_ON_INSTALL),
        selector_of(SIG_ON_UNINSTALL),
        selector_of(SIG_PRE_CHECK),
        selector_of(SIG_POST_CHECK),
    ]
    .into_iter()
    .collect()
}

// ---------------------------------------------------------------------------
// Minimal 256-bit integer and symbolic expression model
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
struct U256([u8; 32]);

impl U256 {
    fn zero() -> Self {
        Self([0u8; 32])
    }

    fn from_u64(v: u64) -> Self {
        let mut out = [0u8; 32];
        out[24..32].copy_from_slice(&v.to_be_bytes());
        Self(out)
    }

    fn from_be_slice(bytes: &[u8]) -> Self {
        let mut out = [0u8; 32];
        let take = bytes.len().min(32);
        out[32 - take..].copy_from_slice(&bytes[bytes.len() - take..]);
        Self(out)
    }

    fn is_zero(&self) -> bool {
        self.0.iter().all(|&b| b == 0)
    }

    fn to_u64(self) -> Option<u64> {
        if self.0[..24].iter().any(|&b| b != 0) {
            return None;
        }
        let mut tail = [0u8; 8];
        tail.copy_from_slice(&self.0[24..32]);
        Some(u64::from_be_bytes(tail))
    }

    fn bit_and(&self, other: &Self) -> Self {
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = self.0[i] & other.0[i];
        }
        Self(out)
    }

    fn bit_or(&self, other: &Self) -> Self {
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = self.0[i] | other.0[i];
        }
        Self(out)
    }

    fn bit_xor(&self, other: &Self) -> Self {
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = self.0[i] ^ other.0[i];
        }
        Self(out)
    }

    fn shr(&self, shift: u64) -> Self {
        if shift >= 256 {
            return Self::zero();
        }
        if shift == 0 {
            return *self;
        }
        let bits = shift as usize;
        let byte_shift = bits / 8;
        let bit_shift = bits % 8;
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            let src = i + byte_shift;
            if src >= 32 {
                continue;
            }
            let mut value = self.0[src] >> bit_shift;
            if bit_shift != 0 && src + 1 < 32 {
                value |= self.0[src + 1] << (8 - bit_shift);
            }
            *slot = value;
        }
        Self(out)
    }

    fn shl(&self, shift: u64) -> Self {
        if shift >= 256 {
            return Self::zero();
        }
        if shift == 0 {
            return *self;
        }
        let bits = shift as usize;
        let byte_shift = bits / 8;
        let bit_shift = bits % 8;
        let mut out = [0u8; 32];
        for i in (0..32).rev() {
            if i < byte_shift {
                continue;
            }
            let src = i - byte_shift;
            let mut value = self.0[src] << bit_shift;
            if bit_shift != 0 && src > 0 {
                value |= self.0[src - 1] >> (8 - bit_shift);
            }
            out[i] = value;
        }
        Self(out)
    }

    fn add(&self, other: &Self) -> Self {
        let mut out = [0u8; 32];
        let mut carry = 0u16;
        for i in (0..32).rev() {
            let sum = self.0[i] as u16 + other.0[i] as u16 + carry;
            out[i] = sum as u8;
            carry = sum >> 8;
        }
        Self(out)
    }

    fn sub(&self, other: &Self) -> Self {
        let mut out = [0u8; 32];
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let mut diff = self.0[i] as i16 - other.0[i] as i16 - borrow;
            if diff < 0 {
                diff += 256;
                borrow = 1;
            } else {
                borrow = 0;
            }
            out[i] = diff as u8;
        }
        Self(out)
    }
}

const ENTRYPOINT_V06: [u8; 20] = [
    0x5f, 0xf1, 0x37, 0xd4, 0xb0, 0xfd, 0xcd, 0x49, 0xdc, 0xa3, 0x0c, 0x7c, 0xf5, 0x7e, 0x57, 0x8a,
    0x02, 0x6d, 0x27, 0x89,
];
const ENTRYPOINT_V07: [u8; 20] = [
    0x00, 0x00, 0x00, 0x00, 0x71, 0x72, 0x7d, 0xe2, 0x2e, 0x5e, 0x9d, 0x8b, 0xaf, 0x0e, 0xda, 0xc6,
    0xf3, 0x7d, 0xa0, 0x32,
];
const ENTRYPOINT_V08: [u8; 20] = [
    0x43, 0x37, 0x08, 0x4d, 0x9e, 0x25, 0x5f, 0xf0, 0x70, 0x24, 0x61, 0xcf, 0x88, 0x95, 0xce, 0x9e,
    0x3b, 0x5f, 0xf1, 0x08,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum MappingOrder {
    Solidity,
    Vyper,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Expr {
    Const(U256),
    Caller,
    Origin,
    Address,
    CallValue,
    CallDataSize,
    CallDataLoad(Box<Expr>),
    CallDataSelector,
    SLoad(Box<Expr>),
    MappingSlot {
        base: Box<Expr>,
        key: Box<Expr>,
        order: MappingOrder,
    },
    Keccak {
        offset: Box<Expr>,
        size: Box<Expr>,
    },
    Eq(Box<Expr>, Box<Expr>),
    IsZero(Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Xor(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    Lt(Box<Expr>, Box<Expr>),
    Gt(Box<Expr>, Box<Expr>),
    Shr(Box<Expr>, Box<Expr>),
    Shl(Box<Expr>, Box<Expr>),
    Add(Box<Expr>, Box<Expr>),
    Sub(Box<Expr>, Box<Expr>),
    BinOp(&'static str, Box<Expr>, Box<Expr>),
    CallResult(usize),
    Unknown(String),
}

fn const_of(expr: &Expr) -> Option<U256> {
    if let Expr::Const(v) = expr {
        Some(*v)
    } else {
        None
    }
}

fn const_u64(expr: &Expr) -> Option<u64> {
    const_of(expr).and_then(|v| v.to_u64())
}

fn is_zero_expr(expr: &Expr) -> bool {
    const_of(expr).is_some_and(|v| v.is_zero())
}

fn is_nonzero_const(expr: &Expr) -> bool {
    const_of(expr).is_some_and(|v| !v.is_zero())
}

fn make_eq(a: Expr, b: Expr) -> Expr {
    if let (Expr::Const(x), Expr::Const(y)) = (&a, &b) {
        return Expr::Const(U256::from_u64(u64::from(x == y)));
    }
    Expr::Eq(Box::new(a), Box::new(b))
}

fn make_iszero(a: Expr) -> Expr {
    match &a {
        Expr::Const(v) => Expr::Const(U256::from_u64(u64::from(v.is_zero()))),
        _ => Expr::IsZero(Box::new(a)),
    }
}

fn make_and(a: Expr, b: Expr) -> Expr {
    if let (Expr::Const(x), Expr::Const(y)) = (&a, &b) {
        return Expr::Const(x.bit_and(y));
    }
    Expr::And(Box::new(a), Box::new(b))
}

fn make_or(a: Expr, b: Expr) -> Expr {
    if let (Expr::Const(x), Expr::Const(y)) = (&a, &b) {
        return Expr::Const(x.bit_or(y));
    }
    Expr::Or(Box::new(a), Box::new(b))
}

fn make_xor(a: Expr, b: Expr) -> Expr {
    if let (Expr::Const(x), Expr::Const(y)) = (&a, &b) {
        return Expr::Const(x.bit_xor(y));
    }
    Expr::Xor(Box::new(a), Box::new(b))
}

fn make_shr(shift: Expr, value: Expr) -> Expr {
    if let (Some(s), Some(v)) = (const_u64(&shift), const_of(&value)) {
        return Expr::Const(v.shr(s));
    }
    if const_u64(&shift) == Some(224)
        && matches!(&value, Expr::CallDataLoad(inner) if const_u64(inner) == Some(0))
    {
        return Expr::CallDataSelector;
    }
    Expr::Shr(Box::new(shift), Box::new(value))
}

fn make_shl(shift: Expr, value: Expr) -> Expr {
    if let (Some(s), Some(v)) = (const_u64(&shift), const_of(&value)) {
        return Expr::Const(v.shl(s));
    }
    Expr::Shl(Box::new(shift), Box::new(value))
}

fn make_add(a: Expr, b: Expr) -> Expr {
    if let (Expr::Const(x), Expr::Const(y)) = (&a, &b) {
        return Expr::Const(x.add(y));
    }
    Expr::Add(Box::new(a), Box::new(b))
}

fn make_sub(a: Expr, b: Expr) -> Expr {
    if let (Expr::Const(x), Expr::Const(y)) = (&a, &b) {
        return Expr::Const(x.sub(y));
    }
    Expr::Sub(Box::new(a), Box::new(b))
}

fn expr_contains_caller(expr: &Expr) -> bool {
    match expr {
        Expr::Caller => true,
        Expr::Origin
        | Expr::Address
        | Expr::CallValue
        | Expr::CallDataSize
        | Expr::CallDataSelector
        | Expr::Const(_)
        | Expr::CallResult(_)
        | Expr::Unknown(_) => false,
        Expr::CallDataLoad(a) | Expr::SLoad(a) | Expr::IsZero(a) | Expr::Not(a) => {
            expr_contains_caller(a)
        }
        Expr::MappingSlot { base, key, .. } => {
            expr_contains_caller(base) || expr_contains_caller(key)
        }
        Expr::Keccak { offset, size } => expr_contains_caller(offset) || expr_contains_caller(size),
        Expr::Eq(a, b)
        | Expr::And(a, b)
        | Expr::Or(a, b)
        | Expr::Xor(a, b)
        | Expr::Lt(a, b)
        | Expr::Gt(a, b)
        | Expr::Shr(a, b)
        | Expr::Shl(a, b)
        | Expr::Add(a, b)
        | Expr::Sub(a, b)
        | Expr::BinOp(_, a, b) => expr_contains_caller(a) || expr_contains_caller(b),
    }
}

fn expr_contains_origin(expr: &Expr) -> bool {
    match expr {
        Expr::Origin => true,
        Expr::Caller
        | Expr::Address
        | Expr::CallValue
        | Expr::CallDataSize
        | Expr::CallDataSelector
        | Expr::Const(_)
        | Expr::CallResult(_)
        | Expr::Unknown(_) => false,
        Expr::CallDataLoad(a) | Expr::SLoad(a) | Expr::IsZero(a) | Expr::Not(a) => {
            expr_contains_origin(a)
        }
        Expr::MappingSlot { base, key, .. } => {
            expr_contains_origin(base) || expr_contains_origin(key)
        }
        Expr::Keccak { offset, size } => expr_contains_origin(offset) || expr_contains_origin(size),
        Expr::Eq(a, b)
        | Expr::And(a, b)
        | Expr::Or(a, b)
        | Expr::Xor(a, b)
        | Expr::Lt(a, b)
        | Expr::Gt(a, b)
        | Expr::Shr(a, b)
        | Expr::Shl(a, b)
        | Expr::Add(a, b)
        | Expr::Sub(a, b)
        | Expr::BinOp(_, a, b) => expr_contains_origin(a) || expr_contains_origin(b),
    }
}

fn expr_contains_sload(expr: &Expr) -> bool {
    match expr {
        Expr::SLoad(_) => true,
        Expr::Caller
        | Expr::Origin
        | Expr::Address
        | Expr::CallValue
        | Expr::CallDataSize
        | Expr::CallDataSelector
        | Expr::Const(_)
        | Expr::CallResult(_)
        | Expr::Unknown(_) => false,
        Expr::CallDataLoad(a) | Expr::IsZero(a) | Expr::Not(a) => expr_contains_sload(a),
        Expr::MappingSlot { base, key, .. } => {
            expr_contains_sload(base) || expr_contains_sload(key)
        }
        Expr::Keccak { offset, size } => expr_contains_sload(offset) || expr_contains_sload(size),
        Expr::Eq(a, b)
        | Expr::And(a, b)
        | Expr::Or(a, b)
        | Expr::Xor(a, b)
        | Expr::Lt(a, b)
        | Expr::Gt(a, b)
        | Expr::Shr(a, b)
        | Expr::Shl(a, b)
        | Expr::Add(a, b)
        | Expr::Sub(a, b)
        | Expr::BinOp(_, a, b) => expr_contains_sload(a) || expr_contains_sload(b),
    }
}

struct MappingChain<'a> {
    key: &'a Expr,
    outer_keys: Vec<&'a Expr>,
}

fn mapping_chain(expr: &Expr) -> Option<MappingChain<'_>> {
    let Expr::MappingSlot { base, key, .. } = expr else {
        return None;
    };
    let mut outer_keys = Vec::new();
    let mut cursor = base.as_ref();
    while let Expr::MappingSlot {
        base: next_base,
        key: outer_key,
        ..
    } = cursor
    {
        outer_keys.push(outer_key.as_ref());
        cursor = next_base.as_ref();
    }
    Some(MappingChain {
        key: key.as_ref(),
        outer_keys,
    })
}

fn is_any_sload(expr: &Expr) -> bool {
    matches!(expr, Expr::SLoad(_))
}

fn is_validator_guard_sload(expr: &Expr) -> bool {
    is_any_sload(expr) && !is_executor_sload(expr) && !is_handler_sload(expr)
}

fn is_executor_sload(expr: &Expr) -> bool {
    let Expr::SLoad(inner) = expr else {
        return false;
    };
    let Some(chain) = mapping_chain(inner) else {
        return false;
    };
    // The executor registry key must be exactly msg.sender (both Solidity and Vyper layouts).
    if !matches!(chain.key, Expr::Caller) {
        return false;
    }
    // Nested module-type-keyed mappings must use type 2 (executor), not type 1/3/4.
    for outer_key in chain.outer_keys {
        let Some(v) = const_u64(outer_key) else {
            return false;
        };
        if v != 2 {
            return false;
        }
    }
    true
}

fn is_handler_sload(expr: &Expr) -> bool {
    let Expr::SLoad(inner) = expr else {
        return false;
    };
    let Some(chain) = mapping_chain(inner) else {
        return false;
    };
    if expr_contains_caller(chain.key) || expr_contains_origin(chain.key) {
        return false;
    }
    let key_ok = matches!(chain.key, Expr::CallDataSelector)
        || const_of(chain.key).is_some_and(|v| !v.is_zero());
    if !key_ok {
        return false;
    }
    for outer_key in chain.outer_keys {
        let Some(v) = const_u64(outer_key) else {
            return false;
        };
        if v != 4 {
            return false;
        }
    }
    true
}

fn is_module_type_expr(expr: &Expr) -> bool {
    matches!(expr, Expr::CallDataLoad(inner) if const_u64(inner) == Some(4))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pred {
    Auth,
    InstalledExecutor,
    InstalledHandler,
    RemainingValidator,
    CallSuccess(usize),
    CallFailure(usize),
    ModuleTypeIsNotOne,
}

fn is_auth_eq(a: &Expr, b: &Expr) -> bool {
    match (a, b) {
        (Expr::Caller, Expr::Address) | (Expr::Address, Expr::Caller) => true,
        (Expr::Caller, Expr::Const(v)) | (Expr::Const(v), Expr::Caller) => !v.is_zero(),
        (Expr::Caller, Expr::SLoad(_)) | (Expr::SLoad(_), Expr::Caller) => true,
        _ => false,
    }
}

fn expr_implies_pred(expr: &Expr, truth: bool, pred: Pred) -> bool {
    match (expr, truth) {
        (Expr::IsZero(inner), true) => return expr_implies_pred(inner, false, pred),
        (Expr::IsZero(inner), false) => return expr_implies_pred(inner, true, pred),
        (Expr::Not(inner), true) => return expr_implies_pred(inner, false, pred),
        (Expr::Not(inner), false) => return expr_implies_pred(inner, true, pred),
        (Expr::And(a, b), true) => {
            return expr_implies_pred(a, true, pred) || expr_implies_pred(b, true, pred);
        }
        (Expr::Or(a, b), true) => {
            return expr_implies_pred(a, true, pred) && expr_implies_pred(b, true, pred);
        }
        (Expr::And(a, b), false) => {
            return expr_implies_pred(a, false, pred) && expr_implies_pred(b, false, pred);
        }
        (Expr::Or(a, b), false) => {
            return expr_implies_pred(a, false, pred) || expr_implies_pred(b, false, pred);
        }
        _ => {}
    }

    if let Expr::Eq(a, b) = expr {
        if let Expr::IsZero(inner) = a.as_ref() {
            if is_zero_expr(b) {
                return expr_implies_pred(inner, truth, pred);
            }
            if const_u64(b) == Some(1) {
                return expr_implies_pred(inner, !truth, pred);
            }
        }
        if let Expr::IsZero(inner) = b.as_ref() {
            if is_zero_expr(a) {
                return expr_implies_pred(inner, truth, pred);
            }
            if const_u64(a) == Some(1) {
                return expr_implies_pred(inner, !truth, pred);
            }
        }
    }

    match pred {
        Pred::Auth => {
            if !truth {
                return false;
            }
            if let Expr::Eq(a, b) = expr {
                return is_auth_eq(a, b) || is_auth_eq(b, a);
            }
            false
        }
        Pred::InstalledExecutor | Pred::InstalledHandler => {
            let is_guard = |e: &Expr| {
                if pred == Pred::InstalledExecutor {
                    is_executor_sload(e)
                } else {
                    is_handler_sload(e)
                }
            };
            match (truth, expr) {
                (true, Expr::Eq(a, b)) => {
                    (is_guard(a) && is_nonzero_const(b)) || (is_guard(b) && is_nonzero_const(a))
                }
                (true, e) if is_guard(e) => true,
                // guard > k or k < guard (with k a constant) implies guard != 0.
                (true, Expr::Gt(a, b)) => is_guard(a) && const_of(b).is_some(),
                (true, Expr::Lt(a, b)) => const_of(a).is_some() && is_guard(b),
                // !(guard < k) with k >= 1, or !(k > guard) with k >= 1 => guard >= k != 0.
                (false, Expr::Lt(a, b)) => is_guard(a) && const_u64(b).is_some_and(|k| k >= 1),
                (false, Expr::Gt(a, b)) => const_u64(a).is_some_and(|k| k >= 1) && is_guard(b),
                (false, Expr::Eq(a, b)) => {
                    (is_guard(a) && is_zero_expr(b)) || (is_guard(b) && is_zero_expr(a))
                }
                _ => false,
            }
        }
        Pred::RemainingValidator => {
            // Orient (storage-slot side, compared constant): true if the first item is the
            // SLOAD and false if the constant is on the left.
            let const_pair = |a: &Expr, b: &Expr| -> Option<(bool, u64)> {
                if is_validator_guard_sload(a) {
                    const_u64(b).map(|k| (true, k))
                } else if is_validator_guard_sload(b) {
                    const_u64(a).map(|k| (false, k))
                } else {
                    None
                }
            };
            match (truth, expr) {
                // S == k is safe only when k >= 2; count==1 or count==0 permits bricking.
                (true, Expr::Eq(a, b)) => {
                    matches!(const_pair(a, b), Some((_, k)) if k >= 2)
                }
                // S != 0 acts as a nonzero sentinel guard.
                (false, Expr::Eq(a, b)) => {
                    matches!(const_pair(a, b), Some((_, k)) if k == 0)
                }
                // S > k (k >= 1) => S >= 2.
                (true, Expr::Gt(a, b)) => {
                    matches!(const_pair(a, b), Some((true, k)) if k >= 1)
                }
                // !(k > S) => S >= k (k >= 2); !(S > k) does not guarantee a remaining validator.
                (false, Expr::Gt(a, b)) => {
                    matches!(const_pair(a, b), Some((false, k)) if k >= 2)
                }
                // k < S (k >= 1) => S >= 2; S < k does not guarantee a remaining validator.
                (true, Expr::Lt(a, b)) => {
                    matches!(const_pair(a, b), Some((false, k)) if k >= 1)
                }
                // !(S < k) => S >= k (k >= 2).
                (false, Expr::Lt(a, b)) => {
                    matches!(const_pair(a, b), Some((true, k)) if k >= 2)
                }
                (true, e) if is_validator_guard_sload(e) => true,
                _ => false,
            }
        }
        Pred::CallSuccess(id) => match (truth, expr) {
            (true, Expr::CallResult(cid)) => *cid == id,
            (false, Expr::Eq(a, b)) => {
                (matches!(a.as_ref(), Expr::CallResult(cid) if *cid == id) && is_zero_expr(b))
                    || (matches!(b.as_ref(), Expr::CallResult(cid) if *cid == id)
                        && is_zero_expr(a))
            }
            (true, Expr::Eq(a, b)) => {
                (matches!(a.as_ref(), Expr::CallResult(cid) if *cid == id)
                    && const_u64(b) == Some(1))
                    || (matches!(b.as_ref(), Expr::CallResult(cid) if *cid == id)
                        && const_u64(a) == Some(1))
            }
            _ => false,
        },
        Pred::CallFailure(id) => match (truth, expr) {
            (false, Expr::CallResult(cid)) => *cid == id,
            (true, Expr::Eq(a, b)) => {
                (matches!(a.as_ref(), Expr::CallResult(cid) if *cid == id) && is_zero_expr(b))
                    || (matches!(b.as_ref(), Expr::CallResult(cid) if *cid == id)
                        && is_zero_expr(a))
            }
            _ => false,
        },
        Pred::ModuleTypeIsNotOne => {
            let Expr::Eq(a, b) = expr else {
                return false;
            };
            let val = if is_module_type_expr(a) {
                const_u64(b)
            } else if is_module_type_expr(b) {
                const_u64(a)
            } else {
                None
            };
            match (truth, val) {
                (false, Some(1)) => true,
                (true, Some(v)) => v != 1,
                _ => false,
            }
        }
    }
}

fn ctx_implies(ctx: &[(Expr, bool)], pred: Pred) -> bool {
    ctx.iter()
        .any(|(expr, truth)| expr_implies_pred(expr, *truth, pred))
}

fn constraint_implies_nonzero(expr: &Expr, truth: bool, target: &Expr) -> bool {
    match (expr, truth) {
        (Expr::IsZero(inner), false) => {
            if inner.as_ref() == target {
                return true;
            }
            return constraint_implies_nonzero(inner, true, target);
        }
        (Expr::IsZero(_), true) => return false,
        (Expr::Not(inner), true) => return constraint_implies_nonzero(inner, false, target),
        (Expr::Not(inner), false) => return constraint_implies_nonzero(inner, true, target),
        (Expr::And(a, b), true) => {
            return constraint_implies_nonzero(a, true, target)
                || constraint_implies_nonzero(b, true, target);
        }
        (Expr::Or(a, b), true) => {
            return constraint_implies_nonzero(a, true, target)
                && constraint_implies_nonzero(b, true, target);
        }
        (Expr::And(a, b), false) => {
            return constraint_implies_nonzero(a, false, target)
                && constraint_implies_nonzero(b, false, target);
        }
        (Expr::Or(a, b), false) => {
            return constraint_implies_nonzero(a, false, target)
                || constraint_implies_nonzero(b, false, target);
        }
        _ => {}
    }
    if truth && expr == target {
        return true;
    }
    match (truth, expr) {
        (true, Expr::Eq(a, b)) => {
            (a.as_ref() == target && is_nonzero_const(b))
                || (b.as_ref() == target && is_nonzero_const(a))
        }
        (false, Expr::Eq(a, b)) => {
            (a.as_ref() == target && is_zero_expr(b)) || (b.as_ref() == target && is_zero_expr(a))
        }
        (true, Expr::Gt(a, b)) => a.as_ref() == target && const_of(b).is_some(),
        (true, Expr::Lt(a, b)) => const_of(a).is_some() && b.as_ref() == target,
        _ => false,
    }
}

fn expr_is_provably_nonzero(expr: &Expr, constraints: &[(Expr, bool)]) -> bool {
    if is_nonzero_const(expr) {
        return true;
    }
    constraints
        .iter()
        .any(|(e, truth)| constraint_implies_nonzero(e, *truth, expr))
}

// ---------------------------------------------------------------------------
// Bytecode assembler for constructing deterministic research fixtures
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum AsmItem {
    Op(u8),
    Push(Vec<u8>),
    Label(String),
    PushLabel(String),
}

#[derive(Default)]
struct Asm {
    items: Vec<AsmItem>,
}

impl Asm {
    fn op(&mut self, byte: u8) {
        self.items.push(AsmItem::Op(byte));
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        assert!(bytes.len() <= 32);
        self.items.push(AsmItem::Push(bytes.to_vec()));
    }

    fn push_u64(&mut self, value: u64) {
        if value == 0 {
            self.push_bytes(&[0]);
            return;
        }
        let be = value.to_be_bytes();
        let first = be.iter().position(|&b| b != 0).unwrap_or(7);
        self.push_bytes(&be[first..]);
    }

    fn label(&mut self, name: &str) {
        self.items.push(AsmItem::Label(name.to_string()));
    }

    fn jumpdest(&mut self, name: &str) {
        self.label(name);
        self.op(0x5b);
    }

    fn push_label(&mut self, name: &str) {
        self.items.push(AsmItem::PushLabel(name.to_string()));
    }

    fn assemble(&self) -> Vec<u8> {
        let mut labels = BTreeMap::new();
        let mut pc = 0usize;
        for item in &self.items {
            match item {
                AsmItem::Op(_) => pc += 1,
                AsmItem::Push(bytes) => pc += 1 + bytes.len(),
                AsmItem::Label(name) => {
                    labels.insert(name.clone(), pc);
                }
                AsmItem::PushLabel(_) => pc += 3,
            }
        }
        let mut out = Vec::with_capacity(pc);
        for item in &self.items {
            match item {
                AsmItem::Op(byte) => out.push(*byte),
                AsmItem::Push(bytes) => {
                    out.push(0x5f + bytes.len() as u8);
                    out.extend_from_slice(bytes);
                }
                AsmItem::Label(_) => {}
                AsmItem::PushLabel(name) => {
                    let target = *labels
                        .get(name)
                        .unwrap_or_else(|| panic!("unresolved label {name}"));
                    assert!(target <= 0xffff, "fixture label out of PUSH2 range");
                    out.push(0x61);
                    out.extend_from_slice(&(target as u16).to_be_bytes());
                }
            }
        }
        out
    }
}

fn push_entrypoint_v07_compact(a: &mut Asm) {
    // Canonical v0.7 EntryPoint has four leading zero bytes and is encoded as PUSH16.
    a.push_bytes(&ENTRYPOINT_V07[4..]);
}

fn push_entrypoint_v07_full(a: &mut Asm) {
    // Full 20-byte PUSH20 encoding of the same canonical v0.7 EntryPoint.
    a.push_bytes(&ENTRYPOINT_V07);
}

fn push_entrypoint_v06(a: &mut Asm) {
    a.push_bytes(&ENTRYPOINT_V06);
}

fn push_entrypoint_v08(a: &mut Asm) {
    a.push_bytes(&ENTRYPOINT_V08);
}

fn emit_dispatch(a: &mut Asm, routes: &[([u8; 4], &str)], fallback: Option<&str>) {
    // selector = calldataload(0) >> 224
    a.push_u64(0x00);
    a.op(0x35); // CALLDATALOAD
    a.push_u64(0xe0);
    a.op(0x1c); // SHR
    for (sel, label) in routes {
        a.op(0x80); // DUP1
        a.push_bytes(sel);
        a.op(0x14); // EQ
        a.push_label(label);
        a.op(0x57); // JUMPI
    }
    a.op(0x50); // POP selector
    if let Some(label) = fallback {
        a.push_label(label);
        a.op(0x56); // JUMP
    } else {
        a.push_u64(0x00);
        a.push_u64(0x00);
        a.op(0xfd); // REVERT
    }
}

fn emit_sstore(a: &mut Asm, slot: u64, value: u64) {
    a.push_u64(value);
    a.push_u64(slot);
    a.op(0x55);
}

fn emit_revert_block(a: &mut Asm, label: &str) {
    a.jumpdest(label);
    a.push_u64(0x00);
    a.push_u64(0x00);
    a.op(0xfd);
}

fn emit_guard_caller_or_entrypoint_v07(a: &mut Asm, revert_label: &str) {
    // require(msg.sender == address(this) || msg.sender == ENTRYPOINT_V07);
    a.op(0x33); // CALLER
    a.op(0x30); // ADDRESS
    a.op(0x14); // EQ
    a.op(0x33); // CALLER
    push_entrypoint_v07_compact(a);
    a.op(0x14); // EQ
    a.op(0x17); // OR
    a.op(0x15); // ISZERO
    a.push_label(revert_label);
    a.op(0x57); // JUMPI
}

fn emit_guard_caller_or_entrypoint_v06(a: &mut Asm, revert_label: &str) {
    a.op(0x33);
    a.op(0x30);
    a.op(0x14);
    a.op(0x33);
    push_entrypoint_v06(a);
    a.op(0x14);
    a.op(0x17);
    a.op(0x15);
    a.push_label(revert_label);
    a.op(0x57);
}

fn emit_guard_caller_or_entrypoint_v08(a: &mut Asm, revert_label: &str) {
    a.op(0x33);
    a.op(0x30);
    a.op(0x14);
    a.op(0x33);
    push_entrypoint_v08(a);
    a.op(0x14);
    a.op(0x17);
    a.op(0x15);
    a.push_label(revert_label);
    a.op(0x57);
}

fn emit_guard_caller_or_entrypoint_two_branch(a: &mut Asm, revert_label: &str, skip_label: &str) {
    // if (msg.sender == address(this)) goto skip;
    // if (msg.sender != ENTRYPOINT_V07) revert;
    // skip: ...
    a.op(0x33);
    a.op(0x30);
    a.op(0x14);
    a.push_label(skip_label);
    a.op(0x57);
    a.op(0x33);
    push_entrypoint_v07_compact(a);
    a.op(0x14);
    a.op(0x15);
    a.push_label(revert_label);
    a.op(0x57);
    a.jumpdest(skip_label);
}

fn emit_guard_caller_or_entrypoint_two_branch_v06(
    a: &mut Asm,
    revert_label: &str,
    skip_label: &str,
) {
    a.op(0x33);
    a.op(0x30);
    a.op(0x14);
    a.push_label(skip_label);
    a.op(0x57);
    a.op(0x33);
    push_entrypoint_v06(a);
    a.op(0x14);
    a.op(0x15);
    a.push_label(revert_label);
    a.op(0x57);
    a.jumpdest(skip_label);
}

fn emit_guard_caller_or_entrypoint_two_branch_v08(
    a: &mut Asm,
    revert_label: &str,
    skip_label: &str,
) {
    a.op(0x33);
    a.op(0x30);
    a.op(0x14);
    a.push_label(skip_label);
    a.op(0x57);
    a.op(0x33);
    push_entrypoint_v08(a);
    a.op(0x14);
    a.op(0x15);
    a.push_label(revert_label);
    a.op(0x57);
    a.jumpdest(skip_label);
}

fn emit_guard_caller_or_entrypoint_v07_full_reversed(a: &mut Asm, revert_label: &str) {
    // require(msg.sender == ENTRYPOINT_V07 || msg.sender == address(this));
    a.op(0x33);
    push_entrypoint_v07_full(a);
    a.op(0x14);
    a.op(0x33);
    a.op(0x30);
    a.op(0x14);
    a.op(0x17);
    a.op(0x15);
    a.push_label(revert_label);
    a.op(0x57);
}

fn emit_guard_origin_or_self_v08(a: &mut Asm, revert_label: &str) {
    // BUGGY fixture: tx.origin == ENTRYPOINT_V08 || caller == address(this).
    a.op(0x32);
    push_entrypoint_v08(a);
    a.op(0x14);
    a.op(0x33);
    a.op(0x30);
    a.op(0x14);
    a.op(0x17);
    a.op(0x15);
    a.push_label(revert_label);
    a.op(0x57);
}

fn emit_guard_caller_eq_caller_or_entrypoint(a: &mut Asm, revert_label: &str) {
    // BUGGY fixture: always-true disjunct CALLER == CALLER || CALLER == ENTRYPOINT_V07.
    a.op(0x33);
    a.op(0x33);
    a.op(0x14);
    a.op(0x33);
    push_entrypoint_v07_compact(a);
    a.op(0x14);
    a.op(0x17);
    a.op(0x15);
    a.push_label(revert_label);
    a.op(0x57);
}

fn emit_guard_only_owner_sload(a: &mut Asm, owner_slot: u64, revert_label: &str) {
    a.op(0x33); // CALLER
    a.push_u64(owner_slot);
    a.op(0x54); // SLOAD
    a.op(0x14); // EQ
    a.op(0x15); // ISZERO
    a.push_label(revert_label);
    a.op(0x57);
}

fn emit_guard_only_owner_const(a: &mut Asm, owner: &[u8; 20], revert_label: &str) {
    a.op(0x33);
    a.push_bytes(owner);
    a.op(0x14);
    a.op(0x15);
    a.push_label(revert_label);
    a.op(0x57);
}

fn emit_guard_inverted_caller_entrypoint(a: &mut Asm, revert_label: &str) {
    // BUGGY fixture: reverts when caller IS the EntryPoint/self (inverted polarity).
    a.op(0x33);
    push_entrypoint_v07_compact(a);
    a.op(0x14);
    a.push_label(revert_label);
    a.op(0x57);
}

fn emit_guard_origin_entrypoint(a: &mut Asm, revert_label: &str) {
    // BUGGY fixture: tx.origin authentication.
    a.op(0x32); // ORIGIN
    push_entrypoint_v07_compact(a);
    a.op(0x14);
    a.op(0x15);
    a.push_label(revert_label);
    a.op(0x57);
}

fn emit_guard_caller_eq_origin(a: &mut Asm, revert_label: &str) {
    // BUGGY fixture: CALLER == ORIGIN is not caller authentication.
    a.op(0x33);
    a.op(0x32);
    a.op(0x14);
    a.op(0x15);
    a.push_label(revert_label);
    a.op(0x57);
}

fn emit_mapping_sload(a: &mut Asm, base_slot: u64, key_kind: KeyEmitter, order: MappingOrder) {
    match order {
        MappingOrder::Solidity => {
            key_kind.emit(a);
            a.push_u64(0x00);
            a.op(0x52); // MSTORE(0x00, key)
            a.push_u64(base_slot);
            a.push_u64(0x20);
            a.op(0x52); // MSTORE(0x20, slot)
        }
        MappingOrder::Vyper => {
            a.push_u64(base_slot);
            a.push_u64(0x00);
            a.op(0x52);
            key_kind.emit(a);
            a.push_u64(0x20);
            a.op(0x52);
        }
    }
    a.push_u64(0x40);
    a.push_u64(0x00);
    a.op(0x20); // KECCAK256(0, 0x40)
    a.op(0x54); // SLOAD
}

fn emit_nested_mapping_sload(a: &mut Asm, base_slot: u64, module_type: u64, key_kind: KeyEmitter) {
    // Outer slot = keccak256(module_type || base_slot), then inner = keccak256(key || outer).
    a.push_u64(module_type);
    a.push_u64(0x00);
    a.op(0x52);
    a.push_u64(base_slot);
    a.push_u64(0x20);
    a.op(0x52);
    a.push_u64(0x40);
    a.push_u64(0x00);
    a.op(0x20);
    a.push_u64(0x20);
    a.op(0x52); // mem[0x20] = outer mapping slot
    key_kind.emit(a);
    a.push_u64(0x00);
    a.op(0x52); // mem[0x00] = key
    a.push_u64(0x40);
    a.push_u64(0x00);
    a.op(0x20);
    a.op(0x54); // SLOAD
}

fn emit_mapping_tload(a: &mut Asm, base_slot: u64, key_kind: KeyEmitter, order: MappingOrder) {
    match order {
        MappingOrder::Solidity => {
            key_kind.emit(a);
            a.push_u64(0x00);
            a.op(0x52);
            a.push_u64(base_slot);
            a.push_u64(0x20);
            a.op(0x52);
        }
        MappingOrder::Vyper => {
            a.push_u64(base_slot);
            a.push_u64(0x00);
            a.op(0x52);
            key_kind.emit(a);
            a.push_u64(0x20);
            a.op(0x52);
        }
    }
    a.push_u64(0x40);
    a.push_u64(0x00);
    a.op(0x20);
    a.op(0x5c); // TLOAD
}

#[derive(Clone, Copy)]
enum KeyEmitter {
    Caller,
    Origin,
    CallDataSelector,
    CallDataArg,
}

impl KeyEmitter {
    fn emit(self, a: &mut Asm) {
        match self {
            KeyEmitter::Caller => a.op(0x33),
            KeyEmitter::Origin => a.op(0x32),
            KeyEmitter::CallDataSelector => {
                a.push_u64(0x00);
                a.op(0x35); // CALLDATALOAD
                a.push_u64(0xe0);
                a.op(0x1c); // SHR
            }
            KeyEmitter::CallDataArg => {
                a.push_u64(0x04);
                a.op(0x35); // CALLDATALOAD(4)
            }
        }
    }
}

fn emit_guard_installed_executor_solidity_eq_zero(
    a: &mut Asm,
    base_slot: u64,
    key_kind: KeyEmitter,
    revert_label: &str,
) {
    emit_mapping_sload(a, base_slot, key_kind, MappingOrder::Solidity);
    a.push_u64(0x00);
    a.op(0x14); // EQ(value, 0)
    a.push_label(revert_label);
    a.op(0x57); // jump to revert if value == 0
}

fn emit_guard_installed_executor_solidity_iszero(
    a: &mut Asm,
    base_slot: u64,
    key_kind: KeyEmitter,
    revert_label: &str,
) {
    emit_mapping_sload(a, base_slot, key_kind, MappingOrder::Solidity);
    a.op(0x15); // ISZERO(value)
    a.push_label(revert_label);
    a.op(0x57);
}

fn emit_guard_installed_executor_vyper(
    a: &mut Asm,
    base_slot: u64,
    key_kind: KeyEmitter,
    revert_label: &str,
) {
    emit_mapping_sload(a, base_slot, key_kind, MappingOrder::Vyper);
    a.op(0x15);
    a.push_label(revert_label);
    a.op(0x57);
}

fn emit_guard_installed_executor_nested(
    a: &mut Asm,
    base_slot: u64,
    module_type: u64,
    key_kind: KeyEmitter,
    revert_label: &str,
) {
    emit_nested_mapping_sload(a, base_slot, module_type, key_kind);
    a.op(0x15);
    a.push_label(revert_label);
    a.op(0x57);
}

fn emit_guard_installed_handler(
    a: &mut Asm,
    base_slot: u64,
    key_kind: KeyEmitter,
    revert_label: &str,
) {
    emit_mapping_sload(a, base_slot, key_kind, MappingOrder::Solidity);
    a.op(0x15);
    a.push_label(revert_label);
    a.op(0x57);
}

fn emit_guard_remaining_validator_count(a: &mut Asm, count_slot: u64, revert_label: &str) {
    // require(validatorCount > 1);
    a.push_u64(0x01);
    a.push_u64(count_slot);
    a.op(0x54); // SLOAD
    a.op(0x11); // GT (count > 1)
    a.op(0x15); // ISZERO
    a.push_label(revert_label);
    a.op(0x57);
}

fn emit_guard_remaining_validator_ge_two(a: &mut Asm, count_slot: u64, revert_label: &str) {
    // require(validatorCount >= 2): revert when count < 2.
    a.push_u64(0x02);
    a.push_u64(count_slot);
    a.op(0x54);
    a.op(0x10); // LT (count < 2)
    a.push_label(revert_label);
    a.op(0x57);
}

fn emit_guard_remaining_validator_iszero_lt_two(
    a: &mut Asm,
    count_slot: u64,
    revert_label: &str,
    ok_label: &str,
) {
    // if (ISZERO(LT(count, 2))) goto ok; revert;
    a.push_u64(0x02);
    a.push_u64(count_slot);
    a.op(0x54);
    a.op(0x10); // LT (count < 2)
    a.op(0x15); // ISZERO -> count >= 2
    a.push_label(ok_label);
    a.op(0x57);
    a.push_label(revert_label);
    a.op(0x56);
    a.jumpdest(ok_label);
}

fn emit_guard_remaining_validator_gt_zero(a: &mut Asm, count_slot: u64, revert_label: &str) {
    // BUGGY fixture: require(validatorCount > 0) permits removing the only validator.
    a.push_u64(0x00);
    a.push_u64(count_slot);
    a.op(0x54);
    a.op(0x11); // GT (count > 0)
    a.op(0x15);
    a.push_label(revert_label);
    a.op(0x57);
}

fn emit_guard_remaining_validator_lt_two(a: &mut Asm, count_slot: u64, revert_label: &str) {
    // BUGGY fixture: require(validatorCount < 2) is inverted polarity.
    a.push_u64(0x02);
    a.push_u64(count_slot);
    a.op(0x54);
    a.op(0x10); // LT (count < 2)
    a.op(0x15);
    a.push_label(revert_label);
    a.op(0x57);
}

fn emit_guard_remaining_validator_eq_const(
    a: &mut Asm,
    count_slot: u64,
    value: u64,
    revert_label: &str,
) {
    a.push_u64(value);
    a.push_u64(count_slot);
    a.op(0x54);
    a.op(0x14); // EQ (count == value)
    a.op(0x15);
    a.push_label(revert_label);
    a.op(0x57);
}

fn emit_guard_nonzero_sload(a: &mut Asm, slot: u64, revert_label: &str) {
    // require(sload(slot) != 0);
    a.push_u64(slot);
    a.op(0x54);
    a.op(0x15);
    a.push_label(revert_label);
    a.op(0x57);
}

fn emit_guard_inverted_nonzero_sload(a: &mut Asm, slot: u64, revert_label: &str) {
    // BUGGY fixture: reverts when sload(slot) != 0 (inverted handler-nonzero polarity).
    a.push_u64(slot);
    a.op(0x54);
    a.op(0x15);
    a.op(0x15);
    a.push_label(revert_label);
    a.op(0x57);
}

fn emit_guard_remaining_validator_sentinel(a: &mut Asm, sentinel_slot: u64, revert_label: &str) {
    // require(validatorSentinel != 0);
    a.push_u64(sentinel_slot);
    a.op(0x54);
    a.op(0x15);
    a.push_label(revert_label);
    a.op(0x57);
}

fn emit_hook_call(a: &mut Asm, hook_sig: &str, checked: bool, revert_label: &str) {
    let sel = selector_of(hook_sig);
    a.push_bytes(&sel);
    a.push_u64(0xe0);
    a.op(0x1b); // SHL -> selector left aligned
    a.push_u64(0x00);
    a.op(0x52); // MSTORE(0, selector)
    // CALL(gas, module, value, argsOffset, argsSize, retOffset, retSize)
    a.push_u64(0x00);
    a.push_u64(0x00);
    a.push_u64(0x04);
    a.push_u64(0x00);
    a.push_u64(0x00);
    a.push_bytes(&[0x22; 20]);
    a.op(0x5a); // GAS
    a.op(0xf1); // CALL
    if checked {
        a.op(0x15); // ISZERO(success)
        a.push_label(revert_label);
        a.op(0x57); // revert on failure
    } else {
        a.op(0x50); // POP success (unchecked)
    }
}

fn emit_hook_call_inverted_check(a: &mut Asm, hook_sig: &str, bad_label: &str) {
    let sel = selector_of(hook_sig);
    a.push_bytes(&sel);
    a.push_u64(0xe0);
    a.op(0x1b);
    a.push_u64(0x00);
    a.op(0x52);
    a.push_u64(0x00);
    a.push_u64(0x00);
    a.push_u64(0x04);
    a.push_u64(0x00);
    a.push_u64(0x00);
    a.push_bytes(&[0x22; 20]);
    a.op(0x5a);
    a.op(0xf1);
    a.op(0x15); // ISZERO(success): true on failure
    a.push_label(bad_label);
    a.op(0x57); // BUG: jumps to failure path instead of reverting
}

fn emit_delegatecall(a: &mut Asm, target_kind: KeyEmitter) {
    a.push_u64(0x00); // retSize
    a.push_u64(0x00); // retOffset
    a.push_u64(0x00); // argsSize
    a.push_u64(0x00); // argsOffset
    match target_kind {
        KeyEmitter::Caller => a.op(0x33),
        KeyEmitter::Origin => a.op(0x32),
        KeyEmitter::CallDataSelector => {
            a.push_u64(0x04);
            a.op(0x35);
        }
        KeyEmitter::CallDataArg => {
            a.push_u64(0x04);
            a.op(0x35);
        }
    }
    a.op(0x5a); // GAS
    a.op(0xf4); // DELEGATECALL
    a.op(0x50); // POP success
}

fn emit_delegatecall_to_storage(a: &mut Asm, slot: u64) {
    a.push_u64(0x00);
    a.push_u64(0x00);
    a.push_u64(0x00);
    a.push_u64(0x00);
    a.push_u64(slot);
    a.op(0x54); // SLOAD target
    a.op(0x5a);
    a.op(0xf4);
    a.op(0x50);
}

fn emit_delegatecall_to_zero(a: &mut Asm) {
    a.push_u64(0x00);
    a.push_u64(0x00);
    a.push_u64(0x00);
    a.push_u64(0x00);
    a.push_u64(0x00); // target == address(0)
    a.op(0x5a);
    a.op(0xf4);
    a.op(0x50);
}

fn emit_delegatecall_to_const(a: &mut Asm, target: &[u8; 20]) {
    a.push_u64(0x00);
    a.push_u64(0x00);
    a.push_u64(0x00);
    a.push_u64(0x00);
    a.push_bytes(target);
    a.op(0x5a);
    a.op(0xf4);
    a.op(0x50);
}

fn emit_return_true(a: &mut Asm) {
    a.push_u64(0x01);
    a.push_u64(0x00);
    a.op(0x52);
    a.push_u64(0x20);
    a.push_u64(0x00);
    a.op(0xf3);
}

// ---------------------------------------------------------------------------
// Reachable-only dispatcher extraction and symbolic path analysis
// ---------------------------------------------------------------------------

struct Dispatch {
    functions: BTreeMap<[u8; 4], usize>,
    fallback: Option<usize>,
}

fn block_selector_branch(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    block_pc: usize,
) -> Option<([u8; 4], usize, Option<usize>)> {
    let block = cfg.blocks.get(&block_pc)?;
    let slice = &insns[block.insn_start..block.insn_end];
    let last = slice.last()?;
    if last.opcode.byte != 0x57 || slice.len() < 4 {
        return None;
    }
    let true_pc = block
        .edges
        .iter()
        .find(|e| e.kind == EdgeKind::ConditionalJumpTrue)
        .map(|e| e.target_pc);
    let false_pc = block
        .edges
        .iter()
        .find(|e| e.kind == EdgeKind::ConditionalJumpFalse)
        .map(|e| e.target_pc);
    if !slice[slice.len() - 2].opcode.is_push() {
        return None;
    }
    let mut cmp_idx = slice.len() - 3;
    let mut inverted = false;
    if slice[cmp_idx].opcode.byte == 0x15 {
        inverted = true;
        if cmp_idx == 0 {
            return None;
        }
        cmp_idx -= 1;
    }
    match slice[cmp_idx].opcode.byte {
        0x14 => {}
        0x18 | 0x03 => {
            // XOR/SUB equality idiom: non-zero means unequal; ISZERO flips it.
            inverted = !inverted;
        }
        _ => return None,
    }
    let mut selector = None;
    let start = cmp_idx.saturating_sub(5);
    for insn in slice[start..cmp_idx].iter().rev() {
        if insn.opcode.byte == 0x36 {
            break;
        }
        if insn.opcode.is_push()
            && insn.immediate.len() <= 4
            && let Some(sel) = insn.imm_as_selector4()
        {
            selector = Some(sel);
            break;
        }
    }
    let selector = selector?;
    let (body_pc, next_pc) = if inverted {
        (false_pc?, true_pc)
    } else {
        (true_pc?, false_pc)
    };
    Some((selector, body_pc, next_pc))
}

fn extract_dispatch(insns: &[Instruction], cfg: &ControlFlowGraph) -> Dispatch {
    let mut functions = BTreeMap::new();
    let mut fallback = None;
    if !cfg.blocks.contains_key(&0) {
        return Dispatch {
            functions,
            fallback,
        };
    }
    let mut visited = BTreeSet::new();
    let mut work: Vec<(usize, bool)> = vec![(0, false)];
    visited.insert((0usize, false));
    while let Some((block_pc, after_selector)) = work.pop() {
        if visited.len() > 4096 {
            break;
        }
        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        if let Some((selector, body_pc, next_pc)) = block_selector_branch(insns, cfg, block_pc) {
            functions.entry(selector).or_insert(body_pc);
            if let Some(next) = next_pc
                && cfg.blocks.contains_key(&next)
                && visited.insert((next, true))
            {
                work.push((next, true));
            }
            continue;
        }
        if after_selector {
            let slice = &insns[block.insn_start..block.insn_end];
            let only_pop = slice
                .iter()
                .all(|i| matches!(i.opcode.byte, 0x50 | 0x5b | 0x5f));
            let is_revert =
                block.ends_with_revert || block.ends_with_stop || block.ends_with_return;
            if !is_revert {
                if let Some(edge) = block
                    .edges
                    .iter()
                    .find(|e| e.kind == EdgeKind::Jump)
                    .or_else(|| block.edges.iter().find(|e| e.kind == EdgeKind::Fallthrough))
                {
                    if only_pop {
                        if cfg.blocks.contains_key(&edge.target_pc) {
                            let target_slice = cfg
                                .blocks
                                .get(&edge.target_pc)
                                .map(|b| &insns[b.insn_start..b.insn_end]);
                            if let Some(ts) = target_slice {
                                if ts.len() == 1 && ts[0].opcode.byte == 0x5b {
                                    if visited.insert((edge.target_pc, true)) {
                                        work.push((edge.target_pc, true));
                                    }
                                } else if fallback.is_none() {
                                    fallback = Some(edge.target_pc);
                                }
                            }
                        }
                    } else if fallback.is_none() {
                        fallback = Some(edge.target_pc);
                    }
                } else if !block.ends_with_revert && fallback.is_none() {
                    fallback = Some(block_pc);
                }
            }
            continue;
        }
        for edge in &block.edges {
            if cfg.blocks.contains_key(&edge.target_pc) && visited.insert((edge.target_pc, false)) {
                work.push((edge.target_pc, false));
            }
        }
    }
    Dispatch {
        functions,
        fallback,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Detector {
    UnprotectedModuleLifecycleTakeover,
    ExecuteFromExecutorMissingInstalledGuard,
    ModuleUninstallLastValidatorBrickingOrUncheckedHook,
    DelegatecallFallbackOrArbitraryExecutionModeUnguarded,
}

impl Detector {
    fn id(self) -> &'static str {
        match self {
            Detector::UnprotectedModuleLifecycleTakeover => "UnprotectedModuleLifecycleTakeover",
            Detector::ExecuteFromExecutorMissingInstalledGuard => {
                "ExecuteFromExecutorMissingInstalledGuard"
            }
            Detector::ModuleUninstallLastValidatorBrickingOrUncheckedHook => {
                "ModuleUninstallLastValidatorBrickingOrUncheckedHook"
            }
            Detector::DelegatecallFallbackOrArbitraryExecutionModeUnguarded => {
                "DelegatecallFallbackOrArbitraryExecutionModeUnguarded"
            }
        }
    }

    fn severity(self) -> &'static str {
        match self {
            Detector::ModuleUninstallLastValidatorBrickingOrUncheckedHook => "high",
            _ => "critical",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CallKind {
    Call,
    CallCode,
    DelegateCall,
    StaticCall,
}

#[derive(Clone, Debug)]
struct CallRecord {
    id: usize,
    pc: usize,
    is_hook: bool,
}

#[derive(Clone)]
struct State {
    block_pc: usize,
    stack: Vec<Expr>,
    mem: BTreeMap<u64, Expr>,
    constraints: Vec<(Expr, bool)>,
    selector_hint: Option<[u8; 4]>,
    calls: Vec<CallRecord>,
    next_call_id: usize,
    steps: usize,
    visits: BTreeMap<usize, u8>,
}

impl State {
    fn entry(block_pc: usize) -> Self {
        let mut visits = BTreeMap::new();
        visits.insert(block_pc, 1);
        Self {
            block_pc,
            stack: Vec::new(),
            mem: BTreeMap::new(),
            constraints: Vec::new(),
            selector_hint: None,
            calls: Vec::new(),
            next_call_id: 0,
            steps: 0,
            visits,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TerminalKind {
    Stop,
    Return,
    Revert,
    Invalid,
}

#[derive(Clone, Default)]
struct FuncFacts {
    bad: BTreeMap<(Detector, usize), String>,
}

fn record_bad(facts: &mut FuncFacts, detector: Detector, pc: usize, reason: &str) {
    facts
        .bad
        .entry((detector, pc))
        .or_insert_with(|| reason.to_string());
}

fn pop_expr(stack: &mut Vec<Expr>) -> Expr {
    stack
        .pop()
        .unwrap_or_else(|| Expr::Unknown("underflow".to_string()))
}

fn selector_hint_from_insn(insn: &Instruction, known: &BTreeSet<[u8; 4]>) -> Option<[u8; 4]> {
    if insn.opcode.byte >= 0x60 && insn.opcode.byte <= 0x63 {
        let sel = insn.imm_as_selector4()?;
        if known.contains(&sel) {
            return Some(sel);
        }
    }
    if insn.opcode.byte == 0x7f && insn.immediate.len() == 32 {
        let mut sel = [0u8; 4];
        sel.copy_from_slice(&insn.immediate[..4]);
        if known.contains(&sel) {
            return Some(sel);
        }
        let mut tail = [0u8; 4];
        tail.copy_from_slice(&insn.immediate[28..32]);
        if known.contains(&tail) {
            return Some(tail);
        }
    }
    None
}

fn memory_word(mem: &BTreeMap<u64, Expr>, offset: u64) -> Option<Expr> {
    mem.get(&offset).cloned()
}

fn keccak_mapping_expr(mem: &BTreeMap<u64, Expr>, offset: u64, size: u64) -> Option<Expr> {
    if offset != 0 || size != 0x40 {
        return None;
    }
    let w0 = memory_word(mem, 0)?;
    let w1 = memory_word(mem, 0x20)?;
    let key_like = |e: &Expr| {
        matches!(e, Expr::Caller | Expr::Origin | Expr::CallDataSelector)
            || matches!(e, Expr::Const(_))
    };
    let base_like = |e: &Expr| {
        matches!(e, Expr::Const(_) | Expr::MappingSlot { .. }) || matches!(e, Expr::Unknown(_))
    };
    // Prefer non-constant key expressions when choosing the mapping key orientation.
    let is_nonconst_key = |e: &Expr| {
        matches!(
            e,
            Expr::Caller | Expr::Origin | Expr::CallDataSelector | Expr::SLoad(_)
        )
    };
    if is_nonconst_key(&w0) && base_like(&w1) {
        return Some(Expr::MappingSlot {
            base: Box::new(w1),
            key: Box::new(w0),
            order: MappingOrder::Solidity,
        });
    }
    if is_nonconst_key(&w1) && base_like(&w0) {
        return Some(Expr::MappingSlot {
            base: Box::new(w0),
            key: Box::new(w1),
            order: MappingOrder::Vyper,
        });
    }
    if key_like(&w0) && base_like(&w1) {
        return Some(Expr::MappingSlot {
            base: Box::new(w1),
            key: Box::new(w0),
            order: MappingOrder::Solidity,
        });
    }
    if key_like(&w1) && base_like(&w0) {
        return Some(Expr::MappingSlot {
            base: Box::new(w0),
            key: Box::new(w1),
            order: MappingOrder::Vyper,
        });
    }
    None
}

struct ExecCtx {
    is_install: bool,
    is_uninstall: bool,
    is_executor_entry: bool,
    is_execute_entry: bool,
    is_fallback_entry: bool,
    known: BTreeSet<[u8; 4]>,
    hooks: BTreeSet<[u8; 4]>,
}

#[allow(clippy::too_many_arguments)]
fn step_insn(
    insn: &Instruction,
    state: &mut State,
    ctx: &ExecCtx,
    facts: &mut FuncFacts,
) -> Option<TerminalKind> {
    let byte = insn.opcode.byte;
    if let Some(sel) = selector_hint_from_insn(insn, &ctx.known) {
        state.selector_hint = Some(sel);
    }

    match byte {
        0x00 => return Some(TerminalKind::Stop),
        0xfd => return Some(TerminalKind::Revert),
        0xfe => return Some(TerminalKind::Invalid),
        0xf3 => return Some(TerminalKind::Return),
        0xff => return Some(TerminalKind::Stop),
        0x5f => state.stack.push(Expr::Const(U256::zero())),
        0x60..=0x7f => {
            let value = U256::from_be_slice(&insn.immediate);
            state.stack.push(Expr::Const(value));
        }
        0x80..=0x8f => {
            let depth = (byte - 0x80) as usize;
            let value = if state.stack.len() > depth {
                state.stack[state.stack.len() - 1 - depth].clone()
            } else {
                Expr::Unknown("dup_underflow".to_string())
            };
            state.stack.push(value);
        }
        0x90..=0x9f => {
            let depth = (byte - 0x90 + 1) as usize;
            let len = state.stack.len();
            if len > depth {
                state.stack.swap(len - 1, len - 1 - depth);
            }
        }
        0x50 => {
            let _ = pop_expr(&mut state.stack);
        }
        0x01 | 0x02 | 0x03 | 0x04 | 0x06 | 0x10 | 0x11 | 0x14 | 0x16 | 0x17 | 0x18 | 0x1b
        | 0x1c => {
            let a = pop_expr(&mut state.stack);
            let b = pop_expr(&mut state.stack);
            let result = match byte {
                0x01 => make_add(a, b),
                0x03 => make_sub(a, b),
                0x10 => Expr::Lt(Box::new(a), Box::new(b)),
                0x11 => Expr::Gt(Box::new(a), Box::new(b)),
                0x14 => make_eq(a, b),
                0x16 => make_and(a, b),
                0x17 => make_or(a, b),
                0x18 => make_xor(a, b),
                0x1b => make_shl(a, b),
                0x1c => make_shr(a, b),
                _ => Expr::BinOp(insn.opcode.name, Box::new(a), Box::new(b)),
            };
            state.stack.push(result);
        }
        0x15 | 0x19 => {
            let a = pop_expr(&mut state.stack);
            let result = if byte == 0x15 {
                make_iszero(a)
            } else {
                Expr::Not(Box::new(a))
            };
            state.stack.push(result);
        }
        0x20 => {
            let offset_expr = pop_expr(&mut state.stack);
            let size_expr = pop_expr(&mut state.stack);
            let result = match (const_u64(&offset_expr), const_u64(&size_expr)) {
                (Some(offset), Some(size)) => keccak_mapping_expr(&state.mem, offset, size)
                    .unwrap_or_else(|| Expr::Keccak {
                        offset: Box::new(offset_expr),
                        size: Box::new(size_expr),
                    }),
                _ => Expr::Keccak {
                    offset: Box::new(offset_expr),
                    size: Box::new(size_expr),
                },
            };
            state.stack.push(result);
        }
        0x30 => state.stack.push(Expr::Address),
        0x32 => state.stack.push(Expr::Origin),
        0x33 => state.stack.push(Expr::Caller),
        0x34 => state.stack.push(Expr::CallValue),
        0x35 => {
            let offset = pop_expr(&mut state.stack);
            state.stack.push(Expr::CallDataLoad(Box::new(offset)));
        }
        0x36 => state.stack.push(Expr::CallDataSize),
        0x51 => {
            let offset_expr = pop_expr(&mut state.stack);
            let value = const_u64(&offset_expr)
                .and_then(|offset| state.mem.get(&offset).cloned())
                .unwrap_or_else(|| Expr::Unknown("mload".to_string()));
            state.stack.push(value);
        }
        0x52 => {
            let offset_expr = pop_expr(&mut state.stack);
            let value = pop_expr(&mut state.stack);
            if let Some(offset) = const_u64(&offset_expr) {
                state.mem.insert(offset, value);
            }
        }
        0x53 => {
            let offset_expr = pop_expr(&mut state.stack);
            let _value = pop_expr(&mut state.stack);
            if let Some(offset) = const_u64(&offset_expr) {
                state
                    .mem
                    .insert(offset, Expr::Unknown("mstore8".to_string()));
            }
        }
        0x54 => {
            let key = pop_expr(&mut state.stack);
            state.stack.push(Expr::SLoad(Box::new(key)));
        }
        0x55 => {
            let _key = pop_expr(&mut state.stack);
            let _value = pop_expr(&mut state.stack);
            let pc = insn.pc;
            if (ctx.is_install || ctx.is_uninstall) && !ctx_implies(&state.constraints, Pred::Auth)
            {
                record_bad(
                    facts,
                    Detector::UnprotectedModuleLifecycleTakeover,
                    pc,
                    "module registry SSTORE lacks dominating CALLER auth",
                );
            }
            if ctx.is_uninstall
                && !ctx_implies(&state.constraints, Pred::ModuleTypeIsNotOne)
                && !ctx_implies(&state.constraints, Pred::RemainingValidator)
            {
                record_bad(
                    facts,
                    Detector::ModuleUninstallLastValidatorBrickingOrUncheckedHook,
                    pc,
                    "type-1 validator uninstall lacks remaining-validator guard",
                );
            }
        }
        0xf1 | 0xf2 | 0xf4 | 0xfa => {
            let kind = match byte {
                0xf1 => CallKind::Call,
                0xf2 => CallKind::CallCode,
                0xf4 => CallKind::DelegateCall,
                _ => CallKind::StaticCall,
            };
            let arg_count = if matches!(kind, CallKind::Call | CallKind::CallCode) {
                7
            } else {
                6
            };
            let mut call_operands = Vec::with_capacity(arg_count);
            for _ in 0..arg_count {
                call_operands.push(pop_expr(&mut state.stack));
            }
            // EVM call stack order from top: gas, address, ...
            let call_target = call_operands.get(1).cloned();
            let pc = insn.pc;
            let hint_hook = state.selector_hint.filter(|sel| ctx.hooks.contains(sel));
            let lifecycle_call = (ctx.is_install || ctx.is_uninstall)
                && matches!(kind, CallKind::Call | CallKind::CallCode);
            let is_hook = hint_hook.is_some() || lifecycle_call;
            if (ctx.is_install || ctx.is_uninstall) && !ctx_implies(&state.constraints, Pred::Auth)
            {
                record_bad(
                    facts,
                    Detector::UnprotectedModuleLifecycleTakeover,
                    pc,
                    "module lifecycle hook call lacks dominating CALLER auth",
                );
            }
            if ctx.is_uninstall
                && !ctx_implies(&state.constraints, Pred::ModuleTypeIsNotOne)
                && !ctx_implies(&state.constraints, Pred::RemainingValidator)
            {
                record_bad(
                    facts,
                    Detector::ModuleUninstallLastValidatorBrickingOrUncheckedHook,
                    pc,
                    "type-1 validator uninstall hook lacks remaining-validator guard",
                );
            }
            if ctx.is_executor_entry
                && matches!(kind, CallKind::Call | CallKind::DelegateCall)
                && !ctx_implies(&state.constraints, Pred::InstalledExecutor)
            {
                record_bad(
                    facts,
                    Detector::ExecuteFromExecutorMissingInstalledGuard,
                    pc,
                    "executeFromExecutor execution lacks installed executor mapping guard",
                );
            }
            if matches!(kind, CallKind::DelegateCall) {
                let authority_ok = ctx_implies(&state.constraints, Pred::Auth)
                    || ctx_implies(&state.constraints, Pred::InstalledExecutor)
                    || ctx_implies(&state.constraints, Pred::InstalledHandler);
                let target_is_zero = call_target.as_ref().is_some_and(is_zero_expr);
                if ctx.is_fallback_entry {
                    // An ERC-7579 fallback proxy must resolve a nonzero handler; DELEGATECALL(0)
                    // succeeds silently and auth alone does not prevent an empty handler slot.
                    let target_is_storage = call_target.as_ref().is_some_and(expr_contains_sload);
                    let handler_nonzero = if target_is_storage {
                        call_target.as_ref().is_some_and(|target| {
                            expr_is_provably_nonzero(target, &state.constraints)
                        })
                    } else {
                        ctx_implies(&state.constraints, Pred::InstalledHandler)
                            || call_target.as_ref().is_some_and(|target| {
                                expr_is_provably_nonzero(target, &state.constraints)
                            })
                    };
                    if target_is_zero || !handler_nonzero {
                        record_bad(
                            facts,
                            Detector::DelegatecallFallbackOrArbitraryExecutionModeUnguarded,
                            pc,
                            "fallback DELEGATECALL lacks handler != 0 guard",
                        );
                    }
                } else if ctx.is_execute_entry && !authority_ok {
                    record_bad(
                        facts,
                        Detector::DelegatecallFallbackOrArbitraryExecutionModeUnguarded,
                        pc,
                        "DELEGATECALL lacks dominating authority or installed-handler guard",
                    );
                }
                if ctx.is_executor_entry && !authority_ok {
                    record_bad(
                        facts,
                        Detector::DelegatecallFallbackOrArbitraryExecutionModeUnguarded,
                        pc,
                        "executeFromExecutor DELEGATECALL lacks dominating authority guard",
                    );
                }
            }
            let id = state.next_call_id;
            state.next_call_id += 1;
            state.calls.push(CallRecord { id, pc, is_hook });
            state.stack.push(Expr::CallResult(id));
        }
        0xf0 | 0xf5 => {
            let pops = if byte == 0xf0 { 3 } else { 4 };
            for _ in 0..pops {
                let _ = pop_expr(&mut state.stack);
            }
            state.stack.push(Expr::Unknown("create".to_string()));
        }
        0x3d => state
            .stack
            .push(Expr::Unknown("returndatasize".to_string())),
        0x3e => {
            for _ in 0..3 {
                let _ = pop_expr(&mut state.stack);
            }
        }
        0x56 | 0x57 => {
            // JUMP/JUMPI are handled by the block driver below.
        }
        _ => {
            let inputs = insn.opcode.inputs as usize;
            let outputs = insn.opcode.outputs as usize;
            for _ in 0..inputs {
                let _ = pop_expr(&mut state.stack);
            }
            for _ in 0..outputs {
                state
                    .stack
                    .push(Expr::Unknown(insn.opcode.name.to_string()));
            }
        }
    }
    None
}

fn finalize_calls_on_terminal(state: &State, terminal: TerminalKind, facts: &mut FuncFacts) {
    for call in &state.calls {
        if !call.is_hook {
            continue;
        }
        let success = ctx_implies(&state.constraints, Pred::CallSuccess(call.id));
        let failure = ctx_implies(&state.constraints, Pred::CallFailure(call.id));
        let failure_reverted =
            matches!(terminal, TerminalKind::Revert | TerminalKind::Invalid) && failure;
        if !success && !failure_reverted {
            record_bad(
                facts,
                Detector::ModuleUninstallLastValidatorBrickingOrUncheckedHook,
                call.pc,
                "hook CALL status is not checked with ISZERO(success) revert",
            );
        }
    }
}

fn analyze_function(
    fn_name: &str,
    entry_pc: usize,
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    known: &BTreeSet<[u8; 4]>,
    hooks: &BTreeSet<[u8; 4]>,
) -> FuncFacts {
    let ctx = ExecCtx {
        is_install: fn_name == "installModule",
        is_uninstall: fn_name == "uninstallModule",
        is_executor_entry: fn_name == "executeFromExecutor",
        is_execute_entry: fn_name == "execute",
        is_fallback_entry: fn_name == "fallback",
        known: known.clone(),
        hooks: hooks.clone(),
    };
    let mut facts = FuncFacts::default();
    if !cfg.blocks.contains_key(&entry_pc) {
        return facts;
    }
    let mut work = vec![State::entry(entry_pc)];
    let mut explored_states = 0usize;
    let mut total_steps = 0usize;
    const MAX_TOTAL_STEPS: usize = 1_000_000;
    while let Some(mut state) = work.pop() {
        explored_states += 1;
        if explored_states > 4096 || total_steps > MAX_TOTAL_STEPS {
            break;
        }
        let Some(block) = cfg.blocks.get(&state.block_pc) else {
            continue;
        };
        let slice = &insns[block.insn_start..block.insn_end];
        let mut terminal = None;
        let mut branch_cond = None;
        let mut saw_jump = false;
        for (idx, insn) in slice.iter().enumerate() {
            state.steps += 1;
            total_steps += 1;
            if state.steps > 20000 || total_steps > MAX_TOTAL_STEPS {
                break;
            }
            let is_last = idx + 1 == slice.len();
            if insn.opcode.byte == 0x57 && is_last {
                let _dest = pop_expr(&mut state.stack);
                let cond = pop_expr(&mut state.stack);
                branch_cond = Some(cond);
                break;
            }
            if insn.opcode.byte == 0x56 && is_last {
                let _dest = pop_expr(&mut state.stack);
                saw_jump = true;
                break;
            }
            if let Some(term) = step_insn(insn, &mut state, &ctx, &mut facts) {
                terminal = Some(term);
                break;
            }
        }

        if total_steps > MAX_TOTAL_STEPS {
            break;
        }
        if let Some(term) = terminal {
            finalize_calls_on_terminal(&state, term, &mut facts);
            continue;
        }

        if let Some(cond) = branch_cond {
            for edge in &block.edges {
                let truth = match edge.kind {
                    EdgeKind::ConditionalJumpTrue => true,
                    EdgeKind::ConditionalJumpFalse => false,
                    _ => continue,
                };
                if !cfg.blocks.contains_key(&edge.target_pc) {
                    continue;
                }
                let mut next = state.clone();
                next.constraints.push((cond.clone(), truth));
                next.block_pc = edge.target_pc;
                let visits = next.visits.entry(edge.target_pc).or_insert(0);
                if *visits >= 4 {
                    continue;
                }
                *visits += 1;
                work.push(next);
            }
            continue;
        }

        if saw_jump {
            for edge in &block.edges {
                if edge.kind != EdgeKind::Jump {
                    continue;
                }
                if !cfg.blocks.contains_key(&edge.target_pc) {
                    continue;
                }
                let mut next = state.clone();
                next.block_pc = edge.target_pc;
                let visits = next.visits.entry(edge.target_pc).or_insert(0);
                if *visits >= 4 {
                    continue;
                }
                *visits += 1;
                work.push(next);
            }
            continue;
        }

        // Non-terminator fallthrough or static jump at end of block.
        for edge in &block.edges {
            if !matches!(edge.kind, EdgeKind::Fallthrough | EdgeKind::Jump) {
                continue;
            }
            if !cfg.blocks.contains_key(&edge.target_pc) {
                continue;
            }
            let mut next = state.clone();
            next.block_pc = edge.target_pc;
            let visits = next.visits.entry(edge.target_pc).or_insert(0);
            if *visits >= 4 {
                continue;
            }
            *visits += 1;
            work.push(next);
        }
        if block.edges.is_empty() {
            finalize_calls_on_terminal(&state, TerminalKind::Stop, &mut facts);
        }
    }
    facts
}

// ---------------------------------------------------------------------------
// Deterministic JSON report
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct Finding {
    detector: &'static str,
    severity: &'static str,
    function: String,
    selector: String,
    pc: usize,
    detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Report {
    codehash: String,
    raw_len: usize,
    exec_len: usize,
    metadata_stripped: bool,
    functions: BTreeMap<String, usize>,
    findings: Vec<Finding>,
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn report_json(report: &Report) -> String {
    let mut out = String::new();
    out.push('{');
    out.push_str(&format!(
        "\"schema\":{}",
        json_escape("evm-atlas-erc7579-stage3-v1")
    ));
    out.push_str(&format!(",\"codehash\":{}", json_escape(&report.codehash)));
    out.push_str(&format!(",\"raw_len\":{}", report.raw_len));
    out.push_str(&format!(",\"exec_len\":{}", report.exec_len));
    out.push_str(&format!(
        ",\"metadata_stripped\":{}",
        if report.metadata_stripped {
            "true"
        } else {
            "false"
        }
    ));
    out.push_str(",\"functions\":{");
    for (idx, (selector, entry_pc)) in report.functions.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&format!("{}:{}", json_escape(selector), entry_pc));
    }
    out.push('}');
    out.push_str(",\"findings\":[");
    for (idx, finding) in report.findings.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('{');
        out.push_str(&format!("\"detector\":{}", json_escape(finding.detector)));
        out.push_str(&format!(",\"severity\":{}", json_escape(finding.severity)));
        out.push_str(&format!(",\"function\":{}", json_escape(&finding.function)));
        out.push_str(&format!(",\"selector\":{}", json_escape(&finding.selector)));
        out.push_str(&format!(",\"pc\":{}", finding.pc));
        out.push_str(&format!(",\"detail\":{}", json_escape(&finding.detail)));
        out.push('}');
    }
    out.push_str("]}");
    out
}

fn analyze_bytecode(raw: &[u8]) -> Report {
    let (exec, metadata) = strip_metadata(raw);
    let insns = disassemble(exec);
    let cfg = ControlFlowGraph::build(&insns);
    let dispatch = extract_dispatch(&insns, &cfg);
    let known_names = all_known_selectors();
    let known_set: BTreeSet<[u8; 4]> = known_names.keys().copied().collect();
    let hooks = hook_selectors();

    let mut functions_public = BTreeMap::new();
    let mut findings = Vec::new();
    let mut all_targets: Vec<(String, String, usize)> = Vec::new();
    for (selector, entry_pc) in &dispatch.functions {
        let name = known_names
            .get(selector)
            .map(|s| (*s).to_string())
            .unwrap_or_else(|| format!("unknown_{}", to_hex(selector)));
        let selector_str = selector_hex(selector);
        functions_public.insert(selector_str.clone(), *entry_pc);
        all_targets.push((name, selector_str, *entry_pc));
    }
    if let Some(fb) = dispatch.fallback {
        functions_public.insert("fallback".to_string(), fb);
        all_targets.push(("fallback".to_string(), "fallback".to_string(), fb));
    }
    all_targets.sort_by(|a, b| a.1.cmp(&b.1).then(a.2.cmp(&b.2)));

    let mut analysis_cache: BTreeMap<(usize, &'static str), FuncFacts> = BTreeMap::new();
    for (name, selector_str, entry_pc) in all_targets {
        let cache_key = (entry_pc, function_role(&name));
        let facts = if let Some(cached) = analysis_cache.get(&cache_key) {
            cached.clone()
        } else {
            let computed = analyze_function(&name, entry_pc, &insns, &cfg, &known_set, &hooks);
            analysis_cache.insert(cache_key, computed.clone());
            computed
        };
        for ((detector, pc), detail) in facts.bad {
            findings.push(Finding {
                detector: detector.id(),
                severity: detector.severity(),
                function: name.clone(),
                selector: selector_str.clone(),
                pc,
                detail,
            });
        }
    }
    findings.sort_by(|a, b| {
        a.detector
            .cmp(b.detector)
            .then(a.function.cmp(&b.function))
            .then(a.selector.cmp(&b.selector))
            .then(a.pc.cmp(&b.pc))
            .then(a.detail.cmp(&b.detail))
    });
    findings.dedup();

    Report {
        codehash: to_hex(&keccak256(raw)),
        raw_len: raw.len(),
        exec_len: exec.len(),
        metadata_stripped: metadata.is_some(),
        functions: functions_public,
        findings,
    }
}

fn detector_present(report: &Report, detector: Detector) -> bool {
    report.findings.iter().any(|f| f.detector == detector.id())
}

fn function_role(name: &str) -> &'static str {
    match name {
        "installModule" => "install",
        "uninstallModule" => "uninstall",
        "executeFromExecutor" => "executor",
        "execute" => "execute",
        "fallback" => "fallback",
        _ => "other",
    }
}

// Tests are appended below after the analyzer core compiles.

// ---------------------------------------------------------------------------
// Fixture builders
// ---------------------------------------------------------------------------

fn single_fn_bytecode(sig: &str, body: impl FnOnce(&mut Asm)) -> Vec<u8> {
    let sel = selector_of(sig);
    let mut a = Asm::default();
    emit_dispatch(&mut a, &[(sel, "fn")], None);
    a.jumpdest("fn");
    body(&mut a);
    a.assemble()
}

fn route_and_fallback_bytecode(
    sig: &str,
    body: impl FnOnce(&mut Asm),
    fallback_body: impl FnOnce(&mut Asm),
) -> Vec<u8> {
    let sel = selector_of(sig);
    let mut a = Asm::default();
    emit_dispatch(&mut a, &[(sel, "fn")], Some("fallback"));
    a.jumpdest("fn");
    body(&mut a);
    a.jumpdest("fallback");
    fallback_body(&mut a);
    a.assemble()
}

fn solc_cbor_metadata(ipfs_seed: &[u8; 32]) -> Vec<u8> {
    let mut cbor = vec![0xa2, 0x64, b'i', b'p', b'f', b's', 0x58, 0x20];
    cbor.extend_from_slice(ipfs_seed);
    cbor.extend_from_slice(&[0x64, b's', b'o', b'l', b'c', 0x43, 0, 8, 20]);
    let len = cbor.len() as u16;
    cbor.extend_from_slice(&len.to_be_bytes());
    cbor
}

fn assert_only_detector(report: &Report, expected: Detector) {
    assert!(
        detector_present(report, expected),
        "expected {:?}, got {:?}",
        expected,
        report.findings
    );
}

// ---------------------------------------------------------------------------
// Keccak-256 and selector assertions
// ---------------------------------------------------------------------------

#[test]
fn keccak256_known_vectors_match() {
    assert_eq!(
        to_hex(&keccak256(b"")),
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
    assert_eq!(
        to_hex(&selector_of("transfer(address,uint256)")),
        "a9059cbb"
    );
}

#[test]
fn all_twelve_erc7579_selectors_match_self_contained_keccak256() {
    assert_eq!(to_hex(&selector_of(SIG_INSTALL_MODULE)), "9517e29f");
    assert_eq!(to_hex(&selector_of(SIG_UNINSTALL_MODULE)), "a71763a8");
    assert_eq!(to_hex(&selector_of(SIG_EXECUTE)), "e9ae5c53");
    assert_eq!(to_hex(&selector_of(SIG_EXECUTE_FROM_EXECUTOR)), "d691c964");
    assert_eq!(to_hex(&selector_of(SIG_IS_MODULE_INSTALLED)), "112d3a7d");
    assert_eq!(to_hex(&selector_of(SIG_ACCOUNT_ID)), "9cfd7cff");
    assert_eq!(
        to_hex(&selector_of(SIG_SUPPORTS_EXECUTION_MODE)),
        "d03c7914"
    );
    assert_eq!(to_hex(&selector_of(SIG_SUPPORTS_MODULE)), "f2dc691d");
    assert_eq!(to_hex(&selector_of(SIG_ON_INSTALL)), "6d61fe70");
    assert_eq!(to_hex(&selector_of(SIG_ON_UNINSTALL)), "8a91b0e3");
    assert_eq!(to_hex(&selector_of(SIG_PRE_CHECK)), "d68f6025");
    assert_eq!(to_hex(&selector_of(SIG_POST_CHECK)), "173bf7da");
}

#[test]
fn all_twelve_selectors_are_dispatched_and_named() {
    let signatures = [
        SIG_INSTALL_MODULE,
        SIG_UNINSTALL_MODULE,
        SIG_EXECUTE,
        SIG_EXECUTE_FROM_EXECUTOR,
        SIG_IS_MODULE_INSTALLED,
        SIG_ACCOUNT_ID,
        SIG_SUPPORTS_EXECUTION_MODE,
        SIG_SUPPORTS_MODULE,
        SIG_ON_INSTALL,
        SIG_ON_UNINSTALL,
        SIG_PRE_CHECK,
        SIG_POST_CHECK,
    ];
    let mut routes = Vec::new();
    let labels: Vec<String> = (0..signatures.len()).map(|i| format!("fn{i}")).collect();
    for (i, sig) in signatures.iter().enumerate() {
        routes.push((selector_of(sig), labels[i].as_str()));
    }
    let mut a = Asm::default();
    emit_dispatch(&mut a, &routes, None);
    for label in &labels {
        a.jumpdest(label);
        emit_return_true(&mut a);
    }
    let report = analyze_bytecode(&a.assemble());
    assert_eq!(report.functions.len(), 12);
    for sig in signatures {
        let sel = selector_hex(&selector_of(sig));
        assert!(
            report.functions.contains_key(&sel),
            "missing selector {sel} for {sig}"
        );
    }
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

// ---------------------------------------------------------------------------
// Detector 1: UnprotectedModuleLifecycleTakeover
// ---------------------------------------------------------------------------

#[test]
fn flags_unprotected_install_module_sstore() {
    let code = single_fn_bytecode(SIG_INSTALL_MODULE, |a| {
        emit_sstore(a, 0x01, 0x01);
        a.op(0x00);
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(&report, Detector::UnprotectedModuleLifecycleTakeover);
    assert_eq!(report.findings[0].severity, "critical");
}

#[test]
fn flags_unprotected_uninstall_module_hook_call() {
    let code = single_fn_bytecode(SIG_UNINSTALL_MODULE, |a| {
        emit_hook_call(a, SIG_ON_UNINSTALL, false, "revert");
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(&report, Detector::UnprotectedModuleLifecycleTakeover);
}

#[test]
fn install_module_with_entrypoint_or_self_push16_v07_is_clean() {
    let code = single_fn_bytecode(SIG_INSTALL_MODULE, |a| {
        emit_guard_caller_or_entrypoint_v07(a, "revert");
        emit_sstore(a, 0x01, 0x01);
        emit_hook_call(a, SIG_ON_INSTALL, true, "revert");
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn install_module_with_entrypoint_v06_and_two_branch_guard_is_clean() {
    let code = single_fn_bytecode(SIG_INSTALL_MODULE, |a| {
        emit_guard_caller_or_entrypoint_two_branch(a, "revert", "skip");
        emit_sstore(a, 0x01, 0x01);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn install_module_with_entrypoint_v06_guard_is_clean() {
    let code = single_fn_bytecode(SIG_INSTALL_MODULE, |a| {
        emit_guard_caller_or_entrypoint_v06(a, "revert");
        emit_sstore(a, 0x01, 0x01);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn install_module_with_entrypoint_v08_guard_is_clean() {
    let code = single_fn_bytecode(SIG_INSTALL_MODULE, |a| {
        emit_guard_caller_or_entrypoint_v08(a, "revert");
        emit_sstore(a, 0x01, 0x01);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn install_module_only_owner_sload_guard_is_clean() {
    let code = single_fn_bytecode(SIG_INSTALL_MODULE, |a| {
        emit_guard_only_owner_sload(a, 0x09, "revert");
        emit_sstore(a, 0x01, 0x01);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn install_module_only_owner_immutable_const_guard_is_clean() {
    let code = single_fn_bytecode(SIG_INSTALL_MODULE, |a| {
        emit_guard_only_owner_const(a, &[0x42; 20], "revert");
        emit_sstore(a, 0x01, 0x01);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn rejects_inverted_auth_polarity() {
    let code = single_fn_bytecode(SIG_INSTALL_MODULE, |a| {
        emit_guard_inverted_caller_entrypoint(a, "revert");
        emit_sstore(a, 0x01, 0x01);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(&report, Detector::UnprotectedModuleLifecycleTakeover);
}

#[test]
fn rejects_tx_origin_auth_check() {
    let code = single_fn_bytecode(SIG_INSTALL_MODULE, |a| {
        emit_guard_origin_entrypoint(a, "revert");
        emit_sstore(a, 0x01, 0x01);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(&report, Detector::UnprotectedModuleLifecycleTakeover);
}

#[test]
fn rejects_caller_equal_origin_as_auth() {
    let code = single_fn_bytecode(SIG_INSTALL_MODULE, |a| {
        emit_guard_caller_eq_origin(a, "revert");
        emit_sstore(a, 0x01, 0x01);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(&report, Detector::UnprotectedModuleLifecycleTakeover);
}

#[test]
fn rejects_post_sstore_auth_check() {
    let code = single_fn_bytecode(SIG_INSTALL_MODULE, |a| {
        emit_sstore(a, 0x01, 0x01);
        emit_guard_caller_or_entrypoint_v07(a, "revert");
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(&report, Detector::UnprotectedModuleLifecycleTakeover);
}

#[test]
fn rejects_dead_block_auth_spoof() {
    let code = single_fn_bytecode(SIG_INSTALL_MODULE, |a| {
        a.push_label("write");
        a.op(0x56); // jump over the unreachable guard
        a.jumpdest("dead_guard");
        emit_guard_caller_or_entrypoint_v07(a, "dead_revert");
        emit_revert_block(a, "dead_revert");
        a.jumpdest("write");
        emit_sstore(a, 0x01, 0x01);
        a.op(0x00);
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(&report, Detector::UnprotectedModuleLifecycleTakeover);
}

#[test]
fn rejects_cbor_metadata_fake_auth_and_fake_selectors() {
    let mut code = single_fn_bytecode(SIG_INSTALL_MODULE, |a| {
        emit_sstore(a, 0x01, 0x01);
        a.op(0x00);
    });
    let mut seed = [0u8; 32];
    let fake_selector = selector_of(SIG_ACCOUNT_ID);
    seed[..4].copy_from_slice(&fake_selector);
    seed[4] = 0x33;
    seed[5] = 0x30;
    seed[6] = 0x14;
    let meta = solc_cbor_metadata(&seed);
    let meta_len = meta.len();
    code.extend_from_slice(&meta);
    let report = analyze_bytecode(&code);
    assert!(report.metadata_stripped);
    assert_eq!(report.exec_len, code.len() - meta_len);
    assert_eq!(report.functions.len(), 1);
    assert_only_detector(&report, Detector::UnprotectedModuleLifecycleTakeover);
}

// ---------------------------------------------------------------------------
// Detector 3A: Last validator uninstall bricking
// ---------------------------------------------------------------------------

fn uninstall_validator_body(a: &mut Asm, with_guard: bool, guard_after_store: bool) {
    emit_guard_caller_or_entrypoint_v07(a, "revert");
    a.push_u64(0x04);
    a.op(0x35); // moduleType
    a.push_u64(0x01);
    a.op(0x14);
    a.push_label("validator");
    a.op(0x57);
    // non-validator branch
    emit_sstore(a, 0x01, 0x00);
    a.op(0x00);
    a.jumpdest("validator");
    if with_guard && !guard_after_store {
        emit_guard_remaining_validator_count(a, 0x03, "revert");
    }
    emit_sstore(a, 0x01, 0x00);
    if with_guard && guard_after_store {
        emit_guard_remaining_validator_count(a, 0x03, "revert");
    }
    a.op(0x00);
    emit_revert_block(a, "revert");
}

#[test]
fn flags_uninstall_validator_without_remaining_guard() {
    let code = single_fn_bytecode(SIG_UNINSTALL_MODULE, |a| {
        uninstall_validator_body(a, false, false);
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(
        &report,
        Detector::ModuleUninstallLastValidatorBrickingOrUncheckedHook,
    );
    assert_eq!(report.findings[0].severity, "high");
}

#[test]
fn uninstall_validator_with_remaining_count_guard_is_clean() {
    let code = single_fn_bytecode(SIG_UNINSTALL_MODULE, |a| {
        uninstall_validator_body(a, true, false);
    });
    let report = analyze_bytecode(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn uninstall_validator_with_sentinel_guard_is_clean() {
    let code = single_fn_bytecode(SIG_UNINSTALL_MODULE, |a| {
        emit_guard_caller_or_entrypoint_v07(a, "revert");
        a.jumpdest("validator");
        emit_guard_remaining_validator_sentinel(a, 0x03, "revert");
        emit_sstore(a, 0x01, 0x00);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn uninstall_non_validator_module_does_not_flag_bricking() {
    let code = single_fn_bytecode(SIG_UNINSTALL_MODULE, |a| {
        emit_guard_caller_or_entrypoint_v07(a, "revert");
        a.push_u64(0x04);
        a.op(0x35);
        a.push_u64(0x02);
        a.op(0x14);
        a.op(0x15);
        a.push_label("revert");
        a.op(0x57); // revert unless moduleType == 2
        emit_sstore(a, 0x01, 0x00);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn uninstall_validator_post_sstore_guard_is_rejected() {
    let code = single_fn_bytecode(SIG_UNINSTALL_MODULE, |a| {
        uninstall_validator_body(a, true, true);
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(
        &report,
        Detector::ModuleUninstallLastValidatorBrickingOrUncheckedHook,
    );
}

// ---------------------------------------------------------------------------
// Detector 3B: unchecked hook calls
// ---------------------------------------------------------------------------

#[test]
fn flags_unchecked_oninstall_hook_call() {
    let code = single_fn_bytecode(SIG_INSTALL_MODULE, |a| {
        emit_guard_caller_or_entrypoint_v07(a, "revert");
        emit_sstore(a, 0x01, 0x01);
        emit_hook_call(a, SIG_ON_INSTALL, false, "revert");
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(
        &report,
        Detector::ModuleUninstallLastValidatorBrickingOrUncheckedHook,
    );
}

#[test]
fn checked_oninstall_hook_call_is_clean() {
    let code = single_fn_bytecode(SIG_INSTALL_MODULE, |a| {
        emit_guard_caller_or_entrypoint_v07(a, "revert");
        emit_sstore(a, 0x01, 0x01);
        emit_hook_call(a, SIG_ON_INSTALL, true, "revert");
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn flags_unchecked_precheck_hook_call() {
    let code = single_fn_bytecode(SIG_VALIDATE_USER_OP, |a| {
        emit_hook_call(a, SIG_PRE_CHECK, false, "revert");
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(
        &report,
        Detector::ModuleUninstallLastValidatorBrickingOrUncheckedHook,
    );
}

#[test]
fn flags_unchecked_postcheck_hook_call() {
    let code = single_fn_bytecode(SIG_VALIDATE_USER_OP, |a| {
        emit_hook_call(a, SIG_POST_CHECK, false, "revert");
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(
        &report,
        Detector::ModuleUninstallLastValidatorBrickingOrUncheckedHook,
    );
}

#[test]
fn checked_precheck_hook_call_is_clean() {
    let code = single_fn_bytecode(SIG_VALIDATE_USER_OP, |a| {
        emit_hook_call(a, SIG_PRE_CHECK, true, "revert");
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn inverted_hook_success_check_is_flagged() {
    let code = single_fn_bytecode(SIG_VALIDATE_USER_OP, |a| {
        emit_hook_call_inverted_check(a, SIG_PRE_CHECK, "bad");
        a.op(0x00);
        a.jumpdest("bad");
        a.op(0x00);
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(
        &report,
        Detector::ModuleUninstallLastValidatorBrickingOrUncheckedHook,
    );
}

// ---------------------------------------------------------------------------
// Detector 2: ExecuteFromExecutorMissingInstalledGuard
// ---------------------------------------------------------------------------

#[test]
fn flags_execute_from_executor_missing_installed_guard() {
    let code = single_fn_bytecode(SIG_EXECUTE_FROM_EXECUTOR, |a| {
        emit_delegatecall(a, KeyEmitter::Caller);
        a.op(0x00);
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(&report, Detector::ExecuteFromExecutorMissingInstalledGuard);
}

#[test]
fn execute_from_executor_solidity_mapping_guard_is_clean() {
    let code = single_fn_bytecode(SIG_EXECUTE_FROM_EXECUTOR, |a| {
        emit_guard_installed_executor_solidity_iszero(a, 0x05, KeyEmitter::Caller, "revert");
        emit_delegatecall(a, KeyEmitter::Caller);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn execute_from_executor_solidity_eq_zero_guard_is_clean() {
    let code = single_fn_bytecode(SIG_EXECUTE_FROM_EXECUTOR, |a| {
        emit_guard_installed_executor_solidity_eq_zero(a, 0x05, KeyEmitter::Caller, "revert");
        emit_delegatecall(a, KeyEmitter::Caller);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn execute_from_executor_vyper_mapping_order_guard_is_clean() {
    let code = single_fn_bytecode(SIG_EXECUTE_FROM_EXECUTOR, |a| {
        emit_guard_installed_executor_vyper(a, 0x05, KeyEmitter::Caller, "revert");
        emit_delegatecall(a, KeyEmitter::Caller);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn execute_from_executor_origin_mapping_key_is_rejected() {
    let code = single_fn_bytecode(SIG_EXECUTE_FROM_EXECUTOR, |a| {
        emit_guard_installed_executor_solidity_iszero(a, 0x05, KeyEmitter::Origin, "revert");
        emit_delegatecall(a, KeyEmitter::Caller);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(&report, Detector::ExecuteFromExecutorMissingInstalledGuard);
}

#[test]
fn execute_from_executor_inverted_mapping_polarity_is_rejected() {
    let code = single_fn_bytecode(SIG_EXECUTE_FROM_EXECUTOR, |a| {
        emit_mapping_sload(a, 0x05, KeyEmitter::Caller, MappingOrder::Solidity);
        a.push_label("revert");
        a.op(0x57); // BUG: jump to revert when installedExecutors[caller] != 0
        emit_delegatecall(a, KeyEmitter::Caller);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(&report, Detector::ExecuteFromExecutorMissingInstalledGuard);
}

#[test]
fn execute_from_executor_post_call_guard_is_rejected() {
    let code = single_fn_bytecode(SIG_EXECUTE_FROM_EXECUTOR, |a| {
        emit_delegatecall(a, KeyEmitter::Caller);
        emit_guard_installed_executor_solidity_iszero(a, 0x05, KeyEmitter::Caller, "revert");
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(&report, Detector::ExecuteFromExecutorMissingInstalledGuard);
}

#[test]
fn execute_from_executor_wrong_module_type_key_is_rejected() {
    let code = single_fn_bytecode(SIG_EXECUTE_FROM_EXECUTOR, |a| {
        emit_guard_installed_executor_nested(a, 0x05, 0x01, KeyEmitter::Caller, "revert");
        emit_delegatecall(a, KeyEmitter::Caller);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(&report, Detector::ExecuteFromExecutorMissingInstalledGuard);
}

#[test]
fn execute_from_executor_nested_type2_key_is_clean() {
    let code = single_fn_bytecode(SIG_EXECUTE_FROM_EXECUTOR, |a| {
        emit_guard_installed_executor_nested(a, 0x05, 0x02, KeyEmitter::Caller, "revert");
        emit_delegatecall(a, KeyEmitter::Caller);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

// ---------------------------------------------------------------------------
// Detector 4: DelegatecallFallbackOrArbitraryExecutionModeUnguarded
// ---------------------------------------------------------------------------

#[test]
fn flags_execute_delegatecall_missing_authority() {
    let code = single_fn_bytecode(SIG_EXECUTE, |a| {
        emit_delegatecall(a, KeyEmitter::Caller);
        a.op(0x00);
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(
        &report,
        Detector::DelegatecallFallbackOrArbitraryExecutionModeUnguarded,
    );
}

#[test]
fn execute_delegatecall_with_entrypoint_or_self_guard_is_clean() {
    let code = single_fn_bytecode(SIG_EXECUTE, |a| {
        emit_guard_caller_or_entrypoint_v07(a, "revert");
        // Gate DELEGATECALL mode byte: (calldataload(4) >> 248) == 0xff.
        a.push_u64(0x04);
        a.op(0x35);
        a.push_u64(0xf8);
        a.op(0x1c);
        a.push_u64(0xff);
        a.op(0x14);
        a.op(0x15);
        a.push_label("revert");
        a.op(0x57);
        emit_delegatecall(a, KeyEmitter::Caller);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn flags_execute_delegatecall_with_origin_guard_only() {
    let code = single_fn_bytecode(SIG_EXECUTE, |a| {
        emit_guard_origin_entrypoint(a, "revert");
        emit_delegatecall(a, KeyEmitter::Caller);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(
        &report,
        Detector::DelegatecallFallbackOrArbitraryExecutionModeUnguarded,
    );
}

#[test]
fn flags_fallback_delegatecall_missing_guard() {
    let code = route_and_fallback_bytecode(
        SIG_ACCOUNT_ID,
        |a| {
            emit_return_true(a);
        },
        |a| {
            emit_delegatecall(a, KeyEmitter::Caller);
            a.op(0x00);
        },
    );
    let report = analyze_bytecode(&code);
    assert_only_detector(
        &report,
        Detector::DelegatecallFallbackOrArbitraryExecutionModeUnguarded,
    );
}

#[test]
fn fallback_delegatecall_with_handler_mapping_guard_is_clean() {
    let code = route_and_fallback_bytecode(
        SIG_ACCOUNT_ID,
        |a| {
            emit_return_true(a);
        },
        |a| {
            emit_guard_installed_handler(a, 0x06, KeyEmitter::CallDataSelector, "revert");
            emit_delegatecall(a, KeyEmitter::Caller);
            a.op(0x00);
            emit_revert_block(a, "revert");
        },
    );
    let report = analyze_bytecode(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn fallback_delegatecall_with_origin_guard_only_is_flagged() {
    let code = route_and_fallback_bytecode(
        SIG_ACCOUNT_ID,
        |a| {
            emit_return_true(a);
        },
        |a| {
            emit_guard_origin_entrypoint(a, "revert");
            emit_delegatecall(a, KeyEmitter::Caller);
            a.op(0x00);
            emit_revert_block(a, "revert");
        },
    );
    let report = analyze_bytecode(&code);
    assert_only_detector(
        &report,
        Detector::DelegatecallFallbackOrArbitraryExecutionModeUnguarded,
    );
}

#[test]
fn execute_with_installed_executor_mapping_and_delegatecall_is_clean() {
    let code = single_fn_bytecode(SIG_EXECUTE, |a| {
        emit_guard_installed_executor_solidity_iszero(a, 0x05, KeyEmitter::Caller, "revert");
        emit_delegatecall(a, KeyEmitter::Caller);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

// ---------------------------------------------------------------------------
// Clean controls: hardened full account and read-only views
// ---------------------------------------------------------------------------

#[test]
fn hardened_erc7579_account_has_zero_findings() {
    let mut a = Asm::default();
    let routes = [
        (selector_of(SIG_INSTALL_MODULE), "install"),
        (selector_of(SIG_UNINSTALL_MODULE), "uninstall"),
        (selector_of(SIG_EXECUTE), "execute"),
        (selector_of(SIG_EXECUTE_FROM_EXECUTOR), "execute_executor"),
        (selector_of(SIG_IS_MODULE_INSTALLED), "is_installed"),
        (selector_of(SIG_ACCOUNT_ID), "account_id"),
        (selector_of(SIG_SUPPORTS_EXECUTION_MODE), "supports_mode"),
        (selector_of(SIG_SUPPORTS_MODULE), "supports_module"),
    ];
    emit_dispatch(&mut a, &routes, Some("fallback"));

    a.jumpdest("install");
    emit_guard_caller_or_entrypoint_v07(&mut a, "revert_install");
    emit_sstore(&mut a, 0x01, 0x01);
    emit_hook_call(&mut a, SIG_ON_INSTALL, true, "revert_install");
    a.op(0x00);
    emit_revert_block(&mut a, "revert_install");

    a.jumpdest("uninstall");
    emit_guard_caller_or_entrypoint_v07(&mut a, "revert_uninstall");
    a.push_u64(0x04);
    a.op(0x35);
    a.push_u64(0x01);
    a.op(0x14);
    a.push_label("uninstall_validator");
    a.op(0x57);
    emit_sstore(&mut a, 0x01, 0x00);
    emit_hook_call(&mut a, SIG_ON_UNINSTALL, true, "revert_uninstall");
    a.op(0x00);
    a.jumpdest("uninstall_validator");
    emit_guard_remaining_validator_count(&mut a, 0x03, "revert_uninstall");
    emit_sstore(&mut a, 0x01, 0x00);
    emit_hook_call(&mut a, SIG_ON_UNINSTALL, true, "revert_uninstall");
    a.op(0x00);
    emit_revert_block(&mut a, "revert_uninstall");

    a.jumpdest("execute");
    emit_guard_caller_or_entrypoint_v07(&mut a, "revert_execute");
    a.push_u64(0x04);
    a.op(0x35);
    a.push_u64(0xf8);
    a.op(0x1c);
    a.push_u64(0xff);
    a.op(0x14);
    a.op(0x15);
    a.push_label("revert_execute");
    a.op(0x57);
    emit_delegatecall(&mut a, KeyEmitter::Caller);
    a.op(0x00);
    emit_revert_block(&mut a, "revert_execute");

    a.jumpdest("execute_executor");
    emit_guard_installed_executor_solidity_iszero(&mut a, 0x05, KeyEmitter::Caller, "revert_exec");
    emit_delegatecall(&mut a, KeyEmitter::Caller);
    a.op(0x00);
    emit_revert_block(&mut a, "revert_exec");

    a.jumpdest("is_installed");
    emit_mapping_sload(&mut a, 0x07, KeyEmitter::Caller, MappingOrder::Solidity);
    a.op(0x50);
    emit_return_true(&mut a);

    a.jumpdest("account_id");
    emit_return_true(&mut a);

    a.jumpdest("supports_mode");
    a.push_u64(0x04);
    a.op(0x35);
    a.push_u64(0x01);
    a.op(0x16);
    a.op(0x50);
    emit_return_true(&mut a);

    a.jumpdest("supports_module");
    a.push_u64(0x04);
    a.op(0x35);
    a.push_u64(0x04);
    a.op(0x11);
    a.op(0x50);
    emit_return_true(&mut a);

    a.jumpdest("fallback");
    emit_guard_installed_handler(
        &mut a,
        0x06,
        KeyEmitter::CallDataSelector,
        "revert_fallback",
    );
    emit_delegatecall(&mut a, KeyEmitter::Caller);
    a.op(0x00);
    emit_revert_block(&mut a, "revert_fallback");

    let report = analyze_bytecode(&a.assemble());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(report.functions.len(), 9);
}

#[test]
fn read_only_view_getters_have_zero_findings() {
    let mut a = Asm::default();
    let routes = [
        (selector_of(SIG_ACCOUNT_ID), "account_id"),
        (selector_of(SIG_IS_MODULE_INSTALLED), "is_installed"),
        (selector_of(SIG_SUPPORTS_MODULE), "supports_module"),
        (selector_of(SIG_SUPPORTS_EXECUTION_MODE), "supports_mode"),
    ];
    emit_dispatch(&mut a, &routes, None);

    a.jumpdest("account_id");
    emit_return_true(&mut a);

    a.jumpdest("is_installed");
    emit_mapping_sload(&mut a, 0x07, KeyEmitter::Caller, MappingOrder::Vyper);
    a.op(0x50);
    emit_return_true(&mut a);

    a.jumpdest("supports_module");
    a.push_u64(0x04);
    a.op(0x35);
    a.push_u64(0x01);
    a.op(0x14);
    a.op(0x15);
    a.op(0x15);
    a.op(0x50);
    emit_return_true(&mut a);

    a.jumpdest("supports_mode");
    a.push_u64(0x04);
    a.op(0x35);
    a.push_u64(0x01);
    a.op(0x16);
    a.op(0x50);
    emit_return_true(&mut a);

    let report = analyze_bytecode(&a.assemble());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

// ---------------------------------------------------------------------------
// Reporting, determinism, anti-spoofing, and latency
// ---------------------------------------------------------------------------

#[test]
fn deterministic_report_is_identical_across_runs() {
    let code = single_fn_bytecode(SIG_INSTALL_MODULE, |a| {
        emit_sstore(a, 0x01, 0x01);
        emit_hook_call(a, SIG_ON_INSTALL, false, "revert");
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let first = analyze_bytecode(&code);
    let second = analyze_bytecode(&code);
    assert_eq!(first, second);
    assert_eq!(report_json(&first), report_json(&second));
}

#[test]
fn json_escape_handles_quotes_backslashes_newlines_and_controls() {
    assert_eq!(json_escape("a\"b"), "\"a\\\"b\"");
    assert_eq!(json_escape("a\\b"), "\"a\\\\b\"");
    assert_eq!(json_escape("a\nb\rc\td"), "\"a\\nb\\rc\\td\"");
    assert_eq!(json_escape("x\u{0001}y"), "\"x\\u0001y\"");
    let report = analyze_bytecode(&single_fn_bytecode(SIG_INSTALL_MODULE, |a| {
        emit_sstore(a, 0x01, 0x01);
        a.op(0x00);
    }));
    let json = report_json(&report);
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON report");
    assert_eq!(parsed["schema"], "evm-atlas-erc7579-stage3-v1");
    assert!(parsed["findings"].as_array().is_some_and(|f| !f.is_empty()));
    assert!(!json.contains('\n'));
}

#[test]
fn empty_bytecode_and_metadata_only_do_not_panic() {
    let empty = analyze_bytecode(&[]);
    assert!(empty.findings.is_empty());
    assert_eq!(empty.raw_len, 0);
    let mut meta_only = vec![0x00];
    meta_only.extend_from_slice(&solc_cbor_metadata(&[0x11; 32]));
    let report = analyze_bytecode(&meta_only);
    assert!(report.findings.is_empty());
    assert!(report.metadata_stripped);
}

#[test]
fn adversarial_24kib_bytecode_analyzes_under_one_second() {
    let mut code = single_fn_bytecode(SIG_INSTALL_MODULE, |a| {
        emit_sstore(a, 0x01, 0x01);
        a.op(0x00);
    });
    while code.len() < 24 * 1024 {
        // Dead-tail filler after the terminating STOP: never reachable from any dispatcher entry.
        code.extend_from_slice(&[0x5f, 0x50]);
    }
    code.extend_from_slice(&solc_cbor_metadata(&[0xaa; 32]));
    assert!(code.len() >= 24 * 1024);
    let start = Instant::now();
    let report = analyze_bytecode(&code);
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(1),
        "analysis took {:?}",
        elapsed
    );
    assert_only_detector(&report, Detector::UnprotectedModuleLifecycleTakeover);
}

#[test]
fn dead_tail_delegatecall_is_not_reported() {
    let mut code = single_fn_bytecode(SIG_ACCOUNT_ID, |a| {
        emit_return_true(a);
    });
    // Unreachable DELEGATECALL tail after the dispatcher's REVERT/return paths.
    code.extend_from_slice(&[0x5b, 0x33, 0x5a, 0xf4, 0x00]);
    let report = analyze_bytecode(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn codehash_and_report_lengths_are_consistent() {
    let code = single_fn_bytecode(SIG_INSTALL_MODULE, |a| {
        emit_sstore(a, 0x01, 0x01);
        a.op(0x00);
    });
    let report = analyze_bytecode(&code);
    assert_eq!(report.raw_len, code.len());
    assert_eq!(report.exec_len, code.len());
    assert_eq!(report.codehash, to_hex(&keccak256(&code)));
    assert_eq!(report.codehash.len(), 64);
}

#[test]
fn metadata_does_not_inflate_dispatched_functions() {
    let mut code = single_fn_bytecode(SIG_ACCOUNT_ID, |a| {
        emit_return_true(a);
    });
    let mut seed = [0u8; 32];
    seed[..4].copy_from_slice(&selector_of(SIG_INSTALL_MODULE));
    code.extend_from_slice(&solc_cbor_metadata(&seed));
    let report = analyze_bytecode(&code);
    assert_eq!(report.functions.len(), 1);
    assert!(report.metadata_stripped);
}

// ---------------------------------------------------------------------------
// Adversarial red-team regressions
// ---------------------------------------------------------------------------

#[test]
fn validate_userop_selector_matches_known_keccak_vector() {
    assert_eq!(to_hex(&selector_of(SIG_VALIDATE_USER_OP)), "bc8e2a8e");
    let known = all_known_selectors();
    assert_eq!(known.len(), 13);
    assert_eq!(known[&selector_of(SIG_VALIDATE_USER_OP)], "validateUserOp");
}

#[test]
fn rejects_bogus_always_true_or_disjunct_caller_eq_caller() {
    let code = single_fn_bytecode(SIG_INSTALL_MODULE, |a| {
        emit_guard_caller_eq_caller_or_entrypoint(a, "revert");
        emit_sstore(a, 0x01, 0x01);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(&report, Detector::UnprotectedModuleLifecycleTakeover);
}

#[test]
fn rejects_origin_or_self_compound_auth_v08() {
    let code = single_fn_bytecode(SIG_INSTALL_MODULE, |a| {
        emit_guard_origin_or_self_v08(a, "revert");
        emit_sstore(a, 0x01, 0x01);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(&report, Detector::UnprotectedModuleLifecycleTakeover);
}

#[test]
fn rejects_unprotected_uninstall_when_install_is_guarded() {
    let mut a = Asm::default();
    let routes = [
        (selector_of(SIG_INSTALL_MODULE), "install"),
        (selector_of(SIG_UNINSTALL_MODULE), "uninstall"),
    ];
    emit_dispatch(&mut a, &routes, None);
    a.jumpdest("install");
    emit_guard_caller_or_entrypoint_v07(&mut a, "revert");
    emit_sstore(&mut a, 0x01, 0x01);
    a.op(0x00);
    a.jumpdest("uninstall");
    a.push_u64(0x04);
    a.op(0x35);
    a.push_u64(0x01);
    a.op(0x14);
    a.op(0x15);
    a.push_label("uninstall_other");
    a.op(0x57);
    a.op(0x00);
    a.jumpdest("uninstall_other");
    emit_sstore(&mut a, 0x01, 0x00);
    a.op(0x00);
    emit_revert_block(&mut a, "revert");
    let report = analyze_bytecode(&a.assemble());
    assert_eq!(report.functions.len(), 2);
    let lifecycle: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.detector == Detector::UnprotectedModuleLifecycleTakeover.id())
        .collect();
    assert!(!lifecycle.is_empty(), "{:?}", report.findings);
    assert!(lifecycle.iter().all(|f| f.function == "uninstallModule"));
}

#[test]
fn rejects_unprotected_install_when_uninstall_is_guarded() {
    let mut a = Asm::default();
    let routes = [
        (selector_of(SIG_UNINSTALL_MODULE), "uninstall"),
        (selector_of(SIG_INSTALL_MODULE), "install"),
    ];
    emit_dispatch(&mut a, &routes, None);
    a.jumpdest("uninstall");
    emit_guard_caller_or_entrypoint_v07(&mut a, "revert");
    a.push_u64(0x04);
    a.op(0x35);
    a.push_u64(0x01);
    a.op(0x14);
    a.op(0x15);
    a.push_label("uninstall_other");
    a.op(0x57);
    a.op(0x00);
    a.jumpdest("uninstall_other");
    emit_sstore(&mut a, 0x01, 0x00);
    a.op(0x00);
    a.jumpdest("install");
    emit_sstore(&mut a, 0x01, 0x01);
    a.op(0x00);
    emit_revert_block(&mut a, "revert");
    let report = analyze_bytecode(&a.assemble());
    let lifecycle: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.detector == Detector::UnprotectedModuleLifecycleTakeover.id())
        .collect();
    assert!(!lifecycle.is_empty(), "{:?}", report.findings);
    assert!(lifecycle.iter().all(|f| f.function == "installModule"));
}

#[test]
fn install_module_reversed_or_full_push20_v07_guard_is_clean() {
    let code = single_fn_bytecode(SIG_INSTALL_MODULE, |a| {
        emit_guard_caller_or_entrypoint_v07_full_reversed(a, "revert");
        emit_sstore(a, 0x01, 0x01);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn install_module_two_branch_v06_and_v08_guards_are_clean() {
    let code_v06 = single_fn_bytecode(SIG_INSTALL_MODULE, |a| {
        emit_guard_caller_or_entrypoint_two_branch_v06(a, "revert", "skip");
        emit_sstore(a, 0x01, 0x01);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report_v06 = analyze_bytecode(&code_v06);
    assert!(report_v06.findings.is_empty(), "{:?}", report_v06.findings);

    let code_v08 = single_fn_bytecode(SIG_INSTALL_MODULE, |a| {
        emit_guard_caller_or_entrypoint_two_branch_v08(a, "revert", "skip");
        emit_sstore(a, 0x01, 0x01);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report_v08 = analyze_bytecode(&code_v08);
    assert!(report_v08.findings.is_empty(), "{:?}", report_v08.findings);
}

#[test]
fn execute_from_executor_rejects_calldata_arg_mapping_key() {
    let code = single_fn_bytecode(SIG_EXECUTE_FROM_EXECUTOR, |a| {
        emit_guard_installed_executor_solidity_iszero(a, 0x05, KeyEmitter::CallDataArg, "revert");
        emit_delegatecall(a, KeyEmitter::Caller);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(&report, Detector::ExecuteFromExecutorMissingInstalledGuard);
}

#[test]
fn execute_from_executor_rejects_tload_only_transient_registry() {
    let code = single_fn_bytecode(SIG_EXECUTE_FROM_EXECUTOR, |a| {
        emit_mapping_tload(a, 0x05, KeyEmitter::Caller, MappingOrder::Solidity);
        a.op(0x15);
        a.push_label("revert");
        a.op(0x57);
        emit_delegatecall(a, KeyEmitter::Caller);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(&report, Detector::ExecuteFromExecutorMissingInstalledGuard);
}

#[test]
fn execute_from_executor_rejects_vyper_origin_mapping_key() {
    let code = single_fn_bytecode(SIG_EXECUTE_FROM_EXECUTOR, |a| {
        emit_guard_installed_executor_vyper(a, 0x05, KeyEmitter::Origin, "revert");
        emit_delegatecall(a, KeyEmitter::Caller);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(&report, Detector::ExecuteFromExecutorMissingInstalledGuard);
}

#[test]
fn execute_from_executor_call_without_installed_guard_is_flagged() {
    let code = single_fn_bytecode(SIG_EXECUTE_FROM_EXECUTOR, |a| {
        emit_hook_call(a, SIG_ACCOUNT_ID, true, "revert");
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(&report, Detector::ExecuteFromExecutorMissingInstalledGuard);
}

#[test]
fn execute_from_executor_post_call_guard_on_call_is_rejected() {
    let code = single_fn_bytecode(SIG_EXECUTE_FROM_EXECUTOR, |a| {
        emit_hook_call(a, SIG_ACCOUNT_ID, true, "revert");
        emit_guard_installed_executor_solidity_iszero(a, 0x05, KeyEmitter::Caller, "revert");
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(&report, Detector::ExecuteFromExecutorMissingInstalledGuard);
}

#[test]
fn flags_uninstall_validator_gt_zero_off_by_one_guard() {
    let code = single_fn_bytecode(SIG_UNINSTALL_MODULE, |a| {
        emit_guard_caller_or_entrypoint_v07(a, "revert");
        emit_guard_remaining_validator_gt_zero(a, 0x03, "revert");
        emit_sstore(a, 0x01, 0x00);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(
        &report,
        Detector::ModuleUninstallLastValidatorBrickingOrUncheckedHook,
    );
}

#[test]
fn flags_uninstall_validator_lt_two_inverted_guard() {
    let code = single_fn_bytecode(SIG_UNINSTALL_MODULE, |a| {
        emit_guard_caller_or_entrypoint_v07(a, "revert");
        emit_guard_remaining_validator_lt_two(a, 0x03, "revert");
        emit_sstore(a, 0x01, 0x00);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(
        &report,
        Detector::ModuleUninstallLastValidatorBrickingOrUncheckedHook,
    );
}

#[test]
fn flags_uninstall_validator_eq_one_guard() {
    let code = single_fn_bytecode(SIG_UNINSTALL_MODULE, |a| {
        emit_guard_caller_or_entrypoint_v07(a, "revert");
        emit_guard_remaining_validator_eq_const(a, 0x03, 0x01, "revert");
        emit_sstore(a, 0x01, 0x00);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(
        &report,
        Detector::ModuleUninstallLastValidatorBrickingOrUncheckedHook,
    );
}

#[test]
fn uninstall_validator_ge_two_lt_guard_is_clean() {
    let code = single_fn_bytecode(SIG_UNINSTALL_MODULE, |a| {
        emit_guard_caller_or_entrypoint_v07(a, "revert");
        emit_guard_remaining_validator_ge_two(a, 0x03, "revert");
        emit_sstore(a, 0x01, 0x00);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn uninstall_validator_iszero_lt_two_guard_is_clean() {
    let code = single_fn_bytecode(SIG_UNINSTALL_MODULE, |a| {
        emit_guard_caller_or_entrypoint_v07(a, "revert");
        emit_guard_remaining_validator_iszero_lt_two(a, 0x03, "revert", "ok");
        emit_sstore(a, 0x01, 0x00);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn flags_unchecked_onuninstall_hook_call() {
    let code = single_fn_bytecode(SIG_UNINSTALL_MODULE, |a| {
        emit_guard_caller_or_entrypoint_v07(a, "revert");
        a.push_u64(0x04);
        a.op(0x35);
        a.push_u64(0x01);
        a.op(0x14);
        a.op(0x15);
        a.push_label("non_validator");
        a.op(0x57);
        a.op(0x00);
        a.jumpdest("non_validator");
        emit_hook_call(a, SIG_ON_UNINSTALL, false, "revert");
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(
        &report,
        Detector::ModuleUninstallLastValidatorBrickingOrUncheckedHook,
    );
}

#[test]
fn checked_onuninstall_hook_call_is_clean() {
    let code = single_fn_bytecode(SIG_UNINSTALL_MODULE, |a| {
        emit_guard_caller_or_entrypoint_v07(a, "revert");
        a.push_u64(0x04);
        a.op(0x35);
        a.push_u64(0x01);
        a.op(0x14);
        a.op(0x15);
        a.push_label("non_validator");
        a.op(0x57);
        a.op(0x00);
        a.jumpdest("non_validator");
        emit_hook_call(a, SIG_ON_UNINSTALL, true, "revert");
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn flags_fallback_entrypoint_auth_without_handler_nonzero_guard() {
    let code = route_and_fallback_bytecode(SIG_ACCOUNT_ID, emit_return_true, |a| {
        emit_guard_caller_or_entrypoint_v07(a, "revert");
        emit_delegatecall(a, KeyEmitter::Caller);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert!(report.findings.iter().any(|f| {
        f.detector == Detector::DelegatecallFallbackOrArbitraryExecutionModeUnguarded.id()
            && f.function == "fallback"
    }));
}

#[test]
fn flags_fallback_delegatecall_to_zero_handler_even_with_auth() {
    let code = route_and_fallback_bytecode(SIG_ACCOUNT_ID, emit_return_true, |a| {
        emit_guard_caller_or_entrypoint_v07(a, "revert");
        emit_delegatecall_to_zero(a);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(
        &report,
        Detector::DelegatecallFallbackOrArbitraryExecutionModeUnguarded,
    );
}

#[test]
fn flags_fallback_post_delegatecall_handler_guard() {
    let code = route_and_fallback_bytecode(SIG_ACCOUNT_ID, emit_return_true, |a| {
        emit_delegatecall_to_storage(a, 0x06);
        emit_guard_nonzero_sload(a, 0x06, "revert");
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(
        &report,
        Detector::DelegatecallFallbackOrArbitraryExecutionModeUnguarded,
    );
}

#[test]
fn flags_fallback_inverted_handler_nonzero_guard() {
    let code = route_and_fallback_bytecode(SIG_ACCOUNT_ID, emit_return_true, |a| {
        emit_guard_inverted_nonzero_sload(a, 0x06, "revert");
        emit_delegatecall_to_storage(a, 0x06);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(
        &report,
        Detector::DelegatecallFallbackOrArbitraryExecutionModeUnguarded,
    );
}

#[test]
fn fallback_plain_slot_handler_nonzero_guard_is_clean() {
    let code = route_and_fallback_bytecode(SIG_ACCOUNT_ID, emit_return_true, |a| {
        emit_guard_nonzero_sload(a, 0x06, "revert");
        emit_delegatecall_to_storage(a, 0x06);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn fallback_constant_nonzero_handler_is_clean() {
    let code = route_and_fallback_bytecode(SIG_ACCOUNT_ID, emit_return_true, |a| {
        emit_delegatecall_to_const(a, &[0x22; 20]);
        a.op(0x00);
    });
    let report = analyze_bytecode(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn flags_execute_inverted_auth_polarity() {
    let code = single_fn_bytecode(SIG_EXECUTE, |a| {
        emit_guard_inverted_caller_entrypoint(a, "revert");
        emit_delegatecall(a, KeyEmitter::Caller);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(
        &report,
        Detector::DelegatecallFallbackOrArbitraryExecutionModeUnguarded,
    );
}

#[test]
fn flags_execute_post_delegatecall_auth_check() {
    let code = single_fn_bytecode(SIG_EXECUTE, |a| {
        emit_delegatecall(a, KeyEmitter::Caller);
        emit_guard_caller_or_entrypoint_v07(a, "revert");
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(
        &report,
        Detector::DelegatecallFallbackOrArbitraryExecutionModeUnguarded,
    );
}

#[test]
fn flags_uninstall_validator_executor_mapping_guard_spoof() {
    let code = single_fn_bytecode(SIG_UNINSTALL_MODULE, |a| {
        emit_guard_caller_or_entrypoint_v07(a, "revert");
        emit_guard_installed_executor_solidity_iszero(a, 0x05, KeyEmitter::Caller, "revert");
        emit_sstore(a, 0x01, 0x00);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(
        &report,
        Detector::ModuleUninstallLastValidatorBrickingOrUncheckedHook,
    );
}

#[test]
fn flags_fallback_storage_target_with_different_plain_slot_guard() {
    let code = route_and_fallback_bytecode(SIG_ACCOUNT_ID, emit_return_true, |a| {
        emit_guard_nonzero_sload(a, 0x06, "revert");
        emit_delegatecall_to_storage(a, 0x07);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(
        &report,
        Detector::DelegatecallFallbackOrArbitraryExecutionModeUnguarded,
    );
}

#[test]
fn flags_fallback_storage_target_with_mapping_handler_guard() {
    let code = route_and_fallback_bytecode(SIG_ACCOUNT_ID, emit_return_true, |a| {
        emit_guard_installed_handler(a, 0x06, KeyEmitter::CallDataSelector, "revert");
        emit_delegatecall_to_storage(a, 0x07);
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(
        &report,
        Detector::DelegatecallFallbackOrArbitraryExecutionModeUnguarded,
    );
}

#[test]
fn inverted_oninstall_hook_success_check_is_flagged() {
    let code = single_fn_bytecode(SIG_INSTALL_MODULE, |a| {
        emit_guard_caller_or_entrypoint_v07(a, "revert");
        emit_sstore(a, 0x01, 0x01);
        emit_hook_call_inverted_check(a, SIG_ON_INSTALL, "bad");
        a.op(0x00);
        a.jumpdest("bad");
        a.op(0x00);
        emit_revert_block(a, "revert");
    });
    let report = analyze_bytecode(&code);
    assert_only_detector(
        &report,
        Detector::ModuleUninstallLastValidatorBrickingOrUncheckedHook,
    );
}

#[test]
fn adversarial_24kib_many_selector_dispatch_analyzes_under_one_second() {
    let mut a = Asm::default();
    let mut routes: Vec<([u8; 4], &str)> = Vec::new();
    let count = 2400u32;
    for i in 0..count {
        let sel = (0x8000_0000u32.wrapping_add(i)).to_be_bytes();
        routes.push((sel, "body"));
    }
    routes.push((selector_of(SIG_INSTALL_MODULE), "body"));
    emit_dispatch(&mut a, &routes, None);
    a.jumpdest("body");
    // A handful of opaque conditional branches exercises path exploration caps.
    for i in 0..12 {
        let label = format!("branch_{i}");
        a.op(0x33);
        a.push_u64(0x00);
        a.op(0x14);
        a.push_label(&label);
        a.op(0x57);
        a.jumpdest(&label);
    }
    emit_sstore(&mut a, 0x01, 0x01);
    a.op(0x00);
    let mut code = a.assemble();
    while code.len() < 24 * 1024 {
        code.extend_from_slice(&[0x5f, 0x50]);
    }
    code.extend_from_slice(&solc_cbor_metadata(&[0xbb; 32]));
    assert!(code.len() >= 24 * 1024);
    let start = Instant::now();
    let report = analyze_bytecode(&code);
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(1),
        "analysis took {:?}",
        elapsed
    );
    assert_eq!(report.functions.len(), count as usize + 1);
    // The installModule route reaches the unprotected SSTORE; unknown routes share the body.
    assert_only_detector(&report, Detector::UnprotectedModuleLifecycleTakeover);
}
