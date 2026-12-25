//! Stage-3 research prototype: proxy implementation takeover analyzer.
//!
//! Standalone research harness (zero edits to `crates/evm-re/src/`) that audits upgradeable
//! implementation runtime bytecode and optional creation/initcode for:
//!
//! - `ReinitializableImplementation` (unprotected / wrongly-guarded `initialize` variants)
//! - `UninitializedImplementationConstructor` (constructor missing `_disableInitializers()`)
//! - `UupsUpgradeMissingOnlyProxy` (`upgradeTo*` without a dominating `ADDRESS != __self` guard)
//! - `ProxiableUuidMissingNotDelegated` (`proxiableUUID()` without a dominating
//!   `ADDRESS == __self` guard)
//!
//! The analyzer is intentionally bounded (state/instruction budgets), reachability-only
//! (ignores trailing CBOR metadata and unreachable data bytes), and polarity-aware.

use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::disasm::{Instruction, disassemble};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashSet};

// ---------------------------------------------------------------------------
// Self-contained Keccak-256 (original Keccak padding 0x01, not SHA3-256).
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

fn keccak_f1600(state: &mut [u64; 25]) {
    for &round_constant in &KECCAK_ROUND_CONSTANTS {
        // Theta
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

        // Rho + Pi
        let mut b = [0u64; 25];
        let mut x = 1usize;
        let mut y = 0usize;
        for t in 0..24usize {
            let idx = x + 5 * y;
            let rotation = (((t + 1) * (t + 2) / 2) % 64) as u32;
            let new_x = y;
            let new_y = (2 * x + 3 * y) % 5;
            b[new_x + 5 * new_y] = state[idx].rotate_left(rotation);
            x = new_x;
            y = new_y;
        }
        b[0] = state[0];

        // Chi
        for y in 0..5 {
            for x in 0..5 {
                let idx = x + 5 * y;
                state[idx] = b[idx] ^ ((!b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);
            }
        }

        // Iota
        state[0] ^= round_constant;
    }
}

/// Self-contained Keccak-256 implementation used to verify all selectors and slot hashes.
fn keccak256_bytes(input: &[u8]) -> [u8; 32] {
    const RATE: usize = 136;
    let mut padded = input.to_vec();
    padded.push(0x01);
    while !padded.len().is_multiple_of(RATE) {
        padded.push(0);
    }
    let last = padded.len() - 1;
    padded[last] ^= 0x80;

    let mut state = [0u64; 25];
    for block in padded.chunks_exact(RATE) {
        for lane in 0..RATE / 8 {
            let chunk = &block[lane * 8..lane * 8 + 8];
            let word = u64::from_le_bytes(chunk.try_into().expect("8-byte lane"));
            state[lane] ^= word;
        }
        keccak_f1600(&mut state);
    }

    let mut out = [0u8; 32];
    for lane in 0..4 {
        out[lane * 8..lane * 8 + 8].copy_from_slice(&state[lane].to_le_bytes());
    }
    out
}

fn selector4(signature: &str) -> [u8; 4] {
    let hash = keccak256_bytes(signature.as_bytes());
    [hash[0], hash[1], hash[2], hash[3]]
}

fn subtract_one_word(mut word: [u8; 32]) -> [u8; 32] {
    for byte in word.iter_mut().rev() {
        if *byte > 0 {
            *byte -= 1;
            return word;
        }
        *byte = 0xff;
    }
    word
}

type Word = [u8; 32];

const ZERO_WORD: Word = [0u8; 32];

// Selectors verified against Keccak-256 in `keccak_verifies_selectors_and_slots`.
const SEL_INITIALIZE: [u8; 4] = [0x81, 0x29, 0xfc, 0x1c];
const SEL_INITIALIZE_ADDRESS: [u8; 4] = [0xc4, 0xd6, 0x6d, 0xe8];
const SEL_INITIALIZE_ADDRESS_ADDRESS: [u8; 4] = [0x48, 0x5c, 0xc9, 0x55];
const SEL_REINITIALIZE_UINT64: [u8; 4] = [0x9a, 0x1b, 0x97, 0xdf];
const SEL_REINITIALIZE_UINT8: [u8; 4] = [0x07, 0x3d, 0xe4, 0x2e];
const SEL_UPGRADE_TO: [u8; 4] = [0x36, 0x59, 0xcf, 0xe6];
const SEL_UPGRADE_TO_AND_CALL: [u8; 4] = [0x4f, 0x1e, 0xf2, 0x86];
const SEL_PROXIABLE_UUID: [u8; 4] = [0x52, 0xd1, 0x90, 0x2d];

const EIP1967_IMPL_SLOT_HEX: &str =
    "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";
const OZ_V5_INITIALIZABLE_SLOT_HEX: &str =
    "0xf0c57e16840df040f15088dc2f81fe391c3923bec73e23a9662efc9c229c6a00";

fn word_from_hex(hex_str: &str) -> Word {
    let stripped = hex_str.strip_prefix("0x").unwrap_or(hex_str);
    let bytes = hex::decode(stripped).expect("valid hex word");
    assert!(bytes.len() <= 32, "word fits in 32 bytes");
    let mut word = [0u8; 32];
    word[32 - bytes.len()..].copy_from_slice(&bytes);
    word
}

fn eip1967_impl_slot() -> Word {
    word_from_hex(EIP1967_IMPL_SLOT_HEX)
}

fn oz_v5_initializable_slot() -> Word {
    word_from_hex(OZ_V5_INITIALIZABLE_SLOT_HEX)
}

fn word_from_u64(value: u64) -> Word {
    let mut word = [0u8; 32];
    word[24..].copy_from_slice(&value.to_be_bytes());
    word
}

fn word_hex(word: &Word) -> String {
    format!("0x{}", hex::encode(word))
}

fn word_is_zero(word: &Word) -> bool {
    word.iter().all(|&b| b == 0)
}

fn word_as_u64(word: &Word) -> Option<u64> {
    if word[..24].iter().any(|&b| b != 0) {
        return None;
    }
    Some(u64::from_be_bytes(
        word[24..].try_into().expect("low 8 bytes"),
    ))
}

fn word_fits_address(word: &Word) -> bool {
    !word_is_zero(word) && word[..12].iter().all(|&b| b == 0)
}

// ---------------------------------------------------------------------------
// Bounded symbolic expression evaluator.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Expr {
    Const(Word),
    Sload(Box<Expr>),
    Address,
    Origin,
    Caller,
    Calldata(Box<Expr>),
    Mload(Box<Expr>),
    Bin(&'static str, Box<Expr>, Box<Expr>),
    Un(&'static str, Box<Expr>),
    Unknown,
}

impl Expr {
    fn constant(value: Word) -> Self {
        Self::Const(value)
    }

    fn zero() -> Self {
        Self::Const(ZERO_WORD)
    }
}

const ALL_ONES_WORD: Word = [0xff; 32];

fn word_and(a: &Word, b: &Word) -> Word {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] & b[i];
    }
    out
}

fn word_shl(value: &Word, shift: u64) -> Word {
    if shift >= 256 {
        return ZERO_WORD;
    }
    let bits = shift as usize;
    let byte_shift = bits / 8;
    let bit_shift = bits % 8;
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let src = i + byte_shift;
        if src < 32 {
            let mut byte = value[src] >> bit_shift;
            if bit_shift != 0 && src + 1 < 32 {
                byte |= value[src + 1] << (8 - bit_shift);
            }
            *slot = byte;
        }
    }
    out
}

fn word_shr(value: &Word, shift: u64) -> Word {
    if shift >= 256 {
        return ZERO_WORD;
    }
    let bits = shift as usize;
    let byte_shift = bits / 8;
    let bit_shift = bits % 8;
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        if i >= byte_shift {
            let src = i - byte_shift;
            let mut byte = value[src] << bit_shift;
            if bit_shift != 0 && src > 0 {
                byte |= value[src - 1] >> (8 - bit_shift);
            }
            *slot = byte;
        }
    }
    out
}

fn expr_const(expr: &Expr) -> Option<Word> {
    match expr {
        Expr::Const(word) => Some(*word),
        Expr::Un("NOT", inner) => {
            let a = expr_const(inner)?;
            let mut out = [0u8; 32];
            for i in 0..32 {
                out[i] = !a[i];
            }
            Some(out)
        }
        Expr::Un("ISZERO", inner) => {
            let a = expr_const(inner)?;
            if word_is_zero(&a) {
                Some(word_from_u64(1))
            } else {
                Some(ZERO_WORD)
            }
        }
        Expr::Bin(op, lhs, rhs) => {
            let a = expr_const(lhs)?;
            let b = expr_const(rhs)?;
            match *op {
                "AND" => Some(word_and(&a, &b)),
                "OR" => {
                    let mut out = [0u8; 32];
                    for i in 0..32 {
                        out[i] = a[i] | b[i];
                    }
                    Some(out)
                }
                "XOR" => {
                    let mut out = [0u8; 32];
                    for i in 0..32 {
                        out[i] = a[i] ^ b[i];
                    }
                    Some(out)
                }
                "SHL" => {
                    let shift = word_as_u64(&a)?;
                    Some(word_shl(&b, shift))
                }
                "SHR" => {
                    let shift = word_as_u64(&a)?;
                    Some(word_shr(&b, shift))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

fn expr_is_zero_constant(expr: &Expr) -> bool {
    expr_const(expr).is_some_and(|w| word_is_zero(&w))
}

/// Recover a static `SLOAD(slot)` slot word plus the bit mask applied to the loaded word.
fn slot_mask_of_expr(expr: &Expr) -> Option<(Word, Word)> {
    match expr {
        Expr::Sload(key) => expr_const(key).map(|slot| (slot, ALL_ONES_WORD)),
        Expr::Bin("AND", lhs, rhs) => {
            if let Some(mask) = expr_const(lhs) {
                let (slot, inner_mask) = slot_mask_of_expr(rhs)?;
                Some((slot, word_and(&inner_mask, &mask)))
            } else if let Some(mask) = expr_const(rhs) {
                let (slot, inner_mask) = slot_mask_of_expr(lhs)?;
                Some((slot, word_and(&inner_mask, &mask)))
            } else {
                None
            }
        }
        Expr::Bin("OR", lhs, rhs) => {
            if expr_is_zero_constant(lhs) {
                slot_mask_of_expr(rhs)
            } else if expr_is_zero_constant(rhs) {
                slot_mask_of_expr(lhs)
            } else {
                None
            }
        }
        Expr::Bin(op, _, _) if matches!(*op, "SHL" | "SHR") => None,
        _ => None,
    }
}

/// Strip masks/boolean wrappers to recover a static `SLOAD(slot)` slot word.
fn slot_of_expr(expr: &Expr) -> Option<Word> {
    slot_mask_of_expr(expr).map(|(slot, _)| slot)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum BExpr {
    Cmp(&'static str, Expr, Expr),
    Truthy(Expr),
    And(Box<BExpr>, Box<BExpr>),
    Or(Box<BExpr>, Box<BExpr>),
    Unknown,
}

fn looks_boolean(expr: &Expr) -> bool {
    match expr {
        Expr::Un(op, inner) if *op == "ISZERO" => {
            looks_boolean(inner)
                || matches!(
                    **inner,
                    Expr::Sload(_) | Expr::Bin(_, _, _) | Expr::Const(_)
                )
        }
        Expr::Bin(op, _, _) => matches!(*op, "EQ" | "LT" | "GT" | "SLT" | "SGT" | "AND" | "OR"),
        Expr::Const(word) => word_as_u64(word).is_some_and(|v| v <= 1),
        _ => false,
    }
}

fn const_small(expr: &Expr) -> Option<u64> {
    expr_const(expr).and_then(|w| word_as_u64(&w))
}

fn negate_bexpr(expr: BExpr) -> BExpr {
    match expr {
        BExpr::Cmp("EQ", a, b) => BExpr::Cmp("NE", a, b),
        BExpr::Cmp("NE", a, b) => BExpr::Cmp("EQ", a, b),
        BExpr::Cmp("LT", a, b) => BExpr::Cmp("GE", a, b),
        BExpr::Cmp("LE", a, b) => BExpr::Cmp("GT", a, b),
        BExpr::Cmp("GT", a, b) => BExpr::Cmp("LE", a, b),
        BExpr::Cmp("GE", a, b) => BExpr::Cmp("LT", a, b),
        BExpr::Cmp("SLT", a, b) => BExpr::Cmp("SGE", a, b),
        BExpr::Cmp("SLE", a, b) => BExpr::Cmp("SGT", a, b),
        BExpr::Cmp("SGT", a, b) => BExpr::Cmp("SLE", a, b),
        BExpr::Cmp("SGE", a, b) => BExpr::Cmp("SLT", a, b),
        BExpr::Truthy(value) => BExpr::Cmp("EQ", value, Expr::zero()),
        BExpr::And(a, b) => BExpr::Or(Box::new(negate_bexpr(*a)), Box::new(negate_bexpr(*b))),
        BExpr::Or(a, b) => BExpr::And(Box::new(negate_bexpr(*a)), Box::new(negate_bexpr(*b))),
        BExpr::Cmp(_, _, _) | BExpr::Unknown => BExpr::Unknown,
    }
}

fn address_const_pair(lhs: &Expr, rhs: &Expr) -> Option<(Expr, Expr)> {
    match (lhs, rhs) {
        (Expr::Address, other) if expr_const(other).is_some() => {
            Some((Expr::Address, other.clone()))
        }
        (other, Expr::Address) if expr_const(other).is_some() => {
            Some((Expr::Address, other.clone()))
        }
        _ => None,
    }
}

fn to_bexpr(expr: &Expr) -> BExpr {
    match expr {
        Expr::Un("ISZERO", inner) => {
            if let Expr::Bin("XOR", lhs, rhs) = &**inner
                && let Some((addr, constant)) = address_const_pair(lhs, rhs)
            {
                return BExpr::Cmp("EQ", addr, constant);
            }
            if looks_boolean(inner) {
                negate_bexpr(to_bexpr(inner))
            } else {
                BExpr::Cmp("EQ", (**inner).clone(), Expr::zero())
            }
        }
        Expr::Un("NOT", inner) => {
            if looks_boolean(inner) {
                negate_bexpr(to_bexpr(inner))
            } else {
                BExpr::Truthy(expr.clone())
            }
        }
        Expr::Bin("EQ", lhs, rhs) => {
            if let Some(v) = const_small(rhs) {
                if v == 1 && looks_boolean(lhs) {
                    return to_bexpr(lhs);
                }
                if v == 0 && looks_boolean(lhs) {
                    return negate_bexpr(to_bexpr(lhs));
                }
            }
            if let Some(v) = const_small(lhs) {
                if v == 1 && looks_boolean(rhs) {
                    return to_bexpr(rhs);
                }
                if v == 0 && looks_boolean(rhs) {
                    return negate_bexpr(to_bexpr(rhs));
                }
            }
            BExpr::Cmp("EQ", (**lhs).clone(), (**rhs).clone())
        }
        Expr::Bin("LT", lhs, rhs) => BExpr::Cmp("LT", (**lhs).clone(), (**rhs).clone()),
        Expr::Bin("GT", lhs, rhs) => BExpr::Cmp("GT", (**lhs).clone(), (**rhs).clone()),
        Expr::Bin("SLT", lhs, rhs) => BExpr::Cmp("SLT", (**lhs).clone(), (**rhs).clone()),
        Expr::Bin("SGT", lhs, rhs) => BExpr::Cmp("SGT", (**lhs).clone(), (**rhs).clone()),
        Expr::Bin("XOR", lhs, rhs) => {
            if let Some((addr, constant)) = address_const_pair(lhs, rhs) {
                return BExpr::Cmp("NE", addr, constant);
            }
            BExpr::Truthy(expr.clone())
        }
        Expr::Bin("AND", lhs, rhs) if looks_boolean(lhs) && looks_boolean(rhs) => {
            BExpr::And(Box::new(to_bexpr(lhs)), Box::new(to_bexpr(rhs)))
        }
        Expr::Bin("OR", lhs, rhs) if looks_boolean(lhs) && looks_boolean(rhs) => {
            BExpr::Or(Box::new(to_bexpr(lhs)), Box::new(to_bexpr(rhs)))
        }
        Expr::Const(word) if word_is_zero(word) => BExpr::Truthy(expr.clone()),
        Expr::Unknown => BExpr::Unknown,
        other => BExpr::Truthy(other.clone()),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tri {
    True,
    False,
    Unknown,
}

fn word_lt(a: &Word, b: &Word) -> bool {
    a < b
}

fn eval_word(expr: &Expr, address: Option<Word>) -> Option<Word> {
    match expr {
        Expr::Const(word) => Some(*word),
        Expr::Address => address,
        Expr::Bin(op, lhs, rhs) => match *op {
            "AND" => {
                let a = eval_word(lhs, address)?;
                let b = eval_word(rhs, address)?;
                let mut out = [0u8; 32];
                for i in 0..32 {
                    out[i] = a[i] & b[i];
                }
                Some(out)
            }
            "OR" => {
                let a = eval_word(lhs, address)?;
                let b = eval_word(rhs, address)?;
                let mut out = [0u8; 32];
                for i in 0..32 {
                    out[i] = a[i] | b[i];
                }
                Some(out)
            }
            "XOR" => {
                let a = eval_word(lhs, address)?;
                let b = eval_word(rhs, address)?;
                let mut out = [0u8; 32];
                for i in 0..32 {
                    out[i] = a[i] ^ b[i];
                }
                Some(out)
            }
            _ => expr_const(expr),
        },
        _ => expr_const(expr),
    }
}

fn tri_and(a: Tri, b: Tri) -> Tri {
    match (a, b) {
        (Tri::False, _) | (_, Tri::False) => Tri::False,
        (Tri::True, Tri::True) => Tri::True,
        _ => Tri::Unknown,
    }
}

fn tri_or(a: Tri, b: Tri) -> Tri {
    match (a, b) {
        (Tri::True, _) | (_, Tri::True) => Tri::True,
        (Tri::False, Tri::False) => Tri::False,
        _ => Tri::Unknown,
    }
}

fn eval_bexpr_tri(expr: &BExpr, address: Option<Word>) -> Tri {
    match expr {
        BExpr::Cmp(op, lhs, rhs) => {
            let a = eval_word(lhs, address);
            let b = eval_word(rhs, address);
            if let (Some(a), Some(b)) = (a, b) {
                let result = match *op {
                    "EQ" => a == b,
                    "NE" => a != b,
                    "LT" => word_lt(&a, &b),
                    "LE" => a <= b,
                    "GT" => word_lt(&b, &a),
                    "GE" => a >= b,
                    _ => return Tri::Unknown,
                };
                if result { Tri::True } else { Tri::False }
            } else {
                Tri::Unknown
            }
        }
        BExpr::Truthy(inner) => match eval_word(inner, address) {
            Some(word) => {
                if word_is_zero(&word) {
                    Tri::False
                } else {
                    Tri::True
                }
            }
            None => Tri::Unknown,
        },
        BExpr::And(a, b) => tri_and(eval_bexpr_tri(a, address), eval_bexpr_tri(b, address)),
        BExpr::Or(a, b) => tri_or(eval_bexpr_tri(a, address), eval_bexpr_tri(b, address)),
        BExpr::Unknown => Tri::Unknown,
    }
}

// ---------------------------------------------------------------------------
// Guard polarity classification.
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct InitGuardClass {
    valid_slots: BTreeSet<Word>,
    inverted_slots: BTreeSet<Word>,
}

fn mask_checks_initialized_low_byte(mask: &Word) -> bool {
    // Both OZ v4 `uint8 _initialized` and OZ v5 `uint64 _initialized` occupy the low byte of
    // their slot. A guard that masks off the low byte (for example only testing the
    // `_initializing` flag at byte 1) cannot prove the initializer version is zero/maxed.
    mask[31] == 0xff
}

fn insert_valid_if_field_checked(out: &mut InitGuardClass, slot: Word, mask: &Word) {
    if mask_checks_initialized_low_byte(mask) {
        out.valid_slots.insert(slot);
    }
}

fn classify_init_cmp(op: &'static str, lhs: &Expr, rhs: &Expr, out: &mut InitGuardClass) {
    // `slot != 0` / `slot > 0` / `slot >= 1` -> revert when initialized (valid freshness lock).
    // `slot == 0` / `slot <= 0` / `slot < 1` -> revert when uninitialized (inverted polarity).
    if let Some((slot, mask)) = slot_mask_of_expr(lhs) {
        if let Some(c) = expr_const(rhs).and_then(|w| word_as_u64(&w)) {
            match op {
                "NE" if c == 0 => {
                    insert_valid_if_field_checked(out, slot, &mask);
                }
                "EQ" if c == 0 => {
                    out.inverted_slots.insert(slot);
                }
                "GT" if c == 0 => {
                    insert_valid_if_field_checked(out, slot, &mask);
                }
                "GE" if c == 1 => {
                    insert_valid_if_field_checked(out, slot, &mask);
                }
                "LT" if c == 1 => {
                    out.inverted_slots.insert(slot);
                }
                "LE" if c == 0 => {
                    out.inverted_slots.insert(slot);
                }
                "LT" | "LE" | "GT" | "GE" => {
                    // Thresholds other than the fresh-vs-initialized boundary (for example
                    // `initialized >= 2` or `initialized > 1`) allow replay of version 1.
                    if matches!(op, "LT" | "LE" | "GT") {
                        out.inverted_slots.insert(slot);
                    }
                }
                _ => {}
            }
            return;
        }
        if slot_mask_of_expr(rhs).is_none() {
            // Versioned reinitializer: revert when `_initialized >= version` is the strict
            // `<` allowed set. `_initialized > version` (and `<`/`<=`) allow same-version
            // replay and must never be treated as a valid lock.
            match op {
                "GE" => insert_valid_if_field_checked(out, slot, &mask),
                "LT" | "LE" | "GT" => {
                    out.inverted_slots.insert(slot);
                }
                _ => {}
            }
        }
        return;
    }

    if let Some((slot, mask)) = slot_mask_of_expr(rhs) {
        if let Some(c) = expr_const(lhs).and_then(|w| word_as_u64(&w)) {
            match op {
                "NE" if c == 0 => {
                    insert_valid_if_field_checked(out, slot, &mask);
                }
                "EQ" if c == 0 => {
                    out.inverted_slots.insert(slot);
                }
                // `0 < slot` is the mirrored spelling of `slot > 0`.
                "LT" if c == 0 => {
                    insert_valid_if_field_checked(out, slot, &mask);
                }
                // `1 <= slot` is the mirrored spelling of `slot >= 1`.
                "LE" if c == 1 => {
                    insert_valid_if_field_checked(out, slot, &mask);
                }
                "GT" if c > 0 => {
                    // `c > slot` reverts on uninitialized values (e.g. `0 > slot` never
                    // reverts); it is not a freshness lock.
                    out.inverted_slots.insert(slot);
                }
                "GE" if c == 0 => {
                    out.inverted_slots.insert(slot);
                }
                "LT" | "GE" if c > 0 => {
                    out.inverted_slots.insert(slot);
                }
                _ => {}
            }
            return;
        }
        if slot_mask_of_expr(lhs).is_none() {
            // `version <= loaded` is equivalent to `loaded >= version` (valid reinitializer).
            match op {
                "LE" => insert_valid_if_field_checked(out, slot, &mask),
                "GT" | "GE" | "LT" => {
                    out.inverted_slots.insert(slot);
                }
                _ => {}
            }
        }
    }
}

fn classify_init_bexpr(expr: &BExpr, out: &mut InitGuardClass) {
    match expr {
        BExpr::Cmp(op, lhs, rhs) => classify_init_cmp(op, lhs, rhs, out),
        BExpr::Truthy(inner) => {
            if let Some((slot, mask)) = slot_mask_of_expr(inner) {
                insert_valid_if_field_checked(out, slot, &mask);
            }
        }
        BExpr::Or(a, b) => {
            // Any disjunct that independently reverts on an already-initialized slot makes the
            // compound guard valid for that slot. Constant-false disjuncts are ignored.
            match eval_bexpr_tri(a, None) {
                Tri::True => return,
                Tri::False => {
                    classify_init_bexpr(b, out);
                    return;
                }
                Tri::Unknown => {}
            }
            match eval_bexpr_tri(b, None) {
                Tri::True => return,
                Tri::False => {
                    classify_init_bexpr(a, out);
                    return;
                }
                Tri::Unknown => {}
            }
            classify_init_bexpr(a, out);
            classify_init_bexpr(b, out);
        }
        BExpr::And(a, b) => {
            // Constant-true conjuncts (for example `AddressUpgradeable.isContract(address(this))`
            // in OZ v4's compound `require`) are neutral. Otherwise require both conjuncts to
            // prove the guard.
            match eval_bexpr_tri(a, None) {
                Tri::False => return,
                Tri::True => {
                    classify_init_bexpr(b, out);
                    return;
                }
                Tri::Unknown => {}
            }
            match eval_bexpr_tri(b, None) {
                Tri::False => return,
                Tri::True => {
                    classify_init_bexpr(a, out);
                    return;
                }
                Tri::Unknown => {}
            }
            let mut left = InitGuardClass::default();
            let mut right = InitGuardClass::default();
            classify_init_bexpr(a, &mut left);
            classify_init_bexpr(b, &mut right);
            for slot in left.valid_slots.intersection(&right.valid_slots) {
                out.valid_slots.insert(*slot);
            }
        }
        BExpr::Unknown => {}
    }
}

fn classify_init_guard(revert_condition: &BExpr) -> InitGuardClass {
    let mut out = InitGuardClass::default();
    classify_init_bexpr(revert_condition, &mut out);
    // Valid disjuncts dominate inverted mentions in the same formula.
    for slot in &out.valid_slots {
        out.inverted_slots.remove(slot);
    }
    out
}

fn address_candidates(expr: &BExpr) -> BTreeSet<Word> {
    let mut out = BTreeSet::new();
    match expr {
        BExpr::Cmp("EQ" | "NE", lhs, rhs) => {
            for (a, b) in [(lhs, rhs), (rhs, lhs)] {
                if matches!(a, Expr::Address)
                    && let Some(word) = expr_const(b)
                    && word_fits_address(&word)
                {
                    out.insert(word);
                }
            }
        }
        BExpr::And(a, b) | BExpr::Or(a, b) => {
            out.extend(address_candidates(a));
            out.extend(address_candidates(b));
        }
        _ => {}
    }
    out
}

fn other_address(self_addr: &Word) -> Word {
    let mut other = *self_addr;
    other[31] ^= 0x01;
    other
}

fn is_only_proxy_revert_condition(revert_condition: &BExpr) -> bool {
    for candidate in address_candidates(revert_condition) {
        if eval_bexpr_tri(revert_condition, Some(candidate)) == Tri::True
            && eval_bexpr_tri(revert_condition, Some(other_address(&candidate))) != Tri::True
        {
            return true;
        }
    }
    false
}

fn is_not_delegated_revert_condition(revert_condition: &BExpr) -> bool {
    for candidate in address_candidates(revert_condition) {
        let at_self = eval_bexpr_tri(revert_condition, Some(candidate));
        let at_other = eval_bexpr_tri(revert_condition, Some(other_address(&candidate)));
        if at_self == Tri::False && at_other == Tri::True {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Path exploration + detector observations.
// ---------------------------------------------------------------------------

const MAX_PATH_STATES: usize = 8_192;
const MAX_DEPTH: usize = 192;
const MAX_INSTRUCTIONS: usize = 200_000;
const MAX_STACK: usize = 192;
const MAX_MEM_ENTRIES: usize = 512;

#[derive(Debug, Clone, Default)]
struct PathState {
    stack: Vec<Expr>,
    mem: BTreeMap<u64, Expr>,
    init_guards: BTreeSet<Word>,
    only_proxy_ok: bool,
    not_delegated_ok: bool,
}

#[derive(Debug, Clone)]
struct WriteObs {
    pc: usize,
    slot: Option<Word>,
    value_nonzero: bool,
    guards_before: BTreeSet<Word>,
}

#[derive(Debug, Clone)]
struct SensitiveObs {
    pc: usize,
    only_proxy_ok_before: bool,
}

#[derive(Debug, Clone)]
struct UuidReturnObs {
    pc: usize,
    returned_slot: bool,
    not_delegated_ok_before: bool,
}

#[derive(Debug, Clone, Default)]
struct PathAccum {
    writes: Vec<WriteObs>,
    sensitive: Vec<SensitiveObs>,
    uuid_returns: Vec<UuidReturnObs>,
}

#[derive(Debug, Default)]
struct ExplorationResult {
    init_vulnerable: bool,
    init_vulnerable_pc: Option<usize>,
    init_guard_slots: BTreeSet<Word>,
    init_write_slots: BTreeSet<Word>,
    had_sstore: bool,
    uups_vulnerable: bool,
    uups_vulnerable_pc: Option<usize>,
    had_sensitive: bool,
    uuid_vulnerable: bool,
    uuid_vulnerable_pc: Option<usize>,
    had_uuid_return: bool,
    states_explored: usize,
}

#[derive(Default)]
struct Budget {
    states: usize,
    instructions: usize,
}

impl Budget {
    fn exhausted(&self) -> bool {
        self.states >= MAX_PATH_STATES || self.instructions >= MAX_INSTRUCTIONS
    }
}

fn pop(state: &mut PathState) -> Expr {
    state.stack.pop().unwrap_or(Expr::Unknown)
}

fn push(state: &mut PathState, value: Expr) {
    state.stack.push(value);
    if state.stack.len() > MAX_STACK {
        let overflow = state.stack.len() - MAX_STACK;
        state.stack.drain(0..overflow);
    }
}

fn const_u64_expr(expr: &Expr) -> Option<u64> {
    expr_const(expr).and_then(|w| word_as_u64(&w))
}

fn value_definitely_zero(expr: &Expr) -> bool {
    expr_is_zero_constant(expr)
}

fn value_definitely_nonzero(expr: &Expr) -> bool {
    if let Some(word) = expr_const(expr) {
        return !word_is_zero(&word);
    }
    match expr {
        Expr::Sload(_) => false,
        // Calldata-derived reinitializer version arguments are non-constant; treat them as
        // capable of carrying a non-zero version (write-only / zero writes are still rejected).
        Expr::Calldata(_) => true,
        Expr::Address | Expr::Caller => true,
        Expr::Bin(_, _, _) | Expr::Un(_, _) => true,
        _ => false,
    }
}

fn record_sstore(state: &PathState, acc: &mut PathAccum, pc: usize, key: Expr, value: Expr) {
    let slot = slot_of_expr(&key).or_else(|| expr_const(&key));
    let value_nonzero = value_definitely_nonzero(&value) && !value_definitely_zero(&value);
    if let Some(slot_word) = slot {
        acc.writes.push(WriteObs {
            pc,
            slot: Some(slot_word),
            value_nonzero,
            guards_before: state.init_guards.clone(),
        });
    } else {
        acc.writes.push(WriteObs {
            pc,
            slot: None,
            value_nonzero,
            guards_before: state.init_guards.clone(),
        });
    }
    if slot == Some(eip1967_impl_slot()) {
        acc.sensitive.push(SensitiveObs {
            pc,
            only_proxy_ok_before: state.only_proxy_ok,
        });
    }
}

fn step_non_terminator(insn: &Instruction, state: &mut PathState, acc: &mut PathAccum) {
    let byte = insn.opcode.byte;
    match byte {
        0x5f => push(state, Expr::constant(ZERO_WORD)),
        0x60..=0x7f => {
            let word = insn.imm_as_word32().unwrap_or(ZERO_WORD);
            push(state, Expr::constant(word));
        }
        0x80..=0x8f => {
            let depth = (byte - 0x80) as usize;
            let value = if state.stack.len() > depth {
                state.stack[state.stack.len() - 1 - depth].clone()
            } else {
                Expr::Unknown
            };
            push(state, value);
        }
        0x90..=0x9f => {
            let depth = (byte - 0x90 + 1) as usize;
            if state.stack.len() > depth {
                let top = state.stack.len() - 1;
                state.stack.swap(top, top - depth);
            }
        }
        0x50 => {
            let _ = pop(state);
        }
        0x30 => push(state, Expr::Address),
        0x32 => push(state, Expr::Origin),
        0x33 => push(state, Expr::Caller),
        0x35 => {
            let offset = pop(state);
            push(state, Expr::Calldata(Box::new(offset)));
        }
        0x51 => {
            let offset = pop(state);
            if let Some(off_u64) = const_u64_expr(&offset)
                && let Some(value) = state.mem.get(&off_u64).cloned()
            {
                push(state, value);
            } else {
                push(state, Expr::Mload(Box::new(offset)));
            }
        }
        0x52 => {
            let offset = pop(state);
            let value = pop(state);
            if let Some(off_u64) = const_u64_expr(&offset)
                && off_u64 <= 0x4000
                && state.mem.len() < MAX_MEM_ENTRIES
            {
                state.mem.insert(off_u64, value);
            } else if const_u64_expr(&offset).is_none() {
                state.mem.clear();
            }
        }
        0x54 => {
            let key = pop(state);
            push(state, Expr::Sload(Box::new(key)));
        }
        0x55 => {
            let key = pop(state);
            let value = pop(state);
            record_sstore(state, acc, insn.pc, key, value);
        }
        0x15 => {
            let value = pop(state);
            push(state, Expr::Un("ISZERO", Box::new(value)));
        }
        0x19 => {
            let value = pop(state);
            push(state, Expr::Un("NOT", Box::new(value)));
        }
        0x10..=0x14 => {
            let top = pop(state);
            let next = pop(state);
            let op = match byte {
                0x14 => "EQ",
                0x10 => "LT",
                0x11 => "GT",
                0x12 => "SLT",
                _ => "SGT",
            };
            push(state, Expr::Bin(op, Box::new(top), Box::new(next)));
        }
        0x16 | 0x17 | 0x18 | 0x01 | 0x02 | 0x03 | 0x04 | 0x06 | 0x0a | 0x1b | 0x1c => {
            let top = pop(state);
            let next = pop(state);
            let op = match byte {
                0x16 => "AND",
                0x17 => "OR",
                0x18 => "XOR",
                0x01 => "ADD",
                0x02 => "MUL",
                0x03 => "SUB",
                0x04 => "DIV",
                0x06 => "MOD",
                0x0a => "EXP",
                0x1b => "SHL",
                0x1c => "SHR",
                _ => "OP",
            };
            push(state, Expr::Bin(op, Box::new(top), Box::new(next)));
        }
        0x3b => {
            let address = pop(state);
            if matches!(address, Expr::Address) {
                // During runtime execution `address(this).code.length > 0` for any deployed
                // implementation contract. Modeling it as a non-zero constant lets compound
                // OZ v4 `Initializable` guards (`... || (!isContract(this) && ...)`) classify.
                push(state, Expr::constant(word_from_u64(1)));
            } else {
                push(state, Expr::Unknown);
            }
        }
        0xf4 => {
            acc.sensitive.push(SensitiveObs {
                pc: insn.pc,
                only_proxy_ok_before: state.only_proxy_ok,
            });
            for _ in 0..insn.opcode.inputs {
                let _ = pop(state);
            }
            for _ in 0..insn.opcode.outputs {
                push(state, Expr::Unknown);
            }
        }
        _ => {
            for _ in 0..insn.opcode.inputs {
                let _ = pop(state);
            }
            for _ in 0..insn.opcode.outputs {
                push(state, Expr::Unknown);
            }
        }
    }
}

fn block_reverts(block: &evm_re::cfg::BasicBlock) -> bool {
    block.ends_with_revert
}

fn is_revert_sink(
    pc: usize,
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    depth: usize,
    visited: &mut HashSet<usize>,
) -> bool {
    if depth > 5 || !visited.insert(pc) {
        return false;
    }
    let Some(block) = cfg.blocks.get(&pc) else {
        return false;
    };
    if block_reverts(block) {
        return true;
    }
    if block.ends_with_return || block.ends_with_stop {
        return false;
    }
    let slice = &insns[block.insn_start..block.insn_end];
    if slice
        .iter()
        .any(|i| matches!(i.opcode.byte, 0x55 | 0x54 | 0xa0..=0xa4 | 0xf0..=0xf2 | 0xf4 | 0xf5))
    {
        return false;
    }
    if slice.last().is_some_and(|i| i.opcode.byte == 0x57) {
        return false;
    }
    let mut followed = false;
    for edge in &block.edges {
        if matches!(edge.kind, EdgeKind::Jump | EdgeKind::Fallthrough) {
            followed = true;
            if !is_revert_sink(edge.target_pc, insns, cfg, depth + 1, visited) {
                return false;
            }
        }
    }
    followed
}

fn extract_returned_word(mem: &BTreeMap<u64, Expr>, offset: &Expr, size: &Expr) -> Option<Word> {
    let off = const_u64_expr(offset)?;
    let sz = const_u64_expr(size)?;
    if sz != 32 {
        return None;
    }
    match mem.get(&off) {
        Some(Expr::Const(word)) => Some(*word),
        _ => None,
    }
}

fn is_disabled_sentinel_word(word: &Word) -> bool {
    if word_is_zero(word) {
        return false;
    }
    if let Some(v) = word_as_u64(word) {
        return matches!(v, 0xff | 0xffff | 0xffff_ffff | 0xffff_ffff_ffff_ffff);
    }
    // Full 32-byte `type(uint256).max` / all-ones sentinel or low-64 max surrounded by zeros.
    word.iter().all(|&b| b == 0xff)
        || (word[24..].iter().all(|&b| b == 0xff) && word[..24].iter().all(|&b| b == 0))
}

fn is_disabled_sentinel_expr(expr: &Expr) -> bool {
    if let Some(word) = expr_const(expr) {
        return is_disabled_sentinel_word(&word);
    }
    // Packed OZ v4/v5 `_disableInitializers()` writes a read-modify-write such as
    // `OR(AND(SLOAD(slot), ~mask), sentinel)` where the sentinel field is a concrete OR limb.
    // A zero limb (`SSTORE(slot, 0)`) or non-sentinel limb (`SSTORE(slot, 1)`) is rejected.
    match expr {
        Expr::Bin("OR", lhs, rhs) => {
            is_disabled_sentinel_expr(lhs) || is_disabled_sentinel_expr(rhs)
        }
        _ => false,
    }
}

fn observe_terminal_path(
    acc: &PathAccum,
    result: &mut ExplorationResult,
    check_init: bool,
    check_uups: bool,
    check_uuid: bool,
) {
    if check_init && !acc.writes.is_empty() {
        result.had_sstore = true;
        for write in &acc.writes {
            if let Some(slot) = write.slot {
                result.init_write_slots.insert(slot);
            }
        }
        let mut candidate_slots = BTreeSet::new();
        for write in &acc.writes {
            if let Some(slot) = write.slot
                && write.value_nonzero
                && write.guards_before.contains(&slot)
            {
                candidate_slots.insert(slot);
            }
        }
        let protected = candidate_slots.iter().any(|slot| {
            acc.writes
                .iter()
                .all(|write| write.guards_before.contains(slot))
        });
        if !protected {
            result.init_vulnerable = true;
            let pc = acc.writes.iter().map(|w| w.pc).min().unwrap_or(0);
            result.init_vulnerable_pc = Some(
                result
                    .init_vulnerable_pc
                    .map_or(pc, |existing| existing.min(pc)),
            );
        }
    }

    if check_uups && !acc.sensitive.is_empty() {
        result.had_sensitive = true;
        for event in &acc.sensitive {
            if !event.only_proxy_ok_before {
                result.uups_vulnerable = true;
                let pc = event.pc;
                result.uups_vulnerable_pc = Some(
                    result
                        .uups_vulnerable_pc
                        .map_or(pc, |existing| existing.min(pc)),
                );
            }
        }
    }

    if check_uuid && !acc.uuid_returns.is_empty() {
        result.had_uuid_return = true;
        for ret in &acc.uuid_returns {
            if ret.returned_slot && !ret.not_delegated_ok_before {
                result.uuid_vulnerable = true;
                let pc = ret.pc;
                result.uuid_vulnerable_pc = Some(
                    result
                        .uuid_vulnerable_pc
                        .map_or(pc, |existing| existing.min(pc)),
                );
            }
        }
    }
}

struct ExploreConfig {
    check_init: bool,
    check_uups: bool,
    check_uuid: bool,
}

#[allow(clippy::too_many_arguments)]
fn explore_from(
    pc: usize,
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    state: PathState,
    acc: PathAccum,
    depth: usize,
    budget: &mut Budget,
    config: &ExploreConfig,
    result: &mut ExplorationResult,
) {
    if depth > MAX_DEPTH || budget.exhausted() {
        return;
    }
    let Some(block) = cfg.blocks.get(&pc) else {
        observe_terminal_path(
            &acc,
            result,
            config.check_init,
            config.check_uups,
            config.check_uuid,
        );
        return;
    };
    budget.states += 1;
    result.states_explored = budget.states;

    let mut state = state;
    let mut acc = acc;
    let slice = &insns[block.insn_start..block.insn_end];
    let last_byte = slice.last().map(|i| i.opcode.byte);

    for insn in slice {
        budget.instructions += 1;
        if budget.instructions >= MAX_INSTRUCTIONS {
            break;
        }
        match insn.opcode.byte {
            0x56 | 0x57 | 0x00 | 0xf3 | 0xfd | 0xfe | 0xff => break,
            _ => step_non_terminator(insn, &mut state, &mut acc),
        }
    }

    match last_byte {
        Some(0x00) | Some(0xfe) | Some(0xff) | None => {
            observe_terminal_path(
                &acc,
                result,
                config.check_init,
                config.check_uups,
                config.check_uuid,
            );
        }
        Some(0xfd) => {
            observe_terminal_path(
                &acc,
                result,
                config.check_init,
                config.check_uups,
                config.check_uuid,
            );
        }
        Some(0xf3) => {
            let offset = pop(&mut state);
            let size = pop(&mut state);
            if let Some(word) = extract_returned_word(&state.mem, &offset, &size) {
                acc.uuid_returns.push(UuidReturnObs {
                    pc: slice.last().map_or(pc, |i| i.pc),
                    returned_slot: word == eip1967_impl_slot(),
                    not_delegated_ok_before: state.not_delegated_ok,
                });
            }
            observe_terminal_path(
                &acc,
                result,
                config.check_init,
                config.check_uups,
                config.check_uuid,
            );
        }
        Some(0x56) => {
            let dest = pop(&mut state);
            let target = const_u64_expr(&dest)
                .and_then(|v| usize::try_from(v).ok())
                .filter(|target| cfg.valid_jumpdests.contains(target))
                .or_else(|| {
                    block
                        .edges
                        .iter()
                        .find(|e| e.kind == EdgeKind::Jump)
                        .map(|e| e.target_pc)
                });
            if let Some(target) = target {
                explore_from(
                    target,
                    insns,
                    cfg,
                    state,
                    acc,
                    depth + 1,
                    budget,
                    config,
                    result,
                );
            } else {
                observe_terminal_path(
                    &acc,
                    result,
                    config.check_init,
                    config.check_uups,
                    config.check_uuid,
                );
            }
        }
        Some(0x57) => {
            let dest = pop(&mut state);
            let condition = pop(&mut state);
            let true_target = const_u64_expr(&dest)
                .and_then(|v| usize::try_from(v).ok())
                .filter(|target| cfg.valid_jumpdests.contains(target))
                .or_else(|| {
                    block
                        .edges
                        .iter()
                        .find(|e| e.kind == EdgeKind::ConditionalJumpTrue)
                        .map(|e| e.target_pc)
                });
            let false_target = block
                .edges
                .iter()
                .find(|e| e.kind == EdgeKind::ConditionalJumpFalse)
                .map(|e| e.target_pc);

            let true_reverts = true_target.is_some_and(|target| {
                let mut visited = HashSet::new();
                is_revert_sink(target, insns, cfg, 0, &mut visited)
            });
            let false_reverts = false_target.is_some_and(|target| {
                let mut visited = HashSet::new();
                is_revert_sink(target, insns, cfg, 0, &mut visited)
            });

            let mut safe_true_guards = None;
            let mut safe_false_guards = None;
            if true_reverts != false_reverts {
                let revert_condition = if true_reverts {
                    to_bexpr(&condition)
                } else {
                    negate_bexpr(to_bexpr(&condition))
                };
                let init_guard = classify_init_guard(&revert_condition);
                let only_proxy = is_only_proxy_revert_condition(&revert_condition);
                let not_delegated = is_not_delegated_revert_condition(&revert_condition);
                for slot in &init_guard.valid_slots {
                    result.init_guard_slots.insert(*slot);
                }
                let guards = (init_guard.valid_slots, only_proxy, not_delegated);
                if true_reverts {
                    safe_false_guards = Some(guards);
                } else {
                    safe_true_guards = Some(guards);
                }
            }

            if let Some(target) = true_target {
                let mut next_state = state.clone();
                let next_acc = acc.clone();
                if let Some((slots, only_proxy, not_delegated)) = &safe_true_guards {
                    next_state.init_guards.extend(slots.iter().copied());
                    next_state.only_proxy_ok |= *only_proxy;
                    next_state.not_delegated_ok |= *not_delegated;
                }
                explore_from(
                    target,
                    insns,
                    cfg,
                    next_state,
                    next_acc,
                    depth + 1,
                    budget,
                    config,
                    result,
                );
            }
            if let Some(target) = false_target {
                let mut next_state = state.clone();
                let next_acc = acc.clone();
                if let Some((slots, only_proxy, not_delegated)) = &safe_false_guards {
                    next_state.init_guards.extend(slots.iter().copied());
                    next_state.only_proxy_ok |= *only_proxy;
                    next_state.not_delegated_ok |= *not_delegated;
                }
                explore_from(
                    target,
                    insns,
                    cfg,
                    next_state,
                    next_acc,
                    depth + 1,
                    budget,
                    config,
                    result,
                );
            }
        }
        _ => {
            for edge in &block.edges {
                explore_from(
                    edge.target_pc,
                    insns,
                    cfg,
                    state.clone(),
                    acc.clone(),
                    depth + 1,
                    budget,
                    config,
                    result,
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Dispatcher selector entry discovery (reusing `evm_re::analyze_bytecode`).
// ---------------------------------------------------------------------------

fn known_selector_kind(selector: &[u8; 4]) -> Option<SelectorKind> {
    match *selector {
        SEL_INITIALIZE
        | SEL_INITIALIZE_ADDRESS
        | SEL_INITIALIZE_ADDRESS_ADDRESS
        | SEL_REINITIALIZE_UINT64
        | SEL_REINITIALIZE_UINT8 => Some(SelectorKind::Initialize),
        SEL_UPGRADE_TO | SEL_UPGRADE_TO_AND_CALL => Some(SelectorKind::Upgrade),
        SEL_PROXIABLE_UUID => Some(SelectorKind::ProxiableUuid),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SelectorKind {
    Initialize,
    Upgrade,
    ProxiableUuid,
}

fn fallback_selector_entries(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
) -> Vec<([u8; 4], usize)> {
    let mut entries = Vec::new();
    let reachable = cfg.reachable_from(0, 4_096);
    for pc in reachable {
        let Some(block) = cfg.blocks.get(&pc) else {
            continue;
        };
        let slice = &insns[block.insn_start..block.insn_end];
        let Some(last) = slice.last() else {
            continue;
        };
        if last.opcode.byte != 0x57 {
            continue;
        }
        let has_eq = slice.iter().any(|i| i.opcode.byte == 0x14);
        if !has_eq {
            continue;
        }
        let mut selector_pushes: Vec<[u8; 4]> = Vec::new();
        for insn in slice {
            if insn.opcode.byte == 0x63
                && let Some(sel) = insn.imm_as_selector4()
                && known_selector_kind(&sel).is_some()
            {
                selector_pushes.push(sel);
            }
        }
        if selector_pushes.len() != 1 {
            continue;
        }
        let sel = selector_pushes[0];
        if let Some(edge) = block
            .edges
            .iter()
            .find(|e| e.kind == EdgeKind::ConditionalJumpTrue)
            && cfg.valid_jumpdests.contains(&edge.target_pc)
        {
            entries.push((sel, edge.target_pc));
        }
    }
    entries
}

fn collect_selector_entries(
    dispatch: &evm_re::selector::DispatchAnalysis,
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
) -> BTreeMap<[u8; 4], usize> {
    let mut entries = BTreeMap::new();
    for function in &dispatch.functions {
        let stripped = function
            .selector
            .strip_prefix("0x")
            .unwrap_or(&function.selector);
        let bytes = hex::decode(stripped).unwrap_or_default();
        if bytes.len() != 4 {
            continue;
        }
        let sel = [bytes[0], bytes[1], bytes[2], bytes[3]];
        if known_selector_kind(&sel).is_some() {
            entries.insert(sel, function.entry_pc);
        }
    }
    for (sel, pc) in fallback_selector_entries(insns, cfg) {
        entries.entry(sel).or_insert(pc);
    }
    entries
}

// ---------------------------------------------------------------------------
// Creation / initcode analysis.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct CreationEvent {
    pc: usize,
    sstore_slot: Option<Word>,
    sstore_sentinel: bool,
}

fn explore_creation_events(creation: &[u8]) -> (Vec<CreationEvent>, Option<Vec<u8>>) {
    let insns = disassemble(creation);
    let cfg = ControlFlowGraph::build(&insns);
    let mut events = Vec::new();
    let mut codecopy_candidates: Vec<(usize, u64, u64, u64)> = Vec::new();
    let mut return_candidates: Vec<(usize, u64, u64)> = Vec::new();
    type CreationWorkItem = (usize, Vec<Expr>, BTreeMap<u64, Expr>, usize);
    let mut visited: HashSet<(usize, usize)> = HashSet::new();
    let mut work: Vec<CreationWorkItem> = vec![(0, Vec::new(), BTreeMap::new(), 0)];
    let mut steps = 0usize;

    while let Some((pc, mut st, mut memory, depth)) = work.pop() {
        if depth > 64 || steps >= 8_000 {
            break;
        }
        let Some(block) = cfg.blocks.get(&pc) else {
            continue;
        };
        if !visited.insert((pc, st.len())) && depth > 2 {
            continue;
        }
        let slice = &insns[block.insn_start..block.insn_end];
        let mut ended_with: Option<u8> = None;
        let mut terminator_pc = pc;

        for insn in slice {
            steps += 1;
            if steps >= 8_000 {
                break;
            }
            let byte = insn.opcode.byte;
            match byte {
                0x5f => st.push(Expr::constant(ZERO_WORD)),
                0x60..=0x7f => {
                    st.push(Expr::constant(insn.imm_as_word32().unwrap_or(ZERO_WORD)));
                }
                0x80..=0x8f => {
                    let d = (byte - 0x80) as usize;
                    let v = if st.len() > d {
                        st[st.len() - 1 - d].clone()
                    } else {
                        Expr::Unknown
                    };
                    st.push(v);
                }
                0x90..=0x9f => {
                    let d = (byte - 0x90 + 1) as usize;
                    if st.len() > d {
                        let top = st.len() - 1;
                        st.swap(top, top - d);
                    }
                }
                0x50 => {
                    st.pop();
                }
                0x30 => st.push(Expr::Address),
                0x32 => st.push(Expr::Origin),
                0x33 => st.push(Expr::Caller),
                0x35 => {
                    let off = st.pop().unwrap_or(Expr::Unknown);
                    st.push(Expr::Calldata(Box::new(off)));
                }
                0x54 => {
                    let key = st.pop().unwrap_or(Expr::Unknown);
                    st.push(Expr::Sload(Box::new(key)));
                }
                0x55 => {
                    let key = st.pop().unwrap_or(Expr::Unknown);
                    let value = st.pop().unwrap_or(Expr::Unknown);
                    let slot = slot_of_expr(&key).or_else(|| expr_const(&key));
                    events.push(CreationEvent {
                        pc: insn.pc,
                        sstore_slot: slot,
                        sstore_sentinel: is_disabled_sentinel_expr(&value),
                    });
                }
                0x39 => {
                    let dest = st.pop().unwrap_or(Expr::Unknown);
                    let offset = st.pop().unwrap_or(Expr::Unknown);
                    let size = st.pop().unwrap_or(Expr::Unknown);
                    if let (Some(d), Some(o), Some(s)) = (
                        const_u64_expr(&dest),
                        const_u64_expr(&offset),
                        const_u64_expr(&size),
                    ) && s > 0
                        && o.checked_add(s)
                            .is_some_and(|end| end <= creation.len() as u64)
                    {
                        codecopy_candidates.push((insn.pc, d, o, s));
                        if s <= 64 && d <= 0x4000 {
                            memory.insert(d, Expr::Unknown);
                        }
                    }
                }
                0x52 => {
                    let off = st.pop().unwrap_or(Expr::Unknown);
                    let value = st.pop().unwrap_or(Expr::Unknown);
                    if let Some(o) = const_u64_expr(&off)
                        && o <= 0x4000
                    {
                        memory.insert(o, value);
                    }
                }
                0x10..=0x14 => {
                    let a = st.pop().unwrap_or(Expr::Unknown);
                    let b = st.pop().unwrap_or(Expr::Unknown);
                    let op = match byte {
                        0x14 => "EQ",
                        0x10 => "LT",
                        0x11 => "GT",
                        0x12 => "SLT",
                        _ => "SGT",
                    };
                    st.push(Expr::Bin(op, Box::new(a), Box::new(b)));
                }
                0x15 => {
                    let a = st.pop().unwrap_or(Expr::Unknown);
                    st.push(Expr::Un("ISZERO", Box::new(a)));
                }
                0x19 => {
                    let a = st.pop().unwrap_or(Expr::Unknown);
                    st.push(Expr::Un("NOT", Box::new(a)));
                }
                0x1b | 0x1c => {
                    let a = st.pop().unwrap_or(Expr::Unknown);
                    let b = st.pop().unwrap_or(Expr::Unknown);
                    let op = if byte == 0x1b { "SHL" } else { "SHR" };
                    st.push(Expr::Bin(op, Box::new(a), Box::new(b)));
                }
                0x16 | 0x17 | 0x18 | 0x01 | 0x02 | 0x03 => {
                    let a = st.pop().unwrap_or(Expr::Unknown);
                    let b = st.pop().unwrap_or(Expr::Unknown);
                    let op = match byte {
                        0x16 => "AND",
                        0x17 => "OR",
                        0x18 => "XOR",
                        0x01 => "ADD",
                        0x02 => "MUL",
                        _ => "SUB",
                    };
                    st.push(Expr::Bin(op, Box::new(a), Box::new(b)));
                }
                0x56 | 0x57 | 0x00 | 0xf3 | 0xfd | 0xfe | 0xff => {
                    ended_with = Some(byte);
                    terminator_pc = insn.pc;
                    break;
                }
                _ => {
                    for _ in 0..insn.opcode.inputs {
                        st.pop();
                    }
                    for _ in 0..insn.opcode.outputs {
                        st.push(Expr::Unknown);
                    }
                }
            }
            if st.len() > 192 {
                let overflow = st.len() - 192;
                st.drain(0..overflow);
            }
        }

        match ended_with {
            Some(0xf3) => {
                let offset = st.pop().unwrap_or(Expr::Unknown);
                let size = st.pop().unwrap_or(Expr::Unknown);
                if let (Some(o), Some(s)) = (const_u64_expr(&offset), const_u64_expr(&size)) {
                    return_candidates.push((terminator_pc, o, s));
                    let _ = &memory;
                }
            }
            Some(0x56) => {
                let dest = st.pop().unwrap_or(Expr::Unknown);
                if let Some(target) = const_u64_expr(&dest)
                    .and_then(|v| usize::try_from(v).ok())
                    .filter(|t| cfg.valid_jumpdests.contains(t))
                {
                    work.push((target, st, memory, depth + 1));
                }
            }
            Some(0x57) => {
                let dest = st.pop().unwrap_or(Expr::Unknown);
                if let Some(true_target) = const_u64_expr(&dest)
                    .and_then(|v| usize::try_from(v).ok())
                    .filter(|t| cfg.valid_jumpdests.contains(t))
                {
                    work.push((true_target, st.clone(), memory.clone(), depth + 1));
                }
                if let Some(edge) = block
                    .edges
                    .iter()
                    .find(|e| e.kind == EdgeKind::ConditionalJumpFalse)
                {
                    work.push((edge.target_pc, st, memory, depth + 1));
                }
            }
            _ => {
                for edge in &block.edges {
                    work.push((edge.target_pc, st.clone(), memory.clone(), depth + 1));
                }
            }
        }
    }

    // Select the runtime source range and the constructor RETURN that deploys it. Only SSTOREs
    // executed in the constructor prefix before that RETURN (and outside the embedded runtime
    // data range) can satisfy `_disableInitializers()`. A runtime-only `SSTORE(initSlot, 0xff)`
    // inside the embedded `initialize()` body must never count.
    let mut extraction_match: Option<(u64, u64, usize)> = None;
    for &(_, dest, offset, size) in &codecopy_candidates {
        if let Some(&(ret_pc, _, _)) = return_candidates
            .iter()
            .find(|&&(_, ret_off, ret_size)| ret_off == dest && ret_size == size)
        {
            extraction_match = Some((offset, size, ret_pc));
            break;
        }
    }
    if extraction_match.is_none()
        && let Some(&(_, _, offset, size)) = codecopy_candidates
            .iter()
            .max_by_key(|&&(_, _, _, size)| size)
    {
        let ret_pc = return_candidates
            .iter()
            .map(|&(ret_pc, _, _)| ret_pc)
            .max()
            .unwrap_or(usize::MAX);
        extraction_match = Some((offset, size, ret_pc));
    }
    if let Some((offset, size, ret_pc)) = extraction_match {
        let runtime_start = offset as usize;
        let runtime_end = (offset + size) as usize;
        events.retain(|event| {
            let in_embedded_runtime = event.pc >= runtime_start && event.pc < runtime_end;
            event.pc < ret_pc && !in_embedded_runtime
        });
    }
    let extracted = extraction_match
        .map(|(offset, size, _)| creation[offset as usize..(offset + size) as usize].to_vec());

    (events, extracted)
}

// ---------------------------------------------------------------------------
// Report model.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct Finding {
    kind: String,
    severity: String,
    selector: Option<String>,
    pc: Option<usize>,
    slot: Option<String>,
    detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct CreationSummary {
    deployed_runtime_extracted: bool,
    deployed_runtime_len: Option<usize>,
    initialize_present: bool,
    disable_initializers_sentinel_found: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct ProxyTakeoverReport {
    schema_version: u32,
    analyzer: String,
    raw_len: usize,
    exec_len: usize,
    metadata_present: bool,
    selectors: Vec<String>,
    findings: Vec<Finding>,
    creation: Option<CreationSummary>,
}

fn selector_hex(selector: &[u8; 4]) -> String {
    format!("0x{}", hex::encode(selector))
}

fn analyze_runtime_functions(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    entries: &BTreeMap<[u8; 4], usize>,
    init_slots: &mut BTreeSet<Word>,
    init_guard_slots: &mut BTreeSet<Word>,
    mut findings: Vec<Finding>,
) -> (Vec<Finding>, bool) {
    let mut runtime_has_initialize = false;
    let mut budget = Budget::default();

    for (selector, entry_pc) in entries {
        let Some(kind) = known_selector_kind(selector) else {
            continue;
        };
        let config = ExploreConfig {
            check_init: kind == SelectorKind::Initialize,
            check_uups: kind == SelectorKind::Upgrade,
            check_uuid: kind == SelectorKind::ProxiableUuid,
        };
        let mut result = ExplorationResult::default();
        explore_from(
            *entry_pc,
            insns,
            cfg,
            PathState::default(),
            PathAccum::default(),
            0,
            &mut budget,
            &config,
            &mut result,
        );

        match kind {
            SelectorKind::Initialize => {
                runtime_has_initialize = true;
                if result.had_sstore || !result.init_write_slots.is_empty() {
                    init_slots.extend(result.init_write_slots.iter().copied());
                }
                init_guard_slots.extend(result.init_guard_slots.iter().copied());
                if result.init_vulnerable {
                    let slot = result
                        .init_write_slots
                        .iter()
                        .next()
                        .copied()
                        .or_else(|| result.init_guard_slots.iter().next().copied());
                    findings.push(Finding {
                        kind: "ReinitializableImplementation".to_string(),
                        severity: "Critical".to_string(),
                        selector: Some(selector_hex(selector)),
                        pc: result.init_vulnerable_pc,
                        slot: slot.map(|w| word_hex(&w)),
                        detail: "initialize mutates storage without a dominating same-slot \
                                 initialization lock guard + lock write"
                            .to_string(),
                    });
                }
            }
            SelectorKind::Upgrade => {
                if result.had_sensitive && result.uups_vulnerable {
                    let slot = result.uups_vulnerable_pc.or(Some(*entry_pc));
                    findings.push(Finding {
                        kind: "UupsUpgradeMissingOnlyProxy".to_string(),
                        severity: "Critical".to_string(),
                        selector: Some(selector_hex(selector)),
                        pc: slot,
                        slot: Some(EIP1967_IMPL_SLOT_HEX.to_string()),
                        detail: "UUPS upgrade writes the EIP-1967 implementation slot or \
                                 DELEGATECALLs without a dominating ADDRESS != __self guard"
                            .to_string(),
                    });
                }
            }
            SelectorKind::ProxiableUuid => {
                if result.had_uuid_return && result.uuid_vulnerable {
                    findings.push(Finding {
                        kind: "ProxiableUuidMissingNotDelegated".to_string(),
                        severity: "Medium".to_string(),
                        selector: Some(selector_hex(selector)),
                        pc: result.uuid_vulnerable_pc,
                        slot: Some(EIP1967_IMPL_SLOT_HEX.to_string()),
                        detail: "proxiableUUID() returns the EIP-1967 implementation slot \
                                 without a dominating ADDRESS == __self (notDelegated) guard"
                            .to_string(),
                    });
                }
            }
        }
    }

    // Preserve deterministic output order.
    findings.sort_by(|a, b| {
        (&a.kind, &a.selector, a.pc, &a.slot, &a.detail).cmp(&(
            &b.kind,
            &b.selector,
            b.pc,
            &b.slot,
            &b.detail,
        ))
    });
    findings.dedup();
    (findings, runtime_has_initialize)
}

fn analyze_proxy_takeover(runtime: &[u8], creation: Option<&[u8]>) -> ProxyTakeoverReport {
    let (analysis, insns, cfg) = evm_re::analyze_bytecode(runtime);
    let entries = collect_selector_entries(&analysis.dispatch, &insns, &cfg);

    let mut init_slots = BTreeSet::new();
    let mut init_guard_slots = BTreeSet::new();
    let (mut findings, runtime_has_initialize) = analyze_runtime_functions(
        &insns,
        &cfg,
        &entries,
        &mut init_slots,
        &mut init_guard_slots,
        Vec::new(),
    );

    let mut creation_summary = None;
    if let Some(creation_code) = creation {
        let (events, extracted_runtime) = explore_creation_events(creation_code);
        let runtime_for_init = extracted_runtime.as_deref().unwrap_or(runtime);
        let (crate_analysis, crate_insns, crate_cfg) = evm_re::analyze_bytecode(runtime_for_init);
        let crate_entries =
            collect_selector_entries(&crate_analysis.dispatch, &crate_insns, &crate_cfg);
        let mut extracted_init_slots = BTreeSet::new();
        let mut extracted_guard_slots = BTreeSet::new();
        let (_, has_init) = analyze_runtime_functions(
            &crate_insns,
            &crate_cfg,
            &crate_entries,
            &mut extracted_init_slots,
            &mut extracted_guard_slots,
            Vec::new(),
        );
        let has_init_any = has_init || runtime_has_initialize || !init_slots.is_empty();
        let target_slots: BTreeSet<Word> = {
            let mut slots = BTreeSet::new();
            if !init_guard_slots.is_empty() {
                slots.extend(init_guard_slots.iter().copied());
            } else if !extracted_guard_slots.is_empty() {
                slots.extend(extracted_guard_slots.iter().copied());
            } else {
                slots.extend(init_slots.iter().copied());
                slots.extend(extracted_init_slots.iter().copied());
            }
            slots
        };
        let sentinel_found = events.iter().any(|event| {
            event.sstore_sentinel
                && event
                    .sstore_slot
                    .is_some_and(|slot| target_slots.is_empty() || target_slots.contains(&slot))
        });
        let extracted_len = extracted_runtime.as_ref().map(Vec::len);
        if has_init_any && !sentinel_found {
            findings.push(Finding {
                kind: "UninitializedImplementationConstructor".to_string(),
                severity: "High".to_string(),
                selector: None,
                pc: events.first().map(|event| event.pc),
                slot: target_slots.iter().next().map(word_hex),
                detail: "creation bytecode deploys a runtime with initialize(...) but the \
                         constructor never writes the disabled initializer sentinel"
                    .to_string(),
            });
        }
        creation_summary = Some(CreationSummary {
            deployed_runtime_extracted: extracted_runtime.is_some(),
            deployed_runtime_len: extracted_len,
            initialize_present: has_init_any,
            disable_initializers_sentinel_found: sentinel_found,
        });
    }

    findings.sort_by(|a, b| {
        (&a.kind, &a.selector, a.pc, &a.slot, &a.detail).cmp(&(
            &b.kind,
            &b.selector,
            b.pc,
            &b.slot,
            &b.detail,
        ))
    });
    findings.dedup();

    let mut selectors: Vec<String> = entries.keys().map(selector_hex).collect();
    selectors.sort();

    ProxyTakeoverReport {
        schema_version: 1,
        analyzer: "proxy-implementation-takeover-research".to_string(),
        raw_len: runtime.len(),
        exec_len: analysis.exec_len,
        metadata_present: analysis.metadata.is_some(),
        selectors,
        findings,
        creation: creation_summary,
    }
}

fn finding_kinds(report: &ProxyTakeoverReport) -> BTreeSet<String> {
    report
        .findings
        .iter()
        .map(|finding| finding.kind.clone())
        .collect()
}

// ---------------------------------------------------------------------------
// Minimal bytecode assembler for offline fixtures.
// ---------------------------------------------------------------------------

struct Asm {
    code: Vec<u8>,
    labels: BTreeMap<String, usize>,
    fixups: Vec<(usize, String)>,
    next_label: usize,
}

impl Asm {
    fn new() -> Self {
        Self {
            code: Vec::new(),
            labels: BTreeMap::new(),
            fixups: Vec::new(),
            next_label: 0,
        }
    }

    fn fresh_label(&mut self, base: &str) -> String {
        self.next_label += 1;
        format!("{base}_{}", self.next_label)
    }

    fn op(&mut self, byte: u8) {
        self.code.push(byte);
    }

    fn push(&mut self, bytes: &[u8]) {
        assert!((1..=32).contains(&bytes.len()));
        self.code.push(0x5f + bytes.len() as u8);
        self.code.extend_from_slice(bytes);
    }

    fn push_u64(&mut self, value: u64) {
        let be = value.to_be_bytes();
        let first_nonzero = be.iter().position(|&b| b != 0).unwrap_or(7);
        self.push(&be[first_nonzero..]);
    }

    fn push_word(&mut self, word: &Word) {
        self.push(word);
    }

    fn push_smart(&mut self, word: &Word) {
        if let Some(value) = word_as_u64(word) {
            self.push_u64(value);
        } else {
            self.push(word);
        }
    }

    fn push4(&mut self, selector: [u8; 4]) {
        self.push(&selector);
    }

    fn push_label(&mut self, label: &str) {
        self.code.push(0x61); // PUSH2
        let pos = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((pos, label.to_string()));
    }

    fn label(&mut self, name: &str) {
        let pc = self.code.len();
        self.labels.insert(name.to_string(), pc);
        self.op(0x5b); // JUMPDEST
    }

    fn jumpi(&mut self, label: &str) {
        self.push_label(label);
        self.op(0x57);
    }

    fn revert(&mut self) {
        self.push_u64(0);
        self.push_u64(0);
        self.op(0xfd);
    }

    fn stop(&mut self) {
        self.op(0x00);
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, label) in &self.fixups {
            let target = *self
                .labels
                .get(label)
                .unwrap_or_else(|| panic!("undefined label: {label}"));
            assert!(target <= 0xffff, "label target fits PUSH2");
            self.code[*pos] = ((target >> 8) & 0xff) as u8;
            self.code[*pos + 1] = (target & 0xff) as u8;
        }
        self.code
    }
}

type HandlerFn = Box<dyn FnOnce(&mut Asm)>;

fn build_contract(handlers: Vec<([u8; 4], HandlerFn)>) -> Vec<u8> {
    let mut asm = Asm::new();
    // selector = CALLDATALOAD(0) >> 224
    asm.push_u64(0);
    asm.op(0x35);
    asm.push_u64(0xe0);
    asm.op(0x1c);
    let labels: Vec<String> = (0..handlers.len())
        .map(|idx| format!("handler_{idx}"))
        .collect();
    for ((selector, _), label) in handlers.iter().zip(&labels) {
        asm.op(0x80); // DUP1
        asm.push4(*selector);
        asm.op(0x14); // EQ
        asm.jumpi(label);
    }
    asm.stop();
    for ((_, build), label) in handlers.into_iter().zip(labels) {
        asm.label(&label);
        build(&mut asm);
    }
    asm.finish()
}

fn emit_sstore(asm: &mut Asm, slot: &Word, value: &Word) {
    asm.push_smart(value);
    asm.push_smart(slot);
    asm.op(0x55);
}

fn emit_sload(asm: &mut Asm, slot: &Word) {
    asm.push_smart(slot);
    asm.op(0x54);
}

fn emit_sload_calldata_u64(asm: &mut Asm, offset: u64) {
    asm.push_u64(offset);
    asm.op(0x35); // CALLDATALOAD
}

/// Freshness guard: revert when `SLOAD(slot) != 0` (valid) or `SLOAD(slot) == 0` (inverted).
fn emit_fresh_init_guard(asm: &mut Asm, slot: &Word, inverted: bool) {
    emit_sload(asm, slot);
    if inverted {
        asm.op(0x15); // ISZERO -> true when slot == 0
    }
    asm.op(0x15); // safe condition: ISZERO(raw condition)
    let cont = asm.fresh_label("init_guard_cont");
    asm.jumpi(&cont);
    asm.revert();
    asm.label(&cont);
}

/// Versioned guard: revert when `SLOAD(slot) >= calldata[4]` (correct reinitializer).
fn emit_version_init_guard(asm: &mut Asm, slot: &Word, inverted: bool) {
    emit_sload_calldata_u64(asm, 4); // version
    emit_sload(asm, slot); // loaded
    if inverted {
        // Revert when loaded <= version: safe condition becomes loaded > version.
        asm.op(0x11); // GT(loaded, version)
    } else {
        // Safe condition: loaded < version; false branch reverts (loaded >= version).
        asm.op(0x10); // LT(loaded, version)
    }
    let cont = asm.fresh_label("ver_guard_cont");
    asm.jumpi(&cont);
    asm.revert();
    asm.label(&cont);
}

/// Push a 20-byte address using the minimal PUSH width (so leading-zero vanity addresses use
/// `PUSH15`..`PUSH19` rather than always `PUSH20`).
fn push_addr_min(asm: &mut Asm, self_addr: &Word) {
    let addr = &self_addr[12..32];
    let first_nonzero = addr.iter().position(|&b| b != 0).unwrap_or(addr.len() - 1);
    asm.push(&addr[first_nonzero..]);
}

/// Configurable `ADDRESS`/`CALLER` equality guard used to exercise operand order, branch
/// polarity, and wrong-opcode rejection.
#[allow(clippy::too_many_arguments)]
fn emit_address_guard_variant(
    asm: &mut Asm,
    self_addr: &Word,
    opcode: u8,
    reverse_operands: bool,
    equal_reverts: bool,
    true_reverts: bool,
    with_impl_check: bool,
) {
    assert!(
        !with_impl_check || equal_reverts,
        "impl-mismatch check only pairs with onlyProxy polarity"
    );
    if reverse_operands {
        push_addr_min(asm, self_addr);
        asm.op(opcode);
    } else {
        asm.op(opcode);
        push_addr_min(asm, self_addr);
    }
    asm.op(0x14); // EQ(opcode, self)
    if with_impl_check {
        emit_sload(asm, &eip1967_impl_slot());
        push_addr_min(asm, self_addr);
        asm.op(0x14); // EQ(SLOAD(impl), self)
        asm.op(0x15); // NE(SLOAD(impl), self)
        asm.op(0x17); // OR(EQ(ADDRESS,self), NE(SLOAD(impl),self))
    }
    // `false_reverts` jumps over the revert on the safe condition; `true_reverts` jumps to the
    // revert block on the bad condition.
    if equal_reverts != true_reverts {
        asm.op(0x15); // ISZERO
    }
    if true_reverts {
        let revert_label = asm.fresh_label("guard_revert");
        let cont_label = asm.fresh_label("guard_cont");
        asm.push_label(&revert_label);
        asm.op(0x57); // JUMPI revert
        asm.push_label(&cont_label);
        asm.op(0x56); // JUMP cont
        asm.label(&revert_label);
        asm.revert();
        asm.label(&cont_label);
    } else {
        let cont_label = asm.fresh_label("guard_cont");
        asm.jumpi(&cont_label);
        asm.revert();
        asm.label(&cont_label);
    }
}

/// UUPS `onlyProxy`: revert when `ADDRESS == __self`.
fn emit_only_proxy_guard(asm: &mut Asm, self_addr: &Word, with_impl_check: bool) {
    emit_address_guard_variant(asm, self_addr, 0x30, false, true, false, with_impl_check);
}

/// UUPS `notDelegated`: revert when `ADDRESS != __self` (safe branch requires ADDRESS == self).
fn emit_not_delegated_guard(asm: &mut Asm, self_addr: &Word) {
    emit_address_guard_variant(asm, self_addr, 0x30, false, false, false, false);
}

/// Wrong guard using ORIGIN instead of ADDRESS.
fn emit_origin_guard(asm: &mut Asm, self_addr: &Word, revert_on_equal: bool) {
    asm.op(0x32); // ORIGIN
    push_addr_min(asm, self_addr);
    asm.op(0x14); // EQ(ORIGIN, self)
    if revert_on_equal {
        asm.op(0x15); // safe = ISZERO(EQ...)
        let cont = asm.fresh_label("origin_cont");
        asm.jumpi(&cont);
        asm.revert();
        asm.label(&cont);
    } else {
        let cont = asm.fresh_label("origin_cont");
        asm.jumpi(&cont);
        asm.revert();
        asm.label(&cont);
    }
}

/// Packed OZ v4/v5 freshness guard: revert unless `(SLOAD(slot) & mask) == 0`.
fn emit_packed_fresh_guard(asm: &mut Asm, slot: &Word, mask: &Word) {
    emit_sload(asm, slot);
    asm.push_smart(mask);
    asm.op(0x16); // AND
    asm.op(0x15); // ISZERO -> safe when masked value is zero
    let cont = asm.fresh_label("packed_init_cont");
    asm.jumpi(&cont);
    asm.revert();
    asm.label(&cont);
}

/// Packed read-modify-write: `slot = (SLOAD(slot) & ~mask) | value`.
fn emit_packed_sstore_const(asm: &mut Asm, slot: &Word, mask: &Word, value: &Word) {
    asm.push_smart(value);
    emit_sload(asm, slot);
    asm.push_smart(mask);
    asm.op(0x19); // NOT(mask)
    asm.op(0x16); // AND
    asm.op(0x17); // OR
    asm.push_smart(slot);
    asm.op(0x55);
}

/// Packed read-modify-write with a calldata `uint64` version argument from offset 4.
fn emit_packed_sstore_calldata_u64(asm: &mut Asm, slot: &Word, mask: &Word, offset: u64) {
    emit_sload_calldata_u64(asm, offset);
    emit_sload(asm, slot);
    asm.push_smart(mask);
    asm.op(0x19); // NOT(mask)
    asm.op(0x16); // AND
    asm.op(0x17); // OR
    asm.push_smart(slot);
    asm.op(0x55);
}

/// Packed versioned guard. `replayable == false` enforces strict `loaded < version` (valid);
/// `replayable == true` only rejects `loaded > version`, allowing same-version replay.
fn emit_packed_version_guard(asm: &mut Asm, slot: &Word, mask: &Word, replayable: bool) {
    emit_sload_calldata_u64(asm, 4); // version
    emit_sload(asm, slot);
    asm.push_smart(mask);
    asm.op(0x16); // AND -> loaded on top
    if replayable {
        asm.op(0x11); // GT(loaded, version)
        asm.op(0x15); // safe = ISZERO(GT) -> permits loaded == version
    } else {
        asm.op(0x10); // LT(loaded, version) safe
    }
    let cont = asm.fresh_label("packed_ver_cont");
    asm.jumpi(&cont);
    asm.revert();
    asm.label(&cont);
}

#[derive(Clone, Copy)]
enum InitGuardMode {
    None,
    Fresh,
    InvertedFresh,
    Version,
    InvertedVersion,
}

#[derive(Clone)]
struct InitFixture {
    init_slot: Word,
    owner_slot: Word,
    guard: InitGuardMode,
    owner_write: bool,
    owner_before_guard: bool,
    lock_write: bool,
    lock_slot: Word,
    lock_value: Word,
    version_lock_from_calldata: bool,
}

impl InitFixture {
    fn guarded(init_slot: Word, owner_slot: Word) -> Self {
        Self {
            init_slot,
            owner_slot,
            guard: InitGuardMode::Fresh,
            owner_write: true,
            owner_before_guard: false,
            lock_write: true,
            lock_slot: init_slot,
            lock_value: word_from_u64(1),
            version_lock_from_calldata: false,
        }
    }
}

fn emit_init_fixture(asm: &mut Asm, fixture: &InitFixture) {
    let owner_value = word_from_u64(0x1234);
    if fixture.owner_write && fixture.owner_before_guard {
        emit_sstore(asm, &fixture.owner_slot, &owner_value);
    }
    match fixture.guard {
        InitGuardMode::None => {}
        InitGuardMode::Fresh => emit_fresh_init_guard(asm, &fixture.init_slot, false),
        InitGuardMode::InvertedFresh => emit_fresh_init_guard(asm, &fixture.init_slot, true),
        InitGuardMode::Version => emit_version_init_guard(asm, &fixture.init_slot, false),
        InitGuardMode::InvertedVersion => emit_version_init_guard(asm, &fixture.init_slot, true),
    }
    if fixture.owner_write && !fixture.owner_before_guard {
        emit_sstore(asm, &fixture.owner_slot, &owner_value);
    }
    if fixture.lock_write {
        if fixture.version_lock_from_calldata {
            emit_sload_calldata_u64(asm, 4);
            asm.push_smart(&fixture.lock_slot);
            asm.op(0x55);
        } else {
            emit_sstore(asm, &fixture.lock_slot, &fixture.lock_value);
        }
    }
    asm.stop();
}

fn build_init_contract(selector: [u8; 4], fixture: InitFixture) -> Vec<u8> {
    build_contract(vec![(
        selector,
        Box::new(move |asm| emit_init_fixture(asm, &fixture)),
    )])
}

fn build_upgrade_handler(
    selector: [u8; 4],
    self_addr: Word,
    guard: &'static str,
    guard_after: bool,
    delegatecall: bool,
) -> Vec<u8> {
    let make = move |asm: &mut Asm| {
        let emit_guard = |asm: &mut Asm| match guard {
            "only_proxy" => emit_only_proxy_guard(asm, &self_addr, false),
            "only_proxy_impl" => emit_only_proxy_guard(asm, &self_addr, true),
            "only_proxy_rev_ops" => {
                emit_address_guard_variant(asm, &self_addr, 0x30, true, true, false, false)
            }
            "only_proxy_true_reverts" => {
                emit_address_guard_variant(asm, &self_addr, 0x30, false, true, true, false)
            }
            "only_proxy_rev_true_reverts" => {
                emit_address_guard_variant(asm, &self_addr, 0x30, true, true, true, false)
            }
            "not_delegated" => emit_not_delegated_guard(asm, &self_addr),
            "not_delegated_rev_ops" => {
                emit_address_guard_variant(asm, &self_addr, 0x30, true, false, false, false)
            }
            "not_delegated_true_reverts" => {
                emit_address_guard_variant(asm, &self_addr, 0x30, false, false, true, false)
            }
            "not_delegated_rev_true_reverts" => {
                emit_address_guard_variant(asm, &self_addr, 0x30, true, false, true, false)
            }
            "caller_only_proxy" => {
                emit_address_guard_variant(asm, &self_addr, 0x33, false, true, false, false)
            }
            "caller_only_proxy_true_reverts" => {
                emit_address_guard_variant(asm, &self_addr, 0x33, false, true, true, false)
            }
            "caller_not_delegated" => {
                emit_address_guard_variant(asm, &self_addr, 0x33, false, false, false, false)
            }
            "caller_not_delegated_true_reverts" => {
                emit_address_guard_variant(asm, &self_addr, 0x33, false, false, true, false)
            }
            "origin_equal" => emit_origin_guard(asm, &self_addr, true),
            "origin_ne" => emit_origin_guard(asm, &self_addr, false),
            _ => {}
        };
        if !guard_after {
            emit_guard(asm);
        }
        emit_sstore(asm, &eip1967_impl_slot(), &word_from_u64(0xbebe));
        if delegatecall {
            for _ in 0..6 {
                asm.push_u64(0);
            }
            asm.op(0xf4);
            asm.op(0x50);
        }
        if guard_after {
            emit_guard(asm);
        }
        asm.stop();
    };
    build_contract(vec![(selector, Box::new(make))])
}

fn build_uuid_handler(self_addr: Word, guard: &'static str) -> Vec<u8> {
    let make = move |asm: &mut Asm| match guard {
        "not_delegated" => emit_not_delegated_guard(asm, &self_addr),
        "not_delegated_rev_ops" => {
            emit_address_guard_variant(asm, &self_addr, 0x30, true, false, false, false)
        }
        "not_delegated_true_reverts" => {
            emit_address_guard_variant(asm, &self_addr, 0x30, false, false, true, false)
        }
        "not_delegated_rev_true_reverts" => {
            emit_address_guard_variant(asm, &self_addr, 0x30, true, false, true, false)
        }
        "only_proxy" => emit_only_proxy_guard(asm, &self_addr, false),
        "caller_not_delegated" => {
            emit_address_guard_variant(asm, &self_addr, 0x33, false, false, false, false)
        }
        "caller_not_delegated_true_reverts" => {
            emit_address_guard_variant(asm, &self_addr, 0x33, false, false, true, false)
        }
        "caller_only_proxy" => {
            emit_address_guard_variant(asm, &self_addr, 0x33, false, true, false, false)
        }
        "origin_equal" => emit_origin_guard(asm, &self_addr, true),
        _ => {}
    };
    build_contract(vec![(
        SEL_PROXIABLE_UUID,
        Box::new(move |asm| {
            make(asm);
            asm.push_word(&eip1967_impl_slot());
            asm.push_u64(0);
            asm.op(0x52); // MSTORE
            asm.push_u64(0x20);
            asm.push_u64(0);
            asm.op(0xf3); // RETURN
        }),
    )])
}

fn build_creation(runtime: &[u8], sentinel_writes: &[(Word, Word)]) -> Vec<u8> {
    let mut asm = Asm::new();
    for (slot, value) in sentinel_writes {
        emit_sstore(&mut asm, slot, value);
    }
    asm.push_u64(runtime.len() as u64);
    asm.op(0x80); // DUP1
    let offset_pos = asm.code.len();
    asm.op(0x61); // PUSH2 runtime_offset
    asm.code.extend_from_slice(&[0, 0]);
    asm.push_u64(0);
    asm.op(0x39); // CODECOPY
    asm.push_u64(0);
    asm.op(0xf3); // RETURN
    let mut code = asm.finish();
    let runtime_offset = code.len();
    assert!(runtime_offset <= 0xffff);
    code[offset_pos + 1] = ((runtime_offset >> 8) & 0xff) as u8;
    code[offset_pos + 2] = (runtime_offset & 0xff) as u8;
    code.extend_from_slice(runtime);
    code
}

/// Creation builder with explicit CODECOPY destination / PUSH0 zero encoding and a custom
/// constructor prefix.
fn build_creation_with_prefix(
    runtime: &[u8],
    dest_offset: u64,
    use_push0_for_zero: bool,
    prefix: impl FnOnce(&mut Asm),
) -> Vec<u8> {
    let mut asm = Asm::new();
    prefix(&mut asm);
    asm.push_u64(runtime.len() as u64);
    asm.op(0x80); // DUP1
    let offset_pos = asm.code.len();
    asm.op(0x61); // PUSH2 runtime_offset
    asm.code.extend_from_slice(&[0, 0]);
    if dest_offset == 0 && use_push0_for_zero {
        asm.op(0x5f); // PUSH0
    } else {
        asm.push_u64(dest_offset);
    }
    asm.op(0x39); // CODECOPY
    if dest_offset == 0 && use_push0_for_zero {
        asm.op(0x5f); // PUSH0
    } else {
        asm.push_u64(dest_offset);
    }
    asm.op(0xf3); // RETURN
    let mut code = asm.finish();
    let runtime_offset = code.len();
    assert!(runtime_offset <= 0xffff);
    code[offset_pos + 1] = ((runtime_offset >> 8) & 0xff) as u8;
    code[offset_pos + 2] = (runtime_offset & 0xff) as u8;
    code.extend_from_slice(runtime);
    code
}

fn build_packed_init_contract(
    selector: [u8; 4],
    init_slot: Word,
    owner_slot: Word,
    mask: Word,
    lock_value: Word,
) -> Vec<u8> {
    build_contract(vec![(
        selector,
        Box::new(move |asm| {
            emit_packed_fresh_guard(asm, &init_slot, &mask);
            emit_sstore(asm, &owner_slot, &word_from_u64(0x1234));
            emit_packed_sstore_const(asm, &init_slot, &mask, &lock_value);
            asm.stop();
        }),
    )])
}

fn build_packed_reinitialize_contract(init_slot: Word, mask: Word, replayable: bool) -> Vec<u8> {
    build_contract(vec![(
        SEL_REINITIALIZE_UINT64,
        Box::new(move |asm| {
            emit_packed_version_guard(asm, &init_slot, &mask, replayable);
            emit_packed_sstore_calldata_u64(asm, &init_slot, &mask, 4);
            asm.stop();
        }),
    )])
}

fn self_address_word() -> Word {
    let mut word = [0u8; 32];
    word[12..].copy_from_slice(&[0xaa; 20]);
    word
}

/// Build a vanity `__self` address whose minimal PUSH encoding has exactly `push_len` bytes.
fn vanity_self_address(push_len: usize) -> Word {
    assert!((1..=20).contains(&push_len));
    let mut word = [0u8; 32];
    for (i, byte) in word[32 - push_len..].iter_mut().enumerate() {
        *byte = if i == 0 {
            0x11
        } else {
            (((i * 7 + 3) & 0xff) as u8) | 1
        };
    }
    word
}

/// Creation bytecode with a constructor branch that jumps into an embedded runtime gadget
/// containing `JUMPDEST; PUSH1 0xff; PUSH0; SSTORE; STOP`. Both the deploy path and the
/// runtime-jump path are reachable; only the deploy path returns the runtime.
fn build_creation_jump_into_runtime(runtime_with_gadget: &[u8], gadget_offset: usize) -> Vec<u8> {
    let mut asm = Asm::new();
    asm.push_u64(0);
    asm.op(0x35); // CALLDATALOAD(0)
    asm.op(0x15); // ISZERO
    let jump_pos = asm.code.len();
    asm.op(0x61); // PUSH2 runtime_gadget
    asm.code.extend_from_slice(&[0, 0]);
    asm.op(0x57); // JUMPI -> runtime gadget
    asm.push_u64(runtime_with_gadget.len() as u64);
    asm.op(0x80); // DUP1
    let copy_offset_pos = asm.code.len();
    asm.op(0x61); // PUSH2 runtime_offset
    asm.code.extend_from_slice(&[0, 0]);
    asm.op(0x5f); // PUSH0 dest
    asm.op(0x39); // CODECOPY
    asm.op(0x5f); // PUSH0 return offset
    asm.op(0xf3); // RETURN
    let mut code = asm.finish();
    let runtime_offset = code.len();
    assert!(runtime_offset <= 0xffff);
    let gadget_pc = runtime_offset + gadget_offset;
    assert!(gadget_pc <= 0xffff);
    code[jump_pos + 1] = ((gadget_pc >> 8) & 0xff) as u8;
    code[jump_pos + 2] = (gadget_pc & 0xff) as u8;
    code[copy_offset_pos + 1] = ((runtime_offset >> 8) & 0xff) as u8;
    code[copy_offset_pos + 2] = (runtime_offset & 0xff) as u8;
    code.extend_from_slice(runtime_with_gadget);
    code
}

fn full_oz_v4_uups_runtime() -> Vec<u8> {
    let self_addr = self_address_word();
    let owner_slot = word_from_u64(1);
    let v4_init_slot = ZERO_WORD;
    build_contract(vec![
        (
            SEL_INITIALIZE_ADDRESS,
            Box::new(move |asm| {
                let fixture = InitFixture::guarded(v4_init_slot, owner_slot);
                emit_init_fixture(asm, &fixture);
            }),
        ),
        (
            SEL_UPGRADE_TO,
            Box::new(move |asm| {
                emit_only_proxy_guard(asm, &self_addr, true);
                emit_sstore(asm, &eip1967_impl_slot(), &word_from_u64(0xbebe));
                asm.stop();
            }),
        ),
        (
            SEL_UPGRADE_TO_AND_CALL,
            Box::new(move |asm| {
                emit_only_proxy_guard(asm, &self_addr, true);
                emit_sstore(asm, &eip1967_impl_slot(), &word_from_u64(0xcafe));
                for _ in 0..6 {
                    asm.push_u64(0);
                }
                asm.op(0xf4);
                asm.op(0x50);
                asm.stop();
            }),
        ),
        (
            SEL_PROXIABLE_UUID,
            Box::new(move |asm| {
                emit_not_delegated_guard(asm, &self_addr);
                asm.push_word(&eip1967_impl_slot());
                asm.push_u64(0);
                asm.op(0x52);
                asm.push_u64(0x20);
                asm.push_u64(0);
                asm.op(0xf3);
            }),
        ),
    ])
}

fn full_oz_v5_uups_runtime() -> Vec<u8> {
    let self_addr = self_address_word();
    let owner_slot = word_from_u64(1);
    let v5_init_slot = oz_v5_initializable_slot();
    build_contract(vec![
        (
            SEL_INITIALIZE_ADDRESS,
            Box::new(move |asm| {
                let fixture = InitFixture::guarded(v5_init_slot, owner_slot);
                emit_init_fixture(asm, &fixture);
            }),
        ),
        (
            SEL_UPGRADE_TO_AND_CALL,
            Box::new(move |asm| {
                emit_only_proxy_guard(asm, &self_addr, true);
                emit_sstore(asm, &eip1967_impl_slot(), &word_from_u64(0xfeed));
                for _ in 0..6 {
                    asm.push_u64(0);
                }
                asm.op(0xf4);
                asm.op(0x50);
                asm.stop();
            }),
        ),
        (
            SEL_PROXIABLE_UUID,
            Box::new(move |asm| {
                emit_not_delegated_guard(asm, &self_addr);
                asm.push_word(&eip1967_impl_slot());
                asm.push_u64(0);
                asm.op(0x52);
                asm.push_u64(0x20);
                asm.push_u64(0);
                asm.op(0xf3);
            }),
        ),
    ])
}

fn plain_erc20_runtime() -> Vec<u8> {
    // Selector for transfer(address,uint256) = 0xa9059cbb.
    let transfer_selector = [0xa9, 0x05, 0x9c, 0xbb];
    build_contract(vec![(
        transfer_selector,
        Box::new(|asm| {
            // balances[msg.sender] mapping-style storage write at keccak-computed slot is
            // modeled as a static slot here; there is no initialize/upgrade/UUID surface.
            emit_sstore(asm, &word_from_u64(0x02), &word_from_u64(1));
            asm.stop();
        }),
    )])
}

fn metadata_wrapped(exec: &[u8], fake_tail: &[u8]) -> Vec<u8> {
    // Build a trailing Solidity-like CBOR auxdata map `{"solc": <3 bytes>, "ipfs": <bytes>}`.
    // The analyzer strips it before disassembly; bytes inside cannot spoof detectors.
    let mut cbor = vec![0xa2]; // map(2)
    cbor.extend_from_slice(&[0x64]);
    cbor.extend_from_slice(b"solc");
    cbor.push(0x43); // bytes(3)
    cbor.extend_from_slice(&[0, 8, 26]);
    cbor.push(0x64);
    cbor.extend_from_slice(b"ipfs");
    let fake_len = fake_tail.len().min(200);
    cbor.push(0x58);
    cbor.push(fake_len as u8);
    cbor.extend_from_slice(&fake_tail[..fake_len]);
    let len = cbor.len() as u16;
    let mut out = exec.to_vec();
    out.extend_from_slice(&cbor);
    out.extend_from_slice(&len.to_be_bytes());
    out
}

// ---------------------------------------------------------------------------
// Offline tests.
// ---------------------------------------------------------------------------

#[test]
fn keccak_verifies_self_test_vector_and_selectors() {
    let empty = keccak256_bytes(b"");
    assert_eq!(
        word_hex(&empty),
        "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
    assert_eq!(selector4("initialize()"), SEL_INITIALIZE);
    assert_eq!(selector4("initialize(address)"), SEL_INITIALIZE_ADDRESS);
    assert_eq!(
        selector4("initialize(address,address)"),
        SEL_INITIALIZE_ADDRESS_ADDRESS
    );
    assert_eq!(selector4("reinitialize(uint64)"), SEL_REINITIALIZE_UINT64);
    assert_eq!(selector4("reinitialize(uint8)"), SEL_REINITIALIZE_UINT8);
    assert_eq!(selector4("upgradeTo(address)"), SEL_UPGRADE_TO);
    assert_eq!(
        selector4("upgradeToAndCall(address,bytes)"),
        SEL_UPGRADE_TO_AND_CALL
    );
    assert_eq!(selector4("proxiableUUID()"), SEL_PROXIABLE_UUID);
}

#[test]
fn keccak_verifies_storage_slots() {
    let impl_slot = subtract_one_word(keccak256_bytes(b"eip1967.proxy.implementation"));
    assert_eq!(word_hex(&impl_slot), EIP1967_IMPL_SLOT_HEX);
    let inner = subtract_one_word(keccak256_bytes(b"openzeppelin.storage.Initializable"));
    let mut derived = keccak256_bytes(&inner);
    derived[31] = 0;
    assert_eq!(word_hex(&derived), OZ_V5_INITIALIZABLE_SLOT_HEX);
}

#[test]
fn verifies_erc7201_mask_equivalence() {
    let inner = subtract_one_word(keccak256_bytes(b"openzeppelin.storage.Initializable"));
    let mut expected = keccak256_bytes(&inner);
    // ~bytes32(uint256(0xff)) clears the low byte.
    let low_byte_mask = !0xffu8;
    expected[31] &= low_byte_mask;
    assert_eq!(word_hex(&expected), OZ_V5_INITIALIZABLE_SLOT_HEX);
    assert_eq!(word_hex(&expected), word_hex(&oz_v5_initializable_slot()));
}

#[test]
fn dispatcher_fixture_is_recognized() {
    let contract = build_contract(vec![
        (SEL_INITIALIZE, Box::new(|asm| asm.stop())),
        (SEL_PROXIABLE_UUID, Box::new(|asm| asm.stop())),
    ]);
    let report = analyze_proxy_takeover(&contract, None);
    assert!(report.selectors.contains(&selector_hex(&SEL_INITIALIZE)));
    assert!(
        report
            .selectors
            .contains(&selector_hex(&SEL_PROXIABLE_UUID))
    );
}

#[test]
fn flags_unprotected_initialize_v4_slot0() {
    let owner_slot = word_from_u64(1);
    let mut fixture = InitFixture::guarded(ZERO_WORD, owner_slot);
    fixture.guard = InitGuardMode::None;
    let report =
        analyze_proxy_takeover(&build_init_contract(SEL_INITIALIZE_ADDRESS, fixture), None);
    assert!(finding_kinds(&report).contains("ReinitializableImplementation"));
    assert_eq!(report.findings[0].severity, "Critical");
}

#[test]
fn accepts_guarded_initialize_v4_slot0() {
    let fixture = InitFixture::guarded(ZERO_WORD, word_from_u64(1));
    let report =
        analyze_proxy_takeover(&build_init_contract(SEL_INITIALIZE_ADDRESS, fixture), None);
    assert!(report.findings.is_empty());
}

#[test]
fn accepts_guarded_initialize_v5_erc7201() {
    let fixture = InitFixture::guarded(oz_v5_initializable_slot(), word_from_u64(1));
    let report = analyze_proxy_takeover(&build_init_contract(SEL_INITIALIZE, fixture), None);
    assert!(report.findings.is_empty());
}

#[test]
fn flags_unprotected_initialize_v5_erc7201() {
    let mut fixture = InitFixture::guarded(oz_v5_initializable_slot(), word_from_u64(1));
    fixture.guard = InitGuardMode::None;
    let report = analyze_proxy_takeover(&build_init_contract(SEL_INITIALIZE, fixture), None);
    assert!(finding_kinds(&report).contains("ReinitializableImplementation"));
}

#[test]
fn flags_inverted_freshness_polarity() {
    let mut fixture = InitFixture::guarded(ZERO_WORD, word_from_u64(1));
    fixture.guard = InitGuardMode::InvertedFresh;
    let report =
        analyze_proxy_takeover(&build_init_contract(SEL_INITIALIZE_ADDRESS, fixture), None);
    assert!(finding_kinds(&report).contains("ReinitializableImplementation"));
}

#[test]
fn flags_check_only_guard_without_lock_write() {
    let mut fixture = InitFixture::guarded(ZERO_WORD, word_from_u64(1));
    fixture.lock_write = false;
    let report =
        analyze_proxy_takeover(&build_init_contract(SEL_INITIALIZE_ADDRESS, fixture), None);
    assert!(finding_kinds(&report).contains("ReinitializableImplementation"));
}

#[test]
fn flags_write_only_without_sload_guard() {
    let mut fixture = InitFixture::guarded(ZERO_WORD, word_from_u64(1));
    fixture.guard = InitGuardMode::None;
    // Only the init-slot lock is written; there is no SLOAD check at all.
    fixture.owner_write = false;
    fixture.lock_write = true;
    let report = analyze_proxy_takeover(&build_init_contract(SEL_INITIALIZE, fixture), None);
    assert!(finding_kinds(&report).contains("ReinitializableImplementation"));
}

#[test]
fn flags_mismatched_guard_and_lock_slots() {
    let mut fixture = InitFixture::guarded(ZERO_WORD, word_from_u64(1));
    fixture.lock_slot = word_from_u64(2);
    let report =
        analyze_proxy_takeover(&build_init_contract(SEL_INITIALIZE_ADDRESS, fixture), None);
    assert!(finding_kinds(&report).contains("ReinitializableImplementation"));
}

#[test]
fn flags_non_dominating_guard_after_owner_sstore() {
    let mut fixture = InitFixture::guarded(ZERO_WORD, word_from_u64(1));
    fixture.owner_before_guard = true;
    let report =
        analyze_proxy_takeover(&build_init_contract(SEL_INITIALIZE_ADDRESS, fixture), None);
    assert!(finding_kinds(&report).contains("ReinitializableImplementation"));
}

#[test]
fn flags_zero_lock_write() {
    let mut fixture = InitFixture::guarded(ZERO_WORD, word_from_u64(1));
    fixture.lock_value = ZERO_WORD;
    let report =
        analyze_proxy_takeover(&build_init_contract(SEL_INITIALIZE_ADDRESS, fixture), None);
    assert!(finding_kinds(&report).contains("ReinitializableImplementation"));
}

#[test]
fn accepts_versioned_reinitialize_valid_polarity() {
    let mut fixture = InitFixture::guarded(ZERO_WORD, word_from_u64(1));
    fixture.guard = InitGuardMode::Version;
    fixture.version_lock_from_calldata = true;
    let report =
        analyze_proxy_takeover(&build_init_contract(SEL_REINITIALIZE_UINT64, fixture), None);
    assert!(report.findings.is_empty());
}

#[test]
fn flags_versioned_reinitialize_inverted_polarity() {
    let mut fixture = InitFixture::guarded(ZERO_WORD, word_from_u64(1));
    fixture.guard = InitGuardMode::InvertedVersion;
    fixture.version_lock_from_calldata = true;
    let report =
        analyze_proxy_takeover(&build_init_contract(SEL_REINITIALIZE_UINT64, fixture), None);
    assert!(finding_kinds(&report).contains("ReinitializableImplementation"));
}

#[test]
fn flags_unprotected_reinitialize_uint8() {
    let mut fixture = InitFixture::guarded(ZERO_WORD, word_from_u64(1));
    fixture.guard = InitGuardMode::None;
    let report =
        analyze_proxy_takeover(&build_init_contract(SEL_REINITIALIZE_UINT8, fixture), None);
    assert!(finding_kinds(&report).contains("ReinitializableImplementation"));
}

#[test]
fn flags_uups_upgrade_to_missing_only_proxy() {
    let report = analyze_proxy_takeover(
        &build_upgrade_handler(SEL_UPGRADE_TO, self_address_word(), "none", false, false),
        None,
    );
    assert!(finding_kinds(&report).contains("UupsUpgradeMissingOnlyProxy"));
    assert_eq!(report.findings[0].severity, "Critical");
}

#[test]
fn flags_uups_upgrade_to_and_call_missing_only_proxy_with_delegatecall() {
    let report = analyze_proxy_takeover(
        &build_upgrade_handler(
            SEL_UPGRADE_TO_AND_CALL,
            self_address_word(),
            "none",
            false,
            true,
        ),
        None,
    );
    assert!(finding_kinds(&report).contains("UupsUpgradeMissingOnlyProxy"));
}

#[test]
fn accepts_uups_only_proxy_guard_with_impl_check() {
    let report = analyze_proxy_takeover(
        &build_upgrade_handler(
            SEL_UPGRADE_TO_AND_CALL,
            self_address_word(),
            "only_proxy_impl",
            false,
            true,
        ),
        None,
    );
    assert!(report.findings.is_empty());
}

#[test]
fn rejects_inverted_uups_guard_that_reverts_on_adress_ne_self() {
    let report = analyze_proxy_takeover(
        &build_upgrade_handler(
            SEL_UPGRADE_TO,
            self_address_word(),
            "not_delegated",
            false,
            false,
        ),
        None,
    );
    assert!(finding_kinds(&report).contains("UupsUpgradeMissingOnlyProxy"));
}

#[test]
fn rejects_origin_based_uups_guard() {
    for guard in ["origin_equal", "origin_ne"] {
        let report = analyze_proxy_takeover(
            &build_upgrade_handler(SEL_UPGRADE_TO, self_address_word(), guard, false, false),
            None,
        );
        assert!(finding_kinds(&report).contains("UupsUpgradeMissingOnlyProxy"));
    }
}

#[test]
fn rejects_uups_guard_placed_after_sstore_or_delegatecall() {
    for guard in ["only_proxy", "only_proxy_impl"] {
        let report = analyze_proxy_takeover(
            &build_upgrade_handler(
                SEL_UPGRADE_TO_AND_CALL,
                self_address_word(),
                guard,
                true,
                true,
            ),
            None,
        );
        assert!(finding_kinds(&report).contains("UupsUpgradeMissingOnlyProxy"));
    }
}

#[test]
fn flags_proxiable_uuid_missing_not_delegated() {
    let report = analyze_proxy_takeover(&build_uuid_handler(self_address_word(), "none"), None);
    assert!(finding_kinds(&report).contains("ProxiableUuidMissingNotDelegated"));
    assert_eq!(report.findings[0].severity, "Medium");
}

#[test]
fn accepts_proxiable_uuid_with_not_delegated() {
    let report = analyze_proxy_takeover(
        &build_uuid_handler(self_address_word(), "not_delegated"),
        None,
    );
    assert!(report.findings.is_empty());
}

#[test]
fn rejects_inverted_proxiable_uuid_only_proxy_guard() {
    let report =
        analyze_proxy_takeover(&build_uuid_handler(self_address_word(), "only_proxy"), None);
    assert!(finding_kinds(&report).contains("ProxiableUuidMissingNotDelegated"));
}

#[test]
fn rejects_origin_based_proxiable_uuid_guard() {
    let report = analyze_proxy_takeover(
        &build_uuid_handler(self_address_word(), "origin_equal"),
        None,
    );
    assert!(finding_kinds(&report).contains("ProxiableUuidMissingNotDelegated"));
}

#[test]
fn clean_oz_v4_uups_runtime_and_constructor() {
    let runtime = full_oz_v4_uups_runtime();
    let creation = build_creation(&runtime, &[(ZERO_WORD, word_from_u64(0xff))]);
    let report = analyze_proxy_takeover(&runtime, Some(&creation));
    assert!(
        report.findings.is_empty(),
        "findings: {:?}",
        report.findings
    );
    let creation_summary = report.creation.expect("creation summary");
    assert!(creation_summary.deployed_runtime_extracted);
    assert_eq!(creation_summary.deployed_runtime_len, Some(runtime.len()));
    assert!(creation_summary.initialize_present);
    assert!(creation_summary.disable_initializers_sentinel_found);
}

#[test]
fn clean_oz_v5_uups_runtime_and_constructor() {
    let runtime = full_oz_v5_uups_runtime();
    let creation = build_creation(
        &runtime,
        &[(
            oz_v5_initializable_slot(),
            word_from_u64(0xffff_ffff_ffff_ffff),
        )],
    );
    let report = analyze_proxy_takeover(&runtime, Some(&creation));
    assert!(
        report.findings.is_empty(),
        "findings: {:?}",
        report.findings
    );
    let creation_summary = report.creation.expect("creation summary");
    assert!(creation_summary.deployed_runtime_extracted);
    assert!(creation_summary.initialize_present);
    assert!(creation_summary.disable_initializers_sentinel_found);
}

#[test]
fn plain_non_upgradeable_erc20_negative_control() {
    let runtime = plain_erc20_runtime();
    let creation = build_creation(&runtime, &[]);
    let report = analyze_proxy_takeover(&runtime, Some(&creation));
    assert!(report.findings.is_empty());
    let summary = report.creation.expect("creation summary");
    assert!(!summary.initialize_present);
    assert!(!summary.disable_initializers_sentinel_found);
}

#[test]
fn creation_missing_disable_initializers_is_flagged() {
    let runtime = full_oz_v5_uups_runtime();
    let creation = build_creation(&runtime, &[]);
    let report = analyze_proxy_takeover(&runtime, Some(&creation));
    let kinds = finding_kinds(&report);
    assert!(kinds.contains("UninitializedImplementationConstructor"));
    let finding = report
        .findings
        .iter()
        .find(|f| f.kind == "UninitializedImplementationConstructor")
        .unwrap();
    assert_eq!(finding.severity, "High");
    assert!(!report.creation.unwrap().disable_initializers_sentinel_found);
}

#[test]
fn creation_wrong_slot_or_non_sentinel_is_flagged() {
    let runtime = full_oz_v5_uups_runtime();
    let wrong_slot = build_creation(&runtime, &[(word_from_u64(0x99), word_from_u64(0xff))]);
    let report_wrong_slot = analyze_proxy_takeover(&runtime, Some(&wrong_slot));
    assert!(finding_kinds(&report_wrong_slot).contains("UninitializedImplementationConstructor"));
    let non_sentinel = build_creation(&runtime, &[(oz_v5_initializable_slot(), word_from_u64(1))]);
    let report_non_sentinel = analyze_proxy_takeover(&runtime, Some(&non_sentinel));
    assert!(finding_kinds(&report_non_sentinel).contains("UninitializedImplementationConstructor"));
}

#[test]
fn creation_without_codecopy_return_is_bounded_and_safe() {
    let mut creation = vec![0x60, 0xff, 0x55, 0x00]; // PUSH1 ff PUSH1? malformed-ish, stops
    let report = analyze_proxy_takeover(&full_oz_v4_uups_runtime(), Some(&creation));
    // No runtime extraction, but no panic and bounded result.
    assert!(!report.creation.unwrap().deployed_runtime_extracted);
    creation.clear();
    let empty = analyze_proxy_takeover(&full_oz_v4_uups_runtime(), Some(&creation));
    assert!(!empty.creation.unwrap().deployed_runtime_extracted);
}

#[test]
fn cbor_metadata_tail_cannot_spoof_selectors_or_findings() {
    let runtime = plain_erc20_runtime();
    let mut fake = Vec::new();
    {
        // Fake `initialize()` + SSTORE in unreachable metadata bytes.
        let mut asm = Asm::new();
        asm.push4(SEL_INITIALIZE);
        asm.op(0x50);
        asm.push_u64(0);
        asm.push_u64(0);
        asm.op(0x55);
        fake.extend_from_slice(&asm.finish());
    }
    let wrapped = metadata_wrapped(&runtime, &fake);
    let report = analyze_proxy_takeover(&wrapped, None);
    assert!(report.metadata_present);
    assert_eq!(report.exec_len, runtime.len());
    assert!(report.findings.is_empty());
}

#[test]
fn unreachable_data_after_stop_cannot_spoof() {
    let mut runtime = plain_erc20_runtime();
    let prefix_len = runtime.len();
    runtime.push(0x00); // unreachable marker data after a terminated dispatch fallback? append raw bytes
    let mut asm = Asm::new();
    asm.push4(SEL_INITIALIZE);
    asm.op(0x50);
    asm.push_u64(0);
    asm.push_u64(0);
    asm.op(0x55);
    asm.push_u64(0x52);
    asm.push_u64(0x52);
    asm.op(0x52);
    runtime.extend_from_slice(&asm.finish());
    let report = analyze_proxy_takeover(&runtime, None);
    assert!(report.exec_len >= prefix_len);
    assert!(
        report.findings.is_empty(),
        "findings: {:?}",
        report.findings
    );
}

#[test]
fn deterministic_json_report_sorted_and_stable() {
    let mut runtime = full_oz_v5_uups_runtime();
    // Add a second initialize selector with vulnerable behavior so findings are non-empty.
    let mut fixture = InitFixture::guarded(ZERO_WORD, word_from_u64(1));
    fixture.guard = InitGuardMode::InvertedFresh;
    let vulnerable = build_init_contract(SEL_INITIALIZE_ADDRESS, fixture);
    runtime.extend_from_slice(&vulnerable);
    let report_a = analyze_proxy_takeover(&runtime, None);
    let report_b = analyze_proxy_takeover(&runtime, None);
    assert_eq!(report_a, report_b);
    let json_a = serde_json::to_string_pretty(&report_a).unwrap();
    let json_b = serde_json::to_string_pretty(&report_b).unwrap();
    assert_eq!(json_a, json_b);
    assert!(json_a.contains("schema_version"));
    let selectors = &report_a.selectors;
    let mut sorted = selectors.clone();
    sorted.sort();
    assert_eq!(selectors, &sorted);
    let finding_pairs: Vec<(String, Option<String>, Option<usize>)> = report_a
        .findings
        .iter()
        .map(|f| (f.kind.clone(), f.selector.clone(), f.pc))
        .collect();
    let mut sorted_findings = finding_pairs.clone();
    sorted_findings.sort();
    assert_eq!(finding_pairs, sorted_findings);
}

#[test]
fn malformed_truncated_inputs_do_not_panic() {
    for input in [
        vec![],
        vec![0x0b],
        vec![0x7f, 0x01, 0x02],
        vec![0x61, 0xff],
        vec![0xfe; 37],
    ] {
        let report = analyze_proxy_takeover(&input, Some(&input));
        assert!(report.schema_version >= 1);
    }
}

#[test]
fn adversarial_24k_branch_bomb_finishes_within_latency_bound() {
    // A 24 KiB runtime with many chained conditional branches and repeated known selectors.
    let mut asm = Asm::new();
    asm.push_u64(0);
    asm.op(0x35);
    asm.push_u64(0xe0);
    asm.op(0x1c);
    for i in 0..64 {
        asm.op(0x80);
        asm.push4(SEL_INITIALIZE_ADDRESS);
        asm.op(0x14);
        let label = format!("bomb_{i}");
        asm.jumpi(&label);
    }
    asm.stop();
    for i in 0..64 {
        let label = format!("bomb_{i}");
        asm.label(&label);
        asm.push_u64(0);
        asm.op(0x54);
        asm.push_u64(i);
        asm.op(0x15);
        let left = asm.fresh_label("bl");
        let right = asm.fresh_label("br");
        asm.jumpi(&left);
        asm.revert();
        asm.label(&left);
        asm.push_u64(0);
        asm.op(0x55);
        asm.push_u64(i);
        asm.op(0x50);
        asm.jumpi(&right);
        asm.stop();
        asm.label(&right);
        asm.push_u64(0xff);
        asm.op(0x50);
        asm.stop();
    }
    let mut runtime = asm.finish();
    // Pad with unreachable 0x5b/0x00 data to exactly 24 KiB.
    while runtime.len() < 24 * 1024 {
        runtime.push(0x00);
    }
    let start = std::time::Instant::now();
    let report = analyze_proxy_takeover(&runtime, None);
    let elapsed = start.elapsed();
    assert!(elapsed.as_secs_f64() < 1.0, "elapsed: {elapsed:?}");
    assert!(report.schema_version >= 1);
}

#[test]
fn adversarial_24k_metadata_blob_finishes_within_latency_bound() {
    let mut runtime = plain_erc20_runtime();
    runtime.resize(24 * 1024, 0x5b);
    let fake_tail = vec![0x5b; 800];
    let wrapped = metadata_wrapped(&runtime, &fake_tail);
    assert!(wrapped.len() >= 24 * 1024);
    let start = std::time::Instant::now();
    let report = analyze_proxy_takeover(&wrapped, None);
    let elapsed = start.elapsed();
    assert!(elapsed.as_secs_f64() < 1.0, "elapsed: {elapsed:?}");
    assert!(report.metadata_present);
    assert!(report.findings.is_empty());
}

#[test]
fn accepts_packed_oz_v4_slot0_initializable_and_packed_sentinel() {
    let runtime = build_packed_init_contract(
        SEL_INITIALIZE_ADDRESS,
        ZERO_WORD,
        word_from_u64(0x01),
        word_from_u64(0xff),
        word_from_u64(0x01),
    );
    let creation = build_creation_with_prefix(&runtime, 0, false, |asm| {
        emit_packed_sstore_const(asm, &ZERO_WORD, &word_from_u64(0xff), &word_from_u64(0xff));
    });
    let report = analyze_proxy_takeover(&runtime, Some(&creation));
    assert!(
        report.findings.is_empty(),
        "findings: {:?}",
        report.findings
    );
    let summary = report.creation.expect("creation summary");
    assert!(summary.deployed_runtime_extracted);
    assert_eq!(summary.deployed_runtime_len, Some(runtime.len()));
    assert!(summary.initialize_present);
    assert!(summary.disable_initializers_sentinel_found);
}

#[test]
fn accepts_packed_oz_v5_erc7201_uint64_initializable_and_packed_sentinel() {
    let slot = oz_v5_initializable_slot();
    let mask = word_from_u64(u64::MAX);
    let runtime = build_packed_init_contract(
        SEL_INITIALIZE,
        slot,
        word_from_u64(0x01),
        mask,
        word_from_u64(0x01),
    );
    let creation = build_creation_with_prefix(&runtime, 0, false, |asm| {
        emit_packed_sstore_const(asm, &slot, &mask, &mask);
    });
    let report = analyze_proxy_takeover(&runtime, Some(&creation));
    assert!(
        report.findings.is_empty(),
        "findings: {:?}",
        report.findings
    );
    let summary = report.creation.expect("creation summary");
    assert!(summary.deployed_runtime_extracted);
    assert_eq!(summary.deployed_runtime_len, Some(runtime.len()));
    assert!(summary.initialize_present);
    assert!(summary.disable_initializers_sentinel_found);
}

#[test]
fn flags_packed_guard_that_only_checks_initializing_flag() {
    let runtime = build_contract(vec![(
        SEL_INITIALIZE_ADDRESS,
        Box::new(|asm| {
            emit_packed_fresh_guard(asm, &ZERO_WORD, &word_from_u64(0xff00));
            emit_packed_sstore_const(asm, &ZERO_WORD, &word_from_u64(0xff), &word_from_u64(1));
            asm.stop();
        }),
    )]);
    let report = analyze_proxy_takeover(&runtime, None);
    assert!(finding_kinds(&report).contains("ReinitializableImplementation"));
}

#[test]
fn flags_packed_reinitialize_gt_replayable_version_guard() {
    let runtime = build_packed_reinitialize_contract(
        oz_v5_initializable_slot(),
        word_from_u64(u64::MAX),
        true,
    );
    let report = analyze_proxy_takeover(&runtime, None);
    assert!(finding_kinds(&report).contains("ReinitializableImplementation"));
}

#[test]
fn accepts_packed_reinitialize_strict_lt_version_guard() {
    let runtime = build_packed_reinitialize_contract(
        oz_v5_initializable_slot(),
        word_from_u64(u64::MAX),
        false,
    );
    let report = analyze_proxy_takeover(&runtime, None);
    assert!(
        report.findings.is_empty(),
        "findings: {:?}",
        report.findings
    );
}

#[test]
fn creation_runtime_only_sentinel_sstore_does_not_disable_initializers() {
    let mut fixture = InitFixture::guarded(ZERO_WORD, word_from_u64(1));
    fixture.lock_value = word_from_u64(0xff);
    let runtime = build_init_contract(SEL_INITIALIZE_ADDRESS, fixture);
    let creation = build_creation(&runtime, &[]);
    let report = analyze_proxy_takeover(&runtime, Some(&creation));
    assert!(!finding_kinds(&report).contains("ReinitializableImplementation"));
    assert!(finding_kinds(&report).contains("UninitializedImplementationConstructor"));
    let summary = report.creation.expect("creation summary");
    assert!(summary.initialize_present);
    assert!(!summary.disable_initializers_sentinel_found);
}

#[test]
fn creation_reachable_jump_into_embedded_runtime_sentinel_is_rejected() {
    let runtime_base = build_packed_init_contract(
        SEL_INITIALIZE_ADDRESS,
        ZERO_WORD,
        word_from_u64(1),
        word_from_u64(0xff),
        word_from_u64(1),
    );
    let mut runtime = runtime_base.clone();
    let gadget_offset = runtime.len();
    let mut gadget = Asm::new();
    gadget.label("runtime_gadget");
    gadget.push_smart(&word_from_u64(0xff));
    gadget.push_smart(&ZERO_WORD);
    gadget.op(0x55); // SSTORE(0, 0xff)
    gadget.stop();
    runtime.extend_from_slice(&gadget.finish());

    let creation = build_creation_jump_into_runtime(&runtime, gadget_offset);
    let report = analyze_proxy_takeover(&runtime, Some(&creation));
    let summary = report.creation.as_ref().expect("creation summary");
    assert!(summary.deployed_runtime_extracted);
    assert_eq!(summary.deployed_runtime_len, Some(runtime.len()));
    assert!(!summary.disable_initializers_sentinel_found);
    assert!(finding_kinds(&report).contains("UninitializedImplementationConstructor"));
}

#[test]
fn creation_zero_sentinel_sstore_still_flags_uninitialized_constructor() {
    let runtime = build_packed_init_contract(
        SEL_INITIALIZE_ADDRESS,
        ZERO_WORD,
        word_from_u64(1),
        word_from_u64(0xff),
        word_from_u64(1),
    );
    let creation = build_creation_with_prefix(&runtime, 0, false, |asm| {
        emit_sstore(asm, &ZERO_WORD, &ZERO_WORD);
    });
    let report = analyze_proxy_takeover(&runtime, Some(&creation));
    assert!(finding_kinds(&report).contains("UninitializedImplementationConstructor"));
    let summary = report.creation.expect("creation summary");
    assert!(!summary.disable_initializers_sentinel_found);
}

#[test]
fn creation_nonzero_dest_offset_and_push0_copy_layouts_split_prefix() {
    let slot = oz_v5_initializable_slot();
    let mask = word_from_u64(u64::MAX);
    let runtime = build_packed_init_contract(
        SEL_INITIALIZE,
        slot,
        word_from_u64(1),
        mask,
        word_from_u64(1),
    );
    for (dest_offset, use_push0) in [(0x20u64, false), (0u64, true)] {
        let creation = build_creation_with_prefix(&runtime, dest_offset, use_push0, |asm| {
            emit_packed_sstore_const(asm, &slot, &mask, &mask);
        });
        let report = analyze_proxy_takeover(&runtime, Some(&creation));
        assert!(
            report.findings.is_empty(),
            "layout dest={dest_offset} push0={use_push0}: {:?}",
            report.findings
        );
        let summary = report.creation.expect("creation summary");
        assert!(summary.deployed_runtime_extracted);
        assert_eq!(summary.deployed_runtime_len, Some(runtime.len()));
        assert!(summary.disable_initializers_sentinel_found);
    }
}

#[test]
fn uups_guards_accept_push15_to_push19_leading_zero_vanity_self() {
    for push_len in 15..=19 {
        let self_addr = vanity_self_address(push_len);
        for guard in [
            "only_proxy",
            "only_proxy_rev_ops",
            "only_proxy_true_reverts",
            "only_proxy_rev_true_reverts",
        ] {
            let report = analyze_proxy_takeover(
                &build_upgrade_handler(SEL_UPGRADE_TO, self_addr, guard, false, false),
                None,
            );
            assert!(
                report.findings.is_empty(),
                "onlyProxy push{push_len} {guard}: {:?}",
                report.findings
            );
        }
        for guard in [
            "not_delegated",
            "not_delegated_rev_ops",
            "not_delegated_true_reverts",
            "not_delegated_rev_true_reverts",
        ] {
            let report = analyze_proxy_takeover(&build_uuid_handler(self_addr, guard), None);
            assert!(
                report.findings.is_empty(),
                "notDelegated push{push_len} {guard}: {:?}",
                report.findings
            );
        }
        let wrong_upgrade = analyze_proxy_takeover(
            &build_upgrade_handler(SEL_UPGRADE_TO, self_addr, "not_delegated", false, false),
            None,
        );
        assert!(finding_kinds(&wrong_upgrade).contains("UupsUpgradeMissingOnlyProxy"));
        let wrong_uuid = analyze_proxy_takeover(&build_uuid_handler(self_addr, "only_proxy"), None);
        assert!(finding_kinds(&wrong_uuid).contains("ProxiableUuidMissingNotDelegated"));
    }
}

#[test]
fn caller_opcode_cannot_satisfy_uups_guards() {
    let self_addr = self_address_word();
    for guard in ["caller_only_proxy", "caller_only_proxy_true_reverts"] {
        let report = analyze_proxy_takeover(
            &build_upgrade_handler(SEL_UPGRADE_TO_AND_CALL, self_addr, guard, false, true),
            None,
        );
        assert!(
            finding_kinds(&report).contains("UupsUpgradeMissingOnlyProxy"),
            "{guard}: {:?}",
            report.findings
        );
    }
    for guard in ["caller_not_delegated", "caller_not_delegated_true_reverts"] {
        let report = analyze_proxy_takeover(&build_uuid_handler(self_addr, guard), None);
        assert!(
            finding_kinds(&report).contains("ProxiableUuidMissingNotDelegated"),
            "{guard}: {:?}",
            report.findings
        );
    }
}

#[test]
fn flags_always_false_gt_zero_revert_condition() {
    let runtime = build_contract(vec![(
        SEL_INITIALIZE_ADDRESS,
        Box::new(|asm| {
            emit_sload(asm, &ZERO_WORD);
            asm.push_u64(0);
            asm.op(0x11); // GT(0, SLOAD(0)) is always false
            let revert_label = asm.fresh_label("always_false_revert");
            let cont_label = asm.fresh_label("always_false_cont");
            asm.push_label(&revert_label);
            asm.op(0x57);
            asm.push_label(&cont_label);
            asm.op(0x56);
            asm.label(&revert_label);
            asm.revert();
            asm.label(&cont_label);
            emit_sstore(asm, &ZERO_WORD, &word_from_u64(1));
            asm.stop();
        }),
    )]);
    let report = analyze_proxy_takeover(&runtime, None);
    assert!(finding_kinds(&report).contains("ReinitializableImplementation"));
}

#[test]
fn unreachable_data_with_sensitive_selectors_cannot_spoof_findings() {
    let mut runtime = plain_erc20_runtime();
    runtime.extend_from_slice(&SEL_UPGRADE_TO);
    runtime.extend_from_slice(&SEL_UPGRADE_TO_AND_CALL);
    runtime.extend_from_slice(&SEL_PROXIABLE_UUID);
    runtime.extend_from_slice(&SEL_REINITIALIZE_UINT64);
    runtime.extend_from_slice(&eip1967_impl_slot());
    runtime.extend_from_slice(&SEL_INITIALIZE);
    let report = analyze_proxy_takeover(&runtime, None);
    assert!(
        report.findings.is_empty(),
        "findings: {:?}",
        report.findings
    );
    for sensitive in [
        SEL_INITIALIZE,
        SEL_UPGRADE_TO,
        SEL_UPGRADE_TO_AND_CALL,
        SEL_PROXIABLE_UUID,
        SEL_REINITIALIZE_UINT64,
    ] {
        assert!(!report.selectors.contains(&selector_hex(&sensitive)));
    }
}

#[test]
fn accepts_oz_v4_compound_packed_initializer_guard() {
    let runtime = build_contract(vec![(
        SEL_INITIALIZE_ADDRESS,
        Box::new(|asm| {
            // branch1 = !_initializing && _initialized < 1
            emit_sload(asm, &ZERO_WORD);
            asm.push_smart(&word_from_u64(0xff00));
            asm.op(0x16); // AND -> _initializing flag
            asm.op(0x15); // ISZERO -> isTopLevelCall
            emit_sload(asm, &ZERO_WORD);
            asm.push_smart(&word_from_u64(0xff));
            asm.op(0x16); // AND -> _initialized
            asm.op(0x15); // ISZERO -> _initialized == 0 (i.e. < 1)
            asm.op(0x16); // AND -> branch1
            // branch2 = !isContract(this) && _initialized == 1
            asm.op(0x30); // ADDRESS
            asm.op(0x3b); // EXTCODESIZE
            asm.op(0x15); // ISZERO -> !isContract(this)
            emit_sload(asm, &ZERO_WORD);
            asm.push_smart(&word_from_u64(0xff));
            asm.op(0x16);
            asm.push_u64(1);
            asm.op(0x14); // EQ(_initialized, 1)
            asm.op(0x16); // AND -> branch2
            asm.op(0x17); // OR -> require condition
            let cont = asm.fresh_label("oz_v4_compound_cont");
            asm.jumpi(&cont);
            asm.revert();
            asm.label(&cont);
            emit_sstore(asm, &word_from_u64(1), &word_from_u64(0x1234));
            emit_packed_sstore_const(asm, &ZERO_WORD, &word_from_u64(0xff), &word_from_u64(1));
            asm.stop();
        }),
    )]);
    let report = analyze_proxy_takeover(&runtime, None);
    assert!(
        report.findings.is_empty(),
        "findings: {:?}",
        report.findings
    );
}
