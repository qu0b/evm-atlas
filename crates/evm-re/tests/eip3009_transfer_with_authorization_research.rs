//! Stage-3 research prototype: EIP-3009 gasless transfer authorization security analyzer.
//!
//! This integration test is intentionally self-contained and never modifies `evm_re` sources.
//! It reuses `evm_re::analyze_bytecode`, `evm_re::disasm::Instruction`, and
//! `evm_re::cfg::ControlFlowGraph`, while implementing a small path-sensitive symbolic EVM
//! lifter that is specialized for the EIP-3009 authorization surfaces:
//! `transferWithAuthorization`, `receiveWithAuthorization`, `cancelAuthorization`, and
//! `authorizationState`, including the `bytes signature` overloads used by newer token releases.

use evm_re::cfg::{BasicBlock, ControlFlowGraph};
use evm_re::disasm::Instruction;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::OnceLock;

// ---------------------------------------------------------------------------
// Keccak-256 (self-contained, Keccak-f[1600], rate 136, pad 0x01 / 0x80)
// ---------------------------------------------------------------------------

type Word = [u8; 32];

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

const KECCAK_ROT: [[u32; 5]; 5] = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
];

fn rol64(x: u64, n: u32) -> u64 {
    if n == 0 { x } else { x.rotate_left(n) }
}

fn keccak_f1600(a: &mut [[u64; 5]; 5]) {
    for &rc in &KECCAK_RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ rol64(c[(x + 1) % 5], 1);
        }
        for x in 0..5 {
            for value in &mut a[x] {
                *value ^= d[x];
            }
        }
        let mut b = [[0u64; 5]; 5];
        for x in 0..5 {
            for y in 0..5 {
                b[y][(2 * x + 3 * y) % 5] = rol64(a[x][y], KECCAK_ROT[x][y]);
            }
        }
        for x in 0..5 {
            for y in 0..5 {
                a[x][y] = b[x][y] ^ ((!b[(x + 1) % 5][y]) & b[(x + 2) % 5][y]);
            }
        }
        a[0][0] ^= rc;
    }
}

fn keccak256(data: &[u8]) -> Word {
    const RATE: usize = 136;
    let mut state = [[0u64; 5]; 5];
    let mut padded = data.to_vec();
    padded.push(0x01);
    while !padded.len().is_multiple_of(RATE) {
        padded.push(0);
    }
    if let Some(last) = padded.last_mut() {
        *last ^= 0x80;
    }
    for chunk in padded.chunks_exact(RATE) {
        for i in 0..RATE / 8 {
            let mut lane = [0u8; 8];
            lane.copy_from_slice(&chunk[i * 8..i * 8 + 8]);
            state[i % 5][i / 5] ^= u64::from_le_bytes(lane);
        }
        keccak_f1600(&mut state);
    }
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&state[i % 5][i / 5].to_le_bytes());
    }
    out
}

fn selector_of(signature: &str) -> [u8; 4] {
    let h = keccak256(signature.as_bytes());
    [h[0], h[1], h[2], h[3]]
}

// ---------------------------------------------------------------------------
// EIP-3009 constants and Keccak verification
// ---------------------------------------------------------------------------

const SIG_TRANSFER: &str = "transferWithAuthorization(address,address,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32)";
const SIG_RECEIVE: &str = "receiveWithAuthorization(address,address,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32)";
const SIG_CANCEL: &str = "cancelAuthorization(address,bytes32,uint8,bytes32,bytes32)";
const SIG_AUTH_STATE: &str = "authorizationState(address,bytes32)";
const SIG_TRANSFER_BYTES: &str =
    "transferWithAuthorization(address,address,uint256,uint256,uint256,bytes32,bytes)";
const SIG_RECEIVE_BYTES: &str =
    "receiveWithAuthorization(address,address,uint256,uint256,uint256,bytes32,bytes)";

const TRANSFER_TYPEHASH_STR: &str = "TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)";
const RECEIVE_TYPEHASH_STR: &str = "ReceiveWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)";
const CANCEL_TYPEHASH_STR: &str = "CancelAuthorization(address authorizer,bytes32 nonce)";
const DOMAIN_TYPEHASH_STR: &str =
    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)";

const SELECTOR_TRANSFER: [u8; 4] = [0xe3, 0xee, 0x16, 0x0e];
const SELECTOR_RECEIVE: [u8; 4] = [0xef, 0x55, 0xbe, 0xc6];
const SELECTOR_CANCEL: [u8; 4] = [0x5a, 0x04, 0x9a, 0x70];
const SELECTOR_AUTH_STATE: [u8; 4] = [0xe9, 0x4a, 0x01, 0x02];
const SELECTOR_TRANSFER_BYTES: [u8; 4] = [0xcf, 0x09, 0x29, 0x95];
const SELECTOR_RECEIVE_BYTES: [u8; 4] = [0x88, 0xb7, 0xab, 0x63];
const MAGIC_1271_SELECTOR: [u8; 4] = [0x16, 0x26, 0xba, 0x7e];

// 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0
const SECP256K1_HALF_ORDER: Word = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
];

struct ProtocolConstants {
    transfer_typehash: Word,
    receive_typehash: Word,
    cancel_typehash: Word,
    domain_typehash: Word,
    excluded_push32: BTreeSet<Word>,
}

fn protocol_constants() -> &'static ProtocolConstants {
    static CONSTANTS: OnceLock<ProtocolConstants> = OnceLock::new();
    CONSTANTS.get_or_init(|| {
        let transfer_typehash = keccak256(TRANSFER_TYPEHASH_STR.as_bytes());
        let receive_typehash = keccak256(RECEIVE_TYPEHASH_STR.as_bytes());
        let cancel_typehash = keccak256(CANCEL_TYPEHASH_STR.as_bytes());
        let domain_typehash = keccak256(DOMAIN_TYPEHASH_STR.as_bytes());
        let event_transfer = keccak256(
            b"TransferWithAuthorization(address,address,uint256,uint256,uint256,bytes32)",
        );
        let event_used = keccak256(b"AuthorizationUsed(address,bytes32)");
        let event_canceled = keccak256(b"AuthorizationCanceled(address,bytes32)");
        let mut excluded_push32 = BTreeSet::new();
        for w in [
            transfer_typehash,
            receive_typehash,
            cancel_typehash,
            domain_typehash,
            event_transfer,
            event_used,
            event_canceled,
            SECP256K1_HALF_ORDER,
            magic_1271_word(),
            [0u8; 32],
            [0xffu8; 32],
            addr_mask_word(),
        ] {
            excluded_push32.insert(w);
        }
        ProtocolConstants {
            transfer_typehash,
            receive_typehash,
            cancel_typehash,
            domain_typehash,
            excluded_push32,
        }
    })
}

// ---------------------------------------------------------------------------
// Word helpers
// ---------------------------------------------------------------------------

fn word_from_u64(v: u64) -> Word {
    let mut w = [0u8; 32];
    w[24..32].copy_from_slice(&v.to_be_bytes());
    w
}

fn word_from_u128(v: u128) -> Word {
    let mut w = [0u8; 32];
    w[16..32].copy_from_slice(&v.to_be_bytes());
    w
}

fn word_from_slice(bytes: &[u8]) -> Word {
    let mut w = [0u8; 32];
    let n = bytes.len().min(32);
    w[32 - n..].copy_from_slice(&bytes[bytes.len() - n..]);
    w
}

fn word_from_hex(hex_str: &str) -> Word {
    let decoded = hex::decode(hex_str.trim_start_matches("0x")).expect("valid hex word");
    assert_eq!(decoded.len(), 32, "word must be 32 bytes");
    let mut w = [0u8; 32];
    w.copy_from_slice(&decoded);
    w
}

fn magic_1271_word() -> Word {
    let mut w = [0u8; 32];
    w[..4].copy_from_slice(&MAGIC_1271_SELECTOR);
    w
}

fn word_has_magic_1271(w: &Word) -> bool {
    w[..4] == MAGIC_1271_SELECTOR || w[28..] == MAGIC_1271_SELECTOR
}

fn word_to_u64(w: &Word) -> Option<u64> {
    if w[..24].iter().any(|&b| b != 0) {
        return None;
    }
    let mut tail = [0u8; 8];
    tail.copy_from_slice(&w[24..32]);
    Some(u64::from_be_bytes(tail))
}

fn word_is_zero(w: &Word) -> bool {
    w.iter().all(|&b| b == 0)
}

fn addr_mask_word() -> Word {
    let mut w = [0u8; 32];
    w[12..32].copy_from_slice(&[0xff; 20]);
    w
}

fn is_strip_mask(w: &Word) -> bool {
    *w == [0xffu8; 32] || *w == addr_mask_word()
}

fn is_likely_bitmask(w: &Word) -> bool {
    let zeros = w.iter().filter(|&&b| b == 0).count();
    let ffs = w.iter().filter(|&&b| b == 0xff).count();
    zeros + ffs >= 28
}

fn word_add(a: &Word, b: &Word) -> Word {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let sum = a[i] as u16 + b[i] as u16 + carry;
        out[i] = sum as u8;
        carry = sum >> 8;
    }
    out
}

fn word_sub(a: &Word, b: &Word) -> Word {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let diff = a[i] as i16 - b[i] as i16 - borrow;
        if diff < 0 {
            out[i] = (diff + 256) as u8;
            borrow = 1;
        } else {
            out[i] = diff as u8;
            borrow = 0;
        }
    }
    out
}

fn word_not(a: &Word) -> Word {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = !a[i];
    }
    out
}

fn word_and(a: &Word, b: &Word) -> Word {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] & b[i];
    }
    out
}

fn word_or(a: &Word, b: &Word) -> Word {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] | b[i];
    }
    out
}

fn word_xor(a: &Word, b: &Word) -> Word {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = a[i] ^ b[i];
    }
    out
}

fn word_shl_u64(a: &Word, shift: u64) -> Option<Word> {
    let v = word_to_u64(a)?;
    if shift >= 64 {
        return if v == 0 || shift >= 256 {
            Some([0u8; 32])
        } else {
            None
        };
    }
    Some(word_from_u64(v.checked_shl(shift as u32)?))
}

fn word_shr_u64(a: &Word, shift: u64) -> Option<Word> {
    let v = word_to_u64(a)?;
    if shift >= 64 {
        return Some([0u8; 32]);
    }
    Some(word_from_u64(v >> shift))
}

fn word_slt(a: &Word, b: &Word) -> bool {
    let ai = (a[0] & 0x80) != 0;
    let bi = (b[0] & 0x80) != 0;
    match (ai, bi) {
        (true, false) => true,
        (false, true) => false,
        _ => *a < *b,
    }
}

fn word_sgt(a: &Word, b: &Word) -> bool {
    word_slt(b, a)
}

// ---------------------------------------------------------------------------
// Expression / symbolic value model
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum BinKind {
    Add,
    Mul,
    Sub,
    Div,
    Mod,
    Lt,
    Gt,
    Slt,
    Sgt,
    Eq,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Sar,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum UnaryKind {
    IsZero,
    Not,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Expr {
    Const(Word),
    Caller,
    Origin,
    Address,
    Timestamp,
    ChainId,
    CallDataSize,
    CallDataLoad(u64),
    CallDataLoadDyn(Box<Expr>),
    SLoad(Box<Expr>),
    TLoad(Box<Expr>),
    MLoad(Box<Expr>),
    Recovered,
    Eip1271Return,
    CallSuccess,
    Keccak(Vec<Expr>),
    KeccakRaw {
        offset: Box<Expr>,
        size: Box<Expr>,
    },
    Bin {
        op: BinKind,
        lhs: Box<Expr>,
        rhs: Box<Expr>,
    },
    Unary {
        op: UnaryKind,
        arg: Box<Expr>,
    },
    Unknown(&'static str),
}

fn const_u64(v: u64) -> Expr {
    Expr::Const(word_from_u64(v))
}

fn const_zero() -> Expr {
    Expr::Const([0u8; 32])
}

fn as_const(expr: &Expr) -> Option<&Word> {
    match expr {
        Expr::Const(w) => Some(w),
        _ => None,
    }
}

fn as_u64(expr: &Expr) -> Option<u64> {
    match expr {
        Expr::Const(w) => word_to_u64(w),
        _ => None,
    }
}

fn expr_is_zero(expr: &Expr) -> bool {
    matches!(expr, Expr::Const(w) if word_is_zero(w))
}

fn make_unary(op: UnaryKind, arg: Expr) -> Expr {
    match (op, &arg) {
        (UnaryKind::IsZero, Expr::Const(w)) => const_u64(u64::from(word_is_zero(w))),
        (UnaryKind::Not, Expr::Const(w)) => Expr::Const(word_not(w)),
        _ => Expr::Unary {
            op,
            arg: Box::new(arg),
        },
    }
}

fn make_bin(op: BinKind, lhs: Expr, rhs: Expr) -> Expr {
    if let (Expr::Const(a), Expr::Const(b)) = (&lhs, &rhs) {
        let folded = match op {
            BinKind::Add => Some(word_add(a, b)),
            BinKind::Sub => Some(word_sub(a, b)),
            BinKind::Mul => word_to_u64(a)
                .zip(word_to_u64(b))
                .map(|(x, y)| word_from_u128(x as u128 * y as u128)),
            BinKind::Div => word_to_u64(a).and_then(|x| {
                word_to_u64(b)
                    .map(|y| x.checked_div(y).unwrap_or(0))
                    .map(word_from_u64)
            }),
            BinKind::Mod => word_to_u64(a).and_then(|x| {
                word_to_u64(b)
                    .map(|y| x.checked_rem(y).unwrap_or(0))
                    .map(word_from_u64)
            }),
            BinKind::Lt => Some(word_from_u64(u64::from(a < b))),
            BinKind::Gt => Some(word_from_u64(u64::from(a > b))),
            BinKind::Slt => Some(word_from_u64(u64::from(word_slt(a, b)))),
            BinKind::Sgt => Some(word_from_u64(u64::from(word_sgt(a, b)))),
            BinKind::Eq => Some(word_from_u64(u64::from(a == b))),
            BinKind::And => Some(word_and(a, b)),
            BinKind::Or => Some(word_or(a, b)),
            BinKind::Xor => Some(word_xor(a, b)),
            BinKind::Shl => word_shl_u64(b, word_to_u64(a).unwrap_or(256)),
            BinKind::Shr => word_shr_u64(b, word_to_u64(a).unwrap_or(256)),
            BinKind::Sar => {
                let shift = word_to_u64(a).unwrap_or(256);
                let v = word_to_u64(b);
                if let Some(v) = v {
                    if (b[0] & 0x80) == 0 {
                        word_shr_u64(b, shift)
                    } else if shift >= 64 {
                        Some([0xffu8; 32])
                    } else {
                        Some(word_from_u64((v as i64 >> shift) as u64))
                    }
                } else {
                    None
                }
            }
        };
        if let Some(w) = folded {
            return Expr::Const(w);
        }
    }

    if op == BinKind::And {
        if let Expr::Const(m) = &lhs
            && is_strip_mask(m)
        {
            return rhs;
        }
        if let Expr::Const(m) = &rhs
            && is_strip_mask(m)
        {
            return lhs;
        }
    }

    match op {
        BinKind::Add | BinKind::Mul | BinKind::And | BinKind::Or | BinKind::Xor | BinKind::Eq
            if lhs > rhs =>
        {
            return make_bin_sorted(op, rhs, lhs);
        }
        _ => {}
    }
    make_bin_sorted(op, lhs, rhs)
}

fn make_bin_sorted(op: BinKind, lhs: Expr, rhs: Expr) -> Expr {
    match op {
        BinKind::Add => {
            if expr_is_zero(&lhs) {
                return rhs;
            }
            if expr_is_zero(&rhs) {
                return lhs;
            }
        }
        BinKind::Sub => {
            if expr_is_zero(&rhs) {
                return lhs;
            }
        }
        BinKind::Mul => {
            if expr_is_zero(&lhs) || expr_is_zero(&rhs) {
                return const_zero();
            }
            if matches!(&lhs, Expr::Const(w) if word_to_u64(w) == Some(1)) {
                return rhs;
            }
            if matches!(&rhs, Expr::Const(w) if word_to_u64(w) == Some(1)) {
                return lhs;
            }
        }
        BinKind::Eq => {
            if lhs == rhs {
                return const_u64(1);
            }
        }
        BinKind::Shl | BinKind::Shr | BinKind::Sar if expr_is_zero(&rhs) => {
            return lhs;
        }
        _ => {}
    }
    Expr::Bin {
        op,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
    }
}

// ---------------------------------------------------------------------------
// Fact representation from path conditions
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum AtomKind {
    Eq,
    Neq,
    Lt,
    Ge,
    Gt,
    Le,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Atom {
    kind: AtomKind,
    lhs: Expr,
    rhs: Expr,
}

fn add_atom(facts: &mut BTreeSet<Atom>, kind: AtomKind, lhs: Expr, rhs: Expr) {
    facts.insert(Atom { kind, lhs, rhs });
}

fn apply_cond_facts(cond: &Expr, truth: bool, facts: &mut BTreeSet<Atom>) {
    match cond {
        Expr::Unary {
            op: UnaryKind::IsZero | UnaryKind::Not,
            arg,
        } => apply_cond_facts(arg, !truth, facts),
        Expr::Bin {
            op: BinKind::Eq,
            lhs,
            rhs,
        } => {
            if truth {
                add_atom(
                    facts,
                    AtomKind::Eq,
                    lhs.as_ref().clone(),
                    rhs.as_ref().clone(),
                );
            } else {
                add_atom(
                    facts,
                    AtomKind::Neq,
                    lhs.as_ref().clone(),
                    rhs.as_ref().clone(),
                );
            }
        }
        Expr::Bin {
            op: BinKind::Lt,
            lhs,
            rhs,
        } => {
            if truth {
                add_atom(
                    facts,
                    AtomKind::Lt,
                    lhs.as_ref().clone(),
                    rhs.as_ref().clone(),
                );
            } else {
                add_atom(
                    facts,
                    AtomKind::Ge,
                    lhs.as_ref().clone(),
                    rhs.as_ref().clone(),
                );
            }
        }
        Expr::Bin {
            op: BinKind::Gt,
            lhs,
            rhs,
        } => {
            if truth {
                add_atom(
                    facts,
                    AtomKind::Gt,
                    lhs.as_ref().clone(),
                    rhs.as_ref().clone(),
                );
            } else {
                add_atom(
                    facts,
                    AtomKind::Le,
                    lhs.as_ref().clone(),
                    rhs.as_ref().clone(),
                );
            }
        }
        Expr::Bin {
            op: BinKind::And,
            lhs,
            rhs,
        } => {
            if truth {
                apply_cond_facts(lhs, true, facts);
                apply_cond_facts(rhs, true, facts);
            }
        }
        Expr::Bin {
            op: BinKind::Or,
            lhs,
            rhs,
        } => {
            if !truth {
                apply_cond_facts(lhs, false, facts);
                apply_cond_facts(rhs, false, facts);
            }
        }
        Expr::Const(_) => {}
        _ => {
            if truth {
                add_atom(facts, AtomKind::Neq, cond.clone(), const_zero());
            } else {
                add_atom(facts, AtomKind::Eq, cond.clone(), const_zero());
            }
        }
    }
}

fn is_caller(expr: &Expr) -> bool {
    matches!(expr, Expr::Caller)
}

fn is_timestamp(expr: &Expr) -> bool {
    matches!(expr, Expr::Timestamp)
}

fn is_calldata_offset(expr: &Expr, off: u64) -> bool {
    matches!(expr, Expr::CallDataLoad(o) if *o == off)
}

fn is_recovered(expr: &Expr) -> bool {
    matches!(expr, Expr::Recovered)
}

fn is_eip1271_return(expr: &Expr) -> bool {
    matches!(expr, Expr::Eip1271Return)
}

fn is_zero_expr(expr: &Expr) -> bool {
    expr_is_zero(expr)
}

fn facts_have_caller_eq_to(facts: &BTreeSet<Atom>) -> bool {
    facts.iter().any(|a| {
        a.kind == AtomKind::Eq
            && ((is_caller(&a.lhs) && is_calldata_offset(&a.rhs, 36))
                || (is_caller(&a.rhs) && is_calldata_offset(&a.lhs, 36)))
    })
}

fn facts_have_time_after(facts: &BTreeSet<Atom>) -> bool {
    facts.iter().any(|a| {
        (a.kind == AtomKind::Gt && is_timestamp(&a.lhs) && is_calldata_offset(&a.rhs, 100))
            || (a.kind == AtomKind::Lt && is_calldata_offset(&a.lhs, 100) && is_timestamp(&a.rhs))
    })
}

fn facts_have_time_before(facts: &BTreeSet<Atom>) -> bool {
    facts.iter().any(|a| {
        (a.kind == AtomKind::Lt && is_timestamp(&a.lhs) && is_calldata_offset(&a.rhs, 132))
            || (a.kind == AtomKind::Gt && is_calldata_offset(&a.lhs, 132) && is_timestamp(&a.rhs))
    })
}

fn facts_have_slot_zero_guard(facts: &BTreeSet<Atom>, slot: &Expr) -> bool {
    facts.iter().any(|a| {
        a.kind == AtomKind::Eq
            && ((matches!(&a.lhs, Expr::SLoad(inner) if inner.as_ref() == slot)
                && is_zero_expr(&a.rhs))
                || (matches!(&a.rhs, Expr::SLoad(inner) if inner.as_ref() == slot)
                    && is_zero_expr(&a.lhs)))
    })
}

fn facts_have_recovered_nonzero(facts: &BTreeSet<Atom>) -> bool {
    facts.iter().any(|a| match a.kind {
        AtomKind::Neq => {
            (is_recovered(&a.lhs) && is_zero_expr(&a.rhs))
                || (is_recovered(&a.rhs) && is_zero_expr(&a.lhs))
        }
        AtomKind::Gt => is_recovered(&a.lhs) && is_zero_expr(&a.rhs),
        AtomKind::Ge => {
            is_recovered(&a.lhs) && matches!(as_const(&a.rhs), Some(w) if !word_is_zero(w))
        }
        AtomKind::Lt => is_zero_expr(&a.lhs) && is_recovered(&a.rhs),
        _ => false,
    })
}

fn facts_have_recovered_eq_from(facts: &BTreeSet<Atom>) -> bool {
    facts.iter().any(|a| {
        a.kind == AtomKind::Eq
            && ((is_recovered(&a.lhs) && is_calldata_offset(&a.rhs, 4))
                || (is_recovered(&a.rhs) && is_calldata_offset(&a.lhs, 4)))
    })
}

fn is_half_order_word(w: &Word) -> bool {
    *w == SECP256K1_HALF_ORDER
}

fn is_half_plus_one_word(w: &Word) -> bool {
    *w == word_add(&SECP256K1_HALF_ORDER, &word_from_u64(1))
}

fn facts_have_low_s_bound(facts: &BTreeSet<Atom>, s_offset: u64) -> bool {
    facts.iter().any(|a| {
        let lhs_is_s = is_calldata_offset(&a.lhs, s_offset);
        let rhs_is_s = is_calldata_offset(&a.rhs, s_offset);
        let rhs_half = matches!(as_const(&a.rhs), Some(w) if is_half_order_word(w));
        let rhs_half_plus_one = matches!(as_const(&a.rhs), Some(w) if is_half_plus_one_word(w));
        let lhs_half = matches!(as_const(&a.lhs), Some(w) if is_half_order_word(w));
        let lhs_half_plus_one = matches!(as_const(&a.lhs), Some(w) if is_half_plus_one_word(w));
        match a.kind {
            // s <= HALF
            AtomKind::Le => lhs_is_s && rhs_half,
            // s < HALF or s < HALF + 1
            AtomKind::Lt => lhs_is_s && (rhs_half || rhs_half_plus_one),
            // HALF >= s
            AtomKind::Ge => rhs_is_s && lhs_half,
            // HALF > s or HALF + 1 > s
            AtomKind::Gt => rhs_is_s && (lhs_half || lhs_half_plus_one),
            AtomKind::Eq | AtomKind::Neq => false,
        }
    })
}

fn facts_have_1271_magic(facts: &BTreeSet<Atom>) -> bool {
    facts.iter().any(|a| {
        a.kind == AtomKind::Eq
            && ((is_eip1271_return(&a.lhs)
                && matches!(as_const(&a.rhs), Some(w) if word_has_magic_1271(w)))
                || (is_eip1271_return(&a.rhs)
                    && matches!(as_const(&a.lhs), Some(w) if word_has_magic_1271(w))))
    })
}

fn expr_mentions_calldata(expr: &Expr, off: u64) -> bool {
    match expr {
        Expr::CallDataLoad(o) => *o == off,
        Expr::CallDataLoadDyn(inner)
        | Expr::SLoad(inner)
        | Expr::TLoad(inner)
        | Expr::MLoad(inner)
        | Expr::Unary { arg: inner, .. } => expr_mentions_calldata(inner, off),
        Expr::Keccak(words) => words.iter().any(|w| expr_mentions_calldata(w, off)),
        Expr::KeccakRaw { offset, size } => {
            expr_mentions_calldata(offset, off) || expr_mentions_calldata(size, off)
        }
        Expr::Bin { lhs, rhs, .. } => {
            expr_mentions_calldata(lhs, off) || expr_mentions_calldata(rhs, off)
        }
        _ => false,
    }
}

fn contains_inner_keccak_mentioning(expr: &Expr, off: u64) -> bool {
    match expr {
        Expr::Keccak(words) => words.iter().any(|w| expr_mentions_calldata(w, off)),
        Expr::Unary { arg, .. } => contains_inner_keccak_mentioning(arg, off),
        Expr::Bin { lhs, rhs, .. } => {
            contains_inner_keccak_mentioning(lhs, off) || contains_inner_keccak_mentioning(rhs, off)
        }
        _ => false,
    }
}

fn is_nonce_mapping_slot(slot: &Expr, authorizer_off: u64, nonce_off: u64) -> bool {
    let Expr::Keccak(outer_words) = slot else {
        return false;
    };
    if outer_words.len() != 2 {
        return false;
    }
    // Outer mapping hash key word must mention the nonce directly (not only inside
    // the nested mapping hash), and one outer word must be a nested Keccak whose
    // key words mention the authorizer. Both Solidity's
    // keccak(nonce || keccak(authorizer || slot)) and Vyper's
    // keccak(keccak(slot || authorizer) || nonce) satisfy this shape.
    let has_outer_nonce = outer_words
        .iter()
        .any(|w| !matches!(w, Expr::Keccak(_)) && expr_mentions_calldata(w, nonce_off));
    let has_inner_authorizer = outer_words
        .iter()
        .any(|w| contains_inner_keccak_mentioning(w, authorizer_off));
    has_outer_nonce && has_inner_authorizer
}

fn is_provably_nonzero(expr: &Expr) -> bool {
    match expr {
        Expr::Const(w) => !word_is_zero(w),
        Expr::Unary {
            op: UnaryKind::Not,
            arg,
        } => matches!(as_const(arg), Some(w) if !word_is_zero(w)),
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// EIP-3009 function kinds and analyzer report schema
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Eip3009Kind {
    TransferStandard,
    ReceiveStandard,
    CancelStandard,
    AuthorizationState,
    TransferBytes,
    ReceiveBytes,
}

impl Eip3009Kind {
    fn from_selector(sel: [u8; 4]) -> Option<Self> {
        match sel {
            SELECTOR_TRANSFER => Some(Self::TransferStandard),
            SELECTOR_RECEIVE => Some(Self::ReceiveStandard),
            SELECTOR_CANCEL => Some(Self::CancelStandard),
            SELECTOR_AUTH_STATE => Some(Self::AuthorizationState),
            SELECTOR_TRANSFER_BYTES => Some(Self::TransferBytes),
            SELECTOR_RECEIVE_BYTES => Some(Self::ReceiveBytes),
            _ => None,
        }
    }

    fn selector(self) -> [u8; 4] {
        match self {
            Self::TransferStandard => SELECTOR_TRANSFER,
            Self::ReceiveStandard => SELECTOR_RECEIVE,
            Self::CancelStandard => SELECTOR_CANCEL,
            Self::AuthorizationState => SELECTOR_AUTH_STATE,
            Self::TransferBytes => SELECTOR_TRANSFER_BYTES,
            Self::ReceiveBytes => SELECTOR_RECEIVE_BYTES,
        }
    }

    fn signature(self) -> &'static str {
        match self {
            Self::TransferStandard => SIG_TRANSFER,
            Self::ReceiveStandard => SIG_RECEIVE,
            Self::CancelStandard => SIG_CANCEL,
            Self::AuthorizationState => SIG_AUTH_STATE,
            Self::TransferBytes => SIG_TRANSFER_BYTES,
            Self::ReceiveBytes => SIG_RECEIVE_BYTES,
        }
    }

    fn is_transfer_like(self) -> bool {
        matches!(self, Self::TransferStandard | Self::TransferBytes)
    }

    fn is_receive_like(self) -> bool {
        matches!(self, Self::ReceiveStandard | Self::ReceiveBytes)
    }

    fn is_signature_function(self) -> bool {
        !matches!(self, Self::AuthorizationState)
    }

    fn nonce_offset(self) -> u64 {
        match self {
            Self::CancelStandard => 36,
            _ => 164,
        }
    }

    fn s_offset(self) -> u64 {
        match self {
            Self::CancelStandard => 132,
            _ => 260,
        }
    }

    fn typehash(self) -> Word {
        let pc = protocol_constants();
        match self {
            Self::TransferStandard | Self::TransferBytes => pc.transfer_typehash,
            Self::ReceiveStandard | Self::ReceiveBytes => pc.receive_typehash,
            Self::CancelStandard => pc.cancel_typehash,
            Self::AuthorizationState => pc.domain_typehash,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct Finding {
    detector: String,
    severity: String,
    selector: String,
    signature: String,
    detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct DetectedFunction {
    selector: String,
    signature: String,
    entry_pc: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Eip3009Report {
    schema_version: u32,
    bytecode_len: usize,
    exec_len: usize,
    detected_functions: Vec<DetectedFunction>,
    findings: Vec<Finding>,
}

fn make_finding(kind: Eip3009Kind, detector: &str, severity: &str, detail: &str) -> Finding {
    Finding {
        detector: detector.to_string(),
        severity: severity.to_string(),
        selector: format!("0x{}", hex::encode(kind.selector())),
        signature: kind.signature().to_string(),
        detail: detail.to_string(),
    }
}

// ---------------------------------------------------------------------------
// Path-sensitive symbolic exploration
// ---------------------------------------------------------------------------

const MAX_EXPLORE_STATES: usize = 2048;
const MAX_PATH_INSNS: usize = 4096;

#[derive(Clone, Copy)]
struct FunctionCtx {
    kind: Eip3009Kind,
    protocol: &'static ProtocolConstants,
}

impl FunctionCtx {
    fn new(kind: Eip3009Kind) -> Self {
        Self {
            kind,
            protocol: protocol_constants(),
        }
    }

    fn is_nonce_slot(&self, slot: &Expr) -> bool {
        is_nonce_mapping_slot(slot, 4, self.kind.nonce_offset())
    }

    fn is_excluded_push32(&self, w: &Word) -> bool {
        self.protocol.excluded_push32.contains(w) || is_likely_bitmask(w)
    }
}

fn expr_contains_chainid(expr: &Expr) -> bool {
    match expr {
        Expr::ChainId => true,
        Expr::CallDataLoadDyn(inner)
        | Expr::SLoad(inner)
        | Expr::TLoad(inner)
        | Expr::MLoad(inner)
        | Expr::Unary { arg: inner, .. } => expr_contains_chainid(inner),
        Expr::Keccak(words) => words.iter().any(expr_contains_chainid),
        Expr::KeccakRaw { offset, size } => {
            expr_contains_chainid(offset) || expr_contains_chainid(size)
        }
        Expr::Bin { lhs, rhs, .. } => expr_contains_chainid(lhs) || expr_contains_chainid(rhs),
        _ => false,
    }
}

fn expr_contains_address(expr: &Expr) -> bool {
    match expr {
        Expr::Address => true,
        Expr::CallDataLoadDyn(inner)
        | Expr::SLoad(inner)
        | Expr::TLoad(inner)
        | Expr::MLoad(inner)
        | Expr::Unary { arg: inner, .. } => expr_contains_address(inner),
        Expr::Keccak(words) => words.iter().any(expr_contains_address),
        Expr::KeccakRaw { offset, size } => {
            expr_contains_address(offset) || expr_contains_address(size)
        }
        Expr::Bin { lhs, rhs, .. } => expr_contains_address(lhs) || expr_contains_address(rhs),
        _ => false,
    }
}

fn expr_is_domain_candidate(expr: &Expr, ctx: FunctionCtx) -> bool {
    match expr {
        Expr::Const(w) => {
            !ctx.is_excluded_push32(w) && !word_is_zero(w) && word_to_u64(w).is_none()
        }
        Expr::SLoad(inner) => as_const(inner).is_some(),
        Expr::CallDataLoadDyn(inner)
        | Expr::TLoad(inner)
        | Expr::MLoad(inner)
        | Expr::Unary { arg: inner, .. } => expr_is_domain_candidate(inner, ctx),
        Expr::Keccak(words) => words.iter().any(|w| expr_is_domain_candidate(w, ctx)),
        Expr::Bin { lhs, rhs, .. } => {
            expr_is_domain_candidate(lhs, ctx) || expr_is_domain_candidate(rhs, ctx)
        }
        _ => false,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CallKind {
    Call,
    StaticCall,
    Other,
}

#[derive(Clone, Debug)]
struct PathState {
    block_pc: usize,
    stack: Vec<Expr>,
    mem: BTreeMap<u64, Expr>,
    mem_cleared: bool,
    facts: BTreeSet<Atom>,
    protected_slots: BTreeSet<Expr>,
    ecrecover_seen: bool,
    eip1271_call_seen: bool,
    last_return: Option<Expr>,
    dynamic_return: Option<(Expr, Expr)>,
    saw_chainid: bool,
    saw_address: bool,
    saw_cached_domain: bool,
    effect_facts: Option<BTreeSet<Atom>>,
    effect_protected_nonce: bool,
    unprotected_nonce_write: bool,
    effect_ecrecover_seen: bool,
    effect_eip1271_seen: bool,
    effect_domain_ok: bool,
    insn_steps: usize,
}

impl PathState {
    fn new(entry_pc: usize) -> Self {
        Self {
            block_pc: entry_pc,
            stack: Vec::with_capacity(32),
            mem: BTreeMap::new(),
            mem_cleared: false,
            facts: BTreeSet::new(),
            protected_slots: BTreeSet::new(),
            ecrecover_seen: false,
            eip1271_call_seen: false,
            last_return: None,
            dynamic_return: None,
            saw_chainid: false,
            saw_address: false,
            saw_cached_domain: false,
            effect_facts: None,
            effect_protected_nonce: false,
            unprotected_nonce_write: false,
            effect_ecrecover_seen: false,
            effect_eip1271_seen: false,
            effect_domain_ok: false,
            insn_steps: 0,
        }
    }

    fn pop(&mut self) -> Expr {
        self.stack.pop().unwrap_or(Expr::Unknown("stack_underflow"))
    }

    fn push(&mut self, value: Expr) {
        self.stack.push(value);
        if self.stack.len() > 256 {
            let drop_n = self.stack.len() - 256;
            self.stack.drain(0..drop_n);
        }
    }

    fn mem_load(&mut self, offset: Expr) -> Expr {
        if let Some(o) = as_u64(&offset) {
            if let Some(v) = self.mem.get(&o) {
                return v.clone();
            }
            if !self.mem_cleared {
                return const_zero();
            }
            if let Some((dyn_off, dyn_val)) = &self.dynamic_return
                && *dyn_off == offset
            {
                return dyn_val.clone();
            }
            return Expr::MLoad(Box::new(offset));
        }
        if let Some((dyn_off, dyn_val)) = &self.dynamic_return
            && *dyn_off == offset
        {
            return dyn_val.clone();
        }
        Expr::MLoad(Box::new(offset))
    }

    fn mem_store(&mut self, offset: Expr, value: Expr) {
        if let Some(o) = as_u64(&offset) {
            if o <= 0x10000 {
                self.mem.insert(o, value);
            } else {
                self.mem.clear();
                self.mem_cleared = true;
            }
        } else {
            self.mem.clear();
            self.mem_cleared = true;
        }
    }

    fn record_digest_domain(&mut self, words: &[Expr], ctx: FunctionCtx) {
        if words.iter().any(expr_contains_chainid) {
            self.saw_chainid = true;
        }
        if words.iter().any(expr_contains_address) {
            self.saw_address = true;
        }
        if words.iter().any(|w| expr_is_domain_candidate(w, ctx)) {
            self.saw_cached_domain = true;
        }
    }

    fn domain_ok(&self) -> bool {
        (self.saw_chainid && self.saw_address) || self.saw_cached_domain
    }

    fn step(&mut self, insn: &Instruction, ctx: FunctionCtx) -> StepOutcome {
        let b = insn.opcode.byte;
        match b {
            0x00 => StepOutcome::Success,
            0x01..=0x04 | 0x06 | 0x0a | 0x10..=0x14 | 0x16..=0x18 => {
                let a = self.pop();
                let c = self.pop();
                let op = match b {
                    0x01 => BinKind::Add,
                    0x02 => BinKind::Mul,
                    0x03 => BinKind::Sub,
                    0x04 => BinKind::Div,
                    0x06 => BinKind::Mod,
                    0x0a => {
                        self.push(Expr::Unknown("exp"));
                        return StepOutcome::Continue;
                    }
                    0x10 => BinKind::Lt,
                    0x11 => BinKind::Gt,
                    0x12 => BinKind::Slt,
                    0x13 => BinKind::Sgt,
                    0x14 => BinKind::Eq,
                    0x16 => BinKind::And,
                    0x17 => BinKind::Or,
                    0x18 => BinKind::Xor,
                    _ => unreachable!(),
                };
                self.push(make_bin(op, a, c));
                StepOutcome::Continue
            }
            0x05 | 0x07..=0x09 | 0x0b => {
                for _ in 0..insn.opcode.inputs {
                    self.pop();
                }
                for _ in 0..insn.opcode.outputs {
                    self.push(Expr::Unknown("arith"));
                }
                StepOutcome::Continue
            }
            0x15 => {
                let a = self.pop();
                self.push(make_unary(UnaryKind::IsZero, a));
                StepOutcome::Continue
            }
            0x19 => {
                let a = self.pop();
                self.push(make_unary(UnaryKind::Not, a));
                StepOutcome::Continue
            }
            0x1a | 0x1e => {
                for _ in 0..insn.opcode.inputs {
                    self.pop();
                }
                for _ in 0..insn.opcode.outputs {
                    self.push(Expr::Unknown("bitop"));
                }
                StepOutcome::Continue
            }
            0x1b => {
                let shift = self.pop();
                let value = self.pop();
                self.push(make_bin(BinKind::Shl, value, shift));
                StepOutcome::Continue
            }
            0x1c => {
                let shift = self.pop();
                let value = self.pop();
                self.push(make_bin(BinKind::Shr, value, shift));
                StepOutcome::Continue
            }
            0x1d => {
                let shift = self.pop();
                let value = self.pop();
                self.push(make_bin(BinKind::Sar, value, shift));
                StepOutcome::Continue
            }
            0x20 => {
                let offset = self.pop();
                let size = self.pop();
                if let (Some(off), Some(sz)) = (as_u64(&offset), as_u64(&size))
                    && sz.is_multiple_of(32)
                    && sz <= 4096
                {
                    let mut words = Vec::new();
                    let mut i = 0;
                    while i < sz {
                        let off_i = off + i;
                        let word = if let Some(v) = self.mem.get(&off_i) {
                            v.clone()
                        } else if !self.mem_cleared {
                            const_zero()
                        } else {
                            Expr::MLoad(Box::new(const_u64(off_i)))
                        };
                        words.push(word);
                        i += 32;
                    }
                    self.record_digest_domain(&words, ctx);
                    self.push(Expr::Keccak(words));
                } else {
                    self.push(Expr::KeccakRaw {
                        offset: Box::new(offset),
                        size: Box::new(size),
                    });
                }
                StepOutcome::Continue
            }
            0x30 => {
                self.push(Expr::Address);
                StepOutcome::Continue
            }
            0x32 => {
                self.push(Expr::Origin);
                StepOutcome::Continue
            }
            0x33 => {
                self.push(Expr::Caller);
                StepOutcome::Continue
            }
            0x35 => {
                let offset = self.pop();
                if let Some(o) = as_u64(&offset) {
                    self.push(Expr::CallDataLoad(o));
                } else {
                    self.push(Expr::CallDataLoadDyn(Box::new(offset)));
                }
                StepOutcome::Continue
            }
            0x36 => {
                self.push(Expr::CallDataSize);
                StepOutcome::Continue
            }
            0x37 => {
                let dest = self.pop();
                let src = self.pop();
                let size = self.pop();
                if let (Some(d), Some(s), Some(sz)) = (as_u64(&dest), as_u64(&src), as_u64(&size))
                    && sz.is_multiple_of(32)
                {
                    let mut i = 0;
                    while i < sz {
                        self.mem.insert(d + i, Expr::CallDataLoad(s + i));
                        i += 32;
                    }
                } else {
                    self.mem.clear();
                    self.mem_cleared = true;
                }
                StepOutcome::Continue
            }
            0x42 => {
                self.push(Expr::Timestamp);
                StepOutcome::Continue
            }
            0x46 => {
                self.push(Expr::ChainId);
                StepOutcome::Continue
            }
            0x50 => {
                let _ = self.pop();
                StepOutcome::Continue
            }
            0x51 => {
                let offset = self.pop();
                let value = self.mem_load(offset);
                self.push(value);
                StepOutcome::Continue
            }
            0x52 => {
                let offset = self.pop();
                let value = self.pop();
                self.mem_store(offset, value);
                StepOutcome::Continue
            }
            0x53 => {
                let offset = self.pop();
                let _value = self.pop();
                if let Some(o) = as_u64(&offset) {
                    let aligned = (o / 32) * 32;
                    if o % 32 == 0 {
                        self.mem.remove(&aligned);
                    } else {
                        self.mem.clear();
                        self.mem_cleared = true;
                    }
                } else {
                    self.mem.clear();
                    self.mem_cleared = true;
                }
                StepOutcome::Continue
            }
            0x54 => {
                let slot = self.pop();
                self.push(Expr::SLoad(Box::new(slot)));
                StepOutcome::Continue
            }
            0x55 => {
                let slot = self.pop();
                let value = self.pop();
                let is_nonce_slot = ctx.is_nonce_slot(&slot);
                let guarded =
                    facts_have_slot_zero_guard(&self.facts, &slot) && is_provably_nonzero(&value);
                if guarded && is_nonce_slot {
                    self.protected_slots.insert(slot);
                } else if is_nonce_slot {
                    self.unprotected_nonce_write = true;
                }
                // Snapshot at the latest storage write so checks must dominate the
                // final state mutation while a leading reentrancy-lock SSTORE does
                // not by itself invalidate later dominating checks.
                self.effect_facts = Some(self.facts.clone());
                self.effect_protected_nonce =
                    !self.protected_slots.is_empty() && !self.unprotected_nonce_write;
                self.effect_ecrecover_seen = self.ecrecover_seen;
                self.effect_eip1271_seen = self.eip1271_call_seen;
                self.effect_domain_ok = self.domain_ok();
                StepOutcome::Continue
            }
            0x5c => {
                let slot = self.pop();
                self.push(Expr::TLoad(Box::new(slot)));
                StepOutcome::Continue
            }
            0x5d => {
                let _slot = self.pop();
                let _value = self.pop();
                StepOutcome::Continue
            }
            0x56 => {
                let target = self.pop();
                StepOutcome::Jump { target }
            }
            0x57 => {
                let target = self.pop();
                let cond = self.pop();
                StepOutcome::JumpI { target, cond }
            }
            0x5b => StepOutcome::Continue,
            0x58 => {
                self.push(const_u64(insn.pc as u64));
                StepOutcome::Continue
            }
            0x5f => {
                self.push(const_zero());
                StepOutcome::Continue
            }
            0x60..=0x7f => {
                let word = insn.imm_as_word32().unwrap_or([0u8; 32]);
                self.push(Expr::Const(word));
                StepOutcome::Continue
            }
            0x80..=0x8f => {
                let depth = (b - 0x80) as usize;
                let value = if self.stack.len() > depth {
                    self.stack[self.stack.len() - 1 - depth].clone()
                } else {
                    Expr::Unknown("stack_underflow")
                };
                self.push(value);
                StepOutcome::Continue
            }
            0x90..=0x9f => {
                let depth = (b - 0x90 + 1) as usize;
                if self.stack.len() > depth {
                    let top = self.stack.len() - 1;
                    self.stack.swap(top, top - depth);
                }
                StepOutcome::Continue
            }
            0x3a..=0x3f => {
                // EXTCODESIZE/EXTCODECOPY/EXTCODEHASH/RETURNDATA family handled conservatively.
                if b == 0x3d {
                    let value = if self.last_return.is_some() {
                        const_u64(32)
                    } else {
                        Expr::Unknown("returndatasize")
                    };
                    self.push(value);
                } else if b == 0x3e {
                    let dest = self.pop();
                    let _data_off = self.pop();
                    let _size = self.pop();
                    if let Some(ret) = self.last_return.clone() {
                        self.mem_store(dest, ret);
                    }
                } else {
                    for _ in 0..insn.opcode.inputs {
                        self.pop();
                    }
                    for _ in 0..insn.opcode.outputs {
                        self.push(Expr::Unknown("env"));
                    }
                }
                StepOutcome::Continue
            }
            0x40..=0x41
            | 0x43..=0x45
            | 0x47..=0x4a
            | 0x31
            | 0x34
            | 0x38..=0x39
            | 0x59
            | 0x5a
            | 0x0c..=0x0f => {
                for _ in 0..insn.opcode.inputs {
                    self.pop();
                }
                for _ in 0..insn.opcode.outputs {
                    self.push(Expr::Unknown("env"));
                }
                StepOutcome::Continue
            }
            0xa0..=0xa4 => {
                let arity = (b - 0xa0) as usize;
                // LOGn pops offset, size, then `arity` topics.
                for _ in 0..2 + arity {
                    let _ = self.pop();
                }
                StepOutcome::Continue
            }
            0xf1 | 0xf2 => {
                let gas = self.pop();
                let addr = self.pop();
                let _value = self.pop();
                let in_off = self.pop();
                let in_sz = self.pop();
                let out_off = self.pop();
                let out_sz = self.pop();
                let _ = gas;
                let kind = if b == 0xf1 {
                    CallKind::Call
                } else {
                    CallKind::Other
                };
                self.handle_call(addr, in_off, in_sz, out_off, out_sz, kind);
                StepOutcome::Continue
            }
            0xf4 | 0xfa => {
                let gas = self.pop();
                let addr = self.pop();
                let in_off = self.pop();
                let in_sz = self.pop();
                let out_off = self.pop();
                let out_sz = self.pop();
                let _ = gas;
                let kind = if b == 0xfa {
                    CallKind::StaticCall
                } else {
                    CallKind::Other
                };
                self.handle_call(addr, in_off, in_sz, out_off, out_sz, kind);
                StepOutcome::Continue
            }
            0xf0 | 0xf5 => {
                for _ in 0..insn.opcode.inputs {
                    self.pop();
                }
                for _ in 0..insn.opcode.outputs {
                    self.push(Expr::Unknown("create"));
                }
                StepOutcome::Continue
            }
            0xf3 => {
                let _off = self.pop();
                let _size = self.pop();
                StepOutcome::Success
            }
            0xfd | 0xfe => StepOutcome::Revert,
            0xff => {
                let _beneficiary = self.pop();
                StepOutcome::Success
            }
            _ => {
                for _ in 0..insn.opcode.inputs {
                    self.pop();
                }
                for _ in 0..insn.opcode.outputs {
                    self.push(Expr::Unknown(insn.opcode.name));
                }
                if insn.opcode.is_terminator {
                    StepOutcome::Revert
                } else {
                    StepOutcome::Continue
                }
            }
        }
    }

    fn mem_contains_1271_selector(&self, in_off: &Expr, in_sz: &Expr) -> bool {
        let (Some(off), Some(sz)) = (as_u64(in_off), as_u64(in_sz)) else {
            return false;
        };
        if sz == 0 || sz > 0x200 {
            return false;
        }
        let mut i = 0u64;
        while i < sz {
            if let Some(Expr::Const(w)) = self.mem.get(&(off + i))
                && word_has_magic_1271(w)
            {
                return true;
            }
            i += 32;
        }
        false
    }

    fn handle_call(
        &mut self,
        addr: Expr,
        in_off: Expr,
        in_sz: Expr,
        out_off: Expr,
        out_sz: Expr,
        kind: CallKind,
    ) {
        let is_static = kind == CallKind::StaticCall;
        let is_normal_call = kind == CallKind::Call;
        let is_ecrecover = matches!(as_const(&addr), Some(w) if word_to_u64(w) == Some(1))
            && (is_static || is_normal_call);
        let is_1271 = !is_ecrecover
            && is_static
            && is_calldata_offset(&addr, 4)
            && self.mem_contains_1271_selector(&in_off, &in_sz);
        let returned = if is_ecrecover {
            self.ecrecover_seen = true;
            Some(Expr::Recovered)
        } else if is_1271 {
            self.eip1271_call_seen = true;
            Some(Expr::Eip1271Return)
        } else {
            None
        };
        if let Some(ret) = returned {
            self.last_return = Some(ret.clone());
            if let Some(o) = as_u64(&out_off) {
                self.mem.insert(o, ret);
                self.dynamic_return = None;
            } else {
                self.dynamic_return = Some((out_off, ret));
            }
        } else {
            if let Some(o) = as_u64(&out_off)
                && as_u64(&out_sz).map(|sz| sz > 0).unwrap_or(true)
            {
                self.mem.insert(o, Expr::Unknown("call_return"));
            }
            self.last_return = None;
            self.dynamic_return = None;
        }
        self.push(Expr::CallSuccess);
    }
}

#[derive(Clone, Debug)]
enum StepOutcome {
    Continue,
    Jump { target: Expr },
    JumpI { target: Expr, cond: Expr },
    Success,
    Revert,
}

#[derive(Clone, Debug)]
struct CommitObs {
    facts: BTreeSet<Atom>,
    protected_nonce: bool,
    ecrecover_seen: bool,
    eip1271_call_seen: bool,
    domain_ok: bool,
}

impl CommitObs {
    fn from_state(state: &PathState) -> Self {
        if let Some(effect_facts) = &state.effect_facts {
            Self {
                facts: effect_facts.clone(),
                protected_nonce: state.effect_protected_nonce,
                ecrecover_seen: state.effect_ecrecover_seen,
                eip1271_call_seen: state.effect_eip1271_seen,
                domain_ok: state.effect_domain_ok,
            }
        } else {
            Self {
                facts: state.facts.clone(),
                protected_nonce: !state.protected_slots.is_empty(),
                ecrecover_seen: state.ecrecover_seen,
                eip1271_call_seen: state.eip1271_call_seen,
                domain_ok: state.domain_ok(),
            }
        }
    }
}

fn explore_function(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    entry_pc: usize,
    ctx: FunctionCtx,
) -> Vec<CommitObs> {
    let mut commits = Vec::new();
    if !cfg.blocks.contains_key(&entry_pc) {
        return commits;
    }
    let mut work: VecDeque<PathState> = VecDeque::new();
    work.push_back(PathState::new(entry_pc));
    let mut expanded = 0usize;

    while let Some(mut state) = work.pop_front() {
        if expanded >= MAX_EXPLORE_STATES {
            break;
        }
        expanded += 1;
        let Some(block) = cfg.blocks.get(&state.block_pc) else {
            continue;
        };
        let block = block.clone();
        let outcome = run_block(&mut state, &block, insns, ctx, &mut commits);
        let Some(outcome) = outcome else {
            continue;
        };
        match outcome {
            StepOutcome::Success | StepOutcome::Revert => {}
            StepOutcome::Jump { target } => {
                let target_pc = as_u64(&target)
                    .and_then(|v| usize::try_from(v).ok())
                    .filter(|pc| cfg.valid_jumpdests.contains(pc));
                if let Some(pc) = target_pc {
                    state.block_pc = pc;
                    work.push_back(state);
                } else {
                    for edge in &block.edges {
                        let mut next = state.clone();
                        next.block_pc = edge.target_pc;
                        work.push_back(next);
                    }
                }
            }
            StepOutcome::JumpI { target, cond } => {
                let target_pc = as_u64(&target)
                    .and_then(|v| usize::try_from(v).ok())
                    .filter(|pc| cfg.valid_jumpdests.contains(pc))
                    .or_else(|| {
                        block
                            .edges
                            .iter()
                            .find(|e| matches!(e.kind, evm_re::cfg::EdgeKind::ConditionalJumpTrue))
                            .map(|e| e.target_pc)
                    });
                let false_pc = block
                    .edges
                    .iter()
                    .find(|e| matches!(e.kind, evm_re::cfg::EdgeKind::ConditionalJumpFalse))
                    .map(|e| e.target_pc);
                let cond_const = as_u64(&cond);
                let take_true = cond_const != Some(0);
                let take_false = cond_const.is_none() || cond_const == Some(0);
                if take_true && let Some(pc) = target_pc {
                    let mut next = state.clone();
                    next.block_pc = pc;
                    apply_cond_facts(&cond, true, &mut next.facts);
                    work.push_back(next);
                }
                if take_false && let Some(pc) = false_pc {
                    let mut next = state.clone();
                    next.block_pc = pc;
                    apply_cond_facts(&cond, false, &mut next.facts);
                    work.push_back(next);
                }
            }
            StepOutcome::Continue => {
                if block.edges.is_empty() {
                    commits.push(CommitObs::from_state(&state));
                } else {
                    for edge in &block.edges {
                        let mut next = state.clone();
                        next.block_pc = edge.target_pc;
                        work.push_back(next);
                    }
                }
            }
        }
    }
    commits
}

fn run_block(
    state: &mut PathState,
    block: &BasicBlock,
    insns: &[Instruction],
    ctx: FunctionCtx,
    commits: &mut Vec<CommitObs>,
) -> Option<StepOutcome> {
    let mut outcome = StepOutcome::Continue;
    for insn in &insns[block.insn_start..block.insn_end] {
        if state.insn_steps >= MAX_PATH_INSNS {
            return None;
        }
        state.insn_steps += 1;
        outcome = state.step(insn, ctx);
        match outcome {
            StepOutcome::Success => {
                commits.push(CommitObs::from_state(state));
                return None;
            }
            StepOutcome::Revert => return None,
            StepOutcome::Jump { .. } | StepOutcome::JumpI { .. } => return Some(outcome),
            StepOutcome::Continue => {}
        }
    }
    Some(outcome)
}

// ---------------------------------------------------------------------------
// Analyzer entry point
// ---------------------------------------------------------------------------

fn analyze_eip3009(raw_bytecode: &[u8]) -> Eip3009Report {
    let (analysis, insns, cfg) = evm_re::analyze_bytecode(raw_bytecode);
    let mut detected: Vec<(Eip3009Kind, usize)> = Vec::new();
    for func in &analysis.dispatch.functions {
        let sel_hex = func.selector.trim_start_matches("0x");
        if let Ok(bytes) = hex::decode(sel_hex)
            && bytes.len() == 4
        {
            let sel = [bytes[0], bytes[1], bytes[2], bytes[3]];
            if let Some(kind) = Eip3009Kind::from_selector(sel) {
                detected.push((kind, func.entry_pc));
            }
        }
    }
    detected.sort_by_key(|(kind, pc)| (kind.selector(), *pc));
    detected.dedup();

    let mut findings: BTreeSet<Finding> = BTreeSet::new();
    let mut detected_functions = Vec::new();
    for (kind, entry_pc) in &detected {
        let kind = *kind;
        let entry_pc = *entry_pc;
        detected_functions.push(DetectedFunction {
            selector: format!("0x{}", hex::encode(kind.selector())),
            signature: kind.signature().to_string(),
            entry_pc,
        });
        let ctx = FunctionCtx::new(kind);
        let commits = explore_function(&insns, &cfg, entry_pc, ctx);

        if kind.is_receive_like() && commits.iter().any(|c| !facts_have_caller_eq_to(&c.facts)) {
            findings.insert(make_finding(
                kind,
                "ReceiveWithAuthorizationMissingCallerPayeeCheck",
                "Critical",
                "receiveWithAuthorization executes without a dominating CALLER == calldata[36] (to) check",
            ));
        }

        if (kind.is_transfer_like() || kind.is_receive_like())
            && commits
                .iter()
                .any(|c| !facts_have_time_after(&c.facts) || !facts_have_time_before(&c.facts))
        {
            findings.insert(make_finding(
                kind,
                "Eip3009MissingValidityTimeWindow",
                "High",
                "authorization transfer is reachable without dominating timestamp > validAfter and timestamp < validBefore checks",
            ));
        }

        if kind.is_signature_function() && commits.iter().any(|c| !c.protected_nonce) {
            findings.insert(make_finding(
                kind,
                "Eip3009AuthorizationNonceReplay",
                "Critical",
                "authorization entrypoint executes without a dominating same-slot SLOAD(slot)==0 guard and non-zero persistent SSTORE(slot)",
            ));
        }

        if kind.is_signature_function() {
            let s_offset = kind.s_offset();
            if commits.iter().any(|c| {
                let ecrecover_ok = c.ecrecover_seen
                    && facts_have_recovered_nonzero(&c.facts)
                    && facts_have_recovered_eq_from(&c.facts)
                    && facts_have_low_s_bound(&c.facts, s_offset)
                    && c.domain_ok;
                let eip1271_ok =
                    c.eip1271_call_seen && facts_have_1271_magic(&c.facts) && c.domain_ok;
                !(ecrecover_ok || eip1271_ok)
            }) {
                findings.insert(make_finding(
                    kind,
                    "Eip3009SignatureMalleabilityOrMissingDomain",
                    "High",
                    "signature verification lacks ecrecover/1271 binding, zero/authorizer recovery check, EIP-2 low-s bound, or EIP-712 domain binding",
                ));
            }
        }
    }

    Eip3009Report {
        schema_version: 1,
        bytecode_len: raw_bytecode.len(),
        exec_len: analysis.exec_len,
        detected_functions,
        findings: findings.into_iter().collect(),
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
    fn new() -> Self {
        Self::default()
    }

    fn byte(&mut self, b: u8) {
        self.code.push(b);
    }

    fn bytes(&mut self, bytes: &[u8]) {
        self.code.extend_from_slice(bytes);
    }

    fn push_word(&mut self, w: &Word) {
        match w.iter().position(|&b| b != 0) {
            None => self.byte(0x5f),
            Some(first) => {
                let sig = &w[first..];
                self.byte(0x5f + sig.len() as u8);
                self.bytes(sig);
            }
        }
    }

    fn push_u64(&mut self, v: u64) {
        self.push_word(&word_from_u64(v));
    }

    fn push_label(&mut self, name: &str) {
        self.byte(0x61); // PUSH2
        let pos = self.code.len();
        self.bytes(&[0x00, 0x00]);
        self.fixups.push((pos, name.to_string()));
    }

    fn label(&mut self, name: &str) {
        let pc = self.code.len();
        assert!(
            self.labels.insert(name.to_string(), pc).is_none(),
            "duplicate label {name}"
        );
        self.byte(0x5b); // JUMPDEST
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, label) in self.fixups {
            let target = *self
                .labels
                .get(&label)
                .unwrap_or_else(|| panic!("unresolved label {label}"));
            self.code[pos] = (target >> 8) as u8;
            self.code[pos + 1] = target as u8;
        }
        self.code
    }

    fn calldataload(&mut self, offset: u64) {
        self.push_u64(offset);
        self.byte(0x35);
    }

    fn mstore(&mut self, store_off: u64) {
        // value is already on the stack
        self.push_u64(store_off);
        self.byte(0x52);
    }

    fn keccak_scratch(&mut self, off: u64, size: u64) {
        self.push_u64(size);
        self.push_u64(off);
        self.byte(0x20);
    }

    fn guard_cond(&mut self, revert_label: &str) {
        // stack: [... valid_condition]
        self.byte(0x15); // ISZERO
        self.push_label(revert_label);
        self.byte(0x57); // JUMPI
    }

    fn store_nonzero_current_slot(&mut self) {
        // stack: [... slot]
        self.push_u64(1);
        self.byte(0x90); // SWAP1 -> [1, slot]
        self.byte(0x55); // SSTORE(slot, 1)
    }

    fn emit_mapping_word0_word1(&mut self, key_offset: u64, base_slot: u64) {
        // mem[0] = key, mem[0x20] = base_slot, push keccak256(mem[0..0x40])
        self.calldataload(key_offset);
        self.mstore(0);
        self.push_u64(base_slot);
        self.mstore(0x20);
        self.keccak_scratch(0, 0x40);
    }

    fn emit_nonce_slot(&mut self, kind: Eip3009Kind, base_slot: u64, vyper: bool) {
        if !vyper {
            // Solidity nested mapping: keccak(nonce || keccak(authorizer || base))
            self.emit_mapping_word0_word1(4, base_slot);
            self.mstore(0x20);
            self.calldataload(kind.nonce_offset());
            self.mstore(0);
            self.keccak_scratch(0, 0x40);
        } else {
            // Vyper-style reversed word order: keccak(keccak(base || authorizer) || nonce)
            self.push_u64(base_slot);
            self.mstore(0);
            self.calldataload(4);
            self.mstore(0x20);
            self.keccak_scratch(0, 0x40);
            self.mstore(0);
            self.calldataload(kind.nonce_offset());
            self.mstore(0x20);
            self.keccak_scratch(0, 0x40);
        }
    }

    fn emit_flat_nonce_slot(&mut self, kind: Eip3009Kind) {
        // Deliberately non-2D hash: keccak(nonce || authorizer) without nested mapping slot.
        self.calldataload(kind.nonce_offset());
        self.mstore(0);
        self.calldataload(4);
        self.mstore(0x20);
        self.keccak_scratch(0, 0x40);
    }

    fn emit_balance_mutation(&mut self) {
        // balances[from] at mapping base 2 (persistent SSTORE)
        self.calldataload(4);
        self.mstore(0);
        self.push_u64(2);
        self.mstore(0x20);
        self.keccak_scratch(0, 0x40);
        self.store_nonzero_current_slot();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DomainMode {
    ChainIdAddress,
    CachedPush32,
    CachedSload,
    MissingTypehashOnly,
    DeadChainIdAddress,
    DeadCachedPush32,
    ChainIdOnly,
    AddressOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SigMode {
    Correct,
    MissingZero,
    MissingFrom,
    WrongTarget,
    MissingLowS,
    InvertedLowS,
    LowSWrongArg,
    Eip1271,
    Eip1271MissingMagic,
    Eip1271WrongTarget,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TimeMode {
    CorrectGt,
    CorrectSwapped,
    Missing,
    Inverted,
    NonDominating,
    PostSstore,
    DuplicateAfter,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CallerMode {
    NotApplicable,
    CorrectCaller,
    CorrectSwapped,
    Origin,
    From,
    FromSwapped,
    Inverted,
    Missing,
    NonDominating,
    PostSstore,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NonceMode {
    Solidity,
    Vyper,
    MissingCheck,
    MissingWrite,
    Mismatched,
    Transient,
    Inverted,
    MissingAll,
    Flat,
    KeyOrderMismatch,
}

#[derive(Clone, Copy, Debug)]
struct Eip3009Config {
    domain: DomainMode,
    sig: SigMode,
    time_after: TimeMode,
    time_before: TimeMode,
    caller: CallerMode,
    nonce: NonceMode,
    balance_mutation: bool,
    push_typehash: bool,
    ecrecover: bool,
}

impl Eip3009Config {
    fn clean_transfer() -> Self {
        Self {
            domain: DomainMode::ChainIdAddress,
            sig: SigMode::Correct,
            time_after: TimeMode::CorrectGt,
            time_before: TimeMode::CorrectGt,
            caller: CallerMode::NotApplicable,
            nonce: NonceMode::Solidity,
            balance_mutation: true,
            push_typehash: true,
            ecrecover: true,
        }
    }

    fn clean_receive() -> Self {
        Self {
            caller: CallerMode::CorrectCaller,
            ..Self::clean_transfer()
        }
    }

    fn clean_cancel() -> Self {
        Self {
            domain: DomainMode::ChainIdAddress,
            sig: SigMode::Correct,
            time_after: TimeMode::Missing,
            time_before: TimeMode::Missing,
            caller: CallerMode::NotApplicable,
            nonce: NonceMode::Solidity,
            balance_mutation: false,
            push_typehash: true,
            ecrecover: true,
        }
    }
}

enum Body {
    Eip3009(Eip3009Config),
    AuthState,
    Raw(Vec<u8>),
}

fn fn_label(sel: [u8; 4]) -> String {
    format!("fn_{}", hex::encode(sel))
}

fn build_contract(specs: &[([u8; 4], Body)]) -> Vec<u8> {
    let mut a = Asm::new();
    // Dispatcher: if calldatasize < 4 -> revert
    a.push_u64(4);
    a.byte(0x36); // CALLDATASIZE
    a.byte(0x10); // LT (calldatasize < 4)
    a.push_label("revert");
    a.byte(0x57); // JUMPI

    // selector = calldataload(0) >> 224
    a.push_u64(0);
    a.byte(0x35);
    a.push_u64(0xe0);
    a.byte(0x1c);

    for (sel, _) in specs {
        a.byte(0x80); // DUP1
        a.push_word(&word_from_slice(sel));
        a.byte(0x14); // EQ
        a.push_label(&fn_label(*sel));
        a.byte(0x57);
    }
    a.push_label("revert");
    a.byte(0x56);

    for (sel, body) in specs {
        let label = fn_label(*sel);
        let prefix = format!("p_{}", hex::encode(sel));
        a.label(&label);
        match body {
            Body::Eip3009(cfg) => {
                let kind = Eip3009Kind::from_selector(*sel).expect("EIP-3009 selector");
                emit_eip3009_body(&mut a, "revert", &prefix, kind, cfg);
            }
            Body::AuthState => {
                // authorizationState(address account, bytes32 nonce): args at 4 and 36.
                a.calldataload(4);
                a.mstore(0);
                a.push_u64(9);
                a.mstore(0x20);
                a.keccak_scratch(0, 0x40);
                a.mstore(0x20);
                a.calldataload(36);
                a.mstore(0);
                a.keccak_scratch(0, 0x40);
                a.byte(0x54); // SLOAD
                a.byte(0x50); // POP
                a.byte(0x00); // STOP
            }
            Body::Raw(raw) => {
                a.bytes(raw);
                a.byte(0x00);
            }
        }
    }

    a.label("revert");
    a.byte(0x5f); // PUSH0
    a.byte(0x5f); // PUSH0
    a.byte(0xfd); // REVERT
    a.finish()
}

fn emit_nondominating_wrapper(
    a: &mut Asm,
    prefix: &str,
    name: &str,
    revert_label: &str,
    emit_check: impl FnOnce(&mut Asm, &str),
) {
    let guarded = format!("{prefix}_{name}_guarded");
    let after = format!("{prefix}_{name}_after");
    a.calldataload(196);
    a.push_label(&guarded);
    a.byte(0x57); // JUMPI -> guarded branch when nonzero
    a.push_label(&after);
    a.byte(0x56); // bypass branch skips the check
    a.label(&guarded);
    emit_check(a, revert_label);
    a.push_label(&after);
    a.byte(0x56);
    a.label(&after);
}

fn emit_time_after_check(a: &mut Asm, revert_label: &str, mode: TimeMode) {
    match mode {
        TimeMode::CorrectGt => {
            a.calldataload(100);
            a.byte(0x42); // TIMESTAMP
            a.byte(0x11); // GT: timestamp > validAfter
            a.guard_cond(revert_label);
        }
        TimeMode::CorrectSwapped => {
            a.byte(0x42); // TIMESTAMP
            a.calldataload(100);
            a.byte(0x10); // LT: validAfter < timestamp
            a.guard_cond(revert_label);
        }
        TimeMode::Inverted => {
            a.calldataload(100);
            a.byte(0x42);
            a.byte(0x10); // LT: timestamp < validAfter (wrong)
            a.guard_cond(revert_label);
        }
        TimeMode::Missing
        | TimeMode::NonDominating
        | TimeMode::PostSstore
        | TimeMode::DuplicateAfter => {}
    }
}

fn emit_time_before_check(a: &mut Asm, revert_label: &str, mode: TimeMode) {
    match mode {
        TimeMode::DuplicateAfter => {
            // Checks validAfter again instead of validBefore.
            a.calldataload(100);
            a.byte(0x42);
            a.byte(0x11); // timestamp > validAfter
            a.guard_cond(revert_label);
        }
        TimeMode::CorrectGt => {
            a.calldataload(132);
            a.byte(0x42); // TIMESTAMP
            a.byte(0x10); // LT: timestamp < validBefore
            a.guard_cond(revert_label);
        }
        TimeMode::CorrectSwapped => {
            a.byte(0x42);
            a.calldataload(132);
            a.byte(0x11); // GT: validBefore > timestamp
            a.guard_cond(revert_label);
        }
        TimeMode::Inverted => {
            a.calldataload(132);
            a.byte(0x42);
            a.byte(0x11); // GT: timestamp > validBefore (wrong)
            a.guard_cond(revert_label);
        }
        TimeMode::Missing | TimeMode::NonDominating | TimeMode::PostSstore => {}
    }
}

fn emit_caller_check(a: &mut Asm, revert_label: &str, mode: CallerMode) {
    match mode {
        CallerMode::CorrectCaller => {
            a.byte(0x33); // CALLER
            a.calldataload(36);
            a.byte(0x14); // EQ
            a.guard_cond(revert_label);
        }
        CallerMode::CorrectSwapped => {
            a.calldataload(36);
            a.byte(0x33);
            a.byte(0x14);
            a.guard_cond(revert_label);
        }
        CallerMode::Origin => {
            a.byte(0x32); // ORIGIN
            a.calldataload(36);
            a.byte(0x14);
            a.guard_cond(revert_label);
        }
        CallerMode::From => {
            a.byte(0x33);
            a.calldataload(4);
            a.byte(0x14);
            a.guard_cond(revert_label);
        }
        CallerMode::FromSwapped => {
            a.calldataload(4);
            a.byte(0x33);
            a.byte(0x14);
            a.guard_cond(revert_label);
        }
        CallerMode::Inverted => {
            a.byte(0x33);
            a.calldataload(36);
            a.byte(0x14);
            a.byte(0x15); // ISZERO -> require caller != to
            a.guard_cond(revert_label);
        }
        CallerMode::Missing
        | CallerMode::NotApplicable
        | CallerMode::NonDominating
        | CallerMode::PostSstore => {}
    }
}

fn emit_eip3009_body(
    a: &mut Asm,
    revert_label: &str,
    prefix: &str,
    kind: Eip3009Kind,
    cfg: &Eip3009Config,
) {
    // Domain binding
    match cfg.domain {
        DomainMode::ChainIdAddress => {
            // EIP-712 domain separator derived from CHAINID + ADDRESS.
            a.byte(0x46);
            a.mstore(0);
            a.byte(0x30);
            a.mstore(0x20);
            a.keccak_scratch(0, 0x40);
            a.byte(0x50);
        }
        DomainMode::CachedPush32 => {
            a.push_word(&[0x11; 32]);
            a.mstore(0);
            a.keccak_scratch(0, 0x20);
            a.byte(0x50);
        }
        DomainMode::CachedSload => {
            a.push_u64(7);
            a.byte(0x54); // SLOAD cached domain separator
            a.mstore(0);
            a.keccak_scratch(0, 0x20);
            a.byte(0x50);
        }
        DomainMode::MissingTypehashOnly => {}
        DomainMode::DeadChainIdAddress => {
            // Dead reads that never enter any digest: must not satisfy domain binding.
            a.byte(0x46);
            a.byte(0x50);
            a.byte(0x30);
            a.byte(0x50);
        }
        DomainMode::DeadCachedPush32 => {
            a.push_word(&[0x11; 32]);
            a.byte(0x50);
        }
        DomainMode::ChainIdOnly => {
            a.byte(0x46);
            a.mstore(0);
            a.keccak_scratch(0, 0x20);
            a.byte(0x50);
        }
        DomainMode::AddressOnly => {
            a.byte(0x30);
            a.mstore(0);
            a.keccak_scratch(0, 0x20);
            a.byte(0x50);
        }
    }
    if cfg.push_typehash {
        a.push_word(&kind.typehash());
        a.byte(0x50);
    }

    // Signature verification
    let is_1271 = matches!(
        cfg.sig,
        SigMode::Eip1271 | SigMode::Eip1271MissingMagic | SigMode::Eip1271WrongTarget
    );
    if is_1271 {
        // EIP-1271: mem[0] = isValidSignature selector word, STATICCALL(authorizer).
        a.push_word(&magic_1271_word());
        a.mstore(0);
        a.push_u64(0x20); // out size
        a.push_u64(0x80); // out offset
        a.push_u64(0x20); // in size
        a.push_u64(0); // in offset
        if matches!(cfg.sig, SigMode::Eip1271WrongTarget) {
            a.calldataload(36); // wrong target
        } else {
            a.calldataload(4); // authorizer
        }
        a.push_u64(0xffff);
        a.byte(0xfa); // STATICCALL
        a.byte(0x15); // success == 0 -> revert
        a.push_label(revert_label);
        a.byte(0x57);
        a.push_u64(0x80);
        a.byte(0x51); // MLOAD magic return
        if matches!(cfg.sig, SigMode::Eip1271MissingMagic) {
            a.byte(0x50); // POP without checking magic
        } else {
            a.push_word(&magic_1271_word());
            a.byte(0x14); // EQ returned == magic
            a.guard_cond(revert_label);
        }
    } else if cfg.ecrecover {
        // STATICCALL(gas, 0x01, inOff=0, inSize=0x80, outOff=0x80, outSize=0x20)
        a.push_u64(0x20);
        a.push_u64(0x80);
        a.push_u64(0x80);
        a.push_u64(0);
        a.push_u64(1);
        a.push_u64(0xffff);
        a.byte(0xfa); // STATICCALL
        a.byte(0x50); // POP success flag
        a.push_u64(0x80);
        a.byte(0x51); // MLOAD recovered

        if !matches!(cfg.sig, SigMode::MissingZero) {
            a.byte(0x80); // DUP1 recovered
            a.push_u64(0);
            a.byte(0x14); // EQ recovered == 0
            a.push_label(revert_label);
            a.byte(0x57); // revert if recovered == 0
        }

        match cfg.sig {
            SigMode::MissingFrom => {
                a.byte(0x50); // POP recovered
            }
            SigMode::WrongTarget => {
                a.calldataload(36); // wrong target: to instead of from
                a.byte(0x14);
                a.guard_cond(revert_label);
            }
            _ => {
                a.calldataload(4);
                a.byte(0x14); // EQ recovered == from
                a.guard_cond(revert_label);
            }
        }

        match cfg.sig {
            SigMode::MissingLowS => {}
            SigMode::InvertedLowS => {
                // require(s > HALF) -- inverted polarity
                a.push_word(&SECP256K1_HALF_ORDER);
                a.calldataload(kind.s_offset());
                a.byte(0x11); // GT: s > half
                a.guard_cond(revert_label);
            }
            SigMode::LowSWrongArg => {
                // Bounds the wrong signature word (r instead of s).
                a.push_word(&SECP256K1_HALF_ORDER);
                a.calldataload(kind.s_offset() - 32);
                a.byte(0x11);
                a.push_label(revert_label);
                a.byte(0x57);
            }
            _ => {
                // require(s <= HALF): reject when s > HALF
                a.push_word(&SECP256K1_HALF_ORDER);
                a.calldataload(kind.s_offset());
                a.byte(0x11); // GT(s, HALF)
                a.push_label(revert_label);
                a.byte(0x57);
            }
        }
    }

    // Validity time window
    if kind.is_transfer_like() || kind.is_receive_like() {
        match cfg.time_after {
            TimeMode::NonDominating => {
                emit_nondominating_wrapper(a, prefix, "ta", revert_label, |asm, rev| {
                    emit_time_after_check(asm, rev, TimeMode::CorrectGt);
                });
            }
            other => emit_time_after_check(a, revert_label, other),
        }
        match cfg.time_before {
            TimeMode::NonDominating => {
                emit_nondominating_wrapper(a, prefix, "tb", revert_label, |asm, rev| {
                    emit_time_before_check(asm, rev, TimeMode::CorrectGt);
                });
            }
            other => emit_time_before_check(a, revert_label, other),
        }
    }

    // receiveWithAuthorization caller == payee check
    if kind.is_receive_like() {
        match cfg.caller {
            CallerMode::NonDominating => {
                emit_nondominating_wrapper(a, prefix, "caller", revert_label, |asm, rev| {
                    emit_caller_check(asm, rev, CallerMode::CorrectCaller);
                });
            }
            other if other != CallerMode::NotApplicable => {
                emit_caller_check(a, revert_label, other);
            }
            _ => {}
        }
    }

    // Nonce authorizationState[authorizer][nonce] check + persistent write
    match cfg.nonce {
        NonceMode::MissingAll => {}
        NonceMode::Solidity
        | NonceMode::MissingCheck
        | NonceMode::MissingWrite
        | NonceMode::Inverted => {
            a.emit_nonce_slot(kind, 9, false);
            if !matches!(cfg.nonce, NonceMode::MissingCheck) {
                a.byte(0x80); // DUP1 slot
                a.byte(0x54); // SLOAD
                if matches!(cfg.nonce, NonceMode::Inverted) {
                    // require(state != 0): inverted polarity
                    a.guard_cond(revert_label);
                } else {
                    // require(state == 0)
                    a.byte(0x15); // ISZERO
                    a.guard_cond(revert_label);
                }
            }
            if matches!(cfg.nonce, NonceMode::MissingWrite) {
                a.byte(0x50); // POP slot
            } else {
                a.store_nonzero_current_slot();
            }
        }
        NonceMode::Vyper => {
            a.emit_nonce_slot(kind, 9, true);
            a.byte(0x80);
            a.byte(0x54);
            a.byte(0x15);
            a.guard_cond(revert_label);
            a.store_nonzero_current_slot();
        }
        NonceMode::Mismatched => {
            // Check slot for base 9, write slot for base 10.
            a.emit_nonce_slot(kind, 9, false);
            a.byte(0x80);
            a.byte(0x54);
            a.byte(0x15);
            a.guard_cond(revert_label);
            a.byte(0x50); // discard checked slot
            a.emit_nonce_slot(kind, 10, false);
            a.store_nonzero_current_slot();
        }
        NonceMode::Transient => {
            // Transient TLOAD/TSTORE must not satisfy persistent replay protection.
            a.emit_nonce_slot(kind, 9, false);
            a.byte(0x80);
            a.byte(0x5c); // TLOAD
            a.byte(0x15); // ISZERO
            a.guard_cond(revert_label);
            a.push_u64(1);
            a.byte(0x90);
            a.byte(0x5d); // TSTORE(slot, 1)
        }
        NonceMode::Flat => {
            a.emit_flat_nonce_slot(kind);
            a.byte(0x80);
            a.byte(0x54);
            a.byte(0x15);
            a.guard_cond(revert_label);
            a.store_nonzero_current_slot();
        }
        NonceMode::KeyOrderMismatch => {
            // Check Solidity nested slot, then write a different Vyper-order slot.
            a.emit_nonce_slot(kind, 9, false);
            a.byte(0x80);
            a.byte(0x54);
            a.byte(0x15);
            a.guard_cond(revert_label);
            a.byte(0x50);
            a.emit_nonce_slot(kind, 9, true);
            a.store_nonzero_current_slot();
        }
    }

    if cfg.balance_mutation {
        a.emit_balance_mutation();
    }

    // Deliberately post-mutation checks (must be treated as non-dominating).
    if kind.is_receive_like() && matches!(cfg.caller, CallerMode::PostSstore) {
        emit_caller_check(a, revert_label, CallerMode::CorrectCaller);
    }
    if kind.is_transfer_like() || kind.is_receive_like() {
        if matches!(cfg.time_after, TimeMode::PostSstore) {
            emit_time_after_check(a, revert_label, TimeMode::CorrectGt);
        }
        if matches!(cfg.time_before, TimeMode::PostSstore) {
            emit_time_before_check(a, revert_label, TimeMode::CorrectGt);
        }
    }
    a.byte(0x00); // STOP
}

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

fn clean_token_bytecode() -> Vec<u8> {
    let mut specs = vec![
        (
            SELECTOR_TRANSFER,
            Body::Eip3009(Eip3009Config::clean_transfer()),
        ),
        (
            SELECTOR_RECEIVE,
            Body::Eip3009(Eip3009Config::clean_receive()),
        ),
        (
            SELECTOR_CANCEL,
            Body::Eip3009(Eip3009Config::clean_cancel()),
        ),
        (SELECTOR_AUTH_STATE, Body::AuthState),
    ];
    // Keep deterministic selector order in the dispatcher.
    specs.sort_by_key(|(sel, _)| *sel);
    build_contract(&specs)
}

fn token_with_single(sel: [u8; 4], cfg: Eip3009Config) -> Vec<u8> {
    build_contract(&[(sel, Body::Eip3009(cfg))])
}

fn cbor_metadata_with_embedded_spoof(spoof_bytes: &[u8]) -> Vec<u8> {
    // CBOR map of 2: {"solc": h'00081a', "x": h'<spoof_bytes>'}
    let mut cbor = Vec::new();
    cbor.push(0xa2); // map(2)
    cbor.push(0x64);
    cbor.extend_from_slice(b"solc");
    cbor.push(0x43);
    cbor.extend_from_slice(&[0x00, 0x08, 0x1a]);
    cbor.push(0x61);
    cbor.push(b'x');
    assert!(spoof_bytes.len() < 24);
    cbor.push(0x40 + spoof_bytes.len() as u8);
    cbor.extend_from_slice(spoof_bytes);
    let len = cbor.len() as u16;
    cbor.extend_from_slice(&len.to_be_bytes());
    cbor
}

fn detector_names_report(bytecode: &[u8]) -> Eip3009Report {
    analyze_eip3009(bytecode)
}

fn has_finding(report: &Eip3009Report, detector: &str, selector: [u8; 4]) -> bool {
    let selector_hex = format!("0x{}", hex::encode(selector));
    report
        .findings
        .iter()
        .any(|f| f.detector == detector && f.selector == selector_hex)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn self_contained_keccak_matches_eip3009_selectors() {
    assert_eq!(selector_of(SIG_TRANSFER), SELECTOR_TRANSFER);
    assert_eq!(selector_of(SIG_RECEIVE), SELECTOR_RECEIVE);
    assert_eq!(selector_of(SIG_CANCEL), SELECTOR_CANCEL);
    assert_eq!(selector_of(SIG_AUTH_STATE), SELECTOR_AUTH_STATE);
    assert_eq!(selector_of(SIG_TRANSFER_BYTES), SELECTOR_TRANSFER_BYTES);
    assert_eq!(selector_of(SIG_RECEIVE_BYTES), SELECTOR_RECEIVE_BYTES);

    assert_eq!(hex::encode(SELECTOR_TRANSFER), "e3ee160e");
    assert_eq!(hex::encode(SELECTOR_RECEIVE), "ef55bec6");
    assert_eq!(hex::encode(SELECTOR_CANCEL), "5a049a70");
    assert_eq!(hex::encode(SELECTOR_AUTH_STATE), "e94a0102");
    assert_eq!(hex::encode(SELECTOR_TRANSFER_BYTES), "cf092995");
    assert_eq!(hex::encode(SELECTOR_RECEIVE_BYTES), "88b7ab63");

    // Cross-check the self-contained sponge against evm_re's Keccak helper.
    assert_eq!(
        format!("0x{}", hex::encode(keccak256(SIG_TRANSFER.as_bytes()))),
        evm_re::keccak256_hex(SIG_TRANSFER.as_bytes())
    );
    assert_eq!(
        format!("0x{}", hex::encode(keccak256(b""))),
        evm_re::keccak256_hex(b"")
    );
}

#[test]
fn self_contained_keccak_matches_eip712_typehashes() {
    let pc = protocol_constants();
    assert_eq!(
        hex::encode(pc.transfer_typehash),
        "7c7c6cdb67a18743f49ec6fa9b35f50d52ed05cbed4cc592e13b44501c1a2267"
    );
    assert_eq!(
        hex::encode(pc.receive_typehash),
        "d099cc98ef71107a616c4f0f941f04c322d8e254fe26b3c6668db87aae413de8"
    );
    assert_eq!(
        hex::encode(pc.cancel_typehash),
        "158b0a9edf7a828aad02f63cd515c68ef2f50ba807396f6d12842833a1597429"
    );
    assert_eq!(
        hex::encode(pc.domain_typehash),
        "8b73c3c69bb8fe3d512ecc4cf759cc79239f7b179b0ffacaa9a75d522b39400f"
    );
    assert_eq!(
        hex::encode(pc.transfer_typehash),
        hex::encode(keccak256(TRANSFER_TYPEHASH_STR.as_bytes()))
    );
    assert_eq!(
        hex::encode(pc.receive_typehash),
        hex::encode(keccak256(RECEIVE_TYPEHASH_STR.as_bytes()))
    );
    assert_eq!(
        hex::encode(pc.cancel_typehash),
        hex::encode(keccak256(CANCEL_TYPEHASH_STR.as_bytes()))
    );
}

#[test]
fn eip2_half_order_constant_is_canonical() {
    assert_eq!(
        hex::encode(SECP256K1_HALF_ORDER),
        "7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0"
    );
    assert_eq!(
        SECP256K1_HALF_ORDER,
        word_from_hex("7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0")
    );
}

#[test]
fn clean_usdc_style_token_has_no_findings() {
    let bytecode = clean_token_bytecode();
    let report = detector_names_report(&bytecode);
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {:?}",
        report.findings
    );
    let selectors: Vec<String> = report
        .detected_functions
        .iter()
        .map(|f| f.selector.clone())
        .collect();
    assert!(selectors.contains(&"0xef55bec6".to_string()));
    assert!(selectors.contains(&"0xe3ee160e".to_string()));
    assert!(selectors.contains(&"0x5a049a70".to_string()));
    assert!(selectors.contains(&"0xe94a0102".to_string()));
    assert_eq!(report.schema_version, 1);
}

#[test]
fn transfer_with_authorization_allows_any_relayer_without_caller_fp() {
    // transferWithAuthorization intentionally permits any relayer (CALLER != to).
    let cfg = Eip3009Config::clean_transfer();
    assert_eq!(cfg.caller, CallerMode::NotApplicable);
    let bytecode = token_with_single(SELECTOR_TRANSFER, cfg);
    let report = detector_names_report(&bytecode);
    assert!(!has_finding(
        &report,
        "ReceiveWithAuthorizationMissingCallerPayeeCheck",
        SELECTOR_TRANSFER
    ));
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {:?}",
        report.findings
    );
}

#[test]
fn receive_missing_caller_check_flags_critical() {
    let cfg = Eip3009Config {
        caller: CallerMode::Missing,
        ..Eip3009Config::clean_receive()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_RECEIVE, cfg));
    let finding = report
        .findings
        .iter()
        .find(|f| f.detector == "ReceiveWithAuthorizationMissingCallerPayeeCheck")
        .expect("missing caller check finding");
    assert_eq!(finding.severity, "Critical");
    assert_eq!(finding.selector, "0xef55bec6");
}

#[test]
fn receive_with_origin_check_is_rejected() {
    let cfg = Eip3009Config {
        caller: CallerMode::Origin,
        ..Eip3009Config::clean_receive()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_RECEIVE, cfg));
    assert!(has_finding(
        &report,
        "ReceiveWithAuthorizationMissingCallerPayeeCheck",
        SELECTOR_RECEIVE
    ));
}

#[test]
fn receive_with_inverted_caller_polarity_is_rejected() {
    let cfg = Eip3009Config {
        caller: CallerMode::Inverted,
        ..Eip3009Config::clean_receive()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_RECEIVE, cfg));
    assert!(has_finding(
        &report,
        "ReceiveWithAuthorizationMissingCallerPayeeCheck",
        SELECTOR_RECEIVE
    ));
}

#[test]
fn receive_checking_caller_against_from_instead_of_to_is_rejected() {
    let cfg = Eip3009Config {
        caller: CallerMode::From,
        ..Eip3009Config::clean_receive()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_RECEIVE, cfg));
    assert!(has_finding(
        &report,
        "ReceiveWithAuthorizationMissingCallerPayeeCheck",
        SELECTOR_RECEIVE
    ));
}

#[test]
fn receive_accepts_both_caller_to_operand_orders() {
    for mode in [CallerMode::CorrectCaller, CallerMode::CorrectSwapped] {
        let cfg = Eip3009Config {
            caller: mode,
            ..Eip3009Config::clean_receive()
        };
        let report = detector_names_report(&token_with_single(SELECTOR_RECEIVE, cfg));
        assert!(
            !has_finding(
                &report,
                "ReceiveWithAuthorizationMissingCallerPayeeCheck",
                SELECTOR_RECEIVE
            ),
            "mode {mode:?} unexpectedly flagged"
        );
    }
}

#[test]
fn receive_non_dominating_caller_check_is_rejected() {
    let cfg = Eip3009Config {
        caller: CallerMode::NonDominating,
        ..Eip3009Config::clean_receive()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_RECEIVE, cfg));
    assert!(has_finding(
        &report,
        "ReceiveWithAuthorizationMissingCallerPayeeCheck",
        SELECTOR_RECEIVE
    ));
}

#[test]
fn receive_bytes_signature_overload_missing_caller_flags() {
    let cfg = Eip3009Config {
        caller: CallerMode::Missing,
        ..Eip3009Config::clean_receive()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_RECEIVE_BYTES, cfg));
    assert!(has_finding(
        &report,
        "ReceiveWithAuthorizationMissingCallerPayeeCheck",
        SELECTOR_RECEIVE_BYTES
    ));
    assert!(
        report
            .detected_functions
            .iter()
            .any(|f| f.selector == "0x88b7ab63")
    );
}

#[test]
fn bytes_signature_overload_clean_has_no_findings() {
    let mut specs = vec![
        (
            SELECTOR_TRANSFER_BYTES,
            Body::Eip3009(Eip3009Config::clean_transfer()),
        ),
        (
            SELECTOR_RECEIVE_BYTES,
            Body::Eip3009(Eip3009Config::clean_receive()),
        ),
    ];
    specs.sort_by_key(|(sel, _)| *sel);
    let report = detector_names_report(&build_contract(&specs));
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {:?}",
        report.findings
    );
    assert_eq!(report.detected_functions.len(), 2);
}

#[test]
fn missing_valid_after_time_window_flags_high() {
    let cfg = Eip3009Config {
        time_after: TimeMode::Missing,
        ..Eip3009Config::clean_transfer()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_TRANSFER, cfg));
    let finding = report
        .findings
        .iter()
        .find(|f| f.detector == "Eip3009MissingValidityTimeWindow")
        .expect("time window finding");
    assert_eq!(finding.severity, "High");
}

#[test]
fn missing_valid_before_time_window_flags_high() {
    let cfg = Eip3009Config {
        time_before: TimeMode::Missing,
        ..Eip3009Config::clean_receive()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_RECEIVE, cfg));
    assert!(has_finding(
        &report,
        "Eip3009MissingValidityTimeWindow",
        SELECTOR_RECEIVE
    ));
}

#[test]
fn inverted_valid_after_polarity_is_rejected() {
    let cfg = Eip3009Config {
        time_after: TimeMode::Inverted,
        ..Eip3009Config::clean_transfer()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_TRANSFER, cfg));
    assert!(has_finding(
        &report,
        "Eip3009MissingValidityTimeWindow",
        SELECTOR_TRANSFER
    ));
}

#[test]
fn inverted_valid_before_polarity_is_rejected() {
    let cfg = Eip3009Config {
        time_before: TimeMode::Inverted,
        ..Eip3009Config::clean_receive()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_RECEIVE, cfg));
    assert!(has_finding(
        &report,
        "Eip3009MissingValidityTimeWindow",
        SELECTOR_RECEIVE
    ));
}

#[test]
fn non_dominating_time_window_check_is_rejected() {
    for (after, before) in [
        (TimeMode::NonDominating, TimeMode::CorrectGt),
        (TimeMode::CorrectGt, TimeMode::NonDominating),
    ] {
        let cfg = Eip3009Config {
            time_after: after,
            time_before: before,
            ..Eip3009Config::clean_transfer()
        };
        let report = detector_names_report(&token_with_single(SELECTOR_TRANSFER, cfg));
        assert!(has_finding(
            &report,
            "Eip3009MissingValidityTimeWindow",
            SELECTOR_TRANSFER
        ));
    }
}

#[test]
fn time_window_accepts_swapped_operand_orders() {
    let cfg = Eip3009Config {
        time_after: TimeMode::CorrectSwapped,
        time_before: TimeMode::CorrectSwapped,
        ..Eip3009Config::clean_receive()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_RECEIVE, cfg));
    assert!(!has_finding(
        &report,
        "Eip3009MissingValidityTimeWindow",
        SELECTOR_RECEIVE
    ));
}

#[test]
fn nonce_replay_missing_check_flags_critical() {
    let cfg = Eip3009Config {
        nonce: NonceMode::MissingCheck,
        ..Eip3009Config::clean_transfer()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_TRANSFER, cfg));
    let finding = report
        .findings
        .iter()
        .find(|f| f.detector == "Eip3009AuthorizationNonceReplay")
        .expect("nonce replay finding");
    assert_eq!(finding.severity, "Critical");
}

#[test]
fn nonce_check_only_flags_replay() {
    let cfg = Eip3009Config {
        nonce: NonceMode::MissingWrite,
        ..Eip3009Config::clean_transfer()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_TRANSFER, cfg));
    assert!(has_finding(
        &report,
        "Eip3009AuthorizationNonceReplay",
        SELECTOR_TRANSFER
    ));
}

#[test]
fn nonce_write_only_flags_replay() {
    let cfg = Eip3009Config {
        nonce: NonceMode::MissingCheck,
        ..Eip3009Config::clean_receive()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_RECEIVE, cfg));
    assert!(has_finding(
        &report,
        "Eip3009AuthorizationNonceReplay",
        SELECTOR_RECEIVE
    ));
}

#[test]
fn nonce_mismatched_check_and_write_slots_flag_replay() {
    let cfg = Eip3009Config {
        nonce: NonceMode::Mismatched,
        ..Eip3009Config::clean_transfer()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_TRANSFER, cfg));
    assert!(has_finding(
        &report,
        "Eip3009AuthorizationNonceReplay",
        SELECTOR_TRANSFER
    ));
}

#[test]
fn nonce_transient_tstore_is_rejected() {
    let cfg = Eip3009Config {
        nonce: NonceMode::Transient,
        ..Eip3009Config::clean_transfer()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_TRANSFER, cfg));
    assert!(has_finding(
        &report,
        "Eip3009AuthorizationNonceReplay",
        SELECTOR_TRANSFER
    ));
}

#[test]
fn nonce_inverted_polarity_is_rejected() {
    let cfg = Eip3009Config {
        nonce: NonceMode::Inverted,
        ..Eip3009Config::clean_transfer()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_TRANSFER, cfg));
    assert!(has_finding(
        &report,
        "Eip3009AuthorizationNonceReplay",
        SELECTOR_TRANSFER
    ));
}

#[test]
fn nonce_vyper_mapping_order_is_accepted() {
    let cfg = Eip3009Config {
        nonce: NonceMode::Vyper,
        ..Eip3009Config::clean_receive()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_RECEIVE, cfg));
    assert!(!has_finding(
        &report,
        "Eip3009AuthorizationNonceReplay",
        SELECTOR_RECEIVE
    ));
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {:?}",
        report.findings
    );
}

#[test]
fn cancel_authorization_missing_nonce_guard_flags() {
    let cfg = Eip3009Config {
        nonce: NonceMode::MissingAll,
        ..Eip3009Config::clean_cancel()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_CANCEL, cfg));
    assert!(has_finding(
        &report,
        "Eip3009AuthorizationNonceReplay",
        SELECTOR_CANCEL
    ));
}

#[test]
fn cancel_authorization_clean_is_accepted() {
    let report = detector_names_report(&token_with_single(
        SELECTOR_CANCEL,
        Eip3009Config::clean_cancel(),
    ));
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {:?}",
        report.findings
    );
}

#[test]
fn signature_missing_recovered_nonzero_flags() {
    let cfg = Eip3009Config {
        sig: SigMode::MissingZero,
        ..Eip3009Config::clean_transfer()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_TRANSFER, cfg));
    let finding = report
        .findings
        .iter()
        .find(|f| f.detector == "Eip3009SignatureMalleabilityOrMissingDomain")
        .expect("signature finding");
    assert_eq!(finding.severity, "High");
}

#[test]
fn signature_missing_recovered_from_binding_flags() {
    let cfg = Eip3009Config {
        sig: SigMode::MissingFrom,
        ..Eip3009Config::clean_transfer()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_TRANSFER, cfg));
    assert!(has_finding(
        &report,
        "Eip3009SignatureMalleabilityOrMissingDomain",
        SELECTOR_TRANSFER
    ));
}

#[test]
fn signature_comparing_recovered_to_wrong_target_flags() {
    let cfg = Eip3009Config {
        sig: SigMode::WrongTarget,
        ..Eip3009Config::clean_receive()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_RECEIVE, cfg));
    assert!(has_finding(
        &report,
        "Eip3009SignatureMalleabilityOrMissingDomain",
        SELECTOR_RECEIVE
    ));
}

#[test]
fn signature_missing_eip2_low_s_bound_flags() {
    let cfg = Eip3009Config {
        sig: SigMode::MissingLowS,
        ..Eip3009Config::clean_transfer()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_TRANSFER, cfg));
    assert!(has_finding(
        &report,
        "Eip3009SignatureMalleabilityOrMissingDomain",
        SELECTOR_TRANSFER
    ));
}

#[test]
fn signature_inverted_low_s_bound_flags() {
    let cfg = Eip3009Config {
        sig: SigMode::InvertedLowS,
        ..Eip3009Config::clean_transfer()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_TRANSFER, cfg));
    assert!(has_finding(
        &report,
        "Eip3009SignatureMalleabilityOrMissingDomain",
        SELECTOR_TRANSFER
    ));
}

#[test]
fn signature_missing_domain_binding_flags() {
    let cfg = Eip3009Config {
        domain: DomainMode::MissingTypehashOnly,
        push_typehash: true,
        ..Eip3009Config::clean_transfer()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_TRANSFER, cfg));
    assert!(has_finding(
        &report,
        "Eip3009SignatureMalleabilityOrMissingDomain",
        SELECTOR_TRANSFER
    ));
}

#[test]
fn signature_cached_domain_separator_push32_is_accepted() {
    let cfg = Eip3009Config {
        domain: DomainMode::CachedPush32,
        ..Eip3009Config::clean_transfer()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_TRANSFER, cfg));
    assert!(!has_finding(
        &report,
        "Eip3009SignatureMalleabilityOrMissingDomain",
        SELECTOR_TRANSFER
    ));
}

#[test]
fn signature_cached_domain_separator_static_sload_is_accepted() {
    let cfg = Eip3009Config {
        domain: DomainMode::CachedSload,
        ..Eip3009Config::clean_transfer()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_TRANSFER, cfg));
    assert!(!has_finding(
        &report,
        "Eip3009SignatureMalleabilityOrMissingDomain",
        SELECTOR_TRANSFER
    ));
}

#[test]
fn plain_non_3009_erc20_has_no_findings() {
    // transfer(address,uint256) and approve(address,uint256) style selectors, no EIP-3009 surface.
    let mut specs = vec![
        (
            selector_of("transfer(address,uint256)"),
            Body::Raw(vec![0x33, 0x50, 0x00]),
        ),
        (
            selector_of("approve(address,uint256)"),
            Body::Raw(vec![0x33, 0x50, 0x00]),
        ),
    ];
    specs.sort_by_key(|(sel, _)| *sel);
    let report = detector_names_report(&build_contract(&specs));
    assert!(report.findings.is_empty());
    assert!(report.detected_functions.is_empty());
}

#[test]
fn cbor_metadata_anti_spoof_does_not_create_findings() {
    let clean = clean_token_bytecode();
    let clean_report = detector_names_report(&clean);
    // Embed bytes that look like the vulnerable receive selector + raw opcodes inside CBOR metadata.
    let spoof = [0xef, 0x55, 0xbe, 0xc6, 0x33, 0x50, 0x55, 0x00];
    let meta = cbor_metadata_with_embedded_spoof(&spoof);
    let mut with_meta = clean.clone();
    with_meta.extend_from_slice(&meta);
    let report = detector_names_report(&with_meta);
    assert_eq!(report.findings, clean_report.findings);
    assert_eq!(report.detected_functions, clean_report.detected_functions);
    assert!(report.exec_len < with_meta.len());
    assert_eq!(report.exec_len, clean.len());
    assert!(evm_re::metadata::parse_metadata(&with_meta).is_some());
}

#[test]
fn deterministic_json_report_is_stable_and_sorted() {
    let bytecode = clean_token_bytecode();
    let a = analyze_eip3009(&bytecode);
    let b = analyze_eip3009(&bytecode);
    let json_a = serde_json::to_string_pretty(&a).unwrap();
    let json_b = serde_json::to_string_pretty(&b).unwrap();
    assert_eq!(json_a, json_b);
    assert!(json_a.contains("\"schema_version\": 1"));
    assert!(json_a.contains("detected_functions"));

    let vuln_cfg = Eip3009Config {
        caller: CallerMode::Missing,
        time_after: TimeMode::Missing,
        nonce: NonceMode::MissingCheck,
        sig: SigMode::MissingLowS,
        ..Eip3009Config::clean_receive()
    };
    let report = analyze_eip3009(&token_with_single(SELECTOR_RECEIVE, vuln_cfg));
    let mut sorted_findings = report.findings.clone();
    sorted_findings.sort();
    assert_eq!(report.findings, sorted_findings);
    assert_eq!(report.findings.len(), 4);
}

#[test]
fn truncated_push_and_malformed_bytecode_do_not_panic() {
    let cases: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x7f, 0x01, 0x02],
        vec![0x60],
        vec![0xff, 0xff, 0xfe],
        vec![0x36, 0x60, 0x04, 0x10, 0x60, 0x00, 0x57],
    ];
    for code in cases {
        let report = analyze_eip3009(&code);
        assert!(report.findings.is_empty());
    }
}

#[test]
fn adversarial_24k_branchy_bytecode_finishes_under_latency_bound() {
    let mut cfg = Eip3009Config::clean_receive();
    // Keep one valid EIP-3009 function while appending many opaque branches/data to reach ~24 KiB.
    cfg.caller = CallerMode::CorrectCaller;
    let mut bytecode = token_with_single(SELECTOR_RECEIVE, cfg);

    // Add a large unreachable padding region containing selector-like and branch-like bytes.
    let target_len = 24 * 1024;
    let mut pad = Vec::new();
    while bytecode.len() + pad.len() + 3 < target_len {
        // PUSH32-ish constant data, loop jumps, and fake selectors in unreachable code.
        pad.extend_from_slice(&[
            0x7f, 0xde, 0xad, 0xbe, 0xef, 0xef, 0x55, 0xbe, 0xc6, 0x63, 0x00, 0x00, 0x00, 0x00,
        ]);
    }
    bytecode.extend_from_slice(&pad);

    let start = std::time::Instant::now();
    let report = analyze_eip3009(&bytecode);
    let elapsed = start.elapsed();
    assert!(bytecode.len() >= target_len - 16);
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {:?}",
        report.findings
    );
    assert!(
        elapsed.as_millis() < 1000,
        "24 KiB analysis took {elapsed:?}"
    );
}

#[test]
fn branch_heavy_adversarial_latency_bound() {
    let base = token_with_single(SELECTOR_RECEIVE, Eip3009Config::clean_receive());
    let mut bytecode = base.clone();
    // Append a huge block of many unknown JUMPI-driven branches in unreachable code.
    let mut filler = Vec::new();
    for i in 0..1400u16 {
        // PUSH1 value, PUSH2 local target, JUMPI, JUMPDEST, ... (mostly unreachable)
        filler.extend_from_slice(&[0x60, (i & 0xff) as u8, 0x61, 0x00, 0x08, 0x57, 0x5b, 0x00]);
    }
    bytecode.extend_from_slice(&filler);
    let start = std::time::Instant::now();
    let report = analyze_eip3009(&bytecode);
    let elapsed = start.elapsed();
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {:?}",
        report.findings
    );
    assert!(
        elapsed.as_millis() < 1000,
        "branch-heavy analysis took {elapsed:?}"
    );
}

// ---------------------------------------------------------------------------
// Red-team regressions
// ---------------------------------------------------------------------------

#[test]
fn receive_post_sstore_caller_check_is_nondominating() {
    let cfg = Eip3009Config {
        caller: CallerMode::PostSstore,
        ..Eip3009Config::clean_receive()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_RECEIVE, cfg));
    assert!(has_finding(
        &report,
        "ReceiveWithAuthorizationMissingCallerPayeeCheck",
        SELECTOR_RECEIVE
    ));
}

#[test]
fn receive_bytes_overload_post_sstore_caller_check_is_nondominating() {
    let cfg = Eip3009Config {
        caller: CallerMode::PostSstore,
        ..Eip3009Config::clean_receive()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_RECEIVE_BYTES, cfg));
    assert!(has_finding(
        &report,
        "ReceiveWithAuthorizationMissingCallerPayeeCheck",
        SELECTOR_RECEIVE_BYTES
    ));
}

#[test]
fn receive_from_check_with_swapped_operands_is_rejected() {
    let cfg = Eip3009Config {
        caller: CallerMode::FromSwapped,
        ..Eip3009Config::clean_receive()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_RECEIVE, cfg));
    assert!(has_finding(
        &report,
        "ReceiveWithAuthorizationMissingCallerPayeeCheck",
        SELECTOR_RECEIVE
    ));
}

#[test]
fn post_sstore_time_after_check_is_nondominating() {
    let cfg = Eip3009Config {
        time_after: TimeMode::PostSstore,
        ..Eip3009Config::clean_transfer()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_TRANSFER, cfg));
    assert!(has_finding(
        &report,
        "Eip3009MissingValidityTimeWindow",
        SELECTOR_TRANSFER
    ));
}

#[test]
fn post_sstore_time_before_check_is_nondominating() {
    let cfg = Eip3009Config {
        time_before: TimeMode::PostSstore,
        ..Eip3009Config::clean_receive()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_RECEIVE, cfg));
    assert!(has_finding(
        &report,
        "Eip3009MissingValidityTimeWindow",
        SELECTOR_RECEIVE
    ));
}

#[test]
fn time_window_checking_valid_after_twice_flags() {
    let cfg = Eip3009Config {
        time_before: TimeMode::DuplicateAfter,
        ..Eip3009Config::clean_receive()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_RECEIVE, cfg));
    assert!(has_finding(
        &report,
        "Eip3009MissingValidityTimeWindow",
        SELECTOR_RECEIVE
    ));
}

#[test]
fn transfer_bytes_overload_missing_valid_before_flags() {
    let cfg = Eip3009Config {
        time_before: TimeMode::Missing,
        ..Eip3009Config::clean_transfer()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_TRANSFER_BYTES, cfg));
    assert!(has_finding(
        &report,
        "Eip3009MissingValidityTimeWindow",
        SELECTOR_TRANSFER_BYTES
    ));
}

#[test]
fn nonce_flat_single_level_hash_is_rejected() {
    let cfg = Eip3009Config {
        nonce: NonceMode::Flat,
        ..Eip3009Config::clean_transfer()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_TRANSFER, cfg));
    assert!(has_finding(
        &report,
        "Eip3009AuthorizationNonceReplay",
        SELECTOR_TRANSFER
    ));
}

#[test]
fn nonce_key_order_mismatch_between_check_and_write_flags() {
    let cfg = Eip3009Config {
        nonce: NonceMode::KeyOrderMismatch,
        ..Eip3009Config::clean_transfer()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_TRANSFER, cfg));
    assert!(has_finding(
        &report,
        "Eip3009AuthorizationNonceReplay",
        SELECTOR_TRANSFER
    ));
}

#[test]
fn nonce_transient_only_cancel_without_storage_flags_replay() {
    let cfg = Eip3009Config {
        nonce: NonceMode::Transient,
        ..Eip3009Config::clean_cancel()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_CANCEL, cfg));
    assert!(has_finding(
        &report,
        "Eip3009AuthorizationNonceReplay",
        SELECTOR_CANCEL
    ));
}

#[test]
fn authorization_state_read_only_has_no_findings() {
    let report = detector_names_report(&build_contract(&[(SELECTOR_AUTH_STATE, Body::AuthState)]));
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {:?}",
        report.findings
    );
    assert_eq!(report.detected_functions.len(), 1);
    assert_eq!(report.detected_functions[0].selector, "0xe94a0102");
}

#[test]
fn missing_ecrecover_call_flags_signature_finding() {
    let cfg = Eip3009Config {
        ecrecover: false,
        ..Eip3009Config::clean_transfer()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_TRANSFER, cfg));
    let finding = report
        .findings
        .iter()
        .find(|f| f.detector == "Eip3009SignatureMalleabilityOrMissingDomain")
        .expect("missing ecrecover finding");
    assert_eq!(finding.severity, "High");
}

#[test]
fn cancel_authorization_missing_signature_verification_flags() {
    let cfg = Eip3009Config {
        ecrecover: false,
        ..Eip3009Config::clean_cancel()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_CANCEL, cfg));
    assert!(has_finding(
        &report,
        "Eip3009SignatureMalleabilityOrMissingDomain",
        SELECTOR_CANCEL
    ));
    assert!(!has_finding(
        &report,
        "Eip3009AuthorizationNonceReplay",
        SELECTOR_CANCEL
    ));
}

#[test]
fn low_s_bound_on_wrong_calldata_argument_flags() {
    let cfg = Eip3009Config {
        sig: SigMode::LowSWrongArg,
        ..Eip3009Config::clean_transfer()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_TRANSFER, cfg));
    assert!(has_finding(
        &report,
        "Eip3009SignatureMalleabilityOrMissingDomain",
        SELECTOR_TRANSFER
    ));
}

#[test]
fn cancel_low_s_bound_on_wrong_calldata_argument_flags() {
    let cfg = Eip3009Config {
        sig: SigMode::LowSWrongArg,
        ..Eip3009Config::clean_cancel()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_CANCEL, cfg));
    assert!(has_finding(
        &report,
        "Eip3009SignatureMalleabilityOrMissingDomain",
        SELECTOR_CANCEL
    ));
}

#[test]
fn dead_chainid_address_reads_do_not_satisfy_domain_binding() {
    let cfg = Eip3009Config {
        domain: DomainMode::DeadChainIdAddress,
        ..Eip3009Config::clean_transfer()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_TRANSFER, cfg));
    assert!(has_finding(
        &report,
        "Eip3009SignatureMalleabilityOrMissingDomain",
        SELECTOR_TRANSFER
    ));
}

#[test]
fn unused_cached_domain_push32_does_not_satisfy_domain_binding() {
    let cfg = Eip3009Config {
        domain: DomainMode::DeadCachedPush32,
        ..Eip3009Config::clean_transfer()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_TRANSFER, cfg));
    assert!(has_finding(
        &report,
        "Eip3009SignatureMalleabilityOrMissingDomain",
        SELECTOR_TRANSFER
    ));
}

#[test]
fn domain_binding_requires_both_chainid_and_address() {
    for domain in [DomainMode::ChainIdOnly, DomainMode::AddressOnly] {
        let cfg = Eip3009Config {
            domain,
            ..Eip3009Config::clean_transfer()
        };
        let report = detector_names_report(&token_with_single(SELECTOR_TRANSFER, cfg));
        assert!(
            has_finding(
                &report,
                "Eip3009SignatureMalleabilityOrMissingDomain",
                SELECTOR_TRANSFER
            ),
            "domain mode {domain:?} unexpectedly accepted"
        );
    }
}

#[test]
fn clean_eip1271_signature_verification_is_accepted() {
    let transfer_cfg = Eip3009Config {
        sig: SigMode::Eip1271,
        ecrecover: false,
        ..Eip3009Config::clean_transfer()
    };
    let transfer_report =
        detector_names_report(&token_with_single(SELECTOR_TRANSFER, transfer_cfg));
    assert!(
        transfer_report.findings.is_empty(),
        "unexpected transfer findings: {:?}",
        transfer_report.findings
    );

    let receive_cfg = Eip3009Config {
        sig: SigMode::Eip1271,
        ecrecover: false,
        ..Eip3009Config::clean_receive()
    };
    let receive_report = detector_names_report(&token_with_single(SELECTOR_RECEIVE, receive_cfg));
    assert!(
        receive_report.findings.is_empty(),
        "unexpected receive findings: {:?}",
        receive_report.findings
    );
}

#[test]
fn eip1271_missing_magic_return_check_flags() {
    let cfg = Eip3009Config {
        sig: SigMode::Eip1271MissingMagic,
        ecrecover: false,
        ..Eip3009Config::clean_transfer()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_TRANSFER, cfg));
    assert!(has_finding(
        &report,
        "Eip3009SignatureMalleabilityOrMissingDomain",
        SELECTOR_TRANSFER
    ));
}

#[test]
fn eip1271_call_to_wrong_target_flags() {
    let cfg = Eip3009Config {
        sig: SigMode::Eip1271WrongTarget,
        ecrecover: false,
        ..Eip3009Config::clean_transfer()
    };
    let report = detector_names_report(&token_with_single(SELECTOR_TRANSFER, cfg));
    assert!(has_finding(
        &report,
        "Eip3009SignatureMalleabilityOrMissingDomain",
        SELECTOR_TRANSFER
    ));
}

#[test]
fn json_escaping_roundtrip_with_hostile_dead_bytes() {
    let cfg = Eip3009Config {
        caller: CallerMode::Missing,
        ..Eip3009Config::clean_receive()
    };
    let mut bytecode = token_with_single(SELECTOR_RECEIVE, cfg);
    // Dead tail with quotes, backslashes, newlines, and invalid UTF-8.
    bytecode.extend_from_slice(&[0x22, 0x5c, 0x0a, 0x22, 0x5c, 0xff, 0x00]);
    let report = analyze_eip3009(&bytecode);
    assert!(has_finding(
        &report,
        "ReceiveWithAuthorizationMissingCallerPayeeCheck",
        SELECTOR_RECEIVE
    ));
    let json = serde_json::to_string(&report).expect("serialize report");
    let parsed: Eip3009Report = serde_json::from_str(&json).expect("valid escaped JSON");
    assert_eq!(parsed, report);
    assert!(serde_json::from_str::<serde_json::Value>(&json).is_ok());
}

#[test]
fn dead_vulnerable_block_after_stop_does_not_create_findings() {
    let mut bytecode = clean_token_bytecode();
    // Append an unreachable block that looks like a vulnerable receive body plus
    // a fake dispatcher selector comparison; it cannot be reached from entry.
    bytecode.extend_from_slice(&[
        0x00, // STOP terminator for reachable code
        0x5b, // JUMPDEST dead block
        0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c, // load selector
        0x63, 0xef, 0x55, 0xbe, 0xc6, // PUSH4 receiveWithAuthorization
        0x14, // EQ
        0x60, 0x00, 0x57, // JUMPI (dead)
        0x60, 0x00, 0x55, // SSTORE without caller/time/nonce guard
        0x00, // STOP
    ]);
    let report = analyze_eip3009(&bytecode);
    assert!(
        report.findings.is_empty(),
        "dead block created findings: {:?}",
        report.findings
    );
}

#[test]
fn adversarial_24k_with_hostile_strings_and_fake_selectors_is_fast() {
    let mut bytecode = clean_token_bytecode();
    let target_len = 24 * 1024;
    let chunk = [
        0x7f, b'"', b'\\', 0x0a, 0xff, 0xef, 0x55, 0xbe, 0xc6, 0xe3, 0xee, 0x16, 0x0e, 0x5b, 0x00,
    ];
    while bytecode.len() + chunk.len() < target_len {
        bytecode.extend_from_slice(&chunk);
    }
    assert!(bytecode.len() >= target_len - chunk.len());
    let start = std::time::Instant::now();
    let report = analyze_eip3009(&bytecode);
    let elapsed = start.elapsed();
    assert!(
        report.findings.is_empty(),
        "unexpected findings: {:?}",
        report.findings
    );
    assert!(
        elapsed.as_millis() < 1000,
        "24 KiB hostile analysis took {elapsed:?}"
    );
}
