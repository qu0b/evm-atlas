//! Offline research prototype: Stage-3 security analyzer for L2 packed-calldata
//! decoders, rollup compression contracts, and batch-transfer routers.
//!
//! The analyzer in this file is intentionally self-contained and deterministic.
//! It implements CFG reachability, must-guard dataflow (polarity + dominance),
//! symbolic calldata/memory taint, natural-loop detection, and four detectors:
//!
//! 1. `TruncatedCalldataZeroPadOverread` (Critical)
//! 2. `PackedLoopCursorWrapOrNoProgress` (High)
//! 3. `UnboundedCalldataMemoryExpansionBomb` (High)
//! 4. `PackedBatchEthSumMismatchOrOverpay` (Critical)
//!
//! No network, no filesystem, no external state. All selectors used by fixtures
//! are verified against Keccak-256 vectors in the test suite.

use evm_re::metadata::strip_metadata;
use evm_re::opcode::decode_opcode;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Duration, Instant};
use tiny_keccak::{Hasher, Keccak};

// ---------------------------------------------------------------------------
// Keccak-256 helpers (self-contained, used for selector + codehash assertions)
// ---------------------------------------------------------------------------

fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    let mut out = [0u8; 32];
    hasher.update(data);
    hasher.finalize(&mut out);
    out
}

fn selector4(signature: &str) -> [u8; 4] {
    let hash = keccak256(signature.as_bytes());
    [hash[0], hash[1], hash[2], hash[3]]
}

fn keccak_hex(data: &[u8]) -> String {
    let mut out = String::with_capacity(66);
    out.push_str("0x");
    for b in keccak256(data) {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

// Fixture selectors. Every constant is asserted against its signature below.
const SEL_BATCH_PACKED: [u8; 4] = [0xb8, 0x37, 0xc4, 0x0c]; // batchPacked(bytes)
const SEL_BATCH_TLV: [u8; 4] = [0xac, 0xc7, 0x56, 0x0c]; // batchTLV(bytes)
const SEL_DECODE_PACKED: [u8; 4] = [0x95, 0xe0, 0x09, 0x04]; // decodePacked(bytes)
const SEL_MULTISEND: [u8; 4] = [0xa9, 0xbe, 0xcc, 0x68]; // multisend(bytes)
const SEL_BATCH_ETH: [u8; 4] = [0x23, 0xb7, 0x36, 0xfc]; // batchEth(bytes)
const SEL_BATCH_TRANSFER: [u8; 4] = [0x10, 0xa8, 0x90, 0xaf]; // batchTransfer(bytes)
const SEL_PACKED_DECODE: [u8; 4] = [0xa6, 0xbe, 0xdb, 0x74]; // packedDecode(bytes)
const SEL_BATCH_SEND: [u8; 4] = [0xf0, 0xa4, 0xd3, 0xed]; // batchSend((address,uint96)[])
const SEL_EXECUTE: [u8; 4] = [0x09, 0xc5, 0xea, 0xbe]; // execute(bytes)

// ---------------------------------------------------------------------------
// Deterministic JSON report
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct Finding {
    detector: String,
    severity: String,
    pc: usize,
    detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct Report {
    schema_version: u32,
    contract_label: String,
    codehash: String,
    raw_len: usize,
    exec_len: usize,
    metadata_stripped: bool,
    reachable_blocks: usize,
    findings: Vec<Finding>,
}

fn analyze(bytecode: &[u8]) -> Report {
    analyze_labeled(bytecode, "")
}

fn analyze_labeled(bytecode: &[u8], label: &str) -> Report {
    let (exec, meta) = strip_metadata(bytecode);
    let mut ctx = Analyzer::new(exec);
    ctx.run();
    let mut findings: Vec<Finding> = ctx
        .findings
        .into_iter()
        .map(|(pc, detector, severity, detail)| Finding {
            detector,
            severity,
            pc,
            detail,
        })
        .collect();
    findings.sort_by(|a, b| (a.pc, &a.detector, &a.detail).cmp(&(b.pc, &b.detector, &b.detail)));
    Report {
        schema_version: 1,
        contract_label: label.to_string(),
        codehash: keccak_hex(bytecode),
        raw_len: bytecode.len(),
        exec_len: exec.len(),
        metadata_stripped: meta.is_some(),
        reachable_blocks: ctx.reachable_count,
        findings,
    }
}

fn report_json(report: &Report) -> String {
    serde_json::to_string(report).expect("report serialization cannot fail")
}

// ---------------------------------------------------------------------------
// Bytecode assembler
// ---------------------------------------------------------------------------

const OP_STOP: u8 = 0x00;
const OP_ADD: u8 = 0x01;
const OP_SUB: u8 = 0x03;
const OP_LT: u8 = 0x10;
const OP_GT: u8 = 0x11;
const OP_EQ: u8 = 0x14;
const OP_ISZERO: u8 = 0x15;
const OP_SHR: u8 = 0x1c;
const OP_CALLER: u8 = 0x33;
const OP_CALLVALUE: u8 = 0x34;
const OP_CALLDATALOAD: u8 = 0x35;
const OP_CALLDATASIZE: u8 = 0x36;
const OP_CALLDATACOPY: u8 = 0x37;
const OP_GAS: u8 = 0x5a;
const OP_POP: u8 = 0x50;
const OP_MSTORE: u8 = 0x52;
const OP_JUMP: u8 = 0x56;
const OP_JUMPI: u8 = 0x57;
const OP_JUMPDEST: u8 = 0x5b;
const OP_CALL: u8 = 0xf1;
const OP_REVERT: u8 = 0xfd;
const OP_SLT: u8 = 0x12;
const OP_DELEGATECALL: u8 = 0xf4;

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

    fn pc(&self) -> usize {
        self.code.len()
    }

    fn op(&mut self, op: u8) {
        self.code.push(op);
    }

    fn push_u8(&mut self, value: u8) {
        self.code.extend_from_slice(&[0x60, value]);
    }

    fn push_u64(&mut self, value: u64) {
        let bytes = value.to_be_bytes();
        let first = bytes
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(bytes.len() - 1);
        let sig = &bytes[first..];
        let len = sig.len().clamp(1, 8);
        self.code.push(0x5f + len as u8);
        let start = 8 - len;
        self.code.extend_from_slice(&bytes[start..]);
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        assert!(!bytes.is_empty() && bytes.len() <= 32);
        self.code.push(0x5f + bytes.len() as u8);
        self.code.extend_from_slice(bytes);
    }

    fn push_selector(&mut self, selector: [u8; 4]) {
        self.push_bytes(&selector);
    }

    fn dup(&mut self, n: u8) {
        assert!((1..=16).contains(&n), "invalid DUP depth {n}");
        self.op(0x80 + n - 1);
    }

    fn swap(&mut self, n: u8) {
        assert!((1..=16).contains(&n), "invalid SWAP depth {n}");
        self.op(0x90 + n - 1);
    }

    fn push_label(&mut self, name: &str) {
        self.code.extend_from_slice(&[0x61, 0x00, 0x00]);
        let imm_pos = self.code.len() - 2;
        self.fixups.push((imm_pos, name.to_string()));
    }

    fn jump(&mut self, name: &str) {
        self.push_label(name);
        self.op(OP_JUMP);
    }

    fn jumpi(&mut self, name: &str) {
        self.push_label(name);
        self.op(OP_JUMPI);
    }

    fn label(&mut self, name: &str) {
        let pc = self.pc();
        let previous = self.labels.insert(name.to_string(), pc);
        assert!(previous.is_none(), "duplicate label {name}");
        self.op(OP_JUMPDEST);
    }

    fn finish(mut self) -> Vec<u8> {
        for (imm_pos, name) in &self.fixups {
            let target = *self
                .labels
                .get(name)
                .unwrap_or_else(|| panic!("undefined label {name}"));
            assert!(target <= u16::MAX as usize, "PUSH2 target overflow");
            let bytes = (target as u16).to_be_bytes();
            self.code[*imm_pos] = bytes[0];
            self.code[*imm_pos + 1] = bytes[1];
        }
        self.code
    }
}

fn emit_revert(asm: &mut Asm) {
    asm.push_u8(0);
    asm.push_u8(0);
    asm.op(OP_REVERT);
}

/// Require `CALLDATASIZE >= needed`, jumping to `ok` on the safe path and
/// reverting otherwise. Emits a fresh `ok` block ending in JUMPDEST.
fn emit_require_calldatasize_ge(asm: &mut Asm, needed: u64, ok: &str) {
    asm.push_u64(needed);
    asm.op(OP_CALLDATASIZE);
    asm.op(OP_LT); // calldatasize < needed
    asm.op(OP_ISZERO); // not truncated
    asm.jumpi(ok);
    emit_revert(asm);
    asm.label(ok);
}

/// Prepend a standard 4-byte selector dispatcher, then a body block named
/// `body` and a fallback revert block.
fn emit_dispatcher(asm: &mut Asm, selector: [u8; 4], body: &str, fallback: &str) {
    asm.push_u8(4);
    asm.op(OP_CALLDATASIZE);
    asm.op(OP_LT); // calldatasize < 4
    asm.jumpi(fallback);
    asm.push_u8(0);
    asm.op(OP_CALLDATALOAD);
    asm.push_u8(0xe0);
    asm.op(OP_SHR);
    asm.push_selector(selector);
    asm.op(OP_EQ);
    asm.jumpi(body);
    asm.label(fallback);
    emit_revert(asm);
    asm.label(body);
}

// ---------------------------------------------------------------------------
// Symbolic expressions and guard facts
// ---------------------------------------------------------------------------

const MAX_EXPR_DEPTH: usize = 6;
const MAX_STACK: usize = 1024;
const MAX_MEM_SLOTS: usize = 64;
const MAX_FIXPOINT_STEPS: usize = 40_000;
const MAX_BLOCKS_PER_LOOP: usize = 512;
const MAX_LOOPS: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Expr {
    Const(u64),
    Unknown,
    CalldataSize,
    CallValue,
    SelfBalance,
    Caller,
    Address,
    CalldataLoad(Box<Expr>),
    Mload(Box<Expr>),
    Msize,
    Add(Box<Expr>, Box<Expr>),
    Sub(Box<Expr>, Box<Expr>),
    Mul(Box<Expr>, Box<Expr>),
    Lt(Box<Expr>, Box<Expr>),
    Gt(Box<Expr>, Box<Expr>),
    Eq(Box<Expr>, Box<Expr>),
    IsZero(Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Xor(Box<Expr>, Box<Expr>),
    Shr(Box<Expr>, Box<Expr>),
    Shl(Box<Expr>, Box<Expr>),
    Byte(Box<Expr>, Box<Expr>),
}

fn expr_depth(e: &Expr) -> usize {
    use Expr::*;
    match e {
        Const(_) | Unknown | CalldataSize | CallValue | SelfBalance | Caller | Address | Msize => 0,
        CalldataLoad(a) | Mload(a) | IsZero(a) => 1 + expr_depth(a),
        Add(a, b)
        | Sub(a, b)
        | Mul(a, b)
        | Lt(a, b)
        | Gt(a, b)
        | Eq(a, b)
        | And(a, b)
        | Or(a, b)
        | Xor(a, b)
        | Shr(a, b)
        | Shl(a, b)
        | Byte(a, b) => 1 + expr_depth(a).max(expr_depth(b)),
    }
}

fn depth_ok_bin(a: &Expr, b: &Expr) -> bool {
    expr_depth(a).max(expr_depth(b)) < MAX_EXPR_DEPTH
}

fn ordered_pair(a: Expr, b: Expr) -> (Expr, Expr) {
    if a <= b { (a, b) } else { (b, a) }
}

fn expr_add(a: Expr, b: Expr) -> Expr {
    if matches!(a, Expr::Unknown) && matches!(b, Expr::Unknown) {
        return Expr::Unknown;
    }
    if let (Expr::Const(x), Expr::Const(y)) = (&a, &b) {
        return Expr::Const(x.wrapping_add(*y));
    }
    // Flatten simple additive constants: (x + c1) + c2 -> x + (c1 + c2).
    if let (Expr::Add(x, c1), Expr::Const(c2)) = (&a, &b)
        && let Expr::Const(k) = **c1
    {
        return expr_add((**x).clone(), Expr::Const(k.wrapping_add(*c2)));
    }
    if let (Expr::Const(c2), Expr::Add(x, c1)) = (&a, &b)
        && let Expr::Const(k) = **c1
    {
        return expr_add((**x).clone(), Expr::Const(k.wrapping_add(*c2)));
    }
    // Exact modular cancellation: y + (x - y) == x.
    if let Expr::Sub(x, y) = &a
        && **y == b
    {
        return (**x).clone();
    }
    if let Expr::Sub(x, y) = &b
        && **y == a
    {
        return (**x).clone();
    }
    if !depth_ok_bin(&a, &b) {
        return Expr::Unknown;
    }
    let (a, b) = ordered_pair(a, b);
    Expr::Add(Box::new(a), Box::new(b))
}

fn inc_expr(e: Expr) -> Expr {
    match e {
        Expr::Const(c) => Expr::Const(c.saturating_add(1)),
        other => expr_add(other, Expr::Const(1)),
    }
}

fn expr_sub(a: Expr, b: Expr) -> Expr {
    if matches!(a, Expr::Unknown) && matches!(b, Expr::Unknown) {
        return Expr::Unknown;
    }
    if let (Expr::Const(x), Expr::Const(y)) = (&a, &b) {
        return Expr::Const(x.wrapping_sub(*y));
    }
    if matches!(b, Expr::Const(0)) {
        return a;
    }
    if a == b {
        return Expr::Const(0);
    }
    if !depth_ok_bin(&a, &b) {
        return Expr::Unknown;
    }
    Expr::Sub(Box::new(a), Box::new(b))
}

fn expr_mul(a: Expr, b: Expr) -> Expr {
    if matches!(a, Expr::Unknown) && matches!(b, Expr::Unknown) {
        return Expr::Unknown;
    }
    if let (Expr::Const(x), Expr::Const(y)) = (&a, &b) {
        return Expr::Const(x.wrapping_mul(*y));
    }
    if matches!(a, Expr::Const(0)) || matches!(b, Expr::Const(0)) {
        return Expr::Const(0);
    }
    if !depth_ok_bin(&a, &b) {
        return Expr::Unknown;
    }
    let (a, b) = ordered_pair(a, b);
    Expr::Mul(Box::new(a), Box::new(b))
}

fn expr_lt(a: Expr, b: Expr) -> Expr {
    if let (Expr::Const(x), Expr::Const(y)) = (&a, &b) {
        return Expr::Const(u64::from(*x < *y));
    }
    if a == b {
        return Expr::Const(0);
    }
    if !depth_ok_bin(&a, &b) {
        return Expr::Unknown;
    }
    Expr::Lt(Box::new(a), Box::new(b))
}

fn expr_gt(a: Expr, b: Expr) -> Expr {
    if let (Expr::Const(x), Expr::Const(y)) = (&a, &b) {
        return Expr::Const(u64::from(*x > *y));
    }
    if a == b {
        return Expr::Const(0);
    }
    if !depth_ok_bin(&a, &b) {
        return Expr::Unknown;
    }
    Expr::Gt(Box::new(a), Box::new(b))
}

fn expr_eq(a: Expr, b: Expr) -> Expr {
    if let (Expr::Const(x), Expr::Const(y)) = (&a, &b) {
        return Expr::Const(u64::from(*x == *y));
    }
    if !depth_ok_bin(&a, &b) {
        return Expr::Unknown;
    }
    let (a, b) = ordered_pair(a, b);
    Expr::Eq(Box::new(a), Box::new(b))
}

fn expr_iszero(a: Expr) -> Expr {
    match a {
        Expr::Const(c) => Expr::Const(u64::from(c == 0)),
        Expr::IsZero(inner) => {
            if 1 + expr_depth(&inner) > MAX_EXPR_DEPTH {
                return Expr::Unknown;
            }
            // Keep double-negation observable for truthiness guards.
            Expr::IsZero(Box::new(Expr::IsZero(inner)))
        }
        other => {
            if 1 + expr_depth(&other) > MAX_EXPR_DEPTH {
                return Expr::Unknown;
            }
            Expr::IsZero(Box::new(other))
        }
    }
}

fn expr_and(a: Expr, b: Expr) -> Expr {
    if matches!(a, Expr::Unknown) && matches!(b, Expr::Unknown) {
        return Expr::Unknown;
    }
    if let (Expr::Const(x), Expr::Const(y)) = (&a, &b) {
        return Expr::Const(x & y);
    }
    if matches!(a, Expr::Const(0)) || matches!(b, Expr::Const(0)) {
        return Expr::Const(0);
    }
    if !depth_ok_bin(&a, &b) {
        return Expr::Unknown;
    }
    let (a, b) = ordered_pair(a, b);
    Expr::And(Box::new(a), Box::new(b))
}

fn expr_or(a: Expr, b: Expr) -> Expr {
    if matches!(a, Expr::Unknown) && matches!(b, Expr::Unknown) {
        return Expr::Unknown;
    }
    if let (Expr::Const(x), Expr::Const(y)) = (&a, &b) {
        return Expr::Const(x | y);
    }
    if !depth_ok_bin(&a, &b) {
        return Expr::Unknown;
    }
    let (a, b) = ordered_pair(a, b);
    Expr::Or(Box::new(a), Box::new(b))
}

fn expr_xor(a: Expr, b: Expr) -> Expr {
    if matches!(a, Expr::Unknown) && matches!(b, Expr::Unknown) {
        return Expr::Unknown;
    }
    if let (Expr::Const(x), Expr::Const(y)) = (&a, &b) {
        return Expr::Const(x ^ y);
    }
    if !depth_ok_bin(&a, &b) {
        return Expr::Unknown;
    }
    let (a, b) = ordered_pair(a, b);
    Expr::Xor(Box::new(a), Box::new(b))
}

fn expr_shift(make: fn(Box<Expr>, Box<Expr>) -> Expr, value: Expr, shift: Expr) -> Expr {
    if let (Expr::Const(v), Expr::Const(s)) = (&value, &shift) {
        let s = (*s).min(255) as u32;
        let out = if std::ptr::eq(make as *const (), expr_shr as *const ()) {
            v >> s
        } else {
            v.wrapping_shl(s)
        };
        return Expr::Const(out);
    }
    if matches!(shift, Expr::Const(0)) {
        return value;
    }
    if !depth_ok_bin(&value, &shift) {
        return Expr::Unknown;
    }
    make(Box::new(value), Box::new(shift))
}

fn expr_shr(value: Expr, shift: Expr) -> Expr {
    expr_shift(Expr::Shr, value, shift)
}

fn expr_shl(value: Expr, shift: Expr) -> Expr {
    expr_shift(Expr::Shl, value, shift)
}

fn expr_byte(index: Expr, word: Expr) -> Expr {
    if let (Expr::Const(i), Expr::Const(w)) = (&index, &word) {
        if *i >= 32 {
            return Expr::Const(0);
        }
        let shift = 248u32 - (*i as u32) * 8;
        return Expr::Const((w >> shift) & 0xff);
    }
    if !depth_ok_bin(&index, &word) {
        return Expr::Unknown;
    }
    Expr::Byte(Box::new(index), Box::new(word))
}

fn contains_calldataload(e: &Expr) -> bool {
    use Expr::*;
    match e {
        CalldataLoad(_) => true,
        Add(a, b)
        | Sub(a, b)
        | Mul(a, b)
        | Lt(a, b)
        | Gt(a, b)
        | Eq(a, b)
        | And(a, b)
        | Or(a, b)
        | Xor(a, b)
        | Shr(a, b)
        | Shl(a, b)
        | Byte(a, b) => contains_calldataload(a) || contains_calldataload(b),
        IsZero(a) | Mload(a) => contains_calldataload(a),
        _ => false,
    }
}

fn expr_contains_node(e: &Expr, needle: &Expr) -> bool {
    e == needle || expr_contains_proper(e, needle)
}

fn expr_contains_proper(haystack: &Expr, needle: &Expr) -> bool {
    use Expr::*;
    match haystack {
        CalldataLoad(a) | Mload(a) | IsZero(a) => expr_contains_node(a, needle),
        Add(a, b)
        | Sub(a, b)
        | Mul(a, b)
        | Lt(a, b)
        | Gt(a, b)
        | Eq(a, b)
        | And(a, b)
        | Or(a, b)
        | Xor(a, b)
        | Shr(a, b)
        | Shl(a, b)
        | Byte(a, b) => expr_contains_node(a, needle) || expr_contains_node(b, needle),
        _ => false,
    }
}

fn expr_min_u64(e: &Expr) -> u64 {
    match e {
        Expr::Const(c) => *c,
        Expr::Add(a, b) => expr_min_u64(a).saturating_add(expr_min_u64(b)),
        Expr::And(_, _) => 0,
        _ => 0,
    }
}

fn is_body_offset(e: &Expr) -> bool {
    expr_min_u64(e) >= 4
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Fact {
    Lt(Expr, Expr),
    Le(Expr, Expr),
    Eq(Expr, Expr),
    Ne(Expr, Expr),
    NonZero(Expr),
}

fn normalize_cond(expr: &Expr, truth: bool, out: &mut BTreeSet<Fact>) {
    match expr {
        Expr::IsZero(inner) => normalize_cond(inner, !truth, out),
        Expr::Lt(a, b) => {
            if truth {
                out.insert(Fact::Lt((**a).clone(), (**b).clone()));
            } else {
                out.insert(Fact::Le((**b).clone(), (**a).clone()));
            }
        }
        Expr::Gt(a, b) => {
            if truth {
                out.insert(Fact::Lt((**b).clone(), (**a).clone()));
            } else {
                out.insert(Fact::Le((**a).clone(), (**b).clone()));
            }
        }
        Expr::Eq(a, b) => {
            if truth {
                out.insert(Fact::Eq((**a).clone(), (**b).clone()));
            } else {
                out.insert(Fact::Ne((**a).clone(), (**b).clone()));
            }
        }
        Expr::Const(_) => {}
        other => {
            if truth {
                out.insert(Fact::NonZero(other.clone()));
            } else {
                out.insert(Fact::Eq(other.clone(), Expr::Const(0)));
            }
        }
    }
}

fn expr_ge(a: &Expr, b: &Expr) -> bool {
    // Returns true when `a >= b` is structurally / constant implied.
    if a == b {
        return true;
    }
    match (a, b) {
        (Expr::Const(x), Expr::Const(y)) => x >= y,
        (Expr::Add(xa, xc), Expr::Add(ya, yc)) => {
            if xa == ya
                && let (Expr::Const(cx), Expr::Const(cy)) = (&**xc, &**yc)
            {
                return cx >= cy;
            }
            false
        }
        (Expr::Add(_, _), Expr::Const(r)) => expr_min_u64(a) >= *r,
        _ => false,
    }
}

fn proves_le_calldatasize(facts: &BTreeSet<Fact>, e: &Expr) -> bool {
    if matches!(e, Expr::Const(0)) {
        return true;
    }
    for fact in facts {
        match fact {
            Fact::Le(lhs, rhs) | Fact::Lt(lhs, rhs) if rhs == &Expr::CalldataSize => {
                if expr_ge(lhs, e) {
                    return true;
                }
            }
            Fact::Eq(lhs, rhs) => {
                if rhs == &Expr::CalldataSize && expr_ge(lhs, e) {
                    return true;
                }
                if lhs == &Expr::CalldataSize && expr_ge(rhs, e) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn calldatasize_ge(facts: &BTreeSet<Fact>, required: &Expr) -> bool {
    if required == &Expr::CalldataSize || matches!(required, Expr::Const(0)) {
        return true;
    }
    for fact in facts {
        match fact {
            Fact::Le(lhs, rhs) => {
                if let Expr::Sub(a, b) = rhs
                    && **a == Expr::CalldataSize
                    && proves_le_calldatasize(facts, b)
                {
                    let bound_end = expr_add(lhs.clone(), (**b).clone());
                    if expr_ge(&bound_end, required) {
                        return true;
                    }
                }
                if rhs == &Expr::CalldataSize && expr_ge(lhs, required) {
                    return true;
                }
            }
            Fact::Lt(lhs, rhs) => {
                if let Expr::Sub(a, b) = rhs
                    && **a == Expr::CalldataSize
                    && proves_le_calldatasize(facts, b)
                {
                    let bound_end = inc_expr(expr_add(lhs.clone(), (**b).clone()));
                    if expr_ge(&bound_end, required) {
                        return true;
                    }
                }
                if rhs == &Expr::CalldataSize && expr_ge(&inc_expr(lhs.clone()), required) {
                    return true;
                }
            }
            Fact::Eq(x, Expr::CalldataSize) | Fact::Eq(Expr::CalldataSize, x)
                if expr_ge(x, required) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn next_le_calldatasize(facts: &BTreeSet<Fact>, next: &Expr) -> bool {
    for fact in facts {
        match fact {
            Fact::Le(lhs, rhs) | Fact::Lt(lhs, rhs) if lhs == next => {
                if rhs == &Expr::CalldataSize {
                    return true;
                }
                if let Expr::Sub(a, b) = rhs
                    && **a == Expr::CalldataSize
                    && proves_le_calldatasize(facts, b)
                {
                    return true;
                }
            }
            Fact::Eq(lhs, rhs)
                if (lhs == next
                    && (rhs == &Expr::CalldataSize
                        || matches!(rhs, Expr::Sub(a, _) if **a == Expr::CalldataSize)))
                    || (rhs == next && lhs == &Expr::CalldataSize) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn progress_positive(facts: &BTreeSet<Fact>, field_len: &Expr) -> bool {
    for fact in facts {
        match fact {
            Fact::NonZero(x) if x == field_len => return true,
            Fact::Ne(Expr::Const(0), x) | Fact::Ne(x, Expr::Const(0)) if x == field_len => {
                return true;
            }
            Fact::Lt(Expr::Const(0), x) | Fact::Le(Expr::Const(1), x) if x == field_len => {
                return true;
            }
            Fact::Eq(x, Expr::Const(c)) | Fact::Eq(Expr::Const(c), x)
                if x == field_len && *c > 0 =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn cursor_non_decreasing(facts: &BTreeSet<Fact>, cursor: &Expr, next: &Expr) -> bool {
    for fact in facts {
        match fact {
            Fact::Le(lhs, rhs) | Fact::Lt(lhs, rhs) if lhs == cursor && rhs == next => {
                return true;
            }
            Fact::Eq(lhs, rhs)
                if (lhs == cursor && rhs == next) || (lhs == next && rhs == cursor) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn expr_tlv_small_bound(e: &Expr) -> bool {
    match e {
        Expr::Byte(_, _) => true,
        Expr::Const(c) => *c <= u16::MAX as u64,
        Expr::And(a, b) => {
            let mask = match (&**a, &**b) {
                (Expr::Const(m), _) | (_, Expr::Const(m)) => Some(*m),
                _ => None,
            };
            matches!(mask, Some(m) if m <= u16::MAX as u64)
        }
        Expr::Shr(_, shift) => matches!(&**shift, Expr::Const(s) if *s >= 240),
        _ => false,
    }
}

fn field_len_upper_bounded(facts: &BTreeSet<Fact>, field_len: &Expr) -> bool {
    if expr_tlv_small_bound(field_len) {
        return true;
    }
    for fact in facts {
        match fact {
            Fact::Le(lhs, Expr::Const(_)) | Fact::Lt(lhs, Expr::Const(_)) if lhs == field_len => {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn len_bounded(facts: &BTreeSet<Fact>, len: &Expr, src: Option<&Expr>) -> bool {
    for fact in facts {
        match fact {
            Fact::Le(lhs, Expr::Const(_)) | Fact::Lt(lhs, Expr::Const(_)) if lhs == len => {
                return true;
            }
            Fact::Le(lhs, rhs) | Fact::Lt(lhs, rhs) if lhs == len => {
                if let Expr::Sub(a, b) = rhs
                    && **a == Expr::CalldataSize
                    && proves_le_calldatasize(facts, b)
                {
                    // len <= CALLDATASIZE - b bounds memory expansion by CALLDATASIZE.
                    return true;
                }
                if matches!(rhs, Expr::CalldataSize) {
                    return true;
                }
            }
            _ => {}
        }
    }
    if let Some(src_expr) = src {
        let required = expr_add(src_expr.clone(), len.clone());
        if calldatasize_ge(facts, &required) {
            return true;
        }
    }
    false
}

fn total_bounded_by_callvalue(
    facts: &BTreeSet<Fact>,
    accum_exprs: &BTreeSet<Expr>,
    call_value: &Expr,
) -> bool {
    for fact in facts {
        match fact {
            Fact::Le(lhs, Expr::CallValue) | Fact::Lt(lhs, Expr::CallValue) => {
                if accum_exprs.contains(lhs) && expr_contains_proper(lhs, call_value) {
                    return true;
                }
            }
            Fact::Eq(lhs, rhs) => {
                let bounded = if rhs == &Expr::CallValue {
                    Some(lhs)
                } else if lhs == &Expr::CallValue {
                    Some(rhs)
                } else {
                    None
                };
                if let Some(other) = bounded
                    && accum_exprs.contains(other)
                    && expr_contains_proper(other, call_value)
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Abstract state, traces, CFG
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct State {
    stack: Vec<Expr>,
    mem: BTreeMap<u64, Expr>,
    facts: BTreeSet<Fact>,
}

impl State {
    fn empty() -> Self {
        Self {
            stack: Vec::new(),
            mem: BTreeMap::new(),
            facts: BTreeSet::new(),
        }
    }
}

fn state_join(a: &State, b: &State) -> State {
    let n = a.stack.len().min(b.stack.len());
    let mut stack = Vec::with_capacity(n);
    for i in 0..n {
        let x = &a.stack[a.stack.len() - n + i];
        let y = &b.stack[b.stack.len() - n + i];
        if x == y {
            stack.push(x.clone());
        } else {
            stack.push(Expr::Unknown);
        }
    }
    let mut mem = BTreeMap::new();
    for (k, v) in &a.mem {
        if let Some(other) = b.mem.get(k)
            && other == v
        {
            mem.insert(*k, v.clone());
        }
    }
    let facts = a.facts.intersection(&b.facts).cloned().collect();
    State { stack, mem, facts }
}

fn join_into(slot: &mut Option<State>, incoming: State) -> bool {
    match slot {
        None => {
            *slot = Some(incoming);
            true
        }
        Some(existing) => {
            let merged = state_join(existing, &incoming);
            if &merged != existing {
                *existing = merged;
                true
            } else {
                false
            }
        }
    }
}

fn stack_pop(stack: &mut Vec<Expr>) -> Expr {
    stack.pop().unwrap_or(Expr::Unknown)
}

fn stack_push(stack: &mut Vec<Expr>, e: Expr) {
    if stack.len() < MAX_STACK {
        stack.push(e);
    }
}

#[derive(Clone, Debug, Default)]
struct Trace {
    add: Option<(Expr, Expr, Expr)>,
    cmp: Option<(u8, Expr, Expr)>,
    calldataload_off: Option<Expr>,
    calldatacopy: Option<(Expr, Expr, Expr)>,
    mstore: Option<(Expr, Expr)>,
    call: Option<Expr>,
    jumpi_cond: Option<Expr>,
}

fn imm_u64(imm: &[u8]) -> Option<u64> {
    let first_nz = imm.iter().position(|&b| b != 0).unwrap_or(imm.len());
    let sig = &imm[first_nz..];
    if sig.len() > 8 {
        return None;
    }
    let mut buf = [0u8; 8];
    buf[8 - sig.len()..].copy_from_slice(sig);
    Some(u64::from_be_bytes(buf))
}

fn step(state: &mut State, op: u8, imm: &[u8]) -> Trace {
    let mut tr = Trace::default();
    match op {
        0x5f => stack_push(&mut state.stack, Expr::Const(0)),
        0x60..=0x7f => {
            let v = imm_u64(imm).map_or(Expr::Unknown, Expr::Const);
            stack_push(&mut state.stack, v);
        }
        0x80..=0x8f => {
            let depth = (op - 0x80) as usize;
            let value = if state.stack.len() > depth {
                state.stack[state.stack.len() - 1 - depth].clone()
            } else {
                Expr::Unknown
            };
            stack_push(&mut state.stack, value);
        }
        0x90..=0x9f => {
            let depth = (op - 0x90 + 1) as usize;
            let len = state.stack.len();
            if len > depth {
                let top = len - 1;
                state.stack.swap(top, top - depth);
            }
        }
        0x50 => {
            let _ = stack_pop(&mut state.stack);
        }
        0x01 => {
            let a = stack_pop(&mut state.stack);
            let b = stack_pop(&mut state.stack);
            let result = expr_add(a.clone(), b.clone());
            tr.add = Some((a, b, result.clone()));
            stack_push(&mut state.stack, result);
        }
        0x02 => {
            let a = stack_pop(&mut state.stack);
            let b = stack_pop(&mut state.stack);
            stack_push(&mut state.stack, expr_mul(a, b));
        }
        0x03 => {
            let a = stack_pop(&mut state.stack);
            let b = stack_pop(&mut state.stack);
            stack_push(&mut state.stack, expr_sub(a, b));
        }
        0x04 => {
            let a = stack_pop(&mut state.stack);
            let b = stack_pop(&mut state.stack);
            let res = match (a, b) {
                (Expr::Const(x), Expr::Const(y)) => Expr::Const(x.checked_div(y).unwrap_or(0)),
                _ => Expr::Unknown,
            };
            stack_push(&mut state.stack, res);
        }
        0x06 => {
            let a = stack_pop(&mut state.stack);
            let b = stack_pop(&mut state.stack);
            let res = match (a, b) {
                (Expr::Const(x), Expr::Const(y)) => Expr::Const(x.checked_rem(y).unwrap_or(0)),
                _ => Expr::Unknown,
            };
            stack_push(&mut state.stack, res);
        }
        0x10 | 0x12 => {
            // LT / SLT. For calldata-derived sizes/offsets in [0, 2^255)
            // signed and unsigned comparison coincide.
            let a = stack_pop(&mut state.stack);
            let b = stack_pop(&mut state.stack);
            tr.cmp = Some((op, a.clone(), b.clone()));
            stack_push(&mut state.stack, expr_lt(a, b));
        }
        0x11 | 0x13 => {
            // GT / SGT.
            let a = stack_pop(&mut state.stack);
            let b = stack_pop(&mut state.stack);
            tr.cmp = Some((op, a.clone(), b.clone()));
            stack_push(&mut state.stack, expr_gt(a, b));
        }
        0x14 => {
            let a = stack_pop(&mut state.stack);
            let b = stack_pop(&mut state.stack);
            tr.cmp = Some((op, a.clone(), b.clone()));
            stack_push(&mut state.stack, expr_eq(a, b));
        }
        0x15 => {
            let a = stack_pop(&mut state.stack);
            stack_push(&mut state.stack, expr_iszero(a));
        }
        0x16 => {
            let a = stack_pop(&mut state.stack);
            let b = stack_pop(&mut state.stack);
            stack_push(&mut state.stack, expr_and(a, b));
        }
        0x17 => {
            let a = stack_pop(&mut state.stack);
            let b = stack_pop(&mut state.stack);
            stack_push(&mut state.stack, expr_or(a, b));
        }
        0x18 => {
            let a = stack_pop(&mut state.stack);
            let b = stack_pop(&mut state.stack);
            stack_push(&mut state.stack, expr_xor(a, b));
        }
        0x19 => {
            let a = stack_pop(&mut state.stack);
            let res = match a {
                Expr::Const(x) => Expr::Const(!x),
                _ => Expr::Unknown,
            };
            stack_push(&mut state.stack, res);
        }
        0x1a => {
            let i = stack_pop(&mut state.stack);
            let w = stack_pop(&mut state.stack);
            stack_push(&mut state.stack, expr_byte(i, w));
        }
        0x1b => {
            let shift = stack_pop(&mut state.stack);
            let value = stack_pop(&mut state.stack);
            stack_push(&mut state.stack, expr_shl(value, shift));
        }
        0x1c => {
            let shift = stack_pop(&mut state.stack);
            let value = stack_pop(&mut state.stack);
            stack_push(&mut state.stack, expr_shr(value, shift));
        }
        0x30 => stack_push(&mut state.stack, Expr::Address),
        0x33 => stack_push(&mut state.stack, Expr::Caller),
        0x34 => stack_push(&mut state.stack, Expr::CallValue),
        0x35 => {
            let off = stack_pop(&mut state.stack);
            tr.calldataload_off = Some(off.clone());
            stack_push(&mut state.stack, Expr::CalldataLoad(Box::new(off)));
        }
        0x36 => stack_push(&mut state.stack, Expr::CalldataSize),
        0x37 => {
            let dest = stack_pop(&mut state.stack);
            let src = stack_pop(&mut state.stack);
            let len = stack_pop(&mut state.stack);
            tr.calldatacopy = Some((dest, src, len));
        }
        0x47 => stack_push(&mut state.stack, Expr::SelfBalance),
        0x51 => {
            let off = stack_pop(&mut state.stack);
            let value = if let Expr::Const(k) = off {
                state
                    .mem
                    .get(&k)
                    .cloned()
                    .unwrap_or(Expr::Mload(Box::new(Expr::Const(k))))
            } else {
                Expr::Mload(Box::new(off))
            };
            stack_push(&mut state.stack, value);
        }
        0x52 => {
            let off = stack_pop(&mut state.stack);
            let value = stack_pop(&mut state.stack);
            tr.mstore = Some((off.clone(), value.clone()));
            if let Expr::Const(k) = off
                && (state.mem.contains_key(&k) || state.mem.len() < MAX_MEM_SLOTS)
            {
                state.mem.insert(k, value);
            }
        }
        0x59 => stack_push(&mut state.stack, Expr::Msize),
        0x56 => {
            let _ = stack_pop(&mut state.stack);
        }
        0x57 => {
            let _dest = stack_pop(&mut state.stack);
            let cond = stack_pop(&mut state.stack);
            tr.jumpi_cond = Some(cond);
        }
        0xf1 => {
            let gas = stack_pop(&mut state.stack);
            let _to = stack_pop(&mut state.stack);
            let value = stack_pop(&mut state.stack);
            let _in_offset = stack_pop(&mut state.stack);
            let _in_size = stack_pop(&mut state.stack);
            let _out_offset = stack_pop(&mut state.stack);
            let _out_size = stack_pop(&mut state.stack);
            let _ = gas;
            tr.call = Some(value);
            stack_push(&mut state.stack, Expr::Unknown);
        }
        0xf4 | 0xfa => {
            for _ in 0..6 {
                let _ = stack_pop(&mut state.stack);
            }
            stack_push(&mut state.stack, Expr::Unknown);
        }
        0xf2 => {
            for _ in 0..7 {
                let _ = stack_pop(&mut state.stack);
            }
            stack_push(&mut state.stack, Expr::Unknown);
        }
        0xa0..=0xa4 => {
            let pops = (op - 0xa0 + 2) as usize;
            for _ in 0..pops {
                let _ = stack_pop(&mut state.stack);
            }
        }
        0xf0 | 0xf5 => {
            let inputs = decode_opcode(op).inputs as usize;
            for _ in 0..inputs {
                let _ = stack_pop(&mut state.stack);
            }
            stack_push(&mut state.stack, Expr::Unknown);
        }
        0x00 | 0xf3 | 0xfd | 0xfe | 0xff => {}
        _ => {
            let info = decode_opcode(op);
            for _ in 0..info.inputs {
                let _ = stack_pop(&mut state.stack);
            }
            for _ in 0..info.outputs {
                stack_push(&mut state.stack, Expr::Unknown);
            }
        }
    }
    tr
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EdgeKind {
    Fallthrough,
    Jump,
    JumpTrue,
    JumpFalse,
}

#[derive(Clone, Debug)]
struct Edge {
    target: usize,
    kind: EdgeKind,
}

#[derive(Clone, Debug)]
struct Block {
    #[allow(dead_code)]
    id: usize,
    insn_start: usize,
    insn_end: usize,
    edges: Vec<Edge>,
}

struct Cfg {
    insns: Vec<evm_re::disasm::Instruction>,
    blocks: Vec<Block>,
    reachable: BTreeSet<usize>,
}

fn build_cfg(exec: &[u8]) -> Cfg {
    let insns = evm_re::disasm::disassemble(exec);
    if insns.is_empty() {
        return Cfg {
            insns,
            blocks: Vec::new(),
            reachable: BTreeSet::new(),
        };
    }
    let mut leaders = BTreeSet::new();
    leaders.insert(0usize);
    for (idx, insn) in insns.iter().enumerate() {
        let op = insn.opcode.byte;
        if op == OP_JUMPDEST {
            leaders.insert(idx);
        }
        if insn.opcode.is_terminator && idx + 1 < insns.len() {
            leaders.insert(idx + 1);
        }
    }
    let leader_vec: Vec<usize> = leaders.into_iter().collect();
    let mut ranges = Vec::new();
    for (i, &start) in leader_vec.iter().enumerate() {
        let end = if i + 1 < leader_vec.len() {
            leader_vec[i + 1]
        } else {
            insns.len()
        };
        if start < end {
            ranges.push((start, end));
        }
    }
    let mut pc_to_block = BTreeMap::new();
    for (id, &(start, _)) in ranges.iter().enumerate() {
        pc_to_block.insert(insns[start].pc, id);
    }
    let mut blocks = Vec::with_capacity(ranges.len());
    for (id, &(start, end)) in ranges.iter().enumerate() {
        let last = &insns[end - 1];
        let mut edges = Vec::new();
        let next_block = if id + 1 < ranges.len() {
            Some(id + 1)
        } else {
            None
        };
        let op = last.opcode.byte;
        match op {
            OP_JUMP => {
                if let Some(target) = static_jump_target(&insns, start, end - 1)
                    && let Some(&target_id) = pc_to_block.get(&target)
                {
                    edges.push(Edge {
                        target: target_id,
                        kind: EdgeKind::Jump,
                    });
                }
            }
            OP_JUMPI => {
                if let Some(target) = static_jump_target(&insns, start, end - 1)
                    && let Some(&target_id) = pc_to_block.get(&target)
                {
                    edges.push(Edge {
                        target: target_id,
                        kind: EdgeKind::JumpTrue,
                    });
                }
                if let Some(fall) = next_block {
                    edges.push(Edge {
                        target: fall,
                        kind: EdgeKind::JumpFalse,
                    });
                }
            }
            _ => {
                if !last.opcode.is_terminator
                    && let Some(fall) = next_block
                {
                    edges.push(Edge {
                        target: fall,
                        kind: EdgeKind::Fallthrough,
                    });
                }
            }
        }
        blocks.push(Block {
            id,
            insn_start: start,
            insn_end: end,
            edges,
        });
    }
    let mut reachable = BTreeSet::new();
    let mut queue = VecDeque::new();
    if !blocks.is_empty() {
        reachable.insert(0);
        queue.push_back(0usize);
    }
    while let Some(u) = queue.pop_front() {
        for e in &blocks[u].edges {
            if reachable.insert(e.target) {
                queue.push_back(e.target);
            }
        }
    }
    Cfg {
        insns,
        blocks,
        reachable,
    }
}

fn static_jump_target(
    insns: &[evm_re::disasm::Instruction],
    start: usize,
    jump_idx: usize,
) -> Option<usize> {
    if jump_idx <= start {
        return None;
    }
    let prev = &insns[jump_idx - 1];
    if prev.opcode.is_push() {
        prev.imm_as_u64().and_then(|v| usize::try_from(v).ok())
    } else {
        None
    }
}

fn edge_state(base: &State, kind: EdgeKind, cond: Option<&Expr>) -> State {
    let mut out = base.clone();
    match kind {
        EdgeKind::JumpTrue => {
            if let Some(c) = cond {
                normalize_cond(c, true, &mut out.facts);
            }
        }
        EdgeKind::JumpFalse => {
            if let Some(c) = cond {
                normalize_cond(c, false, &mut out.facts);
            }
        }
        EdgeKind::Fallthrough | EdgeKind::Jump => {}
    }
    out
}

fn exec_block(
    insns: &[evm_re::disasm::Instruction],
    block: &Block,
    mut state: State,
) -> (State, Option<Expr>) {
    let mut cond = None;
    for insn in &insns[block.insn_start..block.insn_end] {
        let trace = step(&mut state, insn.opcode.byte, &insn.immediate);
        if let Some(c) = trace.jumpi_cond {
            cond = Some(c);
        }
    }
    (state, cond)
}

// ---------------------------------------------------------------------------
// Analyzer
// ---------------------------------------------------------------------------

struct Analyzer {
    cfg: Cfg,
    findings: BTreeSet<(usize, String, String, String)>, // (pc, detector, severity, detail)
    reachable_count: usize,
    edge_out: BTreeMap<(usize, usize), State>,
    loop_blocks: BTreeSet<usize>,
}

struct InsnCtx {
    pc: usize,
    facts: BTreeSet<Fact>,
    trace: Trace,
}

impl Analyzer {
    fn new(exec: &[u8]) -> Self {
        let cfg = build_cfg(exec);
        let reachable_count = cfg.reachable.len();
        Self {
            cfg,
            findings: BTreeSet::new(),
            reachable_count,
            edge_out: BTreeMap::new(),
            loop_blocks: BTreeSet::new(),
        }
    }

    fn add_finding(&mut self, detector: &str, severity: &str, pc: usize, detail: String) {
        self.findings
            .insert((pc, detector.to_string(), severity.to_string(), detail));
    }

    fn run(&mut self) {
        if self.cfg.blocks.is_empty() {
            return;
        }
        // Global reachable-block fixpoint analysis.
        let mut in_states: Vec<Option<State>> = vec![None; self.cfg.blocks.len()];
        let mut in_queue = vec![false; self.cfg.blocks.len()];
        let mut work = VecDeque::new();
        if self.cfg.reachable.contains(&0) {
            in_states[0] = Some(State::empty());
            in_queue[0] = true;
            work.push_back(0usize);
        }
        let mut steps = 0usize;
        while let Some(bid) = work.pop_front() {
            steps += 1;
            if steps > MAX_FIXPOINT_STEPS {
                break;
            }
            in_queue[bid] = false;
            let Some(state) = in_states[bid].clone() else {
                continue;
            };
            let block = self.cfg.blocks[bid].clone();
            let (after, cond) = exec_block(&self.cfg.insns, &block, state);
            for e in &block.edges {
                if !self.cfg.reachable.contains(&e.target) {
                    continue;
                }
                let out = edge_state(&after, e.kind, cond.as_ref());
                if join_into(&mut in_states[e.target], out) && !in_queue[e.target] {
                    in_queue[e.target] = true;
                    work.push_back(e.target);
                }
            }
        }

        // Store final edge output states (for loop preheaders + replay).
        for bid in self.cfg.reachable.iter().copied() {
            let Some(state) = in_states[bid].clone() else {
                continue;
            };
            let block = &self.cfg.blocks[bid];
            let (after, cond) = exec_block(&self.cfg.insns, block, state);
            for (idx, e) in block.edges.iter().enumerate() {
                let out = edge_state(&after, e.kind, cond.as_ref());
                self.edge_out.insert((bid, idx), out);
            }
        }

        // Loop discovery (DFS back edges + natural loops).
        let loops = self.discover_loops();
        let mut all_loop_blocks = BTreeSet::new();
        for body in loops.values() {
            all_loop_blocks.extend(body.iter().copied());
        }
        self.loop_blocks = all_loop_blocks;

        // Global replay for blocks outside any loop.
        let reachable_bids: Vec<usize> = self.cfg.reachable.iter().copied().collect();
        for bid in reachable_bids {
            if self.loop_blocks.contains(&bid) {
                continue;
            }
            let Some(state) = in_states[bid].clone() else {
                continue;
            };
            let traces = self.collect_block_traces(bid, state);
            for ctx in traces {
                self.inspect_trace(&ctx, false, &BTreeSet::new());
            }
        }

        // Per-loop replay with preheader state (avoids back-edge widening loss).
        for (header, body) in loops {
            self.analyze_loop(header, &body);
        }
    }

    fn discover_loops(&self) -> BTreeMap<usize, BTreeSet<usize>> {
        if !self.cfg.reachable.contains(&0) {
            return BTreeMap::new();
        }
        // Iterative DFS to find back edges.
        let mut color = vec![0u8; self.cfg.blocks.len()];
        let mut back_edges: Vec<(usize, usize)> = Vec::new();
        let mut stack: Vec<(usize, usize)> = vec![(0, 0)];
        color[0] = 1;
        while let Some(&mut (u, ref mut next_idx)) = stack.last_mut() {
            let edges = &self.cfg.blocks[u].edges;
            if *next_idx < edges.len() {
                let v = edges[*next_idx].target;
                *next_idx += 1;
                if !self.cfg.reachable.contains(&v) {
                    continue;
                }
                if color[v] == 0 {
                    color[v] = 1;
                    stack.push((v, 0));
                } else if color[v] == 1 {
                    back_edges.push((u, v));
                }
            } else {
                color[u] = 2;
                stack.pop();
            }
        }
        // Predecessor map restricted to reachable blocks.
        let mut preds: Vec<Vec<usize>> = vec![Vec::new(); self.cfg.blocks.len()];
        for &u in &self.cfg.reachable {
            for e in &self.cfg.blocks[u].edges {
                if self.cfg.reachable.contains(&e.target) {
                    preds[e.target].push(u);
                }
            }
        }
        let mut loops: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
        for (u, h) in back_edges {
            if loops.len() >= MAX_LOOPS {
                break;
            }
            let mut body = BTreeSet::new();
            body.insert(h);
            if u != h {
                let mut work = vec![u];
                while let Some(x) = work.pop() {
                    if body.insert(x) {
                        for &p in &preds[x] {
                            if !body.contains(&p) {
                                work.push(p);
                            }
                        }
                    }
                }
            }
            if body.len() > MAX_BLOCKS_PER_LOOP {
                continue;
            }
            loops.entry(h).or_default().extend(body);
        }
        loops
    }

    fn analyze_loop(&mut self, header: usize, body: &BTreeSet<usize>) {
        // Preheader: join edge outputs from blocks outside the loop into header.
        let mut preheader: Option<State> = None;
        for &u in &self.cfg.reachable {
            if body.contains(&u) {
                continue;
            }
            let block = &self.cfg.blocks[u];
            for (idx, e) in block.edges.iter().enumerate() {
                if e.target == header
                    && let Some(st) = self.edge_out.get(&(u, idx))
                {
                    join_into(&mut preheader, st.clone());
                }
            }
        }
        let header_state = if let Some(st) = preheader {
            st
        } else if header == 0 {
            State::empty()
        } else {
            return;
        };

        // Local fixpoint within one loop iteration (back edges into header are terminal).
        let mut local_in: BTreeMap<usize, State> = BTreeMap::new();
        local_in.insert(header, header_state);
        let mut queue = VecDeque::new();
        let mut queued = BTreeSet::new();
        queue.push_back(header);
        queued.insert(header);
        let mut steps = 0usize;
        while let Some(bid) = queue.pop_front() {
            steps += 1;
            if steps > MAX_FIXPOINT_STEPS {
                break;
            }
            queued.remove(&bid);
            let Some(state) = local_in.get(&bid).cloned() else {
                continue;
            };
            let block = self.cfg.blocks[bid].clone();
            let (after, cond) = exec_block(&self.cfg.insns, &block, state);
            for e in &block.edges {
                if e.target == header {
                    continue; // back edge: terminal for single-iteration analysis
                }
                if !body.contains(&e.target) {
                    continue; // exit edge
                }
                let out = edge_state(&after, e.kind, cond.as_ref());
                match local_in.get_mut(&e.target) {
                    None => {
                        local_in.insert(e.target, out);
                        if queued.insert(e.target) {
                            queue.push_back(e.target);
                        }
                    }
                    Some(existing) => {
                        let merged = state_join(existing, &out);
                        if &merged != existing {
                            *existing = merged;
                            if queued.insert(e.target) {
                                queue.push_back(e.target);
                            }
                        }
                    }
                }
            }
        }

        // Replay traces with final local states.
        let mut all_traces: Vec<InsnCtx> = Vec::new();
        for &bid in body {
            let Some(state) = local_in.get(&bid).cloned() else {
                continue;
            };
            all_traces.extend(self.collect_block_traces(bid, state));
        }

        // Back-edge facts (intersection across all terminal back-edge paths).
        let mut backedge_fact_sets: Vec<BTreeSet<Fact>> = Vec::new();
        for &bid in body {
            let Some(state) = local_in.get(&bid).cloned() else {
                continue;
            };
            let block = self.cfg.blocks[bid].clone();
            let (after, cond) = exec_block(&self.cfg.insns, &block, state);
            for e in &block.edges {
                if e.target == header {
                    let out = edge_state(&after, e.kind, cond.as_ref());
                    backedge_fact_sets.push(out.facts);
                }
            }
        }
        let backedge_facts: BTreeSet<Fact> = if backedge_fact_sets.is_empty() {
            BTreeSet::new()
        } else {
            let mut it = backedge_fact_sets.into_iter();
            let mut acc = it.next().unwrap_or_default();
            for other in it {
                acc = acc.intersection(&other).cloned().collect();
            }
            acc
        };

        // Collect expression-usage sets for cursor-advance classification.
        let mut offset_uses: BTreeSet<Expr> = BTreeSet::new();
        let mut calldatasize_cmps: BTreeSet<Expr> = BTreeSet::new();
        let mut accum_exprs: BTreeSet<Expr> = BTreeSet::new();
        for ctx in &all_traces {
            if let Some(off) = &ctx.trace.calldataload_off {
                offset_uses.insert(off.clone());
            }
            if let Some((_, src, _)) = &ctx.trace.calldatacopy {
                offset_uses.insert(src.clone());
            }
            if let Some((_, a, b)) = &ctx.trace.cmp {
                if a == &Expr::CalldataSize {
                    calldatasize_cmps.insert(b.clone());
                }
                if b == &Expr::CalldataSize {
                    calldatasize_cmps.insert(a.clone());
                }
            }
            if let Some((a, b, result)) = &ctx.trace.add {
                let a_tainted = contains_calldataload(a);
                let b_tainted = contains_calldataload(b);
                if a_tainted != b_tainted {
                    accum_exprs.insert(result.clone());
                }
            }
        }

        // Detectors 1/3 for all traces; detector 2 for cursor-advance ADDs;
        // detector 4 for CALLs inside this loop.
        for ctx in &all_traces {
            self.inspect_trace(ctx, true, &accum_exprs);
        }
        for ctx in &all_traces {
            let Some((a, b, result)) = &ctx.trace.add else {
                continue;
            };
            let a_tainted = contains_calldataload(a);
            let b_tainted = contains_calldataload(b);
            if a_tainted == b_tainted {
                continue; // fixed stride or no calldata-derived length
            }
            let (field_len, cursor_base) = if a_tainted {
                (a.clone(), b.clone())
            } else {
                (b.clone(), a.clone())
            };
            let cursor_like = is_body_offset(&cursor_base)
                || offset_uses.contains(&cursor_base)
                || offset_uses.contains(result)
                || calldatasize_cmps.contains(&cursor_base)
                || calldatasize_cmps.contains(result);
            if !cursor_like {
                continue;
            }
            let mut facts = ctx.facts.clone();
            facts.extend(backedge_facts.iter().cloned());
            let has_progress = progress_positive(&facts, &field_len);
            let has_overflow = cursor_non_decreasing(&facts, &cursor_base, result)
                || field_len_upper_bounded(&facts, &field_len);
            let has_bound = next_le_calldatasize(&facts, result);
            if !(has_progress && has_overflow && has_bound) {
                let mut missing = Vec::new();
                if !has_progress {
                    missing.push("field_len>0");
                }
                if !has_overflow {
                    missing.push("cursor+field_len>=cursor");
                }
                if !has_bound {
                    missing.push("cursor+field_len<=CALLDATASIZE");
                }
                self.add_finding(
                    "PackedLoopCursorWrapOrNoProgress",
                    "high",
                    ctx.pc,
                    format!(
                        "packed loop cursor advance lacks dominating guards: {}",
                        missing.join(", ")
                    ),
                );
            }
        }
    }

    fn collect_block_traces(&self, bid: usize, mut state: State) -> Vec<InsnCtx> {
        let block = &self.cfg.blocks[bid];
        let mut out = Vec::with_capacity(block.insn_end - block.insn_start);
        let facts = state.facts.clone();
        for idx in block.insn_start..block.insn_end {
            let insn = &self.cfg.insns[idx];
            let trace = step(&mut state, insn.opcode.byte, &insn.immediate);
            out.push(InsnCtx {
                pc: insn.pc,
                facts: facts.clone(),
                trace,
            });
        }
        out
    }

    fn inspect_trace(&mut self, ctx: &InsnCtx, in_loop: bool, accum_exprs: &BTreeSet<Expr>) {
        // Detector 1: truncated calldata zero-pad overread.
        if let Some(off) = &ctx.trace.calldataload_off
            && is_body_offset(off)
        {
            let required = expr_add(off.clone(), Expr::Const(32));
            if !calldatasize_ge(&ctx.facts, &required) {
                self.add_finding(
                    "TruncatedCalldataZeroPadOverread",
                    "critical",
                    ctx.pc,
                    format!(
                        "CALLDATALOAD body offset {} lacks dominating CALLDATASIZE >= {} guard",
                        expr_min_u64(off),
                        expr_min_u64(&required)
                    ),
                );
            }
        }
        if let Some((_, src, len)) = &ctx.trace.calldatacopy
            && is_body_offset(src)
            && !matches!(len, Expr::Const(0))
        {
            let required = expr_add(src.clone(), len.clone());
            if !calldatasize_ge(&ctx.facts, &required) {
                self.add_finding(
                    "TruncatedCalldataZeroPadOverread",
                    "critical",
                    ctx.pc,
                    format!(
                        "CALLDATACOPY body src {} lacks dominating src+len <= CALLDATASIZE guard",
                        expr_min_u64(src)
                    ),
                );
            }
        }

        // Detector 3: unbounded calldata memory expansion bomb.
        if let Some((_, src, len)) = &ctx.trace.calldatacopy
            && contains_calldataload(len)
            && !len_bounded(&ctx.facts, len, Some(src))
        {
            self.add_finding(
                "UnboundedCalldataMemoryExpansionBomb",
                "high",
                ctx.pc,
                "CALLDATACOPY uses caller-tainted length without dominating MAX_LEN or CALLDATASIZE-src bound"
                    .to_string(),
            );
        }
        if let Some((off, value)) = &ctx.trace.mstore
            && off == &Expr::Const(0x40)
            && contains_calldataload(value)
        {
            let len_expr = match value {
                Expr::Add(a, b) => {
                    let a_tainted = contains_calldataload(a);
                    let b_tainted = contains_calldataload(b);
                    if a_tainted && !b_tainted {
                        (**a).clone()
                    } else if b_tainted && !a_tainted {
                        (**b).clone()
                    } else {
                        value.clone()
                    }
                }
                other => other.clone(),
            };
            if !len_bounded(&ctx.facts, &len_expr, None) && !len_bounded(&ctx.facts, value, None) {
                self.add_finding(
                    "UnboundedCalldataMemoryExpansionBomb",
                    "high",
                    ctx.pc,
                    "free-memory pointer update MSTORE(0x40, ptr+len) uses caller-tainted length without dominating upper bound"
                        .to_string(),
                );
            }
        }

        // Detector 4: payable packed-batch ETH overpay / sum mismatch.
        if in_loop
            && let Some(value) = &ctx.trace.call
            && contains_calldataload(value)
            && !total_bounded_by_callvalue(&ctx.facts, accum_exprs, value)
        {
            self.add_finding(
                "PackedBatchEthSumMismatchOrOverpay",
                "critical",
                ctx.pc,
                "CALL sends calldata-derived ETH value without dominating cumulative totalSent <= CALLVALUE guard"
                    .to_string(),
            );
        }
    }
}

// Assembler-based fixture builders used across multiple tests.
fn body_with_guard_load(sel: [u8; 4], needed: u64, offset: u64) -> Vec<u8> {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, sel, "body", "fallback");
    emit_require_calldatasize_ge(&mut asm, needed, "ok");
    asm.push_u64(offset);
    asm.op(OP_CALLDATALOAD);
    asm.op(OP_POP);
    asm.op(OP_STOP);
    asm.finish()
}

fn has_detector(report: &Report, detector: &str) -> bool {
    report.findings.iter().any(|f| f.detector == detector)
}

fn find_detector<'a>(report: &'a Report, detector: &str) -> Option<&'a Finding> {
    report.findings.iter().find(|f| f.detector == detector)
}

// ---------------------------------------------------------------------------
// Self-contained Keccak / selector assertions
// ---------------------------------------------------------------------------

#[test]
fn keccak_selectors_match_known_vectors() {
    // Canonical ERC-20 transfer selector vector.
    assert_eq!(
        selector4("transfer(address,uint256)"),
        [0xa9, 0x05, 0x9c, 0xbb]
    );
    assert_eq!(
        keccak_hex(b"transfer(address,uint256)"),
        "0xa9059cbb2ab09eb219583f4a59a5d0623ade346d962bcd4e46b11da047c9049b"
    );

    assert_eq!(selector4("batchPacked(bytes)"), SEL_BATCH_PACKED);
    assert_eq!(selector4("batchTLV(bytes)"), SEL_BATCH_TLV);
    assert_eq!(selector4("decodePacked(bytes)"), SEL_DECODE_PACKED);
    assert_eq!(selector4("multisend(bytes)"), SEL_MULTISEND);
    assert_eq!(selector4("batchEth(bytes)"), SEL_BATCH_ETH);
    assert_eq!(selector4("batchTransfer(bytes)"), SEL_BATCH_TRANSFER);
    assert_eq!(selector4("packedDecode(bytes)"), SEL_PACKED_DECODE);
    assert_eq!(selector4("batchSend((address,uint96)[])"), SEL_BATCH_SEND);
    assert_eq!(selector4("execute(bytes)"), SEL_EXECUTE);
}

#[test]
fn fixture_selectors_are_distinct() {
    let all = [
        SEL_BATCH_PACKED,
        SEL_BATCH_TLV,
        SEL_DECODE_PACKED,
        SEL_MULTISEND,
        SEL_BATCH_ETH,
        SEL_BATCH_TRANSFER,
        SEL_PACKED_DECODE,
        SEL_BATCH_SEND,
        SEL_EXECUTE,
    ];
    let set: BTreeSet<[u8; 4]> = all.iter().copied().collect();
    assert_eq!(set.len(), all.len());
}

// ---------------------------------------------------------------------------
// Detector 1 tests: TruncatedCalldataZeroPadOverread
// ---------------------------------------------------------------------------

#[test]
fn truncated_calldataload_body_offset4_without_guard_is_critical() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, SEL_DECODE_PACKED, "body", "fallback");
    asm.push_u8(4);
    asm.op(OP_CALLDATALOAD);
    asm.op(OP_POP);
    asm.op(OP_STOP);
    let report = analyze(&asm.finish());
    assert!(has_detector(&report, "TruncatedCalldataZeroPadOverread"));
    let f = find_detector(&report, "TruncatedCalldataZeroPadOverread").unwrap();
    assert_eq!(f.severity, "critical");
}

#[test]
fn dispatcher_lt_four_only_does_not_cover_body_bounds() {
    let code = body_with_guard_load(SEL_DECODE_PACKED, 4, 4);
    let report = analyze(&code);
    assert!(has_detector(&report, "TruncatedCalldataZeroPadOverread"));
}

#[test]
fn dominating_calldatasize_ge_36_clears_calldataload_overread() {
    let code = body_with_guard_load(SEL_DECODE_PACKED, 36, 4);
    let report = analyze(&code);
    assert!(!has_detector(&report, "TruncatedCalldataZeroPadOverread"));
    assert!(report.findings.is_empty());
}

#[test]
fn iszero_lt_guard_form_is_accepted() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, SEL_BATCH_PACKED, "body", "fallback");
    // require(calldatasize >= 0x44) using ISZERO(LT(CALLDATASIZE, 0x44))
    asm.push_u8(0x44);
    asm.op(OP_CALLDATASIZE);
    asm.op(OP_LT);
    asm.op(OP_ISZERO);
    asm.jumpi("ok");
    emit_revert(&mut asm);
    asm.label("ok");
    asm.push_u8(4);
    asm.op(OP_CALLDATALOAD);
    asm.op(OP_POP);
    asm.op(OP_STOP);
    let report = analyze(&asm.finish());
    assert!(!has_detector(&report, "TruncatedCalldataZeroPadOverread"));
}

#[test]
fn inverted_polarity_body_guard_still_flags() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, SEL_DECODE_PACKED, "body", "fallback");
    // Inverted: jump to "after" when body IS long enough; fallthrough (truncated)
    // is the path that executes the load.
    asm.push_u8(36);
    asm.op(OP_CALLDATASIZE);
    asm.op(OP_LT);
    asm.op(OP_ISZERO);
    asm.jumpi("after");
    asm.push_u8(4);
    asm.op(OP_CALLDATALOAD);
    asm.op(OP_POP);
    asm.op(OP_STOP);
    asm.label("after");
    asm.op(OP_STOP);
    let report = analyze(&asm.finish());
    assert!(has_detector(&report, "TruncatedCalldataZeroPadOverread"));
}

#[test]
fn post_read_guard_does_not_dominate_load() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, SEL_DECODE_PACKED, "body", "fallback");
    asm.push_u8(4);
    asm.op(OP_CALLDATALOAD);
    asm.op(OP_POP);
    emit_require_calldatasize_ge(&mut asm, 36, "ok");
    asm.op(OP_STOP);
    let report = analyze(&asm.finish());
    assert!(has_detector(&report, "TruncatedCalldataZeroPadOverread"));
}

#[test]
fn non_dominating_guard_on_one_branch_still_flags() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, SEL_DECODE_PACKED, "body", "fallback");
    // Branch on caller; one branch checks body length, other bypasses it.
    asm.op(OP_CALLER);
    asm.jumpi("guarded");
    asm.jump("merge");
    asm.label("guarded");
    emit_require_calldatasize_ge(&mut asm, 36, "guard_ok");
    asm.jump("merge");
    asm.label("merge");
    asm.push_u8(4);
    asm.op(OP_CALLDATALOAD);
    asm.op(OP_POP);
    asm.op(OP_STOP);
    let report = analyze(&asm.finish());
    assert!(has_detector(&report, "TruncatedCalldataZeroPadOverread"));
}

#[test]
fn calldatacopy_body_read_without_bound_flags_truncated() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, SEL_BATCH_TRANSFER, "body", "fallback");
    asm.push_u8(0x20); // len
    asm.push_u8(4); // src
    asm.push_u8(0); // dest
    asm.op(OP_CALLDATACOPY);
    asm.op(OP_STOP);
    let report = analyze(&asm.finish());
    assert!(has_detector(&report, "TruncatedCalldataZeroPadOverread"));
}

#[test]
fn calldatacopy_with_dominating_body_bound_is_clean() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, SEL_BATCH_TRANSFER, "body", "fallback");
    emit_require_calldatasize_ge(&mut asm, 36, "ok");
    asm.push_u8(0x20);
    asm.push_u8(4);
    asm.push_u8(0);
    asm.op(OP_CALLDATACOPY);
    asm.op(OP_STOP);
    let report = analyze(&asm.finish());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn calldatacopy_len_le_calldatasize_minus_src_is_clean() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, SEL_BATCH_TRANSFER, "body", "fallback");
    // require(0x20 <= CALLDATASIZE - 4)
    asm.push_u8(0x20);
    asm.push_u8(4);
    asm.op(OP_CALLDATASIZE);
    asm.op(OP_SUB); // CALLDATASIZE - 4
    asm.op(OP_LT); // (cd - 4) < 0x20  ?  pop a=cd-4, b=0x20 -> a < b
    asm.op(OP_ISZERO);
    asm.jumpi("ok");
    emit_revert(&mut asm);
    asm.label("ok");
    asm.push_u8(0x20);
    asm.push_u8(4);
    asm.push_u8(0);
    asm.op(OP_CALLDATACOPY);
    asm.op(OP_STOP);
    let report = analyze(&asm.finish());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn selector_word_load_at_offset_zero_is_not_flagged() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, SEL_MULTISEND, "body", "fallback");
    asm.push_u8(0);
    asm.op(OP_CALLDATALOAD);
    asm.op(OP_POP);
    asm.op(OP_STOP);
    let report = analyze(&asm.finish());
    assert!(!has_detector(&report, "TruncatedCalldataZeroPadOverread"));
}

#[test]
fn dead_block_after_revert_is_not_analyzed() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, SEL_DECODE_PACKED, "body", "fallback");
    asm.op(OP_STOP);
    // Unreachable vulnerable-looking block after STOP.
    asm.label("dead");
    asm.push_u8(4);
    asm.op(OP_CALLDATALOAD);
    asm.op(OP_POP);
    asm.push_u8(0);
    asm.push_u8(0);
    asm.op(OP_REVERT);
    // Ensure code has a trailing block not connected; note label adds JUMPDEST.
    let code = asm.finish();
    let report = analyze(&code);
    assert!(!has_detector(&report, "TruncatedCalldataZeroPadOverread"));
}

#[test]
fn spoofed_pattern_inside_push_immediate_is_ignored() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, SEL_BATCH_PACKED, "body", "fallback");
    // PUSH32 containing bytes that mirror CALLDATALOAD(4) / POP / STOP.
    let mut payload = vec![0u8; 32];
    payload[0] = 0x60;
    payload[1] = 0x04;
    payload[2] = OP_CALLDATALOAD;
    payload[3] = OP_POP;
    asm.push_bytes(&payload);
    asm.op(OP_POP);
    asm.op(OP_STOP);
    let report = analyze(&asm.finish());
    assert!(!has_detector(&report, "TruncatedCalldataZeroPadOverread"));
}

fn build_solc_cbor_with_ipfs_payload(payload: &[u8]) -> Vec<u8> {
    // CBOR map(2): {"ipfs": bytes(payload), "solc": bytes(00 08 14)}
    let mut cbor = Vec::new();
    cbor.push(0xa2);
    cbor.extend_from_slice(&[0x64, b'i', b'p', b'f', b's']);
    cbor.push(0x58);
    cbor.push(payload.len() as u8);
    cbor.extend_from_slice(payload);
    cbor.extend_from_slice(&[0x64, b's', b'o', b'l', b'c']);
    cbor.extend_from_slice(&[0x43, 0x00, 0x08, 0x14]);
    let len = cbor.len() as u16;
    let mut out = cbor;
    out.extend_from_slice(&len.to_be_bytes());
    out
}

#[test]
fn cbor_metadata_tail_cannot_spoof_findings() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, SEL_BATCH_PACKED, "body", "fallback");
    asm.op(OP_STOP);
    let mut code = asm.finish();
    // Put a vulnerable-looking CALLDATALOAD(4) inside CBOR ipfs payload.
    let payload = [0x60, 0x04, OP_CALLDATALOAD, OP_POP, OP_STOP];
    code.extend_from_slice(&build_solc_cbor_with_ipfs_payload(&payload));
    let report = analyze(&code);
    assert!(report.metadata_stripped);
    assert!(!has_detector(&report, "TruncatedCalldataZeroPadOverread"));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

// ---------------------------------------------------------------------------
// Detector 2 tests: PackedLoopCursorWrapOrNoProgress
// ---------------------------------------------------------------------------

fn build_packed_loop(
    sel: [u8; 4],
    with_progress: bool,
    with_overflow: bool,
    with_bound: bool,
    inverted_bound: bool,
    non_dominating_bound: bool,
) -> Vec<u8> {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, sel, "body", "fallback");
    asm.push_u8(4); // cursor
    asm.jump("loop");
    asm.label("loop");
    // Header space guard: require(cursor + 32 <= CALLDATASIZE) else exit.
    asm.dup(1); // DUP1
    asm.push_u8(0x20);
    asm.op(OP_ADD); // cursor + 32
    asm.op(OP_CALLDATASIZE);
    asm.op(OP_LT); // lt(cd, cursor+32)
    asm.jumpi("exit");
    // field_len = calldataload(cursor) >> 224
    asm.dup(1); // DUP1
    asm.op(OP_CALLDATALOAD);
    asm.push_u8(0xe0);
    asm.op(OP_SHR);
    // stack: [cursor, field_len]
    if with_progress {
        // require(field_len > 0)
        asm.push_u8(0);
        asm.dup(2); // DUP2 -> [cursor, len, 0, len]
        asm.op(OP_GT); // len > 0
        asm.jumpi("ok_progress");
        emit_revert(&mut asm);
        asm.label("ok_progress");
    }
    // Keep cursor: stack [cursor, len] -> DUP2 -> [cursor, len, cursor]
    asm.dup(2);
    asm.op(OP_ADD); // [cursor, next]
    if with_overflow {
        // require NOT(next < cursor)
        asm.dup(2); // dup cursor -> [cursor,next,cursor]
        asm.dup(2); // dup next? stack top cursor, second next -> dup next -> [cursor,next,cursor,next]
        asm.op(OP_LT); // next < cursor
        asm.op(OP_ISZERO);
        asm.jumpi("ok_overflow");
        emit_revert(&mut asm);
        asm.label("ok_overflow");
    }
    if with_bound {
        if non_dominating_bound {
            // Branch: guarded path checks bound; bypass path skips it.
            asm.op(OP_CALLER);
            asm.jumpi("guarded");
            asm.jump("merge");
            asm.label("guarded");
            asm.op(OP_CALLDATASIZE);
            asm.op(OP_LT); // lt(cd,next)
            asm.op(OP_ISZERO);
            asm.jumpi("bounded_ok");
            emit_revert(&mut asm);
            asm.label("bounded_ok");
            asm.jump("merge");
            asm.label("merge");
        } else if inverted_bound {
            // Inverted polarity: jump to ok when next > CALLDATASIZE (unsafe).
            asm.op(OP_CALLDATASIZE);
            asm.op(OP_LT); // lt(cd,next) == next > cd
            asm.jumpi("ok_bound");
            emit_revert(&mut asm);
            asm.label("ok_bound");
        } else {
            asm.op(OP_CALLDATASIZE);
            asm.op(OP_LT); // lt(cd,next)
            asm.op(OP_ISZERO);
            asm.jumpi("ok_bound");
            emit_revert(&mut asm);
            asm.label("ok_bound");
        }
    }
    // stack [cursor, next] -> leave [next]
    asm.swap(1);
    asm.op(OP_POP);
    asm.jump("loop");
    asm.label("exit");
    asm.op(OP_STOP);
    asm.finish()
}

#[test]
fn loop_cursor_missing_progress_guard_flags_high() {
    let code = build_packed_loop(SEL_BATCH_TLV, false, true, true, false, false);
    let report = analyze(&code);
    assert!(has_detector(&report, "PackedLoopCursorWrapOrNoProgress"));
    let f = find_detector(&report, "PackedLoopCursorWrapOrNoProgress").unwrap();
    assert_eq!(f.severity, "high");
    assert!(f.detail.contains("field_len>0"));
}

#[test]
fn loop_cursor_missing_overflow_guard_flags_high() {
    let code = build_packed_loop(SEL_BATCH_TLV, true, false, true, false, false);
    let report = analyze(&code);
    assert!(has_detector(&report, "PackedLoopCursorWrapOrNoProgress"));
    let f = find_detector(&report, "PackedLoopCursorWrapOrNoProgress").unwrap();
    assert!(f.detail.contains(">=cursor"));
}

#[test]
fn loop_cursor_missing_calldata_bound_flags_high() {
    let code = build_packed_loop(SEL_BATCH_TLV, true, true, false, false, false);
    let report = analyze(&code);
    assert!(has_detector(&report, "PackedLoopCursorWrapOrNoProgress"));
    let f = find_detector(&report, "PackedLoopCursorWrapOrNoProgress").unwrap();
    assert!(f.detail.contains("CALLDATASIZE"));
}

#[test]
fn loop_cursor_fixed_stride_packed_decoder_is_clean() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, SEL_BATCH_PACKED, "body", "fallback");
    asm.push_u8(4);
    asm.jump("loop");
    asm.label("loop");
    // require(cursor + 32 <= CALLDATASIZE) else exit
    asm.dup(1); // DUP1
    asm.push_u8(0x20);
    asm.op(OP_ADD);
    asm.op(OP_CALLDATASIZE);
    asm.op(OP_LT);
    asm.jumpi("exit");
    // read packed word at cursor
    asm.dup(1);
    asm.op(OP_CALLDATALOAD);
    asm.op(OP_POP);
    // cursor += 32
    asm.push_u8(0x20);
    asm.op(OP_ADD);
    asm.jump("loop");
    asm.label("exit");
    asm.op(OP_STOP);
    let report = analyze(&asm.finish());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn loop_bounded_tlv_decoder_full_guards_is_clean() {
    let code = build_packed_loop(SEL_BATCH_TLV, true, true, true, false, false);
    let report = analyze(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn loop_cursor_inverted_bound_guard_flags() {
    let code = build_packed_loop(SEL_BATCH_TLV, true, true, true, true, false);
    let report = analyze(&code);
    assert!(has_detector(&report, "PackedLoopCursorWrapOrNoProgress"));
}

#[test]
fn loop_cursor_non_dominating_bound_guard_flags() {
    let code = build_packed_loop(SEL_BATCH_TLV, true, true, true, false, true);
    let report = analyze(&code);
    assert!(has_detector(&report, "PackedLoopCursorWrapOrNoProgress"));
}

// ---------------------------------------------------------------------------
// Detector 3 tests: UnboundedCalldataMemoryExpansionBomb
// ---------------------------------------------------------------------------

fn build_memory_bomb_copy(
    sel: [u8; 4],
    bound_mode: &str, // "none" | "max" | "cdsub" | "inverted" | "nondom"
) -> Vec<u8> {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, sel, "body", "fallback");
    emit_require_calldatasize_ge(&mut asm, 36, "ok_read");
    // len = CALLDATALOAD(4) >> 224 (caller-tainted).
    asm.push_u8(4);
    asm.op(OP_CALLDATALOAD);
    asm.push_u8(0xe0);
    asm.op(OP_SHR); // [len]
    match bound_mode {
        "max" => {
            // require(len <= 0x100)
            asm.push_u64(0x100);
            asm.dup(2); // DUP2 -> [len, max, len]
            asm.op(OP_GT); // len > max
            asm.op(OP_ISZERO);
            asm.jumpi("ok");
            emit_revert(&mut asm);
            asm.label("ok");
        }
        "cdsub" => {
            // require(len <= CALLDATASIZE - 4)
            asm.push_u8(4);
            asm.op(OP_CALLDATASIZE);
            asm.op(OP_SUB); // cd - 4
            asm.dup(2); // DUP2 -> [len, sub, len]
            asm.op(OP_GT);
            asm.op(OP_ISZERO);
            asm.jumpi("ok");
            emit_revert(&mut asm);
            asm.label("ok");
        }
        "cd" => {
            // require(len <= CALLDATASIZE)
            asm.op(OP_CALLDATASIZE);
            asm.dup(2);
            asm.op(OP_GT); // len > cd
            asm.op(OP_ISZERO);
            asm.jumpi("ok");
            emit_revert(&mut asm);
            asm.label("ok");
        }
        "inverted" => {
            // jump to safe exit when len > max; fallthrough (bomb) when <=? invert:
            // branch to "after" when NOT(len > max) leaves bomb on len > max path.
            asm.push_u64(0x100);
            asm.dup(2);
            asm.op(OP_GT);
            asm.op(OP_ISZERO);
            asm.jumpi("after");
            // bomb executes for len > max
        }
        "nondom" => {
            asm.op(OP_CALLER);
            asm.jumpi("guarded");
            asm.jump("merge");
            asm.label("guarded");
            asm.push_u64(0x100);
            asm.dup(2);
            asm.op(OP_GT);
            asm.op(OP_ISZERO);
            asm.jumpi("bounded_ok");
            emit_revert(&mut asm);
            asm.label("bounded_ok");
            asm.jump("merge");
            asm.label("merge");
        }
        _ => {}
    }
    // stack [len]
    let src = if bound_mode == "cdsub" { 4u8 } else { 0u8 };
    asm.push_u8(src);
    asm.push_u8(0); // dest = 0
    asm.op(OP_CALLDATACOPY);
    asm.op(OP_STOP);
    if bound_mode == "inverted" {
        asm.label("after");
        asm.op(OP_STOP);
    }
    asm.finish()
}

#[test]
fn memory_bomb_calldatacopy_unbounded_tainted_len_flags_high() {
    let code = build_memory_bomb_copy(SEL_BATCH_TRANSFER, "none");
    let report = analyze(&code);
    assert!(has_detector(
        &report,
        "UnboundedCalldataMemoryExpansionBomb"
    ));
    let f = find_detector(&report, "UnboundedCalldataMemoryExpansionBomb").unwrap();
    assert_eq!(f.severity, "high");
}

#[test]
fn memory_bomb_calldatacopy_max_len_bound_is_clean() {
    let code = build_memory_bomb_copy(SEL_BATCH_TRANSFER, "max");
    let report = analyze(&code);
    assert!(!has_detector(
        &report,
        "UnboundedCalldataMemoryExpansionBomb"
    ));
    assert!(!has_detector(&report, "TruncatedCalldataZeroPadOverread"));
}

#[test]
fn memory_bomb_calldatacopy_len_le_calldatasize_minus_src_is_clean() {
    let code = build_memory_bomb_copy(SEL_BATCH_TRANSFER, "cdsub");
    let report = analyze(&code);
    assert!(!has_detector(
        &report,
        "UnboundedCalldataMemoryExpansionBomb"
    ));
}

#[test]
fn memory_bomb_guard_inverted_polarity_flags() {
    let code = build_memory_bomb_copy(SEL_BATCH_TRANSFER, "inverted");
    let report = analyze(&code);
    assert!(has_detector(
        &report,
        "UnboundedCalldataMemoryExpansionBomb"
    ));
}

#[test]
fn memory_bomb_guard_non_dominating_flags() {
    let code = build_memory_bomb_copy(SEL_BATCH_TRANSFER, "nondom");
    let report = analyze(&code);
    assert!(has_detector(
        &report,
        "UnboundedCalldataMemoryExpansionBomb"
    ));
}

fn build_memory_bomb_mstore(sel: [u8; 4], bounded: bool) -> Vec<u8> {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, sel, "body", "fallback");
    emit_require_calldatasize_ge(&mut asm, 36, "ok_read");
    asm.push_u8(4);
    asm.op(OP_CALLDATALOAD);
    asm.push_u8(0xe0);
    asm.op(OP_SHR); // [len]
    if bounded {
        asm.push_u64(0x100);
        asm.dup(2);
        asm.op(OP_GT);
        asm.op(OP_ISZERO);
        asm.jumpi("ok");
        emit_revert(&mut asm);
        asm.label("ok");
    }
    here_and_add_mstore(&mut asm);
    asm.op(OP_STOP);
    asm.finish()
}

fn here_and_add_mstore(asm: &mut Asm) {
    // stack [len] -> [len, 0x80] -> ADD -> [ptr+len]
    asm.push_u8(0x80);
    asm.op(OP_ADD);
    asm.push_u8(0x40);
    asm.op(OP_MSTORE);
}

#[test]
fn memory_bomb_mstore_free_ptr_tainted_len_flags_high() {
    let code = build_memory_bomb_mstore(SEL_BATCH_PACKED, false);
    let report = analyze(&code);
    assert!(has_detector(
        &report,
        "UnboundedCalldataMemoryExpansionBomb"
    ));
    assert!(!has_detector(&report, "TruncatedCalldataZeroPadOverread"));
}

#[test]
fn memory_bomb_mstore_bounded_len_is_clean() {
    let code = build_memory_bomb_mstore(SEL_BATCH_PACKED, true);
    let report = analyze(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn memory_bomb_constant_len_is_not_flagged() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, SEL_BATCH_PACKED, "body", "fallback");
    emit_require_calldatasize_ge(&mut asm, 36, "ok");
    asm.push_u8(0x20);
    asm.push_u8(4);
    asm.push_u8(0);
    asm.op(OP_CALLDATACOPY);
    asm.op(OP_STOP);
    let report = analyze(&asm.finish());
    assert!(!has_detector(
        &report,
        "UnboundedCalldataMemoryExpansionBomb"
    ));
}

// ---------------------------------------------------------------------------
// Detector 4 tests: PackedBatchEthSumMismatchOrOverpay
// ---------------------------------------------------------------------------

fn build_batch_eth_loop(sel: [u8; 4], guard_mode: &str) -> Vec<u8> {
    // Stack convention inside loop body: [cursor, totalSent]
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, sel, "body", "fallback");
    if guard_mode == "nonpayable_zero" {
        // require(CALLVALUE == 0)
        asm.op(OP_CALLVALUE);
        asm.op(OP_ISZERO);
        asm.jumpi("ok_nonpayable");
        emit_revert(&mut asm);
        asm.label("ok_nonpayable");
    }
    asm.push_u8(4); // cursor
    asm.push_u8(0); // totalSent
    asm.jump("loop");
    asm.label("loop");
    // Header space guard: require(cursor + 32 <= CALLDATASIZE) else exit.
    asm.dup(2); // duplicate cursor from [cursor,total]
    asm.push_u8(0x20);
    asm.op(OP_ADD); // required
    asm.op(OP_CALLDATASIZE);
    asm.op(OP_LT); // lt(cd, required)
    asm.jumpi("exit");
    // amount = CALLDATALOAD(cursor) >> 224
    asm.dup(2); // duplicate cursor
    asm.op(OP_CALLDATALOAD);
    asm.push_u8(0xe0);
    asm.op(OP_SHR); // [cursor,total,amount]

    let accumulates = matches!(
        guard_mode,
        "accounted_le"
            | "accounted_eq"
            | "guard_after"
            | "inverted"
            | "inverted_lt"
            | "non_dominating"
    );
    if accumulates {
        // [c,total,amount] -> [c,newTotal,amount]
        asm.dup(1); // [c,t,a,a]
        asm.swap(2); // [c,a,a,total]
        asm.op(OP_ADD); // [c,a,newTotal]
        asm.swap(1); // [c,newTotal,a]
    }

    match guard_mode {
        "accounted_le" => {
            // require(newTotal <= CALLVALUE)
            asm.op(OP_CALLVALUE); // [c,nt,a,cv]
            asm.dup(3); // copies newTotal -> [c,nt,a,cv,nt]
            asm.op(OP_GT); // nt > cv
            asm.op(OP_ISZERO);
            asm.jumpi("ok");
            emit_revert(&mut asm);
            asm.label("ok");
        }
        "accounted_eq" => {
            // require(newTotal == CALLVALUE)
            asm.op(OP_CALLVALUE);
            asm.dup(3);
            asm.op(OP_EQ);
            asm.jumpi("ok");
            emit_revert(&mut asm);
            asm.label("ok");
        }
        "inverted" => {
            // Inverted polarity: branch to ok when newTotal > CALLVALUE.
            asm.op(OP_CALLVALUE);
            asm.dup(3);
            asm.op(OP_GT);
            asm.jumpi("ok");
            emit_revert(&mut asm);
            asm.label("ok");
        }
        "inverted_lt" => {
            // Inverted LT polarity: branch to ok when CALLVALUE < newTotal.
            asm.dup(2);
            asm.op(OP_CALLVALUE);
            asm.op(OP_LT);
            asm.jumpi("ok");
            emit_revert(&mut asm);
            asm.label("ok");
        }
        "non_dominating" => {
            asm.op(OP_CALLER);
            asm.jumpi("guarded");
            asm.jump("merge");
            asm.label("guarded");
            asm.op(OP_CALLVALUE);
            asm.dup(3);
            asm.op(OP_GT);
            asm.op(OP_ISZERO);
            asm.jumpi("bounded_ok");
            emit_revert(&mut asm);
            asm.label("bounded_ok");
            asm.jump("merge");
            asm.label("merge");
        }
        _ => {}
    }

    emit_batch_call(&mut asm, guard_mode);

    if guard_mode == "guard_after" {
        // Guard placed after CALL: does not dominate the call.
        asm.op(OP_CALLVALUE); // [c,nt,cv]
        asm.dup(2); // copies nt -> [c,nt,cv,nt]
        asm.op(OP_GT);
        asm.op(OP_ISZERO);
        asm.jumpi("ok_after");
        emit_revert(&mut asm);
        asm.label("ok_after");
    }

    // Advance cursor by fixed stride 32 while preserving totalSent.
    asm.swap(1);
    asm.push_u8(0x20);
    asm.op(OP_ADD);
    asm.swap(1);
    asm.jump("loop");
    asm.label("exit");
    asm.op(OP_STOP);
    asm.finish()
}

fn emit_batch_call(asm: &mut Asm, guard_mode: &str) {
    // Expected stack on entry: [cursor,total,amount]
    // Push outSize, outOffset, inSize, inOffset, value, to, gas.
    asm.push_u8(0);
    asm.push_u8(0);
    asm.push_u8(0);
    asm.push_u8(0);
    if guard_mode == "value_zero" || guard_mode == "nonpayable_zero" {
        asm.push_u8(0);
    } else if guard_mode == "value_const" {
        asm.push_u8(0x2a);
    } else {
        // amount is 5th from top after four zero pushes.
        asm.dup(5);
    }
    asm.op(OP_CALLER);
    asm.op(OP_GAS);
    asm.op(OP_CALL); // pops 7, pushes success
    asm.op(OP_POP); // success
    asm.op(OP_POP); // amount copy -> [cursor,total]
}

#[test]
fn batch_eth_unaccounted_loop_flags_critical() {
    let code = build_batch_eth_loop(SEL_BATCH_ETH, "unaccounted");
    let report = analyze(&code);
    assert!(has_detector(&report, "PackedBatchEthSumMismatchOrOverpay"));
    let f = find_detector(&report, "PackedBatchEthSumMismatchOrOverpay").unwrap();
    assert_eq!(f.severity, "critical");
}

#[test]
fn batch_eth_accounted_total_le_callvalue_is_clean() {
    let code = build_batch_eth_loop(SEL_BATCH_ETH, "accounted_le");
    let report = analyze(&code);
    assert!(!has_detector(&report, "PackedBatchEthSumMismatchOrOverpay"));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn batch_eth_accounted_total_eq_callvalue_is_clean() {
    let code = build_batch_eth_loop(SEL_BATCH_ETH, "accounted_eq");
    let report = analyze(&code);
    assert!(!has_detector(&report, "PackedBatchEthSumMismatchOrOverpay"));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn batch_eth_non_payable_value_zero_batch_is_clean() {
    let code = build_batch_eth_loop(SEL_BATCH_TRANSFER, "value_zero");
    let report = analyze(&code);
    assert!(!has_detector(&report, "PackedBatchEthSumMismatchOrOverpay"));
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn batch_eth_constant_call_value_is_not_flagged() {
    let code = build_batch_eth_loop(SEL_MULTISEND, "value_const");
    let report = analyze(&code);
    assert!(!has_detector(&report, "PackedBatchEthSumMismatchOrOverpay"));
}

#[test]
fn batch_eth_inverted_guard_polarity_flags() {
    let code = build_batch_eth_loop(SEL_BATCH_ETH, "inverted");
    let report = analyze(&code);
    assert!(has_detector(&report, "PackedBatchEthSumMismatchOrOverpay"));
}

#[test]
fn batch_eth_non_dominating_guard_flags() {
    let code = build_batch_eth_loop(SEL_BATCH_ETH, "non_dominating");
    let report = analyze(&code);
    assert!(has_detector(&report, "PackedBatchEthSumMismatchOrOverpay"));
}

// A clean hand-written variant with per-iteration-bound-only must still flag.
#[test]
fn batch_eth_per_iteration_bound_only_still_flags() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, SEL_BATCH_ETH, "body", "fallback");
    asm.push_u8(4);
    asm.jump("loop");
    asm.label("loop");
    // header space guard [cursor]
    asm.dup(1);
    asm.push_u8(0x20);
    asm.op(OP_ADD);
    asm.op(OP_CALLDATASIZE);
    asm.op(OP_LT);
    asm.jumpi("exit");
    // amount [cursor, amount]
    asm.dup(1);
    asm.op(OP_CALLDATALOAD);
    asm.push_u8(0xe0);
    asm.op(OP_SHR);
    // per-iteration require(amount <= CALLVALUE): stack [cursor,amount]
    asm.op(OP_CALLVALUE);
    asm.dup(2); // copies amount -> [cursor,amount,cv,amount]
    asm.op(OP_GT); // amount > callvalue
    asm.op(OP_ISZERO);
    asm.jumpi("ok");
    emit_revert(&mut asm);
    asm.label("ok");
    // CALL with value = amount (stack [cursor,amount])
    asm.push_u8(0);
    asm.push_u8(0);
    asm.push_u8(0);
    asm.push_u8(0);
    asm.dup(5); // copies amount -> value
    asm.op(OP_CALLER);
    asm.op(OP_GAS);
    asm.op(OP_CALL);
    asm.op(OP_POP);
    asm.op(OP_POP); // drop amount -> [cursor]
    asm.push_u8(0x20);
    asm.op(OP_ADD);
    asm.jump("loop");
    asm.label("exit");
    asm.op(OP_STOP);
    let report = analyze(&asm.finish());
    assert!(has_detector(&report, "PackedBatchEthSumMismatchOrOverpay"));
}

// ---------------------------------------------------------------------------
// Anti-spoofing, determinism, JSON, latency
// ---------------------------------------------------------------------------

#[test]
fn dead_block_spoof_of_all_detectors_is_ignored() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, SEL_BATCH_ETH, "body", "fallback");
    asm.op(OP_STOP);
    // Dead code after STOP with loop/copy/mstore/call patterns.
    asm.label("dead_loop");
    asm.push_u8(4);
    asm.jump("dead_loop");
    asm.label("dead_copy");
    asm.push_u8(0x20);
    asm.push_u8(4);
    asm.push_u8(0);
    asm.op(OP_CALLDATACOPY);
    asm.push_u8(0x40);
    asm.push_u8(0x80);
    asm.op(OP_MSTORE);
    asm.op(OP_STOP);
    let report = analyze(&asm.finish());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn report_json_is_deterministic_across_runs() {
    let code = build_packed_loop(SEL_BATCH_TLV, false, true, true, false, false);
    let a = report_json(&analyze(&code));
    let b = report_json(&analyze(&code));
    assert_eq!(a, b);
    let parsed: serde_json::Value = serde_json::from_str(&a).unwrap();
    assert_eq!(parsed["schema_version"], 1);
}

#[test]
fn report_json_escapes_special_label_characters() {
    let code = body_with_guard_load(SEL_DECODE_PACKED, 36, 4);
    let label = "evil\"quote\\slash\nline\ttab<tag>&";
    let report = analyze_labeled(&code, label);
    let json = report_json(&report);
    assert!(json.contains("\\\""));
    assert!(json.contains("\\\\"));
    assert!(json.contains("\\n"));
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["contract_label"], label);
}

#[test]
fn report_findings_are_sorted_and_carry_codehash() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, SEL_BATCH_TRANSFER, "body", "fallback");
    // Finding 1: unguarded body CALLDATALOAD(4).
    asm.push_u8(4);
    asm.op(OP_CALLDATALOAD);
    asm.op(OP_POP);
    // Finding 2: unbounded CALLDATACOPY with caller-tainted length.
    asm.push_u8(4);
    asm.op(OP_CALLDATALOAD);
    asm.push_u8(0xe0);
    asm.op(OP_SHR);
    asm.push_u8(0);
    asm.push_u8(0);
    asm.op(OP_CALLDATACOPY);
    asm.op(OP_STOP);
    let code = asm.finish();
    let report = analyze(&code);
    assert!(report.findings.len() >= 2);
    let mut sorted = report.findings.clone();
    sorted.sort_by(|a, b| (a.pc, &a.detector, &a.detail).cmp(&(b.pc, &b.detector, &b.detail)));
    assert_eq!(report.findings, sorted);
    assert_eq!(report.codehash, keccak_hex(&code));
    assert_eq!(report.raw_len, code.len());
}

#[test]
fn empty_and_short_bytecode_are_handled_without_panics() {
    let empty = analyze(&[]);
    assert_eq!(empty.reachable_blocks, 0);
    assert!(empty.findings.is_empty());
    let short = analyze(&[OP_STOP]);
    assert!(short.findings.is_empty());
    let one_push = analyze(&[0x60, 0x04]);
    assert!(one_push.findings.is_empty());
}

#[test]
fn adversarial_24k_dup_add_latency_under_one_second() {
    // Known main-pipeline OOM shape: unbounded DUP1/ADD. This analyzer must
    // never call the unbounded full pipeline and must stay bounded/fast.
    let mut code = Vec::with_capacity(24 * 1024);
    while code.len() + 2 <= 24 * 1024 {
        code.push(0x80); // DUP1
        code.push(OP_ADD); // ADD
    }
    let start = Instant::now();
    let report = analyze(&code);
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(1),
        "24 KiB DUP1/ADD took {elapsed:?}"
    );
    assert!(report.raw_len <= 24 * 1024);
}

#[test]
fn adversarial_24k_jumpdest_blocks_latency_under_one_second() {
    let mut code = Vec::with_capacity(24 * 1024);
    // Many isolated JUMPDEST + STOP blocks plus a reachable chain.
    while code.len() + 2 <= 24 * 1024 {
        code.push(OP_JUMPDEST);
        code.push(OP_STOP);
    }
    let start = Instant::now();
    let report = analyze(&code);
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(1),
        "24 KiB JUMPDEST blocks took {elapsed:?}"
    );
    assert!(report.reachable_blocks <= 1);
}

#[test]
fn adversarial_24k_pseudo_random_latency_under_one_second() {
    let mut code = Vec::with_capacity(24 * 1024);
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    while code.len() < 24 * 1024 {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let b = (state >> 33) as u8;
        code.push(b);
    }
    let start = Instant::now();
    let report = analyze(&code);
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(1),
        "24 KiB pseudo-random code took {elapsed:?}"
    );
    assert_eq!(report.raw_len, 24 * 1024);
}

// ---------------------------------------------------------------------------
// Red-team regression tests: adversarial FP/FN/soundness edge cases
// ---------------------------------------------------------------------------

fn build_progress_variant_loop(sel: [u8; 4], progress: &str) -> Vec<u8> {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, sel, "body", "fallback");
    asm.push_u8(4);
    asm.jump("loop");
    asm.label("loop");
    // require(cursor + 32 <= CALLDATASIZE) else exit
    asm.dup(1);
    asm.push_u8(0x20);
    asm.op(OP_ADD);
    asm.op(OP_CALLDATASIZE);
    asm.op(OP_LT);
    asm.jumpi("exit");
    // field_len = CALLDATALOAD(cursor) >> 224
    asm.dup(1);
    asm.op(OP_CALLDATALOAD);
    asm.push_u8(0xe0);
    asm.op(OP_SHR); // [cursor, field_len]
    match progress {
        "inverted_iszero" => {
            // Buggy: allow field_len == 0. DUP keeps field_len staged for the advance.
            asm.dup(1);
            asm.op(OP_ISZERO);
            asm.jumpi("ok_progress");
            emit_revert(&mut asm);
            asm.label("ok_progress");
        }
        "eq_zero" => {
            // Buggy: allow field_len == 0 via EQ.
            asm.push_u8(0);
            asm.dup(2);
            asm.op(OP_EQ);
            asm.jumpi("ok_progress");
            emit_revert(&mut asm);
            asm.label("ok_progress");
        }
        "ne_zero" => {
            // require(field_len != 0) encoded as ISZERO(EQ(field_len, 0)).
            asm.push_u8(0);
            asm.dup(2);
            asm.op(OP_EQ);
            asm.op(OP_ISZERO);
            asm.jumpi("ok_progress");
            emit_revert(&mut asm);
            asm.label("ok_progress");
        }
        "double_iszero" => {
            // require(field_len != 0) encoded as ISZERO(ISZERO(field_len)).
            asm.dup(1);
            asm.op(OP_ISZERO);
            asm.op(OP_ISZERO);
            asm.jumpi("ok_progress");
            emit_revert(&mut asm);
            asm.label("ok_progress");
        }
        _ => panic!("unknown progress variant"),
    }
    // next = cursor + field_len
    asm.dup(2);
    asm.op(OP_ADD);
    // require(next >= cursor)
    asm.dup(2);
    asm.dup(2);
    asm.op(OP_LT); // next < cursor
    asm.op(OP_ISZERO);
    asm.jumpi("ok_over");
    emit_revert(&mut asm);
    asm.label("ok_over");
    // require(next <= CALLDATASIZE)
    asm.dup(1);
    asm.op(OP_CALLDATASIZE);
    asm.op(OP_LT); // cd < next
    asm.op(OP_ISZERO);
    asm.jumpi("ok_bound");
    emit_revert(&mut asm);
    asm.label("ok_bound");
    asm.swap(1);
    asm.op(OP_POP);
    asm.jump("loop");
    asm.label("exit");
    asm.op(OP_STOP);
    asm.finish()
}

fn build_bounded_tlv_loop(field_bits: u8) -> Vec<u8> {
    assert!(field_bits == 8 || field_bits == 16);
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, SEL_BATCH_TLV, "body", "fallback");
    asm.push_u8(4);
    asm.jump("loop");
    asm.label("loop");
    // require(cursor + 32 <= CALLDATASIZE) else exit (keeps word load in bounds)
    asm.dup(1);
    asm.push_u8(0x20);
    asm.op(OP_ADD);
    asm.op(OP_CALLDATASIZE);
    asm.op(OP_LT);
    asm.jumpi("exit");
    // field_len = top 1 or 2 bytes of calldata word at cursor.
    asm.dup(1);
    asm.op(OP_CALLDATALOAD);
    asm.push_u8((256u16 - field_bits as u16) as u8);
    asm.op(OP_SHR);
    // require(field_len != 0)
    asm.push_u8(0);
    asm.dup(2);
    asm.op(OP_EQ);
    asm.op(OP_ISZERO);
    asm.jumpi("ok_progress");
    emit_revert(&mut asm);
    asm.label("ok_progress");
    // next = cursor + field_len
    asm.dup(2);
    asm.op(OP_ADD);
    // require(next <= CALLDATASIZE) (implicit small field bound covers wrap)
    asm.dup(1);
    asm.op(OP_CALLDATASIZE);
    asm.op(OP_LT);
    asm.op(OP_ISZERO);
    asm.jumpi("ok_bound");
    emit_revert(&mut asm);
    asm.label("ok_bound");
    asm.swap(1);
    asm.op(OP_POP);
    asm.jump("loop");
    asm.label("exit");
    asm.op(OP_STOP);
    asm.finish()
}

fn build_fixed_stride_copy_loop(stride: u8) -> Vec<u8> {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, SEL_BATCH_PACKED, "body", "fallback");
    asm.push_u8(4);
    asm.jump("loop");
    asm.label("loop");
    // require(cursor + stride <= CALLDATASIZE) else exit
    asm.dup(1);
    asm.push_u8(stride);
    asm.op(OP_ADD);
    asm.op(OP_CALLDATASIZE);
    asm.op(OP_LT);
    asm.jumpi("exit");
    // CALLDATACOPY(dest=0, src=cursor, len=stride)
    asm.push_u8(stride);
    asm.dup(2);
    asm.push_u8(0);
    asm.op(OP_CALLDATACOPY);
    // cursor += stride
    asm.push_u8(stride);
    asm.op(OP_ADD);
    asm.jump("loop");
    asm.label("exit");
    asm.op(OP_STOP);
    asm.finish()
}

#[test]
fn truncated_guard_gt_end_calldatasize_form_is_clean() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, SEL_DECODE_PACKED, "body", "fallback");
    // require(!(36 > CALLDATASIZE)) i.e. CALLDATASIZE >= 36.
    asm.op(OP_CALLDATASIZE);
    asm.push_u8(36);
    asm.op(OP_GT);
    asm.op(OP_ISZERO);
    asm.jumpi("ok");
    emit_revert(&mut asm);
    asm.label("ok");
    asm.push_u8(4);
    asm.op(OP_CALLDATALOAD);
    asm.op(OP_POP);
    asm.op(OP_STOP);
    let report = analyze(&asm.finish());
    assert!(
        !has_detector(&report, "TruncatedCalldataZeroPadOverread"),
        "{:?}",
        report.findings
    );
}

#[test]
fn truncated_guard_slt_sub_calldatasize_off_form_is_clean() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, SEL_DECODE_PACKED, "body", "fallback");
    // solc 0.8 style: require((CALLDATASIZE - 4) >= 32) via SLT.
    asm.push_u8(32);
    asm.push_u8(4);
    asm.op(OP_CALLDATASIZE);
    asm.op(OP_SUB);
    asm.op(OP_SLT);
    asm.op(OP_ISZERO);
    asm.jumpi("ok");
    emit_revert(&mut asm);
    asm.label("ok");
    asm.push_u8(4);
    asm.op(OP_CALLDATALOAD);
    asm.op(OP_POP);
    asm.op(OP_STOP);
    let report = analyze(&asm.finish());
    assert!(
        !has_detector(&report, "TruncatedCalldataZeroPadOverread"),
        "{:?}",
        report.findings
    );
}

#[test]
fn truncated_guard_slt_inverted_polarity_flags() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, SEL_DECODE_PACKED, "body", "fallback");
    // Inverted: jump to the load when SLT says truncated.
    asm.push_u8(32);
    asm.push_u8(4);
    asm.op(OP_CALLDATASIZE);
    asm.op(OP_SUB);
    asm.op(OP_SLT);
    asm.jumpi("ok");
    emit_revert(&mut asm);
    asm.label("ok");
    asm.push_u8(4);
    asm.op(OP_CALLDATALOAD);
    asm.op(OP_POP);
    asm.op(OP_STOP);
    let report = analyze(&asm.finish());
    assert!(has_detector(&report, "TruncatedCalldataZeroPadOverread"));
}

#[test]
fn truncated_guard_lt_sub_calldatasize_bodylen_form_is_clean() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, SEL_DECODE_PACKED, "body", "fallback");
    // require((CALLDATASIZE - 4) >= 32) via unsigned LT on SUB.
    asm.push_u8(32);
    asm.push_u8(4);
    asm.op(OP_CALLDATASIZE);
    asm.op(OP_SUB);
    asm.op(OP_LT);
    asm.op(OP_ISZERO);
    asm.jumpi("ok");
    emit_revert(&mut asm);
    asm.label("ok");
    asm.push_u8(4);
    asm.op(OP_CALLDATALOAD);
    asm.op(OP_POP);
    asm.op(OP_STOP);
    let report = analyze(&asm.finish());
    assert!(
        !has_detector(&report, "TruncatedCalldataZeroPadOverread"),
        "{:?}",
        report.findings
    );
}

#[test]
fn truncated_guard_gt_strict_threshold_form_is_clean() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, SEL_DECODE_PACKED, "body", "fallback");
    // require(CALLDATASIZE > 35) implies CALLDATASIZE >= 36.
    asm.push_u8(35);
    asm.op(OP_CALLDATASIZE);
    asm.op(OP_GT);
    asm.jumpi("ok");
    emit_revert(&mut asm);
    asm.label("ok");
    asm.push_u8(4);
    asm.op(OP_CALLDATALOAD);
    asm.op(OP_POP);
    asm.op(OP_STOP);
    let report = analyze(&asm.finish());
    assert!(
        !has_detector(&report, "TruncatedCalldataZeroPadOverread"),
        "{:?}",
        report.findings
    );
}

#[test]
fn truncated_insufficient_under_bound_24_for_offset_56_flags() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, SEL_DECODE_PACKED, "body", "fallback");
    emit_require_calldatasize_ge(&mut asm, 24, "ok24");
    asm.push_u8(56);
    asm.op(OP_CALLDATALOAD);
    asm.op(OP_POP);
    asm.op(OP_STOP);
    let report = analyze(&asm.finish());
    assert!(has_detector(&report, "TruncatedCalldataZeroPadOverread"));
    let f = find_detector(&report, "TruncatedCalldataZeroPadOverread").unwrap();
    assert!(f.detail.contains("offset 56"), "{}", f.detail);
}

#[test]
fn truncated_proxy_forward_calldatacopy_delegatecall_is_clean() {
    let mut asm = Asm::new();
    // Standard fallback forwarding: CALLDATACOPY(0, 0, CALLDATASIZE) + DELEGATECALL.
    asm.op(OP_CALLDATASIZE);
    asm.push_u8(0);
    asm.push_u8(0);
    asm.op(OP_CALLDATACOPY);
    // DELEGATECALL(gas, addr, in_offset, in_size, out_offset, out_size)
    asm.push_u8(0);
    asm.push_u8(0);
    asm.op(OP_CALLDATASIZE);
    asm.push_u8(0);
    asm.op(OP_CALLER);
    asm.op(OP_GAS);
    asm.op(OP_DELEGATECALL);
    asm.op(OP_POP);
    asm.op(OP_STOP);
    let report = analyze(&asm.finish());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn truncated_calldatacopy_direct_calldatasize_minus_src_is_clean() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, SEL_BATCH_TRANSFER, "body", "fallback");
    // len = CALLDATASIZE - 4, src = 4.
    asm.push_u8(4);
    asm.op(OP_CALLDATASIZE);
    asm.op(OP_SUB);
    asm.push_u8(4);
    asm.push_u8(0);
    asm.op(OP_CALLDATACOPY);
    asm.op(OP_STOP);
    let report = analyze(&asm.finish());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn truncated_post_copy_guard_does_not_dominate_flags() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, SEL_BATCH_TRANSFER, "body", "fallback");
    // Copy body word without body-length guard.
    asm.push_u8(0x20);
    asm.push_u8(4);
    asm.push_u8(0);
    asm.op(OP_CALLDATACOPY);
    // Guard only afterwards.
    emit_require_calldatasize_ge(&mut asm, 36, "late_ok");
    asm.op(OP_STOP);
    let report = analyze(&asm.finish());
    assert!(has_detector(&report, "TruncatedCalldataZeroPadOverread"));
}

#[test]
fn loop_cursor_inverted_iszero_field_len_polarity_flags() {
    let code = build_progress_variant_loop(SEL_BATCH_TLV, "inverted_iszero");
    let report = analyze(&code);
    assert!(
        has_detector(&report, "PackedLoopCursorWrapOrNoProgress"),
        "{:?}",
        report.findings
    );
}

#[test]
fn loop_cursor_eq_zero_progress_guard_flags() {
    let code = build_progress_variant_loop(SEL_BATCH_TLV, "eq_zero");
    let report = analyze(&code);
    assert!(has_detector(&report, "PackedLoopCursorWrapOrNoProgress"));
}

#[test]
fn loop_cursor_eq_iszero_ne_zero_progress_is_clean() {
    let code = build_progress_variant_loop(SEL_BATCH_TLV, "ne_zero");
    let report = analyze(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn loop_cursor_double_iszero_progress_is_clean() {
    let code = build_progress_variant_loop(SEL_BATCH_TLV, "double_iszero");
    let report = analyze(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn loop_cursor_tlv_1byte_bounded_is_clean() {
    let code = build_bounded_tlv_loop(8);
    let report = analyze(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn loop_cursor_tlv_2byte_bounded_is_clean() {
    let code = build_bounded_tlv_loop(16);
    let report = analyze(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn loop_cursor_fixed_strides_20_and_52_are_clean() {
    for stride in [20u8, 52u8] {
        let code = build_fixed_stride_copy_loop(stride);
        let report = analyze(&code);
        assert!(
            report.findings.is_empty(),
            "stride={stride}: {:?}",
            report.findings
        );
    }
}

#[test]
fn memory_bomb_mstore_cd_minus_4_bound_is_clean() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, SEL_BATCH_PACKED, "body", "fallback");
    emit_require_calldatasize_ge(&mut asm, 36, "ok_read");
    asm.push_u8(4);
    asm.op(OP_CALLDATALOAD);
    asm.push_u8(0xe0);
    asm.op(OP_SHR); // [len]
    // require(len <= CALLDATASIZE - 4)
    asm.push_u8(4);
    asm.op(OP_CALLDATASIZE);
    asm.op(OP_SUB);
    asm.dup(2);
    asm.op(OP_GT);
    asm.op(OP_ISZERO);
    asm.jumpi("ok");
    emit_revert(&mut asm);
    asm.label("ok");
    here_and_add_mstore(&mut asm);
    asm.op(OP_STOP);
    let report = analyze(&asm.finish());
    assert!(
        !has_detector(&report, "UnboundedCalldataMemoryExpansionBomb"),
        "{:?}",
        report.findings
    );
}

#[test]
fn memory_bomb_calldatacopy_calldatasize_bounded_is_clean() {
    let code = build_memory_bomb_copy(SEL_BATCH_TRANSFER, "cd");
    let report = analyze(&code);
    assert!(
        !has_detector(&report, "UnboundedCalldataMemoryExpansionBomb"),
        "{:?}",
        report.findings
    );
    assert!(!has_detector(&report, "TruncatedCalldataZeroPadOverread"));
}

#[test]
fn memory_bomb_calldatacopy_dynamic_src_sub_underflow_flags() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, SEL_BATCH_TRANSFER, "body", "fallback");
    // len = CALLDATALOAD(4) >> 224
    asm.push_u8(4);
    asm.op(OP_CALLDATALOAD);
    asm.push_u8(0xe0);
    asm.op(OP_SHR); // [len]
    // src = CALLDATALOAD(0) >> 224 (caller-controlled, may exceed CALLDATASIZE)
    asm.push_u8(0);
    asm.op(OP_CALLDATALOAD);
    asm.push_u8(0xe0);
    asm.op(OP_SHR); // [len, src]
    // Keep src for the copy while computing CALLDATASIZE - src.
    asm.dup(1); // [len, src, src]
    // require(len <= CALLDATASIZE - src); UNDERFLOWS when src > CALLDATASIZE.
    asm.op(OP_CALLDATASIZE);
    asm.op(OP_SUB); // [len, src, cd - src]
    asm.dup(3);
    asm.op(OP_GT); // len > (cd - src)
    asm.op(OP_ISZERO);
    asm.jumpi("ok");
    emit_revert(&mut asm);
    asm.label("ok");
    // stack [len, src] -> dest 0 + CALLDATACOPY
    asm.push_u8(0);
    asm.op(OP_CALLDATACOPY);
    asm.op(OP_STOP);
    let report = analyze(&asm.finish());
    assert!(
        has_detector(&report, "UnboundedCalldataMemoryExpansionBomb"),
        "{:?}",
        report.findings
    );
}

#[test]
fn memory_bomb_post_copy_guard_flags() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, SEL_BATCH_TRANSFER, "body", "fallback");
    emit_require_calldatasize_ge(&mut asm, 36, "ok_read");
    // len = CALLDATALOAD(4) >> 224
    asm.push_u8(4);
    asm.op(OP_CALLDATALOAD);
    asm.push_u8(0xe0);
    asm.op(OP_SHR);
    asm.push_u8(0);
    asm.push_u8(0);
    asm.op(OP_CALLDATACOPY);
    // Post-copy guard only.
    asm.push_u8(4);
    asm.op(OP_CALLDATALOAD);
    asm.push_u8(0xe0);
    asm.op(OP_SHR);
    asm.push_u64(0x100);
    asm.dup(2);
    asm.op(OP_GT);
    asm.op(OP_ISZERO);
    asm.jumpi("late_ok");
    emit_revert(&mut asm);
    asm.label("late_ok");
    asm.op(OP_STOP);
    let report = analyze(&asm.finish());
    assert!(
        has_detector(&report, "UnboundedCalldataMemoryExpansionBomb"),
        "{:?}",
        report.findings
    );
}

#[test]
fn memory_bomb_inverted_lt_polarity_guard_flags() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, SEL_BATCH_TRANSFER, "body", "fallback");
    emit_require_calldatasize_ge(&mut asm, 36, "ok_read");
    // len = CALLDATALOAD(4) >> 224
    asm.push_u8(4);
    asm.op(OP_CALLDATALOAD);
    asm.push_u8(0xe0);
    asm.op(OP_SHR); // [len]
    // Inverted LT: jump to copy when !(len < 0x100), i.e. len >= MAX.
    asm.push_u64(0x100);
    asm.dup(2);
    asm.op(OP_LT);
    asm.op(OP_ISZERO);
    asm.jumpi("ok");
    emit_revert(&mut asm);
    asm.label("ok");
    asm.push_u8(0);
    asm.push_u8(0);
    asm.op(OP_CALLDATACOPY);
    asm.op(OP_STOP);
    let report = analyze(&asm.finish());
    assert!(
        has_detector(&report, "UnboundedCalldataMemoryExpansionBomb"),
        "{:?}",
        report.findings
    );
}

#[test]
fn memory_bomb_mstore_value_cd_bound_is_clean() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, SEL_BATCH_PACKED, "body", "fallback");
    emit_require_calldatasize_ge(&mut asm, 36, "ok_read");
    // len = CALLDATALOAD(4) >> 224
    asm.push_u8(4);
    asm.op(OP_CALLDATALOAD);
    asm.push_u8(0xe0);
    asm.op(OP_SHR); // [len]
    // value = ptr + len = 0x80 + len
    asm.push_u8(0x80);
    asm.op(OP_ADD); // [value]
    // require(value <= CALLDATASIZE)
    asm.dup(1);
    asm.op(OP_CALLDATASIZE);
    asm.op(OP_LT); // cd < value
    asm.op(OP_ISZERO);
    asm.jumpi("ok");
    emit_revert(&mut asm);
    asm.label("ok");
    // MSTORE(0x40, value)
    asm.push_u8(0x40);
    asm.op(OP_MSTORE);
    asm.op(OP_STOP);
    let report = analyze(&asm.finish());
    assert!(
        !has_detector(&report, "UnboundedCalldataMemoryExpansionBomb"),
        "{:?}",
        report.findings
    );
}

#[test]
fn batch_eth_per_item_guard_with_accumulation_still_flags() {
    // Loop accumulates totalSent += ethAmount but only checks ethAmount <= CALLVALUE.
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, SEL_BATCH_ETH, "body", "fallback");
    asm.push_u8(4); // cursor
    asm.push_u8(0); // totalSent
    asm.jump("loop");
    asm.label("loop");
    asm.dup(2);
    asm.push_u8(0x20);
    asm.op(OP_ADD);
    asm.op(OP_CALLDATASIZE);
    asm.op(OP_LT);
    asm.jumpi("exit");
    // amount = CALLDATALOAD(cursor) >> 224
    asm.dup(2);
    asm.op(OP_CALLDATALOAD);
    asm.push_u8(0xe0);
    asm.op(OP_SHR); // [c,total,amount]
    // newTotal = total + amount, preserving amount on top: [c,newTotal,amount]
    asm.dup(1); // [c,t,a,a]
    asm.swap(2); // [c,a,a,t]
    asm.op(OP_ADD); // [c,a,newTotal]
    asm.swap(1); // [c,newTotal,a]
    // PER-ITEM ONLY: require(amount <= CALLVALUE)
    asm.op(OP_CALLVALUE);
    asm.dup(2); // copies amount -> [c,nt,a,cv,a]
    asm.op(OP_GT);
    asm.op(OP_ISZERO);
    asm.jumpi("ok");
    emit_revert(&mut asm);
    asm.label("ok");
    emit_batch_call(&mut asm, "accounted_le");
    asm.swap(1);
    asm.push_u8(0x20);
    asm.op(OP_ADD);
    asm.swap(1);
    asm.jump("loop");
    asm.label("exit");
    asm.op(OP_STOP);
    let report = analyze(&asm.finish());
    assert!(
        has_detector(&report, "PackedBatchEthSumMismatchOrOverpay"),
        "{:?}",
        report.findings
    );
}

#[test]
fn batch_eth_cross_field_accumulation_does_not_cover_sent_value_flags() {
    // Loop accumulates fieldB into totalSent but CALL sends fieldA with guard totalSent <= CALLVALUE.
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, SEL_BATCH_ETH, "body", "fallback");
    asm.push_u8(4);
    asm.push_u8(0);
    asm.jump("loop");
    asm.label("loop");
    asm.dup(2);
    asm.push_u8(0x20);
    asm.op(OP_ADD);
    asm.op(OP_CALLDATASIZE);
    asm.op(OP_LT);
    asm.jumpi("exit");
    // amountA = CALLDATALOAD(cursor) >> 224 (value sent by CALL)
    asm.dup(2);
    asm.op(OP_CALLDATALOAD);
    asm.push_u8(0xe0);
    asm.op(OP_SHR); // [c,total,A]
    // amountB = CALLDATALOAD(cursor) >> 216 (different calldata field)
    asm.dup(3);
    asm.op(OP_CALLDATALOAD);
    asm.push_u8(0xd8);
    asm.op(OP_SHR); // [c,total,A,B]
    // newTotal = total + B preserving A on top: [c,newTotal,A]
    asm.swap(1); // [c,total,B,A]
    asm.swap(2); // [c,A,B,total]
    asm.op(OP_ADD); // [c,A,newTotal]
    asm.swap(1); // [c,newTotal,A]
    // require(newTotal <= CALLVALUE)
    asm.op(OP_CALLVALUE);
    asm.dup(3);
    asm.op(OP_GT);
    asm.op(OP_ISZERO);
    asm.jumpi("ok");
    emit_revert(&mut asm);
    asm.label("ok");
    emit_batch_call(&mut asm, "accounted_le");
    asm.swap(1);
    asm.push_u8(0x20);
    asm.op(OP_ADD);
    asm.swap(1);
    asm.jump("loop");
    asm.label("exit");
    asm.op(OP_STOP);
    let report = analyze(&asm.finish());
    assert!(
        has_detector(&report, "PackedBatchEthSumMismatchOrOverpay"),
        "{:?}",
        report.findings
    );
}

#[test]
fn batch_eth_inverted_lt_callvalue_polarity_flags() {
    let code = build_batch_eth_loop(SEL_BATCH_ETH, "inverted_lt");
    let report = analyze(&code);
    assert!(
        has_detector(&report, "PackedBatchEthSumMismatchOrOverpay"),
        "{:?}",
        report.findings
    );
}

#[test]
fn batch_eth_post_call_guard_does_not_dominate_flags() {
    let code = build_batch_eth_loop(SEL_BATCH_ETH, "guard_after");
    let report = analyze(&code);
    assert!(
        has_detector(&report, "PackedBatchEthSumMismatchOrOverpay"),
        "{:?}",
        report.findings
    );
}

#[test]
fn batch_eth_nonpayable_callvalue_revert_value_zero_is_clean() {
    let code = build_batch_eth_loop(SEL_BATCH_TRANSFER, "nonpayable_zero");
    let report = analyze(&code);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn dead_block_loop_call_spoof_is_ignored() {
    let mut asm = Asm::new();
    emit_dispatcher(&mut asm, SEL_BATCH_ETH, "body", "fallback");
    asm.op(OP_STOP);
    // Unreachable loop with cursor advance and calldata-derived CALL value.
    asm.label("dead_loop");
    asm.dup(1);
    asm.op(OP_CALLDATALOAD);
    asm.push_u8(0xe0);
    asm.op(OP_SHR);
    // CALL value = popped amount.
    asm.push_u8(0);
    asm.push_u8(0);
    asm.push_u8(0);
    asm.push_u8(0);
    asm.dup(5);
    asm.op(OP_CALLER);
    asm.op(OP_GAS);
    asm.op(OP_CALL);
    asm.op(OP_POP);
    asm.op(OP_POP);
    asm.op(OP_CALLDATASIZE);
    asm.op(OP_ADD);
    asm.jump("dead_loop");
    let report = analyze(&asm.finish());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}
