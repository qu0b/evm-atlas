//! Stage-3 research prototype: dynamic ABI head/tail offset bounds, overlapping-slice aliasing &
//! calldata decoder verifier.
//!
//! This integration test is intentionally self-contained (zero edits to `crates/evm-re/src/`). It
//! reuses the public disassembler, CFG, metadata stripper, and analysis entry point from `evm-re`,
//! then runs a bounded path-aware abstract interpreter over runtime bytecode to detect four classes
//! of dynamic ABI calldata decoding hazards:
//!
//! 1. `MissingCalldataTailBoundsCheck` (`High`): a dynamic ABI head/tail offset or length reaches
//!    `CALLDATACOPY` without a dominating `CALLDATASIZE >= tail_data_start + byte_len` check.
//! 2. `UncheckedDynamicOffsetOverflow` (`High`): dynamic tail arithmetic (`4 + offset`,
//!    `tail + 32 + len`, `SHL(5, len)` / `MUL(32, len)`) has no upper bound or checked-add proof,
//!    allowing 256-bit wrap-around into earlier calldata words.
//! 3. `OverlappingDynamicSliceAliasing` (`Medium`): a decoder reads two or more dynamic head
//!    pointers into raw slices without distinctness/non-overlap validation, so crafted ABI head
//!    words can point both parameters at the same tail.
//! 4. `DirtyAbiScalarDecode` (`Medium`): an unmasked narrow ABI scalar (`address`, `bool`,
//!    `uint8`/`uint16`/`uint32`/`uint96`) flows from `CALLDATALOAD` into a sink without cleanup or
//!    strict upper-bit rejection.

use evm_re::analyze_bytecode;
use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::disasm::{Instruction, disassemble};
use evm_re::metadata::strip_metadata;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Instant;

const MAX_PATHS: usize = 4096;
const MAX_BLOCK_VISITS: usize = 16;
const MAX_TOTAL_INSNS: usize = 200_000;
const MAX_STACK: usize = 128;
const MAX_MEMORY_SLOTS: usize = 128;
const MAX_FACTS: usize = 256;
const MAX_EXPR_DEPTH: u16 = 24;
const MAX_ADD_TERMS: usize = 16;
const MAX_ACTIVATED_SLOTS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    High,
    Medium,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum AbiDecoderFindingKind {
    MissingCalldataTailBoundsCheck,
    UncheckedDynamicOffsetOverflow,
    OverlappingDynamicSliceAliasing,
    DirtyAbiScalarDecode,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct AbiDecoderFinding {
    pub kind: AbiDecoderFindingKind,
    pub severity: Severity,
    pub pc: usize,
    pub related_pc: Option<usize>,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbiDecoderReport {
    pub raw_len: usize,
    pub exec_len: usize,
    pub instruction_count: usize,
    pub block_count: usize,
    pub metadata_stripped: bool,
    pub counts_by_kind: BTreeMap<String, usize>,
    pub counts_by_severity: BTreeMap<String, usize>,
    pub findings: Vec<AbiDecoderFinding>,
}

/// Analyze raw runtime bytecode and return a deterministic, JSON-serializable report.
pub fn analyze_abi_decoder(raw_bytecode: &[u8]) -> AbiDecoderReport {
    let (exec_slice, metadata) = strip_metadata(raw_bytecode);
    let insns = disassemble(exec_slice);
    let cfg = ControlFlowGraph::build(&insns);
    let mut findings = analyze_paths(&insns, &cfg);
    findings.sort();
    findings.dedup();

    let mut counts_by_kind = BTreeMap::new();
    let mut counts_by_severity = BTreeMap::new();
    for finding in &findings {
        *counts_by_kind
            .entry(format!("{:?}", finding.kind))
            .or_insert(0) += 1;
        *counts_by_severity
            .entry(format!("{:?}", finding.severity))
            .or_insert(0) += 1;
    }

    AbiDecoderReport {
        raw_len: raw_bytecode.len(),
        exec_len: exec_slice.len(),
        instruction_count: insns.len(),
        block_count: cfg.blocks.len(),
        metadata_stripped: metadata.is_some(),
        counts_by_kind,
        counts_by_severity,
        findings,
    }
}

// ---------------------------------------------------------------------------
// Bounded 256-bit word helper
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Word([u64; 4]);

impl Word {
    const ZERO: Self = Word([0, 0, 0, 0]);
    const ONE: Self = Word([0, 0, 0, 1]);
    const MAX: Self = Word([u64::MAX; 4]);

    fn from_u64(value: u64) -> Self {
        Word([0, 0, 0, value])
    }

    fn from_be_bytes(bytes: [u8; 32]) -> Self {
        let mut limbs = [0u64; 4];
        for (i, chunk) in bytes.chunks_exact(8).enumerate() {
            let mut buf = [0u8; 8];
            buf.copy_from_slice(chunk);
            limbs[i] = u64::from_be_bytes(buf);
        }
        Word(limbs)
    }

    fn to_u64(self) -> Option<u64> {
        if self.0[0] == 0 && self.0[1] == 0 && self.0[2] == 0 {
            Some(self.0[3])
        } else {
            None
        }
    }

    fn is_zero(self) -> bool {
        self == Self::ZERO
    }

    fn add(self, rhs: Self) -> (Self, bool) {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in (0..4).rev() {
            let sum = self.0[i] as u128 + rhs.0[i] as u128 + carry;
            out[i] = sum as u64;
            carry = sum >> 64;
        }
        (Word(out), carry != 0)
    }

    fn sub(self, rhs: Self) -> (Self, bool) {
        let mut out = [0u64; 4];
        let mut borrow = 0u128;
        for i in (0..4).rev() {
            let lhs = self.0[i] as u128;
            let rhs_plus_borrow = rhs.0[i] as u128 + borrow;
            if lhs >= rhs_plus_borrow {
                out[i] = (lhs - rhs_plus_borrow) as u64;
                borrow = 0;
            } else {
                out[i] = ((1u128 << 64) + lhs - rhs_plus_borrow) as u64;
                borrow = 1;
            }
        }
        (Word(out), borrow != 0)
    }

    fn mul_u64(self, rhs: u64) -> (Self, bool) {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in (0..4).rev() {
            let product = self.0[i] as u128 * rhs as u128 + carry;
            out[i] = product as u64;
            carry = product >> 64;
        }
        (Word(out), carry != 0)
    }

    /// Wrapping 256-bit multiplication (EVM `MUL` semantics).
    fn mul(self, rhs: Self) -> Self {
        let a = [self.0[3], self.0[2], self.0[1], self.0[0]];
        let b = [rhs.0[3], rhs.0[2], rhs.0[1], rhs.0[0]];
        let mut product = [0u64; 8];
        for (i, &a_limb) in a.iter().enumerate() {
            let mut carry = 0u128;
            for (j, &b_limb) in b.iter().enumerate() {
                let idx = i + j;
                let acc = a_limb as u128 * b_limb as u128 + product[idx] as u128 + carry;
                product[idx] = acc as u64;
                carry = acc >> 64;
            }
            let mut idx = i + 4;
            while carry != 0 && idx < 8 {
                let acc = product[idx] as u128 + carry;
                product[idx] = acc as u64;
                carry = acc >> 64;
                idx += 1;
            }
        }
        Word([product[3], product[2], product[1], product[0]])
    }

    fn and(self, rhs: Self) -> Self {
        Word([
            self.0[0] & rhs.0[0],
            self.0[1] & rhs.0[1],
            self.0[2] & rhs.0[2],
            self.0[3] & rhs.0[3],
        ])
    }

    fn or(self, rhs: Self) -> Self {
        Word([
            self.0[0] | rhs.0[0],
            self.0[1] | rhs.0[1],
            self.0[2] | rhs.0[2],
            self.0[3] | rhs.0[3],
        ])
    }

    fn xor(self, rhs: Self) -> Self {
        Word([
            self.0[0] ^ rhs.0[0],
            self.0[1] ^ rhs.0[1],
            self.0[2] ^ rhs.0[2],
            self.0[3] ^ rhs.0[3],
        ])
    }

    fn shl(self, bits: usize) -> Self {
        if bits >= 256 {
            return Self::ZERO;
        }
        if bits == 0 {
            return self;
        }
        let word_shift = bits / 64;
        let bit_shift = bits % 64;
        let mut out = [0u64; 4];
        for (i, slot) in out.iter_mut().enumerate() {
            let src = i + word_shift;
            if src >= 4 {
                continue;
            }
            let mut value = self.0[src] << bit_shift;
            if bit_shift > 0 && src + 1 < 4 {
                value |= self.0[src + 1] >> (64 - bit_shift);
            }
            *slot = value;
        }
        Self(out)
    }

    fn shr(self, bits: usize) -> Self {
        if bits >= 256 {
            return Self::ZERO;
        }
        if bits == 0 {
            return self;
        }
        let word_shift = bits / 64;
        let bit_shift = bits % 64;
        let mut out = [0u64; 4];
        for (i, slot) in out.iter_mut().enumerate() {
            if i < word_shift {
                continue;
            }
            let src = i - word_shift;
            let mut value = self.0[src] >> bit_shift;
            if bit_shift > 0 && src > 0 {
                value |= self.0[src - 1] << (64 - bit_shift);
            }
            *slot = value;
        }
        Self(out)
    }

    fn low_bits_mask(bits: usize) -> Self {
        if bits >= 256 {
            Self::MAX
        } else if bits == 0 {
            Self::ZERO
        } else {
            let (mask, _) = Self::ONE.shl(bits).sub(Self::ONE);
            mask
        }
    }

    fn fits_bits(self, bits: usize) -> bool {
        self <= Self::low_bits_mask(bits)
    }
}

// ---------------------------------------------------------------------------
// Symbolic expressions with bounded depth
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Expr {
    Const(Word),
    CalldataSize,
    HeadLoad { slot: u32 },
    DynLength { slot: u32 },
    CalldataLoad { offset: Box<Expr> },
    Add(Vec<Expr>),
    Sub(Box<Expr>, Box<Expr>),
    Mul(Box<Expr>, Box<Expr>),
    Shl { shift: Box<Expr>, value: Box<Expr> },
    Shr { shift: Box<Expr>, value: Box<Expr> },
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Xor(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    Lt(Box<Expr>, Box<Expr>),
    Gt(Box<Expr>, Box<Expr>),
    Slt(Box<Expr>, Box<Expr>),
    Eq(Box<Expr>, Box<Expr>),
    IsZero(Box<Expr>),
    Top,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Sym {
    expr: Expr,
    depth: u16,
}

impl Sym {
    fn constant(value: Word) -> Self {
        Sym {
            expr: Expr::Const(value),
            depth: 0,
        }
    }

    fn leaf(expr: Expr) -> Self {
        Sym { expr, depth: 1 }
    }

    fn top() -> Self {
        Sym {
            expr: Expr::Top,
            depth: 0,
        }
    }

    fn is_top(&self) -> bool {
        self.expr == Expr::Top
    }

    fn unary(expr: Expr, child: &Sym) -> Self {
        let depth = child.depth.saturating_add(1);
        if depth > MAX_EXPR_DEPTH {
            return Self::top();
        }
        Sym { expr, depth }
    }

    fn binary(expr: Expr, a: &Sym, b: &Sym) -> Self {
        if a.is_top() || b.is_top() {
            return Self::top();
        }
        let depth = a.depth.max(b.depth).saturating_add(1);
        if depth > MAX_EXPR_DEPTH {
            return Self::top();
        }
        Sym { expr, depth }
    }
}

fn make_add(a: Expr, b: Expr) -> Expr {
    if a == Expr::Top || b == Expr::Top {
        return Expr::Top;
    }
    let mut terms = Vec::new();
    let mut const_sum = Word::ZERO;
    for expr in [a, b] {
        match expr {
            Expr::Const(c) => {
                let (sum, _) = const_sum.add(c);
                const_sum = sum;
            }
            Expr::Add(inner) => {
                for term in inner {
                    if let Expr::Const(c) = term {
                        let (sum, _) = const_sum.add(c);
                        const_sum = sum;
                    } else {
                        terms.push(term);
                    }
                }
            }
            other => terms.push(other),
        }
    }
    if !const_sum.is_zero() || terms.is_empty() {
        terms.push(Expr::Const(const_sum));
    }
    terms.sort();
    terms.dedup();
    if terms.len() > MAX_ADD_TERMS {
        return Expr::Top;
    }
    match terms.len() {
        0 => Expr::Const(Word::ZERO),
        1 => terms.pop().unwrap_or(Expr::Const(Word::ZERO)),
        _ => Expr::Add(terms),
    }
}

fn make_sub(a: Expr, b: Expr) -> Expr {
    if a == Expr::Top || b == Expr::Top {
        return Expr::Top;
    }
    if let (Expr::Const(x), Expr::Const(y)) = (&a, &b) {
        let (diff, _) = x.sub(*y);
        return Expr::Const(diff);
    }
    if b == Expr::Const(Word::ZERO) {
        return a;
    }
    if a == b {
        return Expr::Const(Word::ZERO);
    }
    Expr::Sub(Box::new(a), Box::new(b))
}

fn make_mul(a: Expr, b: Expr) -> Expr {
    if a == Expr::Top || b == Expr::Top {
        return Expr::Top;
    }
    if let (Expr::Const(x), Expr::Const(y)) = (&a, &b) {
        return Expr::Const(x.mul(*y));
    }
    if a == Expr::Const(Word::ZERO) || b == Expr::Const(Word::ZERO) {
        return Expr::Const(Word::ZERO);
    }
    if a == Expr::Const(Word::ONE) {
        return b;
    }
    if b == Expr::Const(Word::ONE) {
        return a;
    }
    if a <= b {
        Expr::Mul(Box::new(a), Box::new(b))
    } else {
        Expr::Mul(Box::new(b), Box::new(a))
    }
}

fn make_shl(shift: Expr, value: Expr) -> Expr {
    if shift == Expr::Top || value == Expr::Top {
        return Expr::Top;
    }
    if let Expr::Const(s) = &shift
        && let Some(bits) = s.to_u64()
    {
        if bits == 0 {
            return value;
        }
        let bits_usize = usize::try_from(bits).unwrap_or(usize::MAX);
        if let Expr::Const(v) = &value {
            return Expr::Const(v.shl(bits_usize));
        }
        if bits_usize >= 256 {
            return Expr::Const(Word::ZERO);
        }
    }
    Expr::Shl {
        shift: Box::new(shift),
        value: Box::new(value),
    }
}

fn make_shr(shift: Expr, value: Expr) -> Expr {
    if shift == Expr::Top || value == Expr::Top {
        return Expr::Top;
    }
    if let Expr::Const(s) = &shift
        && let Some(bits) = s.to_u64()
    {
        if bits == 0 {
            return value;
        }
        let bits_usize = usize::try_from(bits).unwrap_or(usize::MAX);
        if let Expr::Const(v) = &value {
            return Expr::Const(v.shr(bits_usize));
        }
        if bits_usize >= 256 {
            return Expr::Const(Word::ZERO);
        }
    }
    Expr::Shr {
        shift: Box::new(shift),
        value: Box::new(value),
    }
}

fn make_and(a: Expr, b: Expr) -> Expr {
    if a == Expr::Top || b == Expr::Top {
        return Expr::Top;
    }
    if let (Expr::Const(x), Expr::Const(y)) = (&a, &b) {
        return Expr::Const(x.and(*y));
    }
    if a == Expr::Const(Word::ZERO) || b == Expr::Const(Word::ZERO) {
        return Expr::Const(Word::ZERO);
    }
    if a == Expr::Const(Word::MAX) {
        return b;
    }
    if b == Expr::Const(Word::MAX) {
        return a;
    }
    if a == b {
        return a;
    }
    if a <= b {
        Expr::And(Box::new(a), Box::new(b))
    } else {
        Expr::And(Box::new(b), Box::new(a))
    }
}

fn make_or(a: Expr, b: Expr) -> Expr {
    if a == Expr::Top || b == Expr::Top {
        return Expr::Top;
    }
    if let (Expr::Const(x), Expr::Const(y)) = (&a, &b) {
        return Expr::Const(x.or(*y));
    }
    if a == Expr::Const(Word::ZERO) {
        return b;
    }
    if b == Expr::Const(Word::ZERO) {
        return a;
    }
    if a <= b {
        Expr::Or(Box::new(a), Box::new(b))
    } else {
        Expr::Or(Box::new(b), Box::new(a))
    }
}

fn make_xor(a: Expr, b: Expr) -> Expr {
    if a == Expr::Top || b == Expr::Top {
        return Expr::Top;
    }
    if let (Expr::Const(x), Expr::Const(y)) = (&a, &b) {
        return Expr::Const(x.xor(*y));
    }
    if a == b {
        return Expr::Const(Word::ZERO);
    }
    if a == Expr::Const(Word::ZERO) {
        return b;
    }
    if b == Expr::Const(Word::ZERO) {
        return a;
    }
    if a <= b {
        Expr::Xor(Box::new(a), Box::new(b))
    } else {
        Expr::Xor(Box::new(b), Box::new(a))
    }
}

fn signed_lt(a: Word, b: Word) -> bool {
    let a_neg = (a.0[0] >> 63) != 0;
    let b_neg = (b.0[0] >> 63) != 0;
    if a_neg != b_neg { a_neg } else { a < b }
}

fn make_cmp(kind: u8, a: Expr, b: Expr) -> Expr {
    if a == Expr::Top || b == Expr::Top {
        return Expr::Top;
    }
    if let (Expr::Const(x), Expr::Const(y)) = (&a, &b) {
        let value = match kind {
            0 => x < y,             // LT
            1 => x > y,             // GT
            2 => signed_lt(*x, *y), // SLT
            3 => x == y,            // EQ
            _ => false,
        };
        return Expr::Const(if value { Word::ONE } else { Word::ZERO });
    }
    let (box_a, box_b) = (Box::new(a), Box::new(b));
    match kind {
        0 => Expr::Lt(box_a, box_b),
        1 => Expr::Gt(box_a, box_b),
        2 => Expr::Slt(box_a, box_b),
        3 => Expr::Eq(box_a, box_b),
        _ => Expr::Top,
    }
}

fn tail_base_slot(expr: &Expr) -> Option<u32> {
    let Expr::Add(terms) = expr else {
        return None;
    };
    if terms.len() != 2 {
        return None;
    }
    if !terms
        .iter()
        .any(|term| *term == Expr::Const(Word::from_u64(4)))
    {
        return None;
    }
    terms.iter().find_map(|term| match term {
        Expr::HeadLoad { slot } => Some(*slot),
        _ => None,
    })
}

fn make_calldataload(offset: &Sym) -> Sym {
    if offset.is_top() {
        return Sym::top();
    }
    if let Expr::Const(word) = &offset.expr {
        if let Some(off) = word.to_u64()
            && off >= 4
            && (off - 4).is_multiple_of(32)
        {
            let slot = (off - 4) / 32;
            if let Ok(slot) = u32::try_from(slot)
                && slot < 1024
            {
                return Sym::leaf(Expr::HeadLoad { slot });
            }
        }
        return Sym::leaf(Expr::CalldataLoad {
            offset: Box::new(offset.expr.clone()),
        });
    }
    if let Some(slot) = tail_base_slot(&offset.expr) {
        return Sym::leaf(Expr::DynLength { slot });
    }
    Sym::leaf(Expr::CalldataLoad {
        offset: Box::new(offset.expr.clone()),
    })
}

fn expr_contains_dynamic_origin(expr: &Expr) -> bool {
    match expr {
        Expr::HeadLoad { .. } | Expr::DynLength { .. } => true,
        Expr::CalldataLoad { offset } => !matches!(**offset, Expr::Const(_)),
        Expr::Add(terms) => terms.iter().any(expr_contains_dynamic_origin),
        Expr::Sub(a, b)
        | Expr::Mul(a, b)
        | Expr::And(a, b)
        | Expr::Or(a, b)
        | Expr::Xor(a, b)
        | Expr::Lt(a, b)
        | Expr::Gt(a, b)
        | Expr::Slt(a, b)
        | Expr::Eq(a, b) => expr_contains_dynamic_origin(a) || expr_contains_dynamic_origin(b),
        Expr::Shl { shift, value } | Expr::Shr { shift, value } => {
            expr_contains_dynamic_origin(shift) || expr_contains_dynamic_origin(value)
        }
        Expr::Not(inner) | Expr::IsZero(inner) => expr_contains_dynamic_origin(inner),
        Expr::Const(_) | Expr::CalldataSize | Expr::Top => false,
    }
}

fn expr_mentions_raw_head(expr: &Expr) -> bool {
    match expr {
        Expr::HeadLoad { .. } => true,
        Expr::Add(terms) => terms.iter().any(expr_mentions_raw_head),
        Expr::Sub(a, b)
        | Expr::Mul(a, b)
        | Expr::And(a, b)
        | Expr::Or(a, b)
        | Expr::Xor(a, b)
        | Expr::Lt(a, b)
        | Expr::Gt(a, b)
        | Expr::Slt(a, b)
        | Expr::Eq(a, b) => expr_mentions_raw_head(a) || expr_mentions_raw_head(b),
        Expr::Shl { shift, value } | Expr::Shr { shift, value } => {
            expr_mentions_raw_head(shift) || expr_mentions_raw_head(value)
        }
        Expr::Not(inner) | Expr::IsZero(inner) => expr_mentions_raw_head(inner),
        Expr::CalldataLoad { offset } => expr_mentions_raw_head(offset),
        Expr::Const(_) | Expr::CalldataSize | Expr::DynLength { .. } | Expr::Top => false,
    }
}

fn collect_head_slots(expr: &Expr, out: &mut BTreeSet<u32>) {
    match expr {
        Expr::HeadLoad { slot } => {
            if out.len() < MAX_ACTIVATED_SLOTS {
                out.insert(*slot);
            }
        }
        Expr::Add(terms) => {
            for term in terms {
                collect_head_slots(term, out);
            }
        }
        Expr::Sub(a, b)
        | Expr::Mul(a, b)
        | Expr::And(a, b)
        | Expr::Or(a, b)
        | Expr::Xor(a, b)
        | Expr::Lt(a, b)
        | Expr::Gt(a, b)
        | Expr::Slt(a, b)
        | Expr::Eq(a, b) => {
            collect_head_slots(a, out);
            collect_head_slots(b, out);
        }
        Expr::Shl { shift, value } | Expr::Shr { shift, value } => {
            collect_head_slots(shift, out);
            collect_head_slots(value, out);
        }
        Expr::Not(inner) | Expr::IsZero(inner) => collect_head_slots(inner, out),
        Expr::CalldataLoad { offset } => collect_head_slots(offset, out),
        Expr::Const(_) | Expr::CalldataSize | Expr::DynLength { .. } | Expr::Top => {}
    }
}

// ---------------------------------------------------------------------------
// Path facts and guard normalization
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum CmpOp {
    Lt,
    Le,
    Gt,
    Ge,
    Eq,
    Ne,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Atom {
    lhs: Expr,
    op: CmpOp,
    rhs: Expr,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Facts {
    atoms: Vec<Atom>,
}

impl Facts {
    fn add_atom(&mut self, atom: Atom) {
        if self.atoms.len() >= MAX_FACTS {
            return;
        }
        if !self.atoms.contains(&atom) {
            self.atoms.push(atom);
        }
    }
}

fn normalize_cond(expr: &Expr, truth: bool) -> Vec<Atom> {
    let mut out = Vec::new();
    normalize_cond_into(expr, truth, &mut out);
    out
}

fn normalize_cond_into(expr: &Expr, truth: bool, out: &mut Vec<Atom>) {
    match expr {
        Expr::IsZero(inner) => normalize_cond_into(inner, !truth, out),
        Expr::Eq(a, b) => {
            let op = if truth { CmpOp::Eq } else { CmpOp::Ne };
            out.push(Atom {
                lhs: (**a).clone(),
                op,
                rhs: (**b).clone(),
            });
        }
        Expr::Lt(a, b) => {
            let op = if truth { CmpOp::Lt } else { CmpOp::Ge };
            out.push(Atom {
                lhs: (**a).clone(),
                op,
                rhs: (**b).clone(),
            });
        }
        Expr::Gt(a, b) => {
            let op = if truth { CmpOp::Gt } else { CmpOp::Le };
            out.push(Atom {
                lhs: (**a).clone(),
                op,
                rhs: (**b).clone(),
            });
        }
        Expr::Slt(a, b) => {
            if **b == Expr::Const(Word::ZERO) {
                let max_signed = Word::MAX.shr(1);
                let op = if truth { CmpOp::Gt } else { CmpOp::Le };
                out.push(Atom {
                    lhs: (**a).clone(),
                    op,
                    rhs: Expr::Const(max_signed),
                });
            } else if **a == Expr::Const(Word::ZERO) {
                let max_signed = Word::MAX.shr(1);
                let op = if truth { CmpOp::Lt } else { CmpOp::Ge };
                out.push(Atom {
                    lhs: (**b).clone(),
                    op,
                    rhs: Expr::Const(max_signed),
                });
            } else if truth {
                out.push(Atom {
                    lhs: expr.clone(),
                    op: CmpOp::Ne,
                    rhs: Expr::Const(Word::ZERO),
                });
            } else {
                out.push(Atom {
                    lhs: expr.clone(),
                    op: CmpOp::Eq,
                    rhs: Expr::Const(Word::ZERO),
                });
            }
        }
        Expr::And(a, b) if truth => {
            normalize_cond_into(a, true, out);
            normalize_cond_into(b, true, out);
        }
        _ => {
            let op = if truth { CmpOp::Ne } else { CmpOp::Eq };
            out.push(Atom {
                lhs: expr.clone(),
                op,
                rhs: Expr::Const(Word::ZERO),
            });
        }
    }
}

fn assume_condition(facts: &mut Facts, cond: &Sym, truth: bool) {
    for atom in normalize_cond(&cond.expr, truth) {
        facts.add_atom(atom);
    }
}

fn calldatasize_minus_constant(expr: &Expr) -> Option<Word> {
    let Expr::Sub(a, b) = expr else {
        return None;
    };
    if **a != Expr::CalldataSize {
        return None;
    }
    let Expr::Const(k) = **b else {
        return None;
    };
    k.to_u64().map(Word::from_u64)
}

/// Recognize the `solc 0.8+` signed-remaining-calldata idiom:
/// `SLT(SUB(CALLDATASIZE, ptr), k) == 0` (the non-reverting branch) implies
/// `CALLDATASIZE >= ptr + k`, provided both `ptr` and `k` are proven bounded below 2^255 so
/// the modular subtraction cannot wrap into a passing negative/positive pair.
fn signed_remaining_lower_bound(facts: &Facts, atom: &Atom) -> Option<Expr> {
    if atom.op != CmpOp::Eq || atom.rhs != Expr::Const(Word::ZERO) {
        return None;
    }
    let Expr::Slt(lhs, rhs) = &atom.lhs else {
        return None;
    };
    let Expr::Sub(minuend, ptr) = &**lhs else {
        return None;
    };
    if **minuend != Expr::CalldataSize {
        return None;
    }
    let max_signed = Word::MAX.shr(1);
    let ptr_bound = const_upper_bound(facts, ptr)?;
    if ptr_bound > max_signed {
        return None;
    }
    let rhs_bound = const_upper_bound(facts, rhs)?;
    if rhs_bound > max_signed {
        return None;
    }
    let sum = make_add((**ptr).clone(), (**rhs).clone());
    let sum_bound = const_upper_bound(facts, &sum)?;
    if sum_bound > max_signed {
        return None;
    }
    Some(sum)
}

fn calldata_lower_bounds(facts: &Facts) -> Vec<Expr> {
    let mut bounds = Vec::new();
    for atom in &facts.atoms {
        if let Some(bound) = signed_remaining_lower_bound(facts, atom) {
            bounds.push(bound);
            continue;
        }
        let lhs_cds = atom.lhs == Expr::CalldataSize;
        let rhs_cds = atom.rhs == Expr::CalldataSize;
        if lhs_cds {
            if matches!(atom.op, CmpOp::Ge | CmpOp::Gt | CmpOp::Eq) {
                bounds.push(atom.rhs.clone());
            }
        } else if rhs_cds && matches!(atom.op, CmpOp::Le | CmpOp::Lt | CmpOp::Eq) {
            bounds.push(atom.lhs.clone());
        } else if let Some(k) = calldatasize_minus_constant(&atom.lhs) {
            if matches!(atom.op, CmpOp::Ge | CmpOp::Gt | CmpOp::Eq) {
                bounds.push(make_add(atom.rhs.clone(), Expr::Const(k)));
            }
        } else if let Some(k) = calldatasize_minus_constant(&atom.rhs)
            && matches!(atom.op, CmpOp::Le | CmpOp::Lt | CmpOp::Eq)
        {
            bounds.push(make_add(atom.lhs.clone(), Expr::Const(k)));
        }
    }
    bounds
}

fn linearize(expr: &Expr) -> (Word, BTreeMap<Expr, u32>) {
    let mut terms = BTreeMap::new();
    let mut constant = Word::ZERO;
    match expr {
        Expr::Const(c) => constant = *c,
        Expr::Add(inner) => {
            for term in inner {
                match term {
                    Expr::Const(c) => {
                        let (sum, _) = constant.add(*c);
                        constant = sum;
                    }
                    other => {
                        *terms.entry(other.clone()).or_insert(0) += 1;
                    }
                }
            }
        }
        other => {
            *terms.entry(other.clone()).or_insert(0) += 1;
        }
    }
    (constant, terms)
}

fn additive_dominates(bound: &Expr, required: &Expr) -> bool {
    if bound == required {
        return true;
    }
    let (bound_const, bound_terms) = linearize(bound);
    let (req_const, req_terms) = linearize(required);
    if bound_terms.is_empty() && req_terms.is_empty() {
        return bound_const >= req_const;
    }
    if bound_const < req_const {
        return false;
    }
    req_terms
        .iter()
        .all(|(term, count)| bound_terms.get(term).copied().unwrap_or(0) >= *count)
}

fn calldata_bounds_cover(facts: &Facts, required: &Expr) -> bool {
    calldata_lower_bounds(facts)
        .iter()
        .any(|bound| additive_dominates(bound, required))
}

fn const_upper_bound(facts: &Facts, expr: &Expr) -> Option<Word> {
    match expr {
        Expr::Const(c) => Some(*c),
        Expr::Add(terms) => {
            let mut total = Word::ZERO;
            for term in terms {
                let bound = const_upper_bound(facts, term)?;
                let (sum, overflow) = total.add(bound);
                if overflow {
                    return None;
                }
                total = sum;
            }
            Some(total)
        }
        Expr::Shl { shift, value } => {
            let Expr::Const(s) = **shift else {
                return None;
            };
            let bits = s.to_u64()?;
            if bits >= 256 {
                return Some(Word::ZERO);
            }
            let value_bound = const_upper_bound(facts, value)?;
            let bits_usize = usize::try_from(bits).ok()?;
            let max_input = Word::MAX.shr(bits_usize);
            if value_bound <= max_input {
                Some(value_bound.shl(bits_usize))
            } else {
                None
            }
        }
        Expr::Mul(a, b) => {
            if let Expr::Const(c) = **a {
                let c64 = c.to_u64()?;
                let value_bound = const_upper_bound(facts, b)?;
                let (product, overflow) = value_bound.mul_u64(c64);
                if overflow {
                    return None;
                }
                return Some(product);
            }
            if let Expr::Const(c) = **b {
                let c64 = c.to_u64()?;
                let value_bound = const_upper_bound(facts, a)?;
                let (product, overflow) = value_bound.mul_u64(c64);
                if overflow {
                    return None;
                }
                return Some(product);
            }
            None
        }
        _ => {
            for atom in &facts.atoms {
                if atom.lhs == *expr {
                    match (atom.op, &atom.rhs) {
                        (CmpOp::Le | CmpOp::Eq, Expr::Const(c)) => return Some(*c),
                        (CmpOp::Lt, Expr::Const(c)) if !c.is_zero() => {
                            let (bound, _) = c.sub(Word::ONE);
                            return Some(bound);
                        }
                        _ => {}
                    }
                } else if atom.rhs == *expr {
                    match (atom.op, &atom.lhs) {
                        (CmpOp::Ge | CmpOp::Eq, Expr::Const(c)) => return Some(*c),
                        (CmpOp::Gt, Expr::Const(c)) if !c.is_zero() => {
                            let (bound, _) = c.sub(Word::ONE);
                            return Some(bound);
                        }
                        _ => {}
                    }
                }
            }
            None
        }
    }
}

fn additive_subexpr(sub: &Expr, total_terms: &[Expr]) -> bool {
    match sub {
        Expr::Const(_) => true,
        Expr::Add(terms) => terms.iter().all(|term| additive_subexpr(term, total_terms)),
        other => total_terms.contains(other),
    }
}

fn is_overflow_safe(facts: &Facts, expr: &Expr) -> bool {
    if expr == &Expr::Top {
        return true;
    }
    match expr {
        Expr::Const(_)
        | Expr::CalldataSize
        | Expr::HeadLoad { .. }
        | Expr::DynLength { .. }
        | Expr::Top => true,
        Expr::CalldataLoad { offset } => is_overflow_safe(facts, offset),
        Expr::And(a, b) | Expr::Or(a, b) | Expr::Xor(a, b) => {
            is_overflow_safe(facts, a) && is_overflow_safe(facts, b)
        }
        Expr::Not(inner) | Expr::IsZero(inner) => is_overflow_safe(facts, inner),
        Expr::Shr { shift, value } => {
            is_overflow_safe(facts, shift) && is_overflow_safe(facts, value)
        }
        Expr::Sub(a, b) | Expr::Lt(a, b) | Expr::Gt(a, b) | Expr::Slt(a, b) | Expr::Eq(a, b) => {
            is_overflow_safe(facts, a) && is_overflow_safe(facts, b)
        }
        Expr::Add(terms) => {
            if terms.is_empty() || terms.iter().all(|term| !expr_contains_dynamic_origin(term)) {
                return true;
            }
            if const_upper_bound(facts, expr).is_some() {
                return true;
            }
            for atom in &facts.atoms {
                let (ge_lhs, ge_rhs) = match atom.op {
                    CmpOp::Ge => (&atom.lhs, &atom.rhs),
                    CmpOp::Le => (&atom.rhs, &atom.lhs),
                    _ => continue,
                };
                if ge_lhs == expr && additive_subexpr(ge_rhs, terms) {
                    return true;
                }
            }
            false
        }
        Expr::Shl { shift, value } => {
            if !expr_contains_dynamic_origin(shift) && !expr_contains_dynamic_origin(value) {
                return true;
            }
            if const_upper_bound(facts, expr).is_some() {
                return true;
            }
            if let Expr::Const(s) = **shift
                && let Some(bits) = s.to_u64()
                && bits == 5
            {
                for atom in &facts.atoms {
                    if atom.op == CmpOp::Eq
                        && matches!(
                            &atom.lhs,
                            Expr::Shr { shift, value: inner }
                                if **shift == Expr::Const(Word::from_u64(5))
                                    && **inner == *expr
                                    && atom.rhs == **value
                        )
                    {
                        return true;
                    }
                }
            }
            if let Some(bound) = const_upper_bound(facts, value)
                && bound.fits_bits(251)
            {
                return true;
            }
            false
        }
        Expr::Mul(a, b) => {
            if !expr_contains_dynamic_origin(a) && !expr_contains_dynamic_origin(b) {
                return true;
            }
            if const_upper_bound(facts, expr).is_some() {
                return true;
            }
            let (const_side, other) = match (&**a, &**b) {
                (Expr::Const(c), other) => (Some(*c), other),
                (other, Expr::Const(c)) => (Some(*c), other),
                _ => (None, &**a),
            };
            if let Some(c) = const_side
                && c == Word::from_u64(32)
                && let Some(bound) = const_upper_bound(facts, other)
                && bound.fits_bits(251)
            {
                return true;
            }
            false
        }
    }
}

fn shift_cleanup_holds(facts: &Facts, expr: &Expr, bits: usize) -> bool {
    let Some(bits_u64) = u64::try_from(bits).ok() else {
        return false;
    };
    for atom in &facts.atoms {
        if atom.op != CmpOp::Eq {
            continue;
        }
        let check = |shr: &Expr, target: &Expr| -> bool {
            let Expr::Shr { shift, value } = shr else {
                return false;
            };
            if **value != *expr || *target != Expr::Const(Word::ZERO) {
                return false;
            }
            let Expr::Const(s) = **shift else {
                return false;
            };
            s.to_u64().is_some_and(|v| v >= bits_u64)
        };
        if check(&atom.lhs, &atom.rhs) || check(&atom.rhs, &atom.lhs) {
            return true;
        }
        let masked_eq = |lhs: &Expr, rhs: &Expr| -> bool {
            if lhs != expr {
                return false;
            }
            let Expr::And(a, b) = rhs else {
                return false;
            };
            let mask = match (&**a, &**b) {
                (inner, Expr::Const(mask)) | (Expr::Const(mask), inner) if *inner == *expr => {
                    Some(*mask)
                }
                _ => None,
            };
            mask.is_some_and(|mask| mask.fits_bits(bits))
        };
        if masked_eq(&atom.lhs, &atom.rhs) || masked_eq(&atom.rhs, &atom.lhs) {
            return true;
        }
    }
    false
}

fn expr_fits_width(facts: &Facts, expr: &Expr, bits: usize) -> bool {
    if let Some(bound) = const_upper_bound(facts, expr)
        && bound.fits_bits(bits)
    {
        return true;
    }
    match expr {
        Expr::Const(c) => c.fits_bits(bits),
        Expr::And(a, b) => {
            if let Expr::Const(mask) = **a
                && mask.fits_bits(bits)
            {
                return true;
            }
            if let Expr::Const(mask) = **b
                && mask.fits_bits(bits)
            {
                return true;
            }
            expr_fits_width(facts, a, bits) || expr_fits_width(facts, b, bits)
        }
        Expr::IsZero(_) => bits >= 1,
        Expr::Lt(..) | Expr::Gt(..) | Expr::Slt(..) | Expr::Eq(..) => bits >= 1,
        Expr::Shr { shift, .. } => {
            if let Expr::Const(s) = **shift
                && let Some(v) = s.to_u64()
                && v >= bits as u64
            {
                return true;
            }
            shift_cleanup_holds(facts, expr, bits)
        }
        _ => shift_cleanup_holds(facts, expr, bits),
    }
}

fn expr_is_strict_bool_shape(expr: &Expr) -> bool {
    match expr {
        Expr::IsZero(_) => true,
        Expr::And(a, b) => matches!(
            (&**a, &**b),
            (Expr::Const(c), _) | (_, Expr::Const(c)) if *c == Word::ONE
        ),
        Expr::Eq(a, b) => {
            matches!(
                (&**a, &**b),
                (Expr::IsZero(inner), outer)
                    if matches!(&**inner, Expr::IsZero(x) if **x == *outer)
            ) || matches!(
                (&**b, &**a),
                (Expr::IsZero(inner), outer)
                    if matches!(&**inner, Expr::IsZero(x) if **x == *outer)
            )
        }
        _ => false,
    }
}

fn facts_validate_bool(facts: &Facts, expr: &Expr) -> bool {
    if expr_fits_width(facts, expr, 1) {
        return true;
    }
    for atom in &facts.atoms {
        if atom.op == CmpOp::Eq {
            let matches_pattern = |a: &Expr, b: &Expr| {
                a == expr
                    && matches!(b, Expr::IsZero(inner)
                        if matches!(&**inner, Expr::IsZero(x) if **x == *expr))
            };
            if matches_pattern(&atom.lhs, &atom.rhs) || matches_pattern(&atom.rhs, &atom.lhs) {
                return true;
            }
        }
    }
    expr_is_strict_bool_shape(expr)
}

// ---------------------------------------------------------------------------
// Path state and abstract execution
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
struct PathState {
    stack: Vec<Sym>,
    memory: BTreeMap<u64, Sym>,
    facts: Facts,
    activated_slots: BTreeSet<u32>,
    aliasing_reported: bool,
}

impl PathState {
    fn pop(&mut self) -> Sym {
        self.stack.pop().unwrap_or_else(Sym::top)
    }

    fn push(&mut self, value: Sym) {
        if self.stack.len() >= MAX_STACK {
            self.stack.remove(0);
        }
        self.stack.push(value);
    }

    fn push_const(&mut self, value: Word) {
        self.push(Sym::constant(value));
    }

    fn load_memory(&self, offset: &Sym) -> Sym {
        if let Expr::Const(word) = &offset.expr
            && let Some(off) = word.to_u64()
            && let Some(value) = self.memory.get(&off)
        {
            return value.clone();
        }
        Sym::top()
    }

    fn store_memory(&mut self, offset: &Sym, value: Sym) {
        if let Expr::Const(word) = &offset.expr
            && let Some(off) = word.to_u64()
            && (self.memory.len() < MAX_MEMORY_SLOTS || self.memory.contains_key(&off))
        {
            self.memory.insert(off, value);
        }
    }
}

fn make_finding(
    kind: AbiDecoderFindingKind,
    severity: Severity,
    pc: usize,
    related_pc: Option<usize>,
    summary: String,
) -> AbiDecoderFinding {
    AbiDecoderFinding {
        kind,
        severity,
        pc,
        related_pc,
        summary,
    }
}

fn analyze_paths(insns: &[Instruction], cfg: &ControlFlowGraph) -> Vec<AbiDecoderFinding> {
    let mut findings = Vec::new();
    if insns.is_empty() || cfg.blocks.is_empty() {
        return findings;
    }

    let mut queue: VecDeque<(usize, PathState)> = VecDeque::new();
    queue.push_back((0, PathState::default()));
    let mut visits: BTreeMap<usize, usize> = BTreeMap::new();
    let mut paths = 0usize;
    let mut total_insns = 0usize;

    while let Some((block_pc, state)) = queue.pop_front() {
        if paths >= MAX_PATHS || total_insns >= MAX_TOTAL_INSNS {
            break;
        }
        let Some(block) = cfg.blocks.get(&block_pc) else {
            continue;
        };
        let visit_count = visits.entry(block_pc).or_insert(0);
        if *visit_count >= MAX_BLOCK_VISITS {
            continue;
        }
        *visit_count += 1;
        paths += 1;

        let block_insns = &insns[block.insn_start..block.insn_end];
        total_insns += block_insns.len();
        let mut state = state;
        let mut terminated = false;

        for (idx, insn) in block_insns.iter().enumerate() {
            let is_last = idx + 1 == block_insns.len();
            let byte = insn.opcode.byte;

            if is_last && byte == 0x56 {
                // JUMP: pop destination, follow static CFG edge if available.
                let _dest = state.pop();
                if let Some(edge) = block.edges.iter().find(|edge| edge.kind == EdgeKind::Jump) {
                    queue.push_back((edge.target_pc, state.clone()));
                }
                terminated = true;
                break;
            }
            if is_last && byte == 0x57 {
                // JUMPI: pop dest then condition, path-split with refined guard facts.
                let _dest = state.pop();
                let cond = state.pop();
                check_bool_sink(&state, &cond, insn.pc, &mut findings);

                let mut true_state = state.clone();
                assume_condition(&mut true_state.facts, &cond, true);
                let mut false_state = state.clone();
                assume_condition(&mut false_state.facts, &cond, false);

                for edge in &block.edges {
                    match edge.kind {
                        EdgeKind::ConditionalJumpTrue => {
                            queue.push_back((edge.target_pc, true_state.clone()));
                        }
                        EdgeKind::ConditionalJumpFalse => {
                            queue.push_back((edge.target_pc, false_state.clone()));
                        }
                        _ => {}
                    }
                }
                terminated = true;
                break;
            }
            if is_last && matches!(byte, 0x00 | 0xf3 | 0xfd | 0xfe) {
                terminated = true;
                break;
            }

            step_instruction(&mut state, insn, &mut findings);
            if state.stack.len() > MAX_STACK {
                state.stack.truncate(MAX_STACK);
            }
        }

        if !terminated
            && let Some(edge) = block
                .edges
                .iter()
                .find(|edge| edge.kind == EdgeKind::Fallthrough)
        {
            queue.push_back((edge.target_pc, state));
        }
    }

    findings
}

fn step_instruction(
    state: &mut PathState,
    insn: &Instruction,
    findings: &mut Vec<AbiDecoderFinding>,
) {
    let byte = insn.opcode.byte;
    match byte {
        0x5f => state.push_const(Word::ZERO),
        0x60..=0x7f => {
            if let Some(bytes) = insn.imm_as_word32() {
                state.push_const(Word::from_be_bytes(bytes));
            } else {
                state.push(Sym::top());
            }
        }
        0x80..=0x8f => {
            let depth = (byte - 0x80) as usize;
            let value = if state.stack.len() > depth {
                state.stack[state.stack.len() - 1 - depth].clone()
            } else {
                Sym::top()
            };
            state.push(value);
        }
        0x90..=0x9f => {
            let depth = (byte - 0x90 + 1) as usize;
            if state.stack.len() > depth {
                let top = state.stack.len() - 1;
                state.stack.swap(top, top - depth);
            }
        }
        0x50 => {
            let _ = state.pop();
        }
        0x36 => state.push(Sym::leaf(Expr::CalldataSize)),
        0x35 => {
            let offset = state.pop();
            let value = make_calldataload(&offset);
            if let Expr::DynLength { slot } = value.expr {
                let tail_expr = make_add(Expr::Const(Word::from_u64(4)), Expr::HeadLoad { slot });
                if !is_overflow_safe(&state.facts, &tail_expr) {
                    findings.push(make_finding(
                        AbiDecoderFindingKind::UncheckedDynamicOffsetOverflow,
                        Severity::High,
                        insn.pc,
                        None,
                        format!(
                            "dynamic tail base 4 + head offset slot {slot} is computed without an upper-bound/checked-add guard"
                        ),
                    ));
                }
                state.push(value);
            } else {
                state.push(value);
            }
        }
        0x37 => {
            let dest = state.pop();
            let src = state.pop();
            let size = state.pop();
            check_calldatacopy(state, &dest, &src, &size, insn.pc, findings);
        }
        0x51 => {
            let offset = state.pop();
            let value = state.load_memory(&offset);
            state.push(value);
        }
        0x52 => {
            let offset = state.pop();
            let value = state.pop();
            state.store_memory(&offset, value);
        }
        0x54 => {
            let _key = state.pop();
            state.push(Sym::top());
        }
        0x55 => {
            let _key = state.pop();
            let value = state.pop();
            check_narrow_scalar_sink(state, &value, insn.pc, findings);
        }
        0x01 => {
            let a = state.pop();
            let b = state.pop();
            let expr = make_add(a.expr.clone(), b.expr.clone());
            state.push(Sym::binary(expr, &a, &b));
        }
        0x02 => {
            let a = state.pop();
            let b = state.pop();
            let expr = make_mul(a.expr.clone(), b.expr.clone());
            state.push(Sym::binary(expr, &a, &b));
        }
        0x03 => {
            let a = state.pop();
            let b = state.pop();
            let expr = make_sub(a.expr.clone(), b.expr.clone());
            state.push(Sym::binary(expr, &a, &b));
        }
        0x10 => {
            let a = state.pop();
            let b = state.pop();
            let expr = make_cmp(0, a.expr.clone(), b.expr.clone());
            state.push(Sym::binary(expr, &a, &b));
        }
        0x11 => {
            let a = state.pop();
            let b = state.pop();
            let expr = make_cmp(1, a.expr.clone(), b.expr.clone());
            state.push(Sym::binary(expr, &a, &b));
        }
        0x12 => {
            let a = state.pop();
            let b = state.pop();
            let expr = make_cmp(2, a.expr.clone(), b.expr.clone());
            state.push(Sym::binary(expr, &a, &b));
        }
        0x14 => {
            let a = state.pop();
            let b = state.pop();
            let expr = make_cmp(3, a.expr.clone(), b.expr.clone());
            state.push(Sym::binary(expr, &a, &b));
        }
        0x15 => {
            let a = state.pop();
            if let Expr::Const(c) = a.expr {
                let value = if c.is_zero() { Word::ONE } else { Word::ZERO };
                state.push_const(value);
            } else {
                let expr = Expr::IsZero(Box::new(a.expr.clone()));
                state.push(Sym::unary(expr, &a));
            }
        }
        0x16 => {
            let a = state.pop();
            let b = state.pop();
            let expr = make_and(a.expr.clone(), b.expr.clone());
            state.push(Sym::binary(expr, &a, &b));
        }
        0x17 => {
            let a = state.pop();
            let b = state.pop();
            let expr = make_or(a.expr.clone(), b.expr.clone());
            state.push(Sym::binary(expr, &a, &b));
        }
        0x18 => {
            let a = state.pop();
            let b = state.pop();
            let expr = make_xor(a.expr.clone(), b.expr.clone());
            state.push(Sym::binary(expr, &a, &b));
        }
        0x19 => {
            let a = state.pop();
            let expr = Expr::Not(Box::new(a.expr.clone()));
            state.push(Sym::unary(expr, &a));
        }
        0x1b => {
            let shift = state.pop();
            let value = state.pop();
            let expr = make_shl(shift.expr.clone(), value.expr.clone());
            state.push(Sym::binary(expr, &shift, &value));
        }
        0x1c => {
            let shift = state.pop();
            let value = state.pop();
            let expr = make_shr(shift.expr.clone(), value.expr.clone());
            state.push(Sym::binary(expr, &shift, &value));
        }
        0xf1 | 0xf2 => {
            let _gas = state.pop();
            let address = state.pop();
            let _value = state.pop();
            let _args_offset = state.pop();
            let _args_size = state.pop();
            let _ret_offset = state.pop();
            let _ret_size = state.pop();
            check_address_sink(state, &address, insn.pc, findings);
            state.push(Sym::top());
        }
        0xf4 | 0xfa => {
            let _gas = state.pop();
            let address = state.pop();
            let _args_offset = state.pop();
            let _args_size = state.pop();
            let _ret_offset = state.pop();
            let _ret_size = state.pop();
            check_address_sink(state, &address, insn.pc, findings);
            state.push(Sym::top());
        }
        0x31 | 0x3b => {
            let address = state.pop();
            check_address_sink(state, &address, insn.pc, findings);
            state.push(Sym::top());
        }
        0x3c => {
            let address = state.pop();
            check_address_sink(state, &address, insn.pc, findings);
            let _dest = state.pop();
            let _offset = state.pop();
            let _size = state.pop();
        }
        0xff => {
            let address = state.pop();
            check_address_sink(state, &address, insn.pc, findings);
        }
        _ => {
            for _ in 0..insn.opcode.inputs {
                let _ = state.pop();
            }
            for _ in 0..insn.opcode.outputs {
                state.push(Sym::top());
            }
        }
    }
}

fn check_calldatacopy(
    state: &mut PathState,
    dest: &Sym,
    src: &Sym,
    size: &Sym,
    pc: usize,
    findings: &mut Vec<AbiDecoderFinding>,
) {
    let dynamic_src = expr_contains_dynamic_origin(&src.expr);
    let dynamic_size = expr_contains_dynamic_origin(&size.expr);
    if !dynamic_src && !dynamic_size {
        return;
    }

    let required = make_add(src.expr.clone(), size.expr.clone());

    // Missing CALLDATASIZE bound check covering 4 + offset + 32 + byte_len.
    if !calldata_bounds_cover(&state.facts, &required) {
        let mut slots = BTreeSet::new();
        collect_head_slots(&src.expr, &mut slots);
        collect_head_slots(&size.expr, &mut slots);
        let slot_text = if slots.is_empty() {
            "dynamic calldata".to_string()
        } else {
            slots
                .iter()
                .map(|slot| format!("head slot {slot}"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        findings.push(make_finding(
            AbiDecoderFindingKind::MissingCalldataTailBoundsCheck,
            Severity::High,
            pc,
            None,
            format!(
                "CALLDATACOPY source/size from {slot_text} lacks a dominating CALLDATASIZE >= tail_data_start + byte_len guard"
            ),
        ));
    }

    // Overflow guards on tail arithmetic and element stride scaling.
    for (label, expr) in [
        ("CALLDATACOPY source offset", &src.expr),
        ("CALLDATACOPY byte length", &size.expr),
        ("CALLDATACOPY source+length", &required),
    ] {
        if expr != &Expr::Top
            && expr_contains_dynamic_origin(expr)
            && !is_overflow_safe(&state.facts, expr)
        {
            findings.push(make_finding(
                AbiDecoderFindingKind::UncheckedDynamicOffsetOverflow,
                Severity::High,
                pc,
                None,
                format!(
                    "{label} is computed from dynamic ABI calldata without an upper-bound or checked-add/checked-shift proof"
                ),
            ));
            break;
        }
    }

    // Track raw dynamic slices decoded by this copy for multi-parameter aliasing detection.
    let mut src_slots = BTreeSet::new();
    collect_head_slots(&src.expr, &mut src_slots);
    for slot in &src_slots {
        if state.activated_slots.len() < MAX_ACTIVATED_SLOTS {
            state.activated_slots.insert(*slot);
        }
    }
    if state.activated_slots.len() >= 2
        && !state.aliasing_reported
        && !all_slices_distinct(&state.facts, &state.activated_slots)
    {
        state.aliasing_reported = true;
        let slot_list = state
            .activated_slots
            .iter()
            .map(|slot| slot.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        findings.push(make_finding(
            AbiDecoderFindingKind::OverlappingDynamicSliceAliasing,
            Severity::Medium,
            pc,
            None,
            format!(
                "decoder copies raw dynamic slices for head slots [{slot_list}] without distinctness/non-overlap validation"
            ),
        ));
    }

    let _ = dest;
}

fn all_slices_distinct(facts: &Facts, slots: &BTreeSet<u32>) -> bool {
    let slots_vec: Vec<u32> = slots.iter().copied().collect();
    for i in 0..slots_vec.len() {
        for j in i + 1..slots_vec.len() {
            if !pair_distinct(facts, slots_vec[i], slots_vec[j]) {
                return false;
            }
        }
    }
    true
}

fn pair_distinct(facts: &Facts, a: u32, b: u32) -> bool {
    for atom in &facts.atoms {
        let mut lhs_slots = BTreeSet::new();
        let mut rhs_slots = BTreeSet::new();
        collect_head_slots(&atom.lhs, &mut lhs_slots);
        collect_head_slots(&atom.rhs, &mut rhs_slots);
        let involves_pair = (lhs_slots.contains(&a) && rhs_slots.contains(&b))
            || (lhs_slots.contains(&b) && rhs_slots.contains(&a));
        if !involves_pair {
            continue;
        }
        match atom.op {
            CmpOp::Ne => return true,
            CmpOp::Lt | CmpOp::Gt => {
                // Strict ordering of two pure head pointers proves distinct offsets.
                let pure_lhs = matches!(atom.lhs, Expr::HeadLoad { .. })
                    || tail_base_slot(&atom.lhs).is_some();
                let pure_rhs = matches!(atom.rhs, Expr::HeadLoad { .. })
                    || tail_base_slot(&atom.rhs).is_some();
                if pure_lhs && pure_rhs {
                    return true;
                }
            }
            CmpOp::Le | CmpOp::Ge => {
                // Non-overlap range check: slice end <= other slice start is safe; plain head
                // ordering that allows equality is not.
                let lhs_has_len = matches!(atom.lhs, Expr::Add(_));
                let rhs_has_len = matches!(atom.rhs, Expr::Add(_));
                if lhs_has_len || rhs_has_len {
                    return true;
                }
            }
            CmpOp::Eq => {}
        }
    }
    false
}

fn check_address_sink(
    state: &PathState,
    address: &Sym,
    pc: usize,
    findings: &mut Vec<AbiDecoderFinding>,
) {
    if expr_mentions_raw_head(&address.expr) && !expr_fits_width(&state.facts, &address.expr, 160) {
        findings.push(make_finding(
            AbiDecoderFindingKind::DirtyAbiScalarDecode,
            Severity::Medium,
            pc,
            None,
            "unmasked CALLDATALOAD address flows into a CALL-family target/sink without a 160-bit mask or strict upper-bit rejection"
                .to_string(),
        ));
    }
}

fn check_bool_sink(
    state: &PathState,
    cond: &Sym,
    pc: usize,
    findings: &mut Vec<AbiDecoderFinding>,
) {
    // An `ISZERO(raw_word)` condition is a valid zero test for any ABI scalar (`uint256`,
    // `bytes32`, ...), not evidence of a dirty `bool` decode. Only a raw head word used directly
    // as a JUMPI condition is treated as an unmasked boolean.
    let Expr::HeadLoad { .. } = &cond.expr else {
        return;
    };
    let expr = &cond.expr;
    if !facts_validate_bool(&state.facts, expr) {
        findings.push(make_finding(
            AbiDecoderFindingKind::DirtyAbiScalarDecode,
            Severity::Medium,
            pc,
            None,
            "unmasked CALLDATALOAD bool flows directly into a JUMPI condition without a strict bool range check"
                .to_string(),
        ));
    }
}

fn check_narrow_scalar_sink(
    state: &PathState,
    value: &Sym,
    pc: usize,
    findings: &mut Vec<AbiDecoderFinding>,
) {
    if expr_mentions_raw_head(&value.expr) && !expr_fits_width(&state.facts, &value.expr, 96) {
        findings.push(make_finding(
            AbiDecoderFindingKind::DirtyAbiScalarDecode,
            Severity::Medium,
            pc,
            None,
            "unmasked CALLDATALOAD narrow integer (uint8/uint16/uint32/uint96) flows into SSTORE without a width mask or range guard"
                .to_string(),
        ));
    }
}

// ---------------------------------------------------------------------------
// Concrete ABI encoder / overlapping-head-pointer payload verifier
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct DynamicSlice {
    head_index: usize,
    tail_offset: usize,
    data_start: usize,
    data_end: usize,
    bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AbiLayoutReport {
    slices: Vec<DynamicSlice>,
    overlapping: bool,
    head_aliasing: bool,
    misaligned: bool,
    out_of_bounds: bool,
}

fn pad_to_word(len: usize) -> usize {
    len.checked_add(31)
        .map(|rounded| (rounded / 32) * 32)
        .unwrap_or(len)
}

fn encode_u256_word(value: usize) -> [u8; 32] {
    let mut out = [0u8; 32];
    let bytes = (value as u64).to_be_bytes();
    out[24..32].copy_from_slice(&bytes);
    out
}

/// Parse a full 32-byte ABI word into a host `usize`, rejecting any value that does not fit.
fn word_to_usize(word: &[u8]) -> Option<usize> {
    if word.len() != 32 {
        return None;
    }
    // Never truncate high-order bytes into a small host offset/length.
    if word[..24].iter().any(|&byte| byte != 0) {
        return None;
    }
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&word[24..32]);
    usize::try_from(u64::from_be_bytes(raw)).ok()
}

fn encode_dynamic_tail(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + pad_to_word(data.len()));
    out.extend_from_slice(&encode_u256_word(data.len()));
    out.extend_from_slice(data);
    out.resize(32 + pad_to_word(data.len()), 0);
    out
}

fn build_two_bytes_calldata(selector: [u8; 4], a: &[u8], b: &[u8], alias_heads: bool) -> Vec<u8> {
    let tail_a = encode_dynamic_tail(a);
    let tail_b = encode_dynamic_tail(b);
    let offset_a = 64usize;
    let offset_b = if alias_heads {
        64usize
    } else {
        64 + tail_a.len()
    };
    let mut out = Vec::new();
    out.extend_from_slice(&selector);
    out.extend_from_slice(&encode_u256_word(offset_a));
    out.extend_from_slice(&encode_u256_word(offset_b));
    out.extend_from_slice(&tail_a);
    if !alias_heads {
        out.extend_from_slice(&tail_b);
    }
    out
}

fn build_raw_two_bytes_calldata(
    selector: [u8; 4],
    head0: [u8; 32],
    head1: [u8; 32],
    extra: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&selector);
    out.extend_from_slice(&head0);
    out.extend_from_slice(&head1);
    out.extend_from_slice(extra);
    out
}

/// Offline verifier for two dynamic `bytes` parameters: checks tail bounds and detects
/// overlapping slices caused by crafted duplicate/alias head pointers.
fn validate_two_bytes_layout(calldata: &[u8]) -> AbiLayoutReport {
    const HEAD_BYTES: usize = 2 * 32;
    let mut report = AbiLayoutReport {
        slices: Vec::new(),
        overlapping: false,
        head_aliasing: false,
        misaligned: false,
        out_of_bounds: false,
    };
    if calldata.len() < 4 || (calldata.len() - 4) < HEAD_BYTES {
        report.out_of_bounds = true;
        return report;
    }
    let args = &calldata[4..];
    for head_index in 0..2usize {
        let word_start = head_index * 32;
        let Some(tail_offset) = word_to_usize(&args[word_start..word_start + 32]) else {
            report.out_of_bounds = true;
            continue;
        };
        if tail_offset < HEAD_BYTES {
            report.head_aliasing = true;
        }
        if !tail_offset.is_multiple_of(32) {
            report.misaligned = true;
        }
        let Some(length_pos) = tail_offset.checked_add(32) else {
            report.out_of_bounds = true;
            continue;
        };
        // Need the entire 32-byte length word plus the declared data to fit in calldata args.
        if length_pos > args.len() {
            report.out_of_bounds = true;
            continue;
        }
        let Some(len) = word_to_usize(&args[tail_offset..length_pos]) else {
            report.out_of_bounds = true;
            continue;
        };
        let data_start = length_pos;
        let data_end = match data_start.checked_add(len) {
            Some(end) if end <= args.len() => end,
            _ => {
                report.out_of_bounds = true;
                continue;
            }
        };
        report.slices.push(DynamicSlice {
            head_index,
            tail_offset,
            data_start,
            data_end,
            bytes: args[data_start..data_end].to_vec(),
        });
    }

    for i in 0..report.slices.len() {
        for j in i + 1..report.slices.len() {
            let a = &report.slices[i];
            let b = &report.slices[j];
            // A dynamic tail occupies `[tail_offset, data_end)` including its length word.
            if a.tail_offset == b.tail_offset
                || (a.tail_offset < b.data_end && b.tail_offset < a.data_end)
            {
                report.overlapping = true;
            }
        }
    }

    report
}

// ---------------------------------------------------------------------------
// Minimal test bytecode assembler
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Asm {
    code: Vec<u8>,
    labels: BTreeMap<String, usize>,
    fixups: Vec<(usize, String)>,
}

impl Asm {
    fn op(&mut self, byte: u8) -> &mut Self {
        self.code.push(byte);
        self
    }

    fn push1(&mut self, value: u8) -> &mut Self {
        self.code.push(0x60);
        self.code.push(value);
        self
    }

    fn push_u64(&mut self, value: u64) -> &mut Self {
        if value == 0 {
            self.op(0x5f)
        } else if value <= u8::MAX as u64 {
            self.push1(value as u8)
        } else {
            let bytes = value.to_be_bytes();
            let first = bytes.iter().position(|&b| b != 0).unwrap_or(7);
            let slice = &bytes[first..];
            self.code.push(0x5f + slice.len() as u8);
            self.code.extend_from_slice(slice);
            self
        }
    }

    fn push_bytes(&mut self, bytes: &[u8]) -> &mut Self {
        assert!(!bytes.is_empty() && bytes.len() <= 32);
        self.code.push(0x5f + bytes.len() as u8);
        self.code.extend_from_slice(bytes);
        self
    }

    fn label(&mut self, name: &str) -> &mut Self {
        self.labels.insert(name.to_string(), self.code.len());
        self
    }

    fn push_label(&mut self, name: &str) -> &mut Self {
        self.code.push(0x61);
        let pos = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((pos, name.to_string()));
        self
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, name) in self.fixups {
            let target = *self
                .labels
                .get(&name)
                .unwrap_or_else(|| panic!("missing test label {name}"));
            let target = u16::try_from(target).expect("test label fits in u16");
            self.code[pos..pos + 2].copy_from_slice(&target.to_be_bytes());
        }
        self.code
    }
}

const MAX_ABI_OFFSET_CAP: u64 = 0xffff_ffff_ffff_ffff;

fn emit_revert_block(asm: &mut Asm) {
    asm.label("revert").op(0x5b).op(0x5f).op(0x5f).op(0xfd);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BoundsMode {
    Checked,
    Missing,
    Inverted,
}

/// Emit `if value > cap revert` (normal) or `if value < cap revert` (inverted), leaving `value`
/// on the stack.
fn emit_cap_guard(asm: &mut Asm, cap: u64, inverted: bool) {
    asm.op(0x80) // DUP1
        .push_u64(cap)
        .op(0x90) // SWAP1 => [value, cap, value]
        .op(if inverted { 0x10 } else { 0x11 }) // LT or GT
        .push_label("revert")
        .op(0x57);
}

fn emit_dynamic_bytes_decoder(
    slot: u8,
    caps: bool,
    inverted_cap: bool,
    bounds: BoundsMode,
) -> Vec<u8> {
    let mut asm = Asm::default();

    // head offset = calldataload(4 + 32*slot)
    asm.push1(4 + 32 * slot).op(0x35);
    if caps {
        emit_cap_guard(&mut asm, MAX_ABI_OFFSET_CAP, inverted_cap);
    }
    // tail = 4 + offset
    asm.push1(0x04).op(0x01);
    asm.push1(0x00).op(0x52); // mem[0] = tail

    // len = calldataload(tail)
    asm.push1(0x00).op(0x51).op(0x35);
    if caps {
        emit_cap_guard(&mut asm, MAX_ABI_OFFSET_CAP, inverted_cap);
    }
    asm.push1(0x20).op(0x52); // mem[32] = len

    // required = tail + 32 + len
    asm.push1(0x00)
        .op(0x51)
        .push1(0x20)
        .op(0x01)
        .push1(0x20)
        .op(0x51)
        .op(0x01);

    match bounds {
        BoundsMode::Checked => {
            asm.op(0x36).op(0x10); // CALLDATASIZE < required
            asm.push_label("revert").op(0x57);
        }
        BoundsMode::Inverted => {
            asm.op(0x36).op(0x11); // CALLDATASIZE > required (wrong polarity)
            asm.push_label("revert").op(0x57);
        }
        BoundsMode::Missing => {
            asm.op(0x50); // POP required
        }
    }

    // CALLDATACOPY(dest=0, src=tail+32, size=len)
    asm.push1(0x20)
        .op(0x51)
        .push1(0x00)
        .op(0x51)
        .push1(0x20)
        .op(0x01)
        .push1(0x00)
        .op(0x37)
        .op(0x00);
    emit_revert_block(&mut asm);
    asm.finish()
}

fn emit_dynamic_uint256_array_decoder(caps: bool, bounds: BoundsMode) -> Vec<u8> {
    let mut asm = Asm::default();
    asm.push1(0x04).op(0x35); // head offset slot 0
    if caps {
        emit_cap_guard(&mut asm, MAX_ABI_OFFSET_CAP, false);
    }
    asm.push1(0x04).op(0x01);
    asm.push1(0x00).op(0x52); // mem[0] = tail

    asm.push1(0x00).op(0x51).op(0x35); // len
    if caps {
        emit_cap_guard(&mut asm, MAX_ABI_OFFSET_CAP, false);
    }
    asm.push1(0x20).op(0x52); // mem[32] = len

    // scale = len << 5
    asm.push1(0x20).op(0x51).push1(0x05).op(0x1b);

    // required = tail + 32 + scale
    // stack [scale]; store scale at mem[64] temporarily.
    asm.push1(0x40).op(0x52);
    asm.push1(0x00)
        .op(0x51)
        .push1(0x20)
        .op(0x01)
        .push1(0x40)
        .op(0x51)
        .op(0x01);

    match bounds {
        BoundsMode::Checked => {
            asm.op(0x36).op(0x10);
            asm.push_label("revert").op(0x57);
        }
        BoundsMode::Inverted => {
            asm.op(0x36).op(0x11);
            asm.push_label("revert").op(0x57);
        }
        BoundsMode::Missing => {
            asm.op(0x50);
        }
    }

    // CALLDATACOPY(0, tail+32, scale)
    asm.push1(0x40)
        .op(0x51)
        .push1(0x00)
        .op(0x51)
        .push1(0x20)
        .op(0x01)
        .push1(0x00)
        .op(0x37)
        .op(0x00);
    emit_revert_block(&mut asm);
    asm.finish()
}

fn emit_two_dynamic_bytes_decoder(distinctness: Option<bool>) -> Vec<u8> {
    let mut asm = Asm::default();

    if let Some(invert) = distinctness {
        // Load both head offsets and reject equality (normal) or reject inequality (inverted).
        asm.push1(0x04).op(0x35).push1(0x24).op(0x35).op(0x14); // EQ(offset1, offset0)
        if invert {
            asm.op(0x15); // ISZERO(EQ) -> revert on inequality (wrong polarity)
        }
        asm.push_label("revert").op(0x57);
    }

    for slot in 0..2u8 {
        let tail_mem = 32 * slot;
        let len_mem = 64 + 32 * slot;
        asm.push1(4 + 32 * slot).op(0x35);
        emit_cap_guard(&mut asm, MAX_ABI_OFFSET_CAP, false);
        asm.push1(0x04).op(0x01);
        asm.push_u64(tail_mem as u64).op(0x52);

        asm.push_u64(tail_mem as u64).op(0x51).op(0x35);
        emit_cap_guard(&mut asm, MAX_ABI_OFFSET_CAP, false);
        asm.push_u64(len_mem as u64).op(0x52);

        asm.push_u64(tail_mem as u64)
            .op(0x51)
            .push1(0x20)
            .op(0x01)
            .push_u64(len_mem as u64)
            .op(0x51)
            .op(0x01)
            .op(0x36)
            .op(0x10)
            .push_label("revert")
            .op(0x57);

        asm.push_u64(len_mem as u64)
            .op(0x51)
            .push_u64(tail_mem as u64)
            .op(0x51)
            .push1(0x20)
            .op(0x01)
            .push1(0x00)
            .op(0x37);
    }
    asm.op(0x00);
    emit_revert_block(&mut asm);
    asm.finish()
}

/// Emit `if SLT(SUB(CALLDATASIZE, ptr), min_remaining) revert`, where `ptr = mem[tail_mem] + 32`.
fn emit_slt_remaining_guard(asm: &mut Asm, tail_mem: u8, min_remaining: u8, inverted: bool) {
    asm.push1(min_remaining)
        .push1(tail_mem)
        .op(0x51)
        .push1(0x20)
        .op(0x01)
        .op(0x36)
        .op(0x03) // SUB(CALLDATASIZE, ptr)
        .op(0x12); // SLT(diff, min_remaining)
    if inverted {
        asm.op(0x15);
    }
    asm.push_label("revert").op(0x57);
}

/// `solc 0.8+` style dynamic bytes decoder combining the `u64::MAX` head-offset cap,
/// `SLT(SUB(CALLDATASIZE, ptr), 0x20)` remaining-calldata check, and `GT(end, CALLDATASIZE)`.
fn emit_solidity_08_slt_checked_bytes_decoder() -> Vec<u8> {
    let mut asm = Asm::default();
    asm.push1(0x04).op(0x35);
    emit_cap_guard(&mut asm, MAX_ABI_OFFSET_CAP, false);
    asm.push1(0x04).op(0x01).push1(0x00).op(0x52); // tail
    emit_slt_remaining_guard(&mut asm, 0x00, 0x20, false);

    asm.push1(0x00).op(0x51).op(0x35); // len = calldataload(tail)
    emit_cap_guard(&mut asm, MAX_ABI_OFFSET_CAP, false);
    asm.push1(0x20).op(0x52); // mem[32] = len

    // if GT(end, CALLDATASIZE) revert, with end = tail + 32 + len.
    asm.op(0x36);
    asm.push1(0x00)
        .op(0x51)
        .push1(0x20)
        .op(0x01)
        .push1(0x20)
        .op(0x51)
        .op(0x01)
        .op(0x11)
        .push_label("revert")
        .op(0x57);

    asm.push1(0x20)
        .op(0x51)
        .push1(0x00)
        .op(0x51)
        .push1(0x20)
        .op(0x01)
        .push1(0x00)
        .op(0x37)
        .op(0x00);
    emit_revert_block(&mut asm);
    asm.finish()
}

/// Dynamic-origin copy of a fixed 32-byte slice from `tail + 32`, guarded solely by the
/// `SLT(SUB(CALLDATASIZE, ptr), 0x20)` remaining-calldata idiom when placed before the copy.
fn emit_slt_fixed_slice_decoder(inverted: bool, guard_before_copy: bool) -> Vec<u8> {
    let mut asm = Asm::default();
    asm.push1(0x04).op(0x35);
    emit_cap_guard(&mut asm, MAX_ABI_OFFSET_CAP, false);
    asm.push1(0x04).op(0x01).push1(0x00).op(0x52); // tail

    if guard_before_copy {
        emit_slt_remaining_guard(&mut asm, 0x00, 0x20, inverted);
    }
    asm.push1(0x20) // size = 32
        .push1(0x00)
        .op(0x51)
        .push1(0x20)
        .op(0x01)
        .push1(0x00)
        .op(0x37);
    if !guard_before_copy {
        emit_slt_remaining_guard(&mut asm, 0x00, 0x20, inverted);
    }
    asm.op(0x00);
    emit_revert_block(&mut asm);
    asm.finish()
}

fn emit_call_with_address_expr(asm: &mut Asm, emit_address: impl FnOnce(&mut Asm)) {
    // CALL(gas, address, value, argsOffset, argsSize, retOffset, retSize)
    asm.push1(0x00)
        .push1(0x00)
        .push1(0x00)
        .push1(0x00)
        .push1(0x00);
    emit_address(asm);
    asm.op(0x5a).op(0xf1).op(0x50).op(0x00);
}

fn report_for(code: &[u8]) -> AbiDecoderReport {
    analyze_abi_decoder(code)
}

fn assert_no_findings(report: &AbiDecoderReport, context: &str) {
    assert!(
        report.findings.is_empty(),
        "{context}: expected zero findings, got {:?}",
        report.findings
    );
}

fn count_kind(report: &AbiDecoderReport, kind: AbiDecoderFindingKind) -> usize {
    report.findings.iter().filter(|f| f.kind == kind).count()
}

// ---------------------------------------------------------------------------
// Negative controls
// ---------------------------------------------------------------------------

#[test]
fn clean_solidity_checked_dynamic_bytes_decoder_has_zero_findings() {
    let code = emit_dynamic_bytes_decoder(0, true, false, BoundsMode::Checked);
    let report = report_for(&code);
    assert_no_findings(&report, "clean checked dynamic bytes decoder");
}

#[test]
fn clean_solidity_checked_uint256_array_decoder_has_zero_findings() {
    let code = emit_dynamic_uint256_array_decoder(true, BoundsMode::Checked);
    let report = report_for(&code);
    assert_no_findings(&report, "clean checked uint256[] decoder");
}

#[test]
fn fixed_size_uint256_and_bytes32_function_has_zero_findings() {
    let mut asm = Asm::default();
    asm.push1(0x04)
        .op(0x35) // uint256 head word
        .push1(0x24)
        .op(0x35) // bytes32 head word
        .op(0x18) // XOR
        .push1(0x00)
        .op(0x52) // MSTORE(0, result)
        .push1(0x20)
        .push1(0x00)
        .op(0xf3); // RETURN(0, 32)
    let report = report_for(&asm.finish());
    assert_no_findings(&report, "fixed-size uint256/bytes32 function");
}

#[test]
fn properly_masked_address_has_zero_dirty_scalar_findings() {
    let mut asm = Asm::default();
    emit_call_with_address_expr(&mut asm, |asm| {
        asm.push_bytes(&[0xffu8; 20]) // (1 << 160) - 1
            .push1(0x04)
            .op(0x35)
            .op(0x16); // AND
    });
    let report = report_for(&asm.finish());
    assert_eq!(
        count_kind(&report, AbiDecoderFindingKind::DirtyAbiScalarDecode),
        0,
        "properly masked address must be clean: {:?}",
        report.findings
    );
}

#[test]
fn strict_shr160_address_guard_has_zero_dirty_scalar_findings() {
    let mut asm = Asm::default();
    // if (calldataload(4) >> 160) != 0 -> revert
    asm.push1(0x04)
        .op(0x35)
        .push1(0xa0)
        .op(0x1c) // SHR(160, x)
        .push_label("revert")
        .op(0x57);
    emit_call_with_address_expr(&mut asm, |asm| {
        asm.push1(0x04).op(0x35);
    });
    emit_revert_block(&mut asm);
    let report = report_for(&asm.finish());
    assert_eq!(
        count_kind(&report, AbiDecoderFindingKind::DirtyAbiScalarDecode),
        0,
        "SHR(160) strict check must clean address: {:?}",
        report.findings
    );
}

#[test]
fn strict_bool_gt1_guard_has_zero_dirty_scalar_findings() {
    let mut asm = Asm::default();
    // x = calldataload(4); if GT(x, 1) -> revert; (leaves x <= 1)
    asm.push1(0x04).op(0x35);
    emit_cap_guard(&mut asm, 1, false);
    asm.op(0x50); // drop validated value
    // Reload validated bool and use as branch condition.
    asm.push1(0x04).op(0x35).push_label("ok").op(0x57).op(0x00);
    asm.label("ok").op(0x5b).op(0x00);
    emit_revert_block(&mut asm);
    let report = report_for(&asm.finish());
    assert_eq!(
        count_kind(&report, AbiDecoderFindingKind::DirtyAbiScalarDecode),
        0,
        "GT(x,1) strict bool check must be clean: {:?}",
        report.findings
    );
}

#[test]
fn strict_bool_iszero_iszero_equality_has_zero_dirty_scalar_findings() {
    let mut asm = Asm::default();
    // if ISZERO(EQ(x, ISZERO(ISZERO(x)))) -> revert
    asm.push1(0x04)
        .op(0x35) // x
        .op(0x80)
        .op(0x15)
        .op(0x15) // boolize(x)
        .op(0x14) // EQ(boolize, x)
        .op(0x15) // ISZERO(EQ) -> revert when not strict bool
        .push_label("revert")
        .op(0x57);
    asm.push1(0x04).op(0x35).push_label("ok").op(0x57).op(0x00);
    asm.label("ok").op(0x5b).op(0x00);
    emit_revert_block(&mut asm);
    let report = report_for(&asm.finish());
    assert_eq!(
        count_kind(&report, AbiDecoderFindingKind::DirtyAbiScalarDecode),
        0,
        "EQ(x, ISZERO(ISZERO(x))) check must be clean: {:?}",
        report.findings
    );
}

#[test]
fn distinct_multi_dynamic_slices_guard_has_zero_aliasing_findings() {
    let code = emit_two_dynamic_bytes_decoder(Some(false));
    let report = report_for(&code);
    assert_eq!(
        count_kind(
            &report,
            AbiDecoderFindingKind::OverlappingDynamicSliceAliasing
        ),
        0,
        "distinctness guard must clear aliasing finding: {:?}",
        report.findings
    );
}

// ---------------------------------------------------------------------------
// Vulnerable detector tests
// ---------------------------------------------------------------------------

#[test]
fn detects_missing_calldata_tail_bounds_check() {
    let code = emit_dynamic_bytes_decoder(0, true, false, BoundsMode::Missing);
    let report = report_for(&code);
    let findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.kind == AbiDecoderFindingKind::MissingCalldataTailBoundsCheck)
        .collect();
    assert_eq!(
        findings.len(),
        1,
        "expected one missing-bounds finding: {report:?}"
    );
    assert_eq!(findings[0].severity, Severity::High);
    assert_eq!(
        count_kind(
            &report,
            AbiDecoderFindingKind::UncheckedDynamicOffsetOverflow
        ),
        0
    );
}

#[test]
fn inverted_calldata_bounds_guard_still_flags_missing_bounds() {
    let code = emit_dynamic_bytes_decoder(0, true, false, BoundsMode::Inverted);
    let report = report_for(&code);
    assert!(
        count_kind(
            &report,
            AbiDecoderFindingKind::MissingCalldataTailBoundsCheck
        ) >= 1,
        "inverted bounds polarity must still flag: {report:?}"
    );
}

#[test]
fn detects_unchecked_dynamic_offset_overflow_on_tail_base() {
    let code = emit_dynamic_bytes_decoder(0, false, false, BoundsMode::Checked);
    let report = report_for(&code);
    let findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.kind == AbiDecoderFindingKind::UncheckedDynamicOffsetOverflow)
        .collect();
    assert!(
        !findings.is_empty(),
        "expected offset overflow finding: {report:?}"
    );
    assert!(findings.iter().all(|f| f.severity == Severity::High));
    assert_eq!(
        count_kind(
            &report,
            AbiDecoderFindingKind::MissingCalldataTailBoundsCheck
        ),
        0
    );
}

#[test]
fn detects_unchecked_dynamic_offset_overflow_on_tail_plus_length() {
    // Offset is capped, but length is uncapped so (tail + 32 + len) can wrap.
    let mut asm = Asm::default();
    asm.push1(0x04).op(0x35);
    emit_cap_guard(&mut asm, MAX_ABI_OFFSET_CAP, false);
    asm.push1(0x04).op(0x01).push1(0x00).op(0x52); // tail
    asm.push1(0x00).op(0x51).op(0x35).push1(0x20).op(0x52); // len (no cap)
    asm.push1(0x00)
        .op(0x51)
        .push1(0x20)
        .op(0x01)
        .push1(0x20)
        .op(0x51)
        .op(0x01)
        .op(0x36)
        .op(0x10)
        .push_label("revert")
        .op(0x57);
    asm.push1(0x20)
        .op(0x51)
        .push1(0x00)
        .op(0x51)
        .push1(0x20)
        .op(0x01)
        .push1(0x00)
        .op(0x37)
        .op(0x00);
    emit_revert_block(&mut asm);
    let report = report_for(&asm.finish());
    assert!(
        count_kind(
            &report,
            AbiDecoderFindingKind::UncheckedDynamicOffsetOverflow
        ) >= 1,
        "uncapped ADD(tail, length) must flag overflow: {report:?}"
    );
    assert_eq!(
        count_kind(
            &report,
            AbiDecoderFindingKind::MissingCalldataTailBoundsCheck
        ),
        0
    );
}

#[test]
fn detects_unchecked_shl_stride_overflow_for_array_decoder() {
    let code = emit_dynamic_uint256_array_decoder(false, BoundsMode::Checked);
    let report = report_for(&code);
    assert!(
        count_kind(
            &report,
            AbiDecoderFindingKind::UncheckedDynamicOffsetOverflow
        ) >= 1,
        "uncapped SHL(5, len) stride must flag overflow: {report:?}"
    );
    assert_eq!(
        count_kind(
            &report,
            AbiDecoderFindingKind::MissingCalldataTailBoundsCheck
        ),
        0
    );
}

#[test]
fn inverted_overflow_cap_guard_still_flags_overflow() {
    let code = emit_dynamic_bytes_decoder(0, true, true, BoundsMode::Checked);
    let report = report_for(&code);
    assert!(
        count_kind(
            &report,
            AbiDecoderFindingKind::UncheckedDynamicOffsetOverflow
        ) >= 1,
        "inverted cap polarity must not certify overflow safety: {report:?}"
    );
}

#[test]
fn detects_overlapping_dynamic_slice_aliasing() {
    let code = emit_two_dynamic_bytes_decoder(None);
    let report = report_for(&code);
    let findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.kind == AbiDecoderFindingKind::OverlappingDynamicSliceAliasing)
        .collect();
    assert_eq!(
        findings.len(),
        1,
        "expected one aliasing finding: {report:?}"
    );
    assert_eq!(findings[0].severity, Severity::Medium);
}

#[test]
fn inverted_distinctness_guard_still_flags_aliasing() {
    let code = emit_two_dynamic_bytes_decoder(Some(true));
    let report = report_for(&code);
    assert!(
        count_kind(
            &report,
            AbiDecoderFindingKind::OverlappingDynamicSliceAliasing
        ) >= 1,
        "inverted distinctness guard must still flag aliasing: {report:?}"
    );
}

#[test]
fn detects_dirty_address_scalar_decode() {
    let mut asm = Asm::default();
    emit_call_with_address_expr(&mut asm, |asm| {
        asm.push1(0x04).op(0x35);
    });
    let report = report_for(&asm.finish());
    let findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.kind == AbiDecoderFindingKind::DirtyAbiScalarDecode)
        .collect();
    assert_eq!(
        findings.len(),
        1,
        "expected dirty address finding: {report:?}"
    );
    assert_eq!(findings[0].severity, Severity::Medium);
}

#[test]
fn detects_dirty_bool_scalar_decode() {
    let mut asm = Asm::default();
    asm.push1(0x04).op(0x35).push_label("ok").op(0x57).op(0x00);
    asm.label("ok").op(0x5b).op(0x00);
    let report = report_for(&asm.finish());
    assert!(
        count_kind(&report, AbiDecoderFindingKind::DirtyAbiScalarDecode) >= 1,
        "raw bool condition must flag: {report:?}"
    );
}

#[test]
fn detects_dirty_narrow_uint_scalar_decode() {
    let mut asm = Asm::default();
    asm.push1(0x04)
        .op(0x35)
        .push1(0x00)
        .op(0x55) // SSTORE(0, calldataload(4))
        .op(0x00);
    let report = report_for(&asm.finish());
    assert!(
        count_kind(&report, AbiDecoderFindingKind::DirtyAbiScalarDecode) >= 1,
        "unmasked narrow uint store must flag: {report:?}"
    );
}

#[test]
fn masked_narrow_uint_has_zero_dirty_scalar_findings() {
    let mut asm = Asm::default();
    asm.push_bytes(&[0xff])
        .push1(0x04)
        .op(0x35)
        .op(0x16) // AND(x, 0xff)
        .push1(0x00)
        .op(0x55)
        .op(0x00);
    let report = report_for(&asm.finish());
    assert_eq!(
        count_kind(&report, AbiDecoderFindingKind::DirtyAbiScalarDecode),
        0,
        "masked uint8 store must be clean: {:?}",
        report.findings
    );
}

#[test]
fn range_checked_narrow_uint_has_zero_dirty_scalar_findings() {
    let mut asm = Asm::default();
    // if x > 0xff revert; sstore(0, x)
    asm.push1(0x04).op(0x35);
    emit_cap_guard(&mut asm, 0xff, false);
    asm.push1(0x00).op(0x55).op(0x00);
    emit_revert_block(&mut asm);
    let report = report_for(&asm.finish());
    assert_eq!(
        count_kind(&report, AbiDecoderFindingKind::DirtyAbiScalarDecode),
        0,
        "GT(x,0xff) checked uint8 store must be clean: {:?}",
        report.findings
    );
}

#[test]
fn inverted_strict_bool_guard_still_flags_dirty_bool() {
    let mut asm = Asm::default();
    // if !(x > 1) revert -> continues only with x > 1 (dirty bool)
    asm.push1(0x04)
        .op(0x35)
        .op(0x80)
        .push1(0x01)
        .op(0x90)
        .op(0x11) // x > 1
        .op(0x15) // ISZERO => revert on x <= 1
        .push_label("revert")
        .op(0x57);
    asm.push1(0x04).op(0x35).push_label("ok").op(0x57).op(0x00);
    asm.label("ok").op(0x5b).op(0x00);
    emit_revert_block(&mut asm);
    let report = report_for(&asm.finish());
    assert!(
        count_kind(&report, AbiDecoderFindingKind::DirtyAbiScalarDecode) >= 1,
        "inverted strict bool check must flag dirty bool: {report:?}"
    );
}

// ---------------------------------------------------------------------------
// Reachability and anti-spoofing
// ---------------------------------------------------------------------------

#[test]
fn unreachable_vulnerable_code_after_return_is_not_flagged() {
    let mut asm = Asm::default();
    asm.push1(0x00).push1(0x00).op(0xf3); // RETURN(0,0)
    // Dead vulnerable tail: raw address call.
    asm.push1(0x04).op(0x35).push1(0x00).op(0x55).op(0x00);
    let report = report_for(&asm.finish());
    assert_no_findings(&report, "code after RETURN is unreachable");
}

#[test]
fn dead_vulnerable_block_skipped_by_static_jump_is_not_flagged() {
    let mut asm = Asm::default();
    asm.push_label("safe").op(0x56); // JUMP safe
    // Unreachable block containing a raw dynamic copy.
    asm.push1(0x04)
        .op(0x35)
        .push1(0x04)
        .op(0x01)
        .push1(0x00)
        .push1(0x00)
        .op(0x37);
    asm.label("safe").op(0x5b).op(0x00);
    let report = report_for(&asm.finish());
    assert_no_findings(&report, "block skipped by static JUMP must not be flagged");
}

#[test]
fn cbor_metadata_decoy_is_stripped_and_not_flagged() {
    let mut asm = Asm::default();
    asm.push1(0x00).op(0x50).op(0x00); // benign executable
    let mut code = asm.finish();

    // Encoded vulnerable pattern as decoy bytes inside CBOR metadata.
    let mut decoy = Vec::new();
    for _ in 0..8 {
        decoy.extend_from_slice(&[0x60, 0x04, 0x35, 0x60, 0x04, 0x01, 0x60, 0x00, 0x37]);
    }
    decoy.truncate(0x40);

    let mut cbor = Vec::new();
    cbor.push(0xa2); // map(2)
    cbor.extend_from_slice(&[0x64, b'i', b'p', b'f', b's']); // "ipfs"
    cbor.push(0x58); // byte string, 1-byte length follows
    cbor.push(0x40);
    cbor.extend_from_slice(&decoy);
    cbor.extend_from_slice(&[0x64, b's', b'o', b'l', b'c']); // "solc"
    cbor.push(0x66); // text string length 6
    cbor.extend_from_slice(b"0.8.26");
    let cbor_len = u16::try_from(cbor.len()).expect("metadata length fits u16");
    code.extend_from_slice(&cbor);
    code.extend_from_slice(&cbor_len.to_be_bytes());

    let report = report_for(&code);
    assert!(report.metadata_stripped, "CBOR metadata must be stripped");
    assert_no_findings(&report, "metadata decoy bytes must not be analyzed");
}

#[test]
fn analyze_bytecode_pipeline_counts_match_research_report() {
    let raw = emit_dynamic_bytes_decoder(0, true, false, BoundsMode::Missing);
    let (analysis, _insns, _cfg) = analyze_bytecode(&raw);
    let report = report_for(&raw);
    assert_eq!(report.raw_len, analysis.raw_len);
    assert_eq!(report.exec_len, analysis.exec_len);
    assert_eq!(report.instruction_count, analysis.instruction_count);
    assert_eq!(report.block_count, analysis.block_count);
}

// ---------------------------------------------------------------------------
// Concrete ABI encoder / overlapping-tail payload tests
// ---------------------------------------------------------------------------

#[test]
fn canonical_two_bytes_payload_has_distinct_non_overlapping_slices() {
    let payload = build_two_bytes_calldata([0xde, 0xad, 0xbe, 0xef], b"alpha", b"beta", false);
    let layout = validate_two_bytes_layout(&payload);
    assert!(!layout.out_of_bounds);
    assert!(!layout.overlapping);
    assert_eq!(layout.slices.len(), 2);
    assert_eq!(layout.slices[0].bytes, b"alpha");
    assert_eq!(layout.slices[1].bytes, b"beta");
    assert_ne!(layout.slices[0].tail_offset, layout.slices[1].tail_offset);
}

#[test]
fn crafted_overlapping_head_pointers_alias_both_bytes_arguments() {
    let payload =
        build_two_bytes_calldata([0xde, 0xad, 0xbe, 0xef], b"same-tail", b"ignored", true);
    // Both head words point at offset 0x40.
    assert_eq!(&payload[4..36], &encode_u256_word(0x40));
    assert_eq!(&payload[36..68], &encode_u256_word(0x40));
    let layout = validate_two_bytes_layout(&payload);
    assert!(!layout.out_of_bounds);
    assert!(
        layout.overlapping,
        "duplicate head pointers must be detected as aliasing"
    );
    assert_eq!(layout.slices.len(), 2);
    assert_eq!(layout.slices[0].tail_offset, layout.slices[1].tail_offset);
    assert_eq!(layout.slices[0].bytes, b"same-tail");
    assert_eq!(layout.slices[0].bytes, layout.slices[1].bytes);
}

#[test]
fn truncated_dynamic_tail_is_reported_out_of_bounds() {
    let mut payload =
        build_two_bytes_calldata([0xaa, 0xbb, 0xcc, 0xdd], b"hello world", b"tail", false);
    payload.truncate(4 + 64 + 64 + 32 + 2);
    let layout = validate_two_bytes_layout(&payload);
    assert!(
        layout.out_of_bounds,
        "truncated second tail must be out of bounds"
    );
}

#[test]
fn huge_dynamic_length_word_does_not_overflow_host_usize() {
    let mut payload = Vec::new();
    payload.extend_from_slice(&[1, 2, 3, 4]);
    payload.extend_from_slice(&encode_u256_word(64));
    payload.extend_from_slice(&encode_u256_word(64));
    payload.extend_from_slice(&encode_u256_word(usize::MAX));
    payload.extend_from_slice(&[0u8; 32]);
    let layout = validate_two_bytes_layout(&payload);
    assert!(layout.out_of_bounds);
    assert!(layout.slices.is_empty());
}

// ---------------------------------------------------------------------------
// Determinism, latency and malformed-input hardening
// ---------------------------------------------------------------------------

#[test]
fn report_json_is_deterministic() {
    let code = emit_dynamic_bytes_decoder(0, true, false, BoundsMode::Missing);
    let first = report_for(&code);
    let second = report_for(&code);
    assert_eq!(first, second);
    let json_a = serde_json::to_string(&first).expect("serialize report");
    let json_b = serde_json::to_string(&second).expect("serialize report");
    assert_eq!(json_a, json_b);
    assert!(json_a.contains("MissingCalldataTailBoundsCheck"));
    let roundtrip: AbiDecoderReport = serde_json::from_str(&json_a).expect("deserialize report");
    assert_eq!(roundtrip, first);
}

#[test]
fn report_counts_by_kind_and_severity_are_consistent() {
    let code = emit_two_dynamic_bytes_decoder(None);
    let report = report_for(&code);
    let total: usize = report.counts_by_kind.values().sum();
    assert_eq!(total, report.findings.len());
    let total_sev: usize = report.counts_by_severity.values().sum();
    assert_eq!(total_sev, report.findings.len());
}

#[test]
fn adversarial_24kib_linear_bytecode_analyzes_under_one_second() {
    let mut code = Vec::with_capacity(24 * 1024);
    let chunk = [
        0x60, 0x04, 0x35, // CALLDATALOAD(4)
        0x60, 0x04, 0x01, // ADD 4
        0x60, 0x05, 0x1b, // SHL 5
        0x50, // POP
    ];
    while code.len() + chunk.len() <= 24 * 1024 {
        code.extend_from_slice(&chunk);
    }
    code.push(0x00);
    code.resize(24 * 1024, 0x00);

    let start = Instant::now();
    let report = report_for(&code);
    let elapsed = start.elapsed();
    assert_eq!(report.raw_len, 24 * 1024);
    assert!(
        elapsed.as_millis() < 1000,
        "24 KiB adversarial analysis took {elapsed:?}"
    );
}

#[test]
fn adversarial_branchy_24kib_bytecode_is_bounded_under_one_second() {
    // Repeated conditional branches with dynamic calldata arithmetic stress path exploration.
    let mut code = Vec::with_capacity(24 * 1024);
    let mut chunk = Vec::new();
    chunk.extend_from_slice(&[0x5b]); // JUMPDEST
    chunk.extend_from_slice(&[0x60, 0x04, 0x35]); // CALLDATALOAD(4)
    chunk.extend_from_slice(&[0x60, 0x24, 0x35]); // CALLDATALOAD(36)
    chunk.extend_from_slice(&[0x10]); // LT
    chunk.extend_from_slice(&[0x60, 0x00]); // PUSH1 0 (invalid jump target, stops edge)
    chunk.extend_from_slice(&[0x57]); // JUMPI
    while code.len() + chunk.len() <= 24 * 1024 {
        code.extend_from_slice(&chunk);
    }
    code.resize(24 * 1024, 0x00);

    let start = Instant::now();
    let report = report_for(&code);
    let elapsed = start.elapsed();
    assert_eq!(report.raw_len, 24 * 1024);
    assert!(
        elapsed.as_millis() < 1000,
        "24 KiB branchy adversarial analysis took {elapsed:?}"
    );
}

#[test]
fn malformed_truncated_push_and_extreme_words_do_not_panic() {
    let mut code = vec![0x7f]; // PUSH32 truncated at EOF
    code.extend_from_slice(&[0xff, 0xff]);
    let report = report_for(&code);
    assert_eq!(report.raw_len, 3);

    let mut asm = Asm::default();
    asm.push_bytes(&[0xffu8; 32])
        .push1(0x04)
        .op(0x35)
        .op(0x01) // ADD(MAX, calldataload(4))
        .push1(0x00)
        .push1(0x00)
        .op(0x37) // CALLDATACOPY(0, 0, ...)
        .op(0x00);
    let report = report_for(&asm.finish());
    assert!(report.raw_len > 0);
    assert!(report.findings.len() < 1000);
}

#[test]
fn empty_and_single_stop_bytecode_are_safe() {
    let empty = report_for(&[]);
    assert_no_findings(&empty, "empty bytecode");
    let stop = report_for(&[0x00]);
    assert_no_findings(&stop, "STOP bytecode");
    assert_eq!(stop.exec_len, 1);
}

#[test]
fn max_u256_arithmetic_expressions_do_not_panic_or_hang() {
    let mut asm = Asm::default();
    asm.push_bytes(&[0xffu8; 32])
        .push1(0x04)
        .op(0x35)
        .op(0x11) // GT
        .push_label("revert")
        .op(0x57)
        .push1(0x04)
        .op(0x35)
        .push1(0x04)
        .op(0x01)
        .push1(0x05)
        .op(0x1b)
        .push1(0x00)
        .push1(0x00)
        .op(0x37)
        .op(0x00);
    emit_revert_block(&mut asm);
    let report = report_for(&asm.finish());
    assert!(report.findings.iter().all(|f| f.severity != Severity::High
        || f.kind != AbiDecoderFindingKind::MissingCalldataTailBoundsCheck
        || f.pc > 0));
}

#[test]
fn clean_dynamic_bytes_with_strict_address_scalar_has_zero_findings() {
    // Function (address to, bytes data): strict address upper-bit check on head slot 0 plus
    // checked dynamic bytes decode on head slot 1.
    let mut asm = Asm::default();
    // Strict address check: if (calldataload(4) >> 160) != 0 revert.
    asm.push1(0x04)
        .op(0x35)
        .push1(0xa0)
        .op(0x1c)
        .push_label("revert")
        .op(0x57);
    // Decode bytes at head slot 1 with offset cap, length cap and tail bounds check.
    asm.push1(0x24).op(0x35); // offset
    emit_cap_guard(&mut asm, MAX_ABI_OFFSET_CAP, false);
    asm.push1(0x04).op(0x01).push1(0x00).op(0x52); // tail
    asm.push1(0x00).op(0x51).op(0x35); // len
    emit_cap_guard(&mut asm, MAX_ABI_OFFSET_CAP, false);
    asm.push1(0x20).op(0x52); // len
    asm.push1(0x00)
        .op(0x51)
        .push1(0x20)
        .op(0x01)
        .push1(0x20)
        .op(0x51)
        .op(0x01)
        .op(0x36)
        .op(0x10)
        .push_label("revert")
        .op(0x57);
    asm.push1(0x20)
        .op(0x51)
        .push1(0x00)
        .op(0x51)
        .push1(0x20)
        .op(0x01)
        .push1(0x00)
        .op(0x37)
        .op(0x00);
    emit_revert_block(&mut asm);
    let report = report_for(&asm.finish());
    assert_no_findings(&report, "clean (address,bytes) decoder");
}

// ---------------------------------------------------------------------------
// Red-team hardening regressions
// ---------------------------------------------------------------------------

#[test]
fn clean_solidity_08_slt_sub_calldatasize_decoder_has_zero_findings() {
    let code = emit_solidity_08_slt_checked_bytes_decoder();
    let report = report_for(&code);
    assert_no_findings(&report, "solc 0.8 SLT + GT checked bytes decoder");
}

#[test]
fn slt_sub_calldatasize_guard_alone_proves_fixed_slice_bounds() {
    let code = emit_slt_fixed_slice_decoder(false, true);
    let report = report_for(&code);
    assert_no_findings(&report, "SLT remaining-calldata guard");
}

#[test]
fn inverted_slt_remaining_guard_still_flags_missing_bounds() {
    let code = emit_slt_fixed_slice_decoder(true, true);
    let report = report_for(&code);
    assert!(
        count_kind(
            &report,
            AbiDecoderFindingKind::MissingCalldataTailBoundsCheck
        ) >= 1,
        "inverted SLT guard must still flag missing bounds: {report:?}"
    );
}

#[test]
fn non_dominating_bounds_guard_after_calldatacopy_still_flags() {
    let code = emit_slt_fixed_slice_decoder(false, false);
    let report = report_for(&code);
    assert!(
        count_kind(
            &report,
            AbiDecoderFindingKind::MissingCalldataTailBoundsCheck
        ) >= 1,
        "bounds guard placed after CALLDATACOPY must not dominate it: {report:?}"
    );
}

#[test]
fn transparent_proxy_calldatacopy_all_calldata_has_zero_findings() {
    let mut asm = Asm::default();
    // CALLDATACOPY(dest=0, src=0, size=CALLDATASIZE)
    asm.op(0x36).push1(0x00).push1(0x00).op(0x37);
    // DELEGATECALL(gas, impl, 0, CALLDATASIZE, 0, 0)
    asm.push1(0x00)
        .push1(0x00)
        .op(0x36)
        .push1(0x00)
        .push1(0x22)
        .op(0x5a)
        .op(0xf4)
        .op(0x50)
        .op(0x00);
    let report = report_for(&asm.finish());
    assert_no_findings(&report, "transparent proxy fallback forwarder");
}

#[test]
fn single_dynamic_bytes_parameter_has_zero_aliasing_findings() {
    let code = emit_dynamic_bytes_decoder(0, true, false, BoundsMode::Checked);
    let report = report_for(&code);
    assert_eq!(
        count_kind(
            &report,
            AbiDecoderFindingKind::OverlappingDynamicSliceAliasing
        ),
        0,
        "single dynamic parameter must not trigger aliasing: {report:?}"
    );
}

#[test]
fn uint256_and_bytes32_params_do_not_false_positive_dirty_scalar() {
    let mut asm = Asm::default();
    // uint256 zero test: ISZERO(calldataload(4)) is a valid value comparison, not a dirty bool.
    asm.push1(0x04)
        .op(0x35)
        .op(0x15)
        .push_label("cont")
        .op(0x57);
    asm.label("cont").op(0x5b);
    // Return (uint256 x ^ bytes32 y).
    asm.push1(0x24)
        .op(0x35)
        .push1(0x04)
        .op(0x35)
        .op(0x18)
        .push1(0x00)
        .op(0x52)
        .push1(0x20)
        .push1(0x00)
        .op(0xf3);
    let report = report_for(&asm.finish());
    assert_eq!(
        count_kind(&report, AbiDecoderFindingKind::DirtyAbiScalarDecode),
        0,
        "uint256/bytes32 parameters must not flag dirty scalar: {report:?}"
    );
}

#[test]
fn strict_address_eq_and_mask_guard_has_zero_dirty_scalar() {
    let mut asm = Asm::default();
    // if ISZERO(EQ(x, AND(x, (1<<160)-1))) revert
    asm.push1(0x04)
        .op(0x35)
        .op(0x80)
        .push_bytes(&[0xffu8; 20])
        .op(0x16)
        .op(0x14)
        .op(0x15)
        .push_label("revert")
        .op(0x57);
    emit_call_with_address_expr(&mut asm, |asm| {
        asm.push1(0x04).op(0x35);
    });
    emit_revert_block(&mut asm);
    let report = report_for(&asm.finish());
    assert_eq!(
        count_kind(&report, AbiDecoderFindingKind::DirtyAbiScalarDecode),
        0,
        "strict EQ(x, AND(x, mask)) address guard must be clean: {report:?}"
    );
}

#[test]
fn strict_bool_eq_boolize_guard_has_zero_dirty_scalar() {
    let mut asm = Asm::default();
    // if ISZERO(EQ(x, ISZERO(ISZERO(x)))) revert
    asm.push1(0x04)
        .op(0x35)
        .op(0x80)
        .op(0x15)
        .op(0x15)
        .op(0x14)
        .op(0x15)
        .push_label("revert")
        .op(0x57);
    asm.push1(0x04).op(0x35).push_label("ok").op(0x57).op(0x00);
    asm.label("ok").op(0x5b).op(0x00);
    emit_revert_block(&mut asm);
    let report = report_for(&asm.finish());
    assert_eq!(
        count_kind(&report, AbiDecoderFindingKind::DirtyAbiScalarDecode),
        0,
        "strict EQ(x, ISZERO(ISZERO(x))) bool guard must be clean: {report:?}"
    );
}

#[test]
fn non_dominating_address_mask_after_call_still_flags_dirty_scalar() {
    let mut asm = Asm::default();
    emit_call_with_address_expr(&mut asm, |asm| {
        asm.push1(0x04).op(0x35);
    });
    // Validation performed only after the sink.
    asm.push1(0x04)
        .op(0x35)
        .op(0x80)
        .push_bytes(&[0xffu8; 20])
        .op(0x16)
        .op(0x14)
        .op(0x15)
        .push_label("revert")
        .op(0x57)
        .op(0x00);
    emit_revert_block(&mut asm);
    let report = report_for(&asm.finish());
    assert!(
        count_kind(&report, AbiDecoderFindingKind::DirtyAbiScalarDecode) >= 1,
        "mask after CALL must not clear earlier dirty address sink: {report:?}"
    );
}

#[test]
fn non_dominating_narrow_mask_after_sstore_still_flags_dirty_scalar() {
    let mut asm = Asm::default();
    asm.push1(0x04).op(0x35).push1(0x00).op(0x55);
    // Validation performed only after SSTORE.
    asm.push1(0x04)
        .op(0x35)
        .op(0x80)
        .push_bytes(&[0xffu8])
        .op(0x16)
        .op(0x14)
        .op(0x15)
        .push_label("revert")
        .op(0x57)
        .op(0x00);
    emit_revert_block(&mut asm);
    let report = report_for(&asm.finish());
    assert!(
        count_kind(&report, AbiDecoderFindingKind::DirtyAbiScalarDecode) >= 1,
        "mask after SSTORE must not clear earlier dirty narrow scalar store: {report:?}"
    );
}

#[test]
fn u256_max_minus_31_head_offset_is_rejected_without_wrapping() {
    let mut huge = [0xffu8; 32];
    huge[31] = 0xe0; // U256::MAX - 31
    let payload = build_raw_two_bytes_calldata(
        [0xaa, 0xbb, 0xcc, 0xdd],
        huge,
        encode_u256_word(64),
        &[0u8; 32],
    );
    let layout = validate_two_bytes_layout(&payload);
    assert!(layout.out_of_bounds);
    assert!(!layout.head_aliasing);
    assert!(!layout.misaligned);
    assert_eq!(layout.slices.len(), 1);
    assert_eq!(layout.slices[0].head_index, 1);
}

#[test]
fn usize_max_minus_31_head_offset_is_out_of_bounds() {
    let huge = encode_u256_word(usize::MAX - 31);
    let payload = build_raw_two_bytes_calldata([0x01, 0x02, 0x03, 0x04], huge, huge, &[0u8; 64]);
    let layout = validate_two_bytes_layout(&payload);
    assert!(layout.out_of_bounds);
    assert!(layout.slices.is_empty());
}

#[test]
fn high_bytes_nonzero_head_offset_is_not_truncated() {
    let mut bad_head = [0u8; 32];
    bad_head[0] = 1;
    bad_head[31] = 64; // low 64 bits look like a valid offset of 64
    let payload = build_raw_two_bytes_calldata(
        [0x10, 0x20, 0x30, 0x40],
        bad_head,
        encode_u256_word(64),
        &[0u8; 32],
    );
    let layout = validate_two_bytes_layout(&payload);
    assert!(layout.out_of_bounds);
    assert_eq!(layout.slices.len(), 1);
    assert_eq!(layout.slices[0].head_index, 1);
}

#[test]
fn high_bytes_nonzero_length_word_is_rejected_without_truncation() {
    let mut bad_len = [0u8; 32];
    bad_len[0] = 1;
    bad_len[31] = 1; // low 64 bits look like a valid length of 1
    let mut extra = Vec::new();
    extra.extend_from_slice(&bad_len);
    extra.extend_from_slice(&[0u8; 32]);
    let payload = build_raw_two_bytes_calldata(
        [0xaa, 0xbb, 0xcc, 0xdd],
        encode_u256_word(64),
        encode_u256_word(64),
        &extra,
    );
    let layout = validate_two_bytes_layout(&payload);
    assert!(layout.out_of_bounds);
    assert!(layout.slices.is_empty());
    assert!(!layout.overlapping);
}

#[test]
fn u256_max_length_word_is_out_of_bounds() {
    let mut extra = Vec::new();
    extra.extend_from_slice(&[0xffu8; 32]);
    extra.extend_from_slice(&[0u8; 32]);
    let payload = build_raw_two_bytes_calldata(
        [0xaa, 0xbb, 0xcc, 0xdd],
        encode_u256_word(64),
        encode_u256_word(64),
        &extra,
    );
    let layout = validate_two_bytes_layout(&payload);
    assert!(layout.out_of_bounds);
    assert!(layout.slices.is_empty());
}

#[test]
fn head_aliasing_offset_inside_head_words_is_classified() {
    // Head slot 0 points at offset 0 (inside the 64-byte head region); slot 1 is canonical.
    let payload = build_raw_two_bytes_calldata(
        [0xde, 0xad, 0xbe, 0xef],
        encode_u256_word(0),
        encode_u256_word(64),
        &[0u8; 32],
    );
    let layout = validate_two_bytes_layout(&payload);
    assert!(layout.head_aliasing);
    assert!(!layout.misaligned);
    assert!(!layout.out_of_bounds);
    assert!(!layout.overlapping);
    assert_eq!(layout.slices.len(), 2);
}

#[test]
fn non_word_aligned_dynamic_offsets_are_classified() {
    // 0x41 is outside the head region but not 32-byte aligned.
    let payload = build_raw_two_bytes_calldata(
        [0x01, 0x23, 0x45, 0x67],
        encode_u256_word(0x41),
        encode_u256_word(0x80),
        &[0u8; 96],
    );
    let layout = validate_two_bytes_layout(&payload);
    assert!(layout.misaligned);
    assert!(!layout.head_aliasing);
    assert!(!layout.out_of_bounds);
    assert!(!layout.overlapping);
    assert_eq!(layout.slices.len(), 2);

    // 0x21 is both misaligned and inside the head region.
    let payload = build_raw_two_bytes_calldata(
        [0x01, 0x23, 0x45, 0x67],
        encode_u256_word(0x21),
        encode_u256_word(0x80),
        &[0u8; 96],
    );
    let layout = validate_two_bytes_layout(&payload);
    assert!(layout.misaligned);
    assert!(layout.head_aliasing);
}

#[test]
fn truncated_length_word_and_data_tail_are_out_of_bounds() {
    let mut payload = Vec::new();
    payload.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    payload.extend_from_slice(&encode_u256_word(64));
    payload.extend_from_slice(&encode_u256_word(64));
    payload.extend_from_slice(&encode_u256_word(5));
    payload.extend_from_slice(b"abcde");

    let full = validate_two_bytes_layout(&payload);
    assert!(!full.out_of_bounds);
    assert!(!full.head_aliasing);
    assert!(!full.misaligned);
    assert_eq!(full.slices.len(), 2);

    let mut cut_length_word = payload.clone();
    cut_length_word.truncate(4 + 64 + 31);
    let layout = validate_two_bytes_layout(&cut_length_word);
    assert!(layout.out_of_bounds);
    assert!(layout.slices.is_empty());

    let mut cut_data = payload.clone();
    cut_data.truncate(payload.len() - 1);
    let layout = validate_two_bytes_layout(&cut_data);
    assert!(layout.out_of_bounds);
    assert!(layout.slices.is_empty());

    let mut cut_head = payload.clone();
    cut_head.truncate(4 + 63);
    let layout = validate_two_bytes_layout(&cut_head);
    assert!(layout.out_of_bounds);
    assert!(layout.slices.is_empty());
}

#[test]
fn unreachable_data_bytes_with_dynamic_copy_are_not_analyzed() {
    let mut asm = Asm::default();
    asm.push1(0x00).push1(0x00).op(0xf3); // RETURN(0, 0)
    // Data-section bytes that decode as a vulnerable dynamic copy.
    asm.push1(0x04)
        .op(0x35)
        .push1(0x04)
        .op(0x01)
        .push1(0x00)
        .push1(0x00)
        .op(0x37)
        .op(0x00);
    let report = report_for(&asm.finish());
    assert_no_findings(&report, "data after RETURN is unreachable");
}
