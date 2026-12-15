//! Stage-3 research prototype: EVM stack-to-SSA lifting, phi synthesis,
//! algebraic simplification, dead-code elimination and control-flow structuring.
//!
//! This file is intentionally self-contained (zero new crate dependencies) so it can be
//! reviewed and promoted into `crates/evm-re/src/ssa/` in Wave 2 without touching Wave-1
//! source paths. It lifts `evm_re::{disasm, cfg}` output into a deterministic SSA IR.

use evm_re::cfg::{BasicBlock, ControlFlowGraph, EdgeKind};
use evm_re::disasm::{Instruction, disassemble};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt;
use std::fmt::Write as _;

const UNRESOLVED_TARGET: usize = usize::MAX;
const VIRTUAL_ENTRY_PRED: usize = UNRESOLVED_TARGET;
const MAX_BLOCK_LIFTS: usize = 32_768;
const MAX_BLOCK_RELIFTS: usize = 64;
const MAX_TOTAL_VALUES: usize = 65_536;
const MAX_LIFT_INSN_WORK: usize = 1_000_000;
const MAX_STACK_DEPTH: usize = 1024;
const MAX_PHI_SIMPLIFY_PASSES: usize = 64;
const MAX_RENDER_RECURSION: usize = 256;

// ---------------------------------------------------------------------------
// Minimal 256-bit arithmetic (big-endian bytes32) used for constant folding.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
struct U256([u8; 32]);

impl fmt::Debug for U256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl U256 {
    fn zero() -> Self {
        Self([0u8; 32])
    }

    fn from_u64(v: u64) -> Self {
        let mut out = [0u8; 32];
        out[24..32].copy_from_slice(&v.to_be_bytes());
        Self(out)
    }

    fn from_bytes_be(bytes: &[u8]) -> Self {
        let mut out = [0u8; 32];
        if bytes.len() >= 32 {
            out.copy_from_slice(&bytes[bytes.len() - 32..]);
        } else {
            out[32 - bytes.len()..].copy_from_slice(bytes);
        }
        Self(out)
    }

    fn to_limbs(self) -> [u64; 4] {
        let mut limbs = [0u64; 4];
        for (i, limb) in limbs.iter_mut().enumerate() {
            let start = 24 - i * 8;
            let mut buf = [0u8; 8];
            buf.copy_from_slice(&self.0[start..start + 8]);
            *limb = u64::from_be_bytes(buf);
        }
        limbs
    }

    fn from_limbs(limbs: [u64; 4]) -> Self {
        let mut out = [0u8; 32];
        for (i, limb) in limbs.iter().enumerate() {
            let start = 24 - i * 8;
            out[start..start + 8].copy_from_slice(&limb.to_be_bytes());
        }
        Self(out)
    }

    fn low_u64(self) -> Option<u64> {
        if self.0[..24].iter().any(|&b| b != 0) {
            None
        } else {
            let mut buf = [0u8; 8];
            buf.copy_from_slice(&self.0[24..32]);
            Some(u64::from_be_bytes(buf))
        }
    }

    fn as_usize(self) -> Option<usize> {
        self.low_u64().and_then(|v| usize::try_from(v).ok())
    }

    fn shift_amount(self) -> usize {
        match self.low_u64() {
            Some(v) => usize::try_from(v).unwrap_or(256).min(256),
            None => 256,
        }
    }

    fn is_zero(self) -> bool {
        self.0.iter().all(|&b| b == 0)
    }

    fn is_all_ones(self) -> bool {
        self.0.iter().all(|&b| b == 0xff)
    }

    fn is_one(self) -> bool {
        self == Self::from_u64(1)
    }

    fn all_ones() -> Self {
        Self([0xffu8; 32])
    }

    fn is_negative(self) -> bool {
        self.bit(255)
    }

    fn leading_zeros(self) -> usize {
        for (i, &b) in self.0.iter().enumerate() {
            if b != 0 {
                return i * 8 + b.leading_zeros() as usize;
            }
        }
        256
    }

    fn to_hex(self) -> String {
        if let Some(v) = self.low_u64() {
            return format!("0x{v:x}");
        }
        let mut s = String::from("0x");
        for b in self.0 {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    fn bit(self, index: usize) -> bool {
        if index >= 256 {
            return false;
        }
        let byte = 31 - index / 8;
        let bit = index % 8;
        (self.0[byte] >> bit) & 1 == 1
    }

    fn set_bit(&mut self, index: usize) {
        if index >= 256 {
            return;
        }
        let byte = 31 - index / 8;
        let bit = index % 8;
        self.0[byte] |= 1 << bit;
    }

    fn add(self, rhs: Self) -> Self {
        let a = self.to_limbs();
        let b = rhs.to_limbs();
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for ((out_limb, &ai), &bi) in out.iter_mut().zip(a.iter()).zip(b.iter()) {
            let sum = ai as u128 + bi as u128 + carry;
            *out_limb = sum as u64;
            carry = sum >> 64;
        }
        Self::from_limbs(out)
    }

    fn sub(self, rhs: Self) -> Self {
        let a = self.to_limbs();
        let b = rhs.to_limbs();
        let mut out = [0u64; 4];
        let mut borrow = false;
        for ((out_limb, &ai), &bi) in out.iter_mut().zip(a.iter()).zip(b.iter()) {
            let (d1, b1) = ai.overflowing_sub(bi);
            let (d2, b2) = d1.overflowing_sub(u64::from(borrow));
            *out_limb = d2;
            borrow = b1 || b2;
        }
        Self::from_limbs(out)
    }

    fn mul(self, rhs: Self) -> Self {
        let a = self.to_limbs();
        let b = rhs.to_limbs();
        let mut out = [0u64; 4];
        for (i, &ai) in a.iter().enumerate() {
            let mut carry = 0u128;
            for (&bj, out_limb) in b.iter().take(4 - i).zip(out.iter_mut().skip(i)) {
                let total = ai as u128 * bj as u128 + *out_limb as u128 + carry;
                *out_limb = total as u64;
                carry = total >> 64;
            }
        }
        Self::from_limbs(out)
    }

    fn div_rem(self, rhs: Self) -> (Self, Self) {
        if rhs.is_zero() {
            // EVM `DIV` and `MOD` both yield zero for a zero divisor.
            return (Self::zero(), Self::zero());
        }
        if self < rhs {
            return (Self::zero(), self);
        }
        let mut quotient = Self::zero();
        let mut remainder = Self::zero();
        for i in (0..256).rev() {
            remainder = remainder.shl_n(1);
            if self.bit(i) {
                remainder.0[31] |= 1;
            }
            if remainder >= rhs {
                remainder = remainder.sub(rhs);
                quotient.set_bit(i);
            }
        }
        (quotient, remainder)
    }

    fn bit_and(self, rhs: Self) -> Self {
        Self(std::array::from_fn(|i| self.0[i] & rhs.0[i]))
    }

    fn bit_or(self, rhs: Self) -> Self {
        Self(std::array::from_fn(|i| self.0[i] | rhs.0[i]))
    }

    fn bit_xor(self, rhs: Self) -> Self {
        Self(std::array::from_fn(|i| self.0[i] ^ rhs.0[i]))
    }

    fn bit_not(self) -> Self {
        Self(std::array::from_fn(|i| !self.0[i]))
    }

    fn neg(self) -> Self {
        Self::zero().sub(self)
    }

    fn sdiv(self, rhs: Self) -> Self {
        if rhs.is_zero() {
            return Self::zero();
        }
        let neg_a = self.is_negative();
        let neg_b = rhs.is_negative();
        let mag_a = if neg_a { self.neg() } else { self };
        let mag_b = if neg_b { rhs.neg() } else { rhs };
        let quotient = mag_a.div_rem(mag_b).0;
        if neg_a != neg_b {
            quotient.neg()
        } else {
            quotient
        }
    }

    fn smod(self, rhs: Self) -> Self {
        if rhs.is_zero() {
            return Self::zero();
        }
        let neg_a = self.is_negative();
        let mag_a = if neg_a { self.neg() } else { self };
        let mag_b = if rhs.is_negative() { rhs.neg() } else { rhs };
        let remainder = mag_a.div_rem(mag_b).1;
        if neg_a { remainder.neg() } else { remainder }
    }

    fn signed_lt(self, rhs: Self) -> bool {
        let neg_a = self.is_negative();
        let neg_b = rhs.is_negative();
        if neg_a != neg_b { neg_a } else { self < rhs }
    }

    fn exp(self, exponent: Self) -> Self {
        let mut result = Self::from_u64(1);
        let mut base = self;
        let mut power = exponent;
        while !power.is_zero() {
            if power.bit(0) {
                result = result.mul(base);
            }
            power = power.shr_n(1);
            if !power.is_zero() {
                base = base.mul(base);
            }
        }
        result
    }

    fn sar_n(self, amount: usize) -> Self {
        if amount >= 256 {
            if self.is_negative() {
                return Self::all_ones();
            }
            return Self::zero();
        }
        if amount == 0 {
            return self;
        }
        let mut shifted = self.shr_n(amount);
        if self.is_negative() {
            let fill = Self::all_ones().shl_n(256 - amount);
            shifted = shifted.bit_or(fill);
        }
        shifted
    }

    fn sign_extend(self, byte_index: usize) -> Self {
        if byte_index >= 31 {
            return self;
        }
        let sign_bit = byte_index * 8 + 7;
        let mut mask_bytes = [0u8; 32];
        for i in 0..=byte_index {
            mask_bytes[31 - i] = 0xff;
        }
        let mask = Self(mask_bytes);
        if self.bit(sign_bit) {
            self.bit_or(mask.bit_not())
        } else {
            self.bit_and(mask)
        }
    }

    fn byte_at(self, index: usize) -> Self {
        if index >= 32 {
            Self::zero()
        } else {
            Self::from_u64(u64::from(self.0[index]))
        }
    }

    fn add_mod_reduced(self, rhs: Self, modulus: Self) -> Self {
        debug_assert!(self < modulus && rhs < modulus);
        let sum = self.add(rhs);
        if sum < self {
            // 2^256 <= self + rhs < 2 * modulus, so subtract via wrap-around.
            let gap = modulus.sub(self);
            rhs.sub(gap)
        } else if sum >= modulus {
            sum.sub(modulus)
        } else {
            sum
        }
    }

    fn add_mod(self, rhs: Self, modulus: Self) -> Self {
        if modulus.is_zero() || modulus.is_one() {
            return Self::zero();
        }
        let a = self.div_rem(modulus).1;
        let b = rhs.div_rem(modulus).1;
        a.add_mod_reduced(b, modulus)
    }

    fn mul_mod(self, rhs: Self, modulus: Self) -> Self {
        if modulus.is_zero() || modulus.is_one() {
            return Self::zero();
        }
        let a = self.div_rem(modulus).1;
        let b = rhs.div_rem(modulus).1;
        let mut result = Self::zero();
        let mut addend = a;
        for i in 0..256 {
            if b.bit(i) {
                result = result.add_mod_reduced(addend, modulus);
            }
            if i < 255 {
                addend = addend.add_mod_reduced(addend, modulus);
            }
        }
        result
    }

    fn shl_n(self, amount: usize) -> Self {
        if amount >= 256 {
            return Self::zero();
        }
        let a = self.to_limbs();
        let mut out = [0u64; 4];
        let word_shift = amount / 64;
        let bit_shift = amount % 64;
        for (i, out_limb) in out.iter_mut().enumerate() {
            if i < word_shift {
                continue;
            }
            let src = i - word_shift;
            if src >= 4 {
                continue;
            }
            let mut value = a[src] << bit_shift;
            if bit_shift != 0 && src > 0 {
                value |= a[src - 1] >> (64 - bit_shift);
            }
            *out_limb = value;
        }
        Self::from_limbs(out)
    }

    fn shr_n(self, amount: usize) -> Self {
        if amount >= 256 {
            return Self::zero();
        }
        let a = self.to_limbs();
        let mut out = [0u64; 4];
        let word_shift = amount / 64;
        let bit_shift = amount % 64;
        for (i, out_limb) in out.iter_mut().enumerate() {
            let src = i + word_shift;
            if src >= 4 {
                break;
            }
            let mut value = a[src] >> bit_shift;
            if bit_shift != 0 && src + 1 < 4 {
                value |= a[src + 1] << (64 - bit_shift);
            }
            *out_limb = value;
        }
        Self::from_limbs(out)
    }
}

// ---------------------------------------------------------------------------
// SSA IR data structures.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct SsaVal(u32);

impl fmt::Display for SsaVal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "v{}", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum BinOpKind {
    Add,
    Sub,
    Mul,
    Div,
    Sdiv,
    Mod,
    Smod,
    Exp,
    SignExtend,
    Lt,
    Gt,
    Slt,
    Sgt,
    Eq,
    And,
    Or,
    Xor,
    Byte,
    Shl,
    Shr,
    Sar,
}

impl BinOpKind {
    fn symbol(self) -> &'static str {
        match self {
            BinOpKind::Add => "+",
            BinOpKind::Sub => "-",
            BinOpKind::Mul => "*",
            BinOpKind::Div => "/",
            BinOpKind::Sdiv => "s/",
            BinOpKind::Mod => "%",
            BinOpKind::Smod => "s%",
            BinOpKind::Exp => "**",
            BinOpKind::SignExtend => "signextend",
            BinOpKind::Lt => "<",
            BinOpKind::Gt => ">",
            BinOpKind::Slt => "s<",
            BinOpKind::Sgt => "s>",
            BinOpKind::Eq => "==",
            BinOpKind::And => "&",
            BinOpKind::Or => "|",
            BinOpKind::Xor => "^",
            BinOpKind::Byte => "byte",
            BinOpKind::Shl => "<<",
            BinOpKind::Shr => ">>",
            BinOpKind::Sar => "s>>",
        }
    }

    fn eval(self, lhs: U256, rhs: U256) -> U256 {
        let bool_word = |v: bool| U256::from_u64(u64::from(v));
        match self {
            BinOpKind::Add => lhs.add(rhs),
            BinOpKind::Sub => lhs.sub(rhs),
            BinOpKind::Mul => lhs.mul(rhs),
            BinOpKind::Div => lhs.div_rem(rhs).0,
            BinOpKind::Sdiv => lhs.sdiv(rhs),
            BinOpKind::Mod => lhs.div_rem(rhs).1,
            BinOpKind::Smod => lhs.smod(rhs),
            BinOpKind::Exp => lhs.exp(rhs),
            BinOpKind::SignExtend => {
                let index = lhs.as_usize().unwrap_or(usize::MAX);
                rhs.sign_extend(index)
            }
            BinOpKind::Lt => bool_word(lhs < rhs),
            BinOpKind::Gt => bool_word(lhs > rhs),
            BinOpKind::Slt => bool_word(lhs.signed_lt(rhs)),
            BinOpKind::Sgt => bool_word(rhs.signed_lt(lhs)),
            BinOpKind::Eq => bool_word(lhs == rhs),
            BinOpKind::And => lhs.bit_and(rhs),
            BinOpKind::Or => lhs.bit_or(rhs),
            BinOpKind::Xor => lhs.bit_xor(rhs),
            BinOpKind::Byte => {
                let index = lhs.as_usize().unwrap_or(usize::MAX);
                rhs.byte_at(index)
            }
            BinOpKind::Shl => lhs.shl_n(rhs.shift_amount()),
            BinOpKind::Shr => lhs.shr_n(rhs.shift_amount()),
            BinOpKind::Sar => lhs.sar_n(rhs.shift_amount()),
        }
    }

    fn is_boolean_result(self) -> bool {
        matches!(
            self,
            BinOpKind::Lt | BinOpKind::Gt | BinOpKind::Slt | BinOpKind::Sgt | BinOpKind::Eq
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum SsaOp {
    Const(U256),
    Arg(usize),
    BinOp(BinOpKind, SsaVal, SsaVal),
    AddMod(SsaVal, SsaVal, SsaVal),
    MulMod(SsaVal, SsaVal, SsaVal),
    Not(SsaVal),
    Clz(SsaVal),
    IsZero(SsaVal),
    CallDataLoad(SsaVal),
    CallValue,
    Caller,
    SLoad(SsaVal),
    Keccak256(SsaVal, SsaVal),
    Phi(Vec<(usize, SsaVal)>),
    Opaque(&'static str, Vec<SsaVal>),
}

impl SsaOp {
    fn operands(&self) -> Vec<SsaVal> {
        match self {
            SsaOp::Const(_) | SsaOp::Arg(_) | SsaOp::CallValue | SsaOp::Caller => Vec::new(),
            SsaOp::BinOp(_, a, b) | SsaOp::Keccak256(a, b) => vec![*a, *b],
            SsaOp::AddMod(a, b, m) | SsaOp::MulMod(a, b, m) => vec![*a, *b, *m],
            SsaOp::Not(a)
            | SsaOp::Clz(a)
            | SsaOp::IsZero(a)
            | SsaOp::CallDataLoad(a)
            | SsaOp::SLoad(a) => vec![*a],
            SsaOp::Phi(entries) => entries.iter().map(|(_, value)| *value).collect(),
            SsaOp::Opaque(_, args) => args.clone(),
        }
    }

    fn is_pure(&self) -> bool {
        !matches!(self, SsaOp::Opaque(_, _))
    }

    fn is_internable(&self) -> bool {
        matches!(
            self,
            SsaOp::Const(_)
                | SsaOp::Arg(_)
                | SsaOp::BinOp(_, _, _)
                | SsaOp::AddMod(_, _, _)
                | SsaOp::MulMod(_, _, _)
                | SsaOp::Not(_)
                | SsaOp::Clz(_)
                | SsaOp::IsZero(_)
                | SsaOp::CallDataLoad(_)
                | SsaOp::CallValue
                | SsaOp::Caller
        )
    }

    fn map_operands(&mut self, f: &mut impl FnMut(SsaVal) -> SsaVal) {
        match self {
            SsaOp::Const(_) | SsaOp::Arg(_) | SsaOp::CallValue | SsaOp::Caller => {}
            SsaOp::BinOp(_, a, b) | SsaOp::Keccak256(a, b) => {
                *a = f(*a);
                *b = f(*b);
            }
            SsaOp::AddMod(a, b, m) | SsaOp::MulMod(a, b, m) => {
                *a = f(*a);
                *b = f(*b);
                *m = f(*m);
            }
            SsaOp::Not(a)
            | SsaOp::Clz(a)
            | SsaOp::IsZero(a)
            | SsaOp::CallDataLoad(a)
            | SsaOp::SLoad(a) => {
                *a = f(*a);
            }
            SsaOp::Phi(entries) => {
                for (_, value) in entries.iter_mut() {
                    *value = f(*value);
                }
            }
            SsaOp::Opaque(_, args) => {
                for arg in args.iter_mut() {
                    *arg = f(*arg);
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SsaStmt {
    Assign(SsaVal, SsaOp),
    SStore {
        slot: SsaVal,
        val: SsaVal,
    },
    MStore {
        off: SsaVal,
        val: SsaVal,
    },
    Log {
        topics: Vec<SsaVal>,
        off: SsaVal,
        len: SsaVal,
    },
    Return {
        off: SsaVal,
        len: SsaVal,
    },
    Revert {
        off: SsaVal,
        len: SsaVal,
    },
    Stop,
    Branch {
        cond: SsaVal,
        t: usize,
        f: usize,
    },
    Jump(usize),
}

impl SsaStmt {
    fn use_vals(&self, out: &mut BTreeSet<SsaVal>) {
        match self {
            SsaStmt::Assign(_, op) => {
                out.extend(op.operands());
            }
            SsaStmt::SStore { slot, val } => {
                out.insert(*slot);
                out.insert(*val);
            }
            SsaStmt::MStore { off, val } => {
                out.insert(*off);
                out.insert(*val);
            }
            SsaStmt::Log { topics, off, len } => {
                out.extend(topics.iter().copied());
                out.insert(*off);
                out.insert(*len);
            }
            SsaStmt::Return { off, len } | SsaStmt::Revert { off, len } => {
                out.insert(*off);
                out.insert(*len);
            }
            SsaStmt::Branch { cond, .. } => {
                out.insert(*cond);
            }
            SsaStmt::Stop | SsaStmt::Jump(_) => {}
        }
    }

    fn map_vals(&mut self, f: &mut impl FnMut(SsaVal) -> SsaVal) {
        match self {
            SsaStmt::Assign(_, op) => op.map_operands(f),
            SsaStmt::SStore { slot, val } | SsaStmt::MStore { off: slot, val } => {
                *slot = f(*slot);
                *val = f(*val);
            }
            SsaStmt::Log { topics, off, len } => {
                for topic in topics.iter_mut() {
                    *topic = f(*topic);
                }
                *off = f(*off);
                *len = f(*len);
            }
            SsaStmt::Return { off, len } | SsaStmt::Revert { off, len } => {
                *off = f(*off);
                *len = f(*len);
            }
            SsaStmt::Branch { cond, .. } => {
                *cond = f(*cond);
            }
            SsaStmt::Stop | SsaStmt::Jump(_) => {}
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SsaBlock {
    start_pc: usize,
    predecessors: Vec<usize>,
    successors: Vec<usize>,
    stmts: Vec<SsaStmt>,
    exit_stack: Vec<SsaVal>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LoopInfo {
    header: usize,
    back_edges: Vec<(usize, usize)>,
    body: BTreeSet<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LiftedProgram {
    entry_pc: usize,
    rpo: Vec<usize>,
    blocks: Vec<SsaBlock>,
    defs: BTreeMap<SsaVal, SsaOp>,
    loops: Vec<LoopInfo>,
}

// ---------------------------------------------------------------------------
// Per-block stack-to-SSA lifting engine.
// ---------------------------------------------------------------------------

struct LiftContext {
    next_val: u32,
    next_arg: usize,
    defs: BTreeMap<SsaVal, SsaOp>,
    block_intern: BTreeMap<(usize, SsaOp), SsaVal>,
    block_args: BTreeMap<(usize, usize), SsaVal>,
    pads: BTreeMap<(usize, usize), (SsaVal, usize)>,
    phis: BTreeMap<(usize, usize), SsaVal>,
    phi_incoming: BTreeMap<(usize, usize), Vec<(usize, SsaVal)>>,
}

impl LiftContext {
    fn new() -> Self {
        Self {
            next_val: 0,
            next_arg: 0,
            defs: BTreeMap::new(),
            block_intern: BTreeMap::new(),
            block_args: BTreeMap::new(),
            pads: BTreeMap::new(),
            phis: BTreeMap::new(),
            phi_incoming: BTreeMap::new(),
        }
    }

    fn fresh(&mut self) -> SsaVal {
        let val = SsaVal(self.next_val);
        self.next_val += 1;
        val
    }

    fn head_stmts(&self, block_pc: usize) -> Vec<SsaStmt> {
        let mut out = Vec::new();
        for (key, (val, arg_index)) in self.pads.range((block_pc, 0)..) {
            if key.0 != block_pc {
                break;
            }
            out.push(SsaStmt::Assign(*val, SsaOp::Arg(*arg_index)));
        }
        for (key, val) in self.phis.range((block_pc, 0)..) {
            if key.0 != block_pc {
                break;
            }
            let incoming = self.phi_incoming.get(key).cloned().unwrap_or_default();
            out.push(SsaStmt::Assign(*val, SsaOp::Phi(incoming)));
        }
        out
    }

    fn pad_for(&mut self, block_pc: usize, slot: usize) -> SsaVal {
        if let Some((val, _)) = self.pads.get(&(block_pc, slot)) {
            return *val;
        }
        let val = self.fresh();
        let arg_index = self.next_arg;
        self.next_arg += 1;
        self.pads.insert((block_pc, slot), (val, arg_index));
        self.defs.insert(val, SsaOp::Arg(arg_index));
        val
    }

    fn phi_for(&mut self, block_pc: usize, slot: usize) -> SsaVal {
        if let Some(val) = self.phis.get(&(block_pc, slot)) {
            return *val;
        }
        let val = self.fresh();
        self.phis.insert((block_pc, slot), val);
        self.defs.insert(val, SsaOp::Phi(Vec::new()));
        val
    }
}

enum Simplified {
    Val(SsaVal),
    Op(SsaOp),
}

struct BlockLifter<'ctx, 'src> {
    ctx: &'ctx mut LiftContext,
    block_pc: usize,
    insns: &'src [Instruction],
    cfg: &'src ControlFlowGraph,
    stmts: Vec<SsaStmt>,
    emitted: BTreeSet<SsaVal>,
    arg_ordinal: usize,
    stack: Vec<SsaVal>,
    mem: BTreeMap<[u8; 32], SsaVal>,
    overflowed: bool,
}

impl<'ctx, 'src> BlockLifter<'ctx, 'src> {
    fn new(
        ctx: &'ctx mut LiftContext,
        block_pc: usize,
        insns: &'src [Instruction],
        cfg: &'src ControlFlowGraph,
        input_stack: &[SsaVal],
    ) -> Self {
        Self {
            ctx,
            block_pc,
            insns,
            cfg,
            stmts: Vec::new(),
            emitted: BTreeSet::new(),
            arg_ordinal: 0,
            stack: input_stack.to_vec(),
            mem: BTreeMap::new(),
            overflowed: false,
        }
    }

    fn fresh(&mut self) -> SsaVal {
        self.ctx.fresh()
    }

    fn emit_val(&mut self, val: SsaVal, op: SsaOp) -> SsaVal {
        if self.emitted.insert(val) {
            self.stmts.push(SsaStmt::Assign(val, op));
        }
        val
    }

    fn intern_op(&mut self, op: SsaOp) -> SsaVal {
        if op.is_internable() {
            let key = (self.block_pc, op.clone());
            let val = if let Some(existing) = self.ctx.block_intern.get(&key).copied() {
                existing
            } else {
                let val = self.fresh();
                self.ctx.block_intern.insert(key, val);
                self.ctx.defs.insert(val, op.clone());
                val
            };
            self.emit_val(val, op)
        } else {
            // Mutable reads (SLOAD/keccak), phis and side-effecting opaques must never
            // alias across interleaved side effects or repeated invocations.
            let val = self.fresh();
            self.ctx.defs.insert(val, op.clone());
            self.emit_val(val, op)
        }
    }

    fn push_val(&mut self, val: SsaVal) {
        if self.stack.len() >= MAX_STACK_DEPTH {
            self.overflowed = true;
        } else {
            self.stack.push(val);
        }
    }

    fn invalidate_mem_range(&mut self, offset: &[u8; 32]) {
        let start = U256(*offset);
        self.mem.retain(|key, _| {
            let key_start = U256(*key);
            let overlaps = if key_start >= start {
                key_start.sub(start) < U256::from_u64(32)
            } else {
                start.sub(key_start) < U256::from_u64(32)
            };
            !overlaps
        });
    }

    fn underflow_arg(&mut self) -> SsaVal {
        let ordinal = self.arg_ordinal;
        self.arg_ordinal += 1;
        let key = (self.block_pc, ordinal);
        let val = if let Some(existing) = self.ctx.block_args.get(&key).copied() {
            existing
        } else {
            let val = self.fresh();
            let arg_index = self.ctx.next_arg;
            self.ctx.next_arg += 1;
            self.ctx.block_args.insert(key, val);
            self.ctx.defs.insert(val, SsaOp::Arg(arg_index));
            val
        };
        let op = self.ctx.defs.get(&val).cloned().unwrap_or(SsaOp::Arg(0));
        self.emit_val(val, op)
    }

    fn ensure_depth(&mut self, min_depth: usize) {
        while self.stack.len() < min_depth {
            let arg = self.underflow_arg();
            self.stack.insert(0, arg);
        }
    }

    fn pop(&mut self) -> SsaVal {
        self.ensure_depth(1);
        self.stack.pop().unwrap_or_else(|| self.underflow_arg())
    }

    fn push_op(&mut self, op: SsaOp) {
        let val = self.apply_op(op);
        self.push_val(val);
    }

    fn const_val(&self, val: SsaVal) -> Option<U256> {
        match self.ctx.defs.get(&val) {
            Some(SsaOp::Const(c)) => Some(*c),
            _ => None,
        }
    }

    fn is_const_zero(&self, val: SsaVal) -> bool {
        self.const_val(val).is_some_and(|c| c.is_zero())
    }

    fn is_const_one(&self, val: SsaVal) -> bool {
        self.const_val(val).is_some_and(U256::is_one)
    }

    fn same_val(&self, a: SsaVal, b: SsaVal) -> bool {
        a == b
            || match (self.const_val(a), self.const_val(b)) {
                (Some(ca), Some(cb)) => ca == cb,
                _ => false,
            }
    }

    fn is_boolean(&self, val: SsaVal) -> bool {
        matches!(
            self.ctx.defs.get(&val),
            Some(SsaOp::BinOp(kind, _, _)) if kind.is_boolean_result()
        ) || matches!(self.ctx.defs.get(&val), Some(SsaOp::IsZero(_)))
    }

    fn simplify_op(&self, op: SsaOp) -> Simplified {
        match op {
            SsaOp::BinOp(kind, a, b) => {
                if let (Some(ca), Some(cb)) = (self.const_val(a), self.const_val(b)) {
                    return Simplified::Op(SsaOp::Const(kind.eval(ca, cb)));
                }
                match kind {
                    BinOpKind::Add => {
                        if self.is_const_zero(b) {
                            return Simplified::Val(a);
                        }
                        if self.is_const_zero(a) {
                            return Simplified::Val(b);
                        }
                    }
                    BinOpKind::Sub => {
                        if self.is_const_zero(b) {
                            return Simplified::Val(a);
                        }
                        if a == b {
                            return Simplified::Op(SsaOp::Const(U256::zero()));
                        }
                    }
                    BinOpKind::Mul => {
                        if self.is_const_zero(a) || self.is_const_zero(b) {
                            return Simplified::Op(SsaOp::Const(U256::zero()));
                        }
                        if self.is_const_one(b) {
                            return Simplified::Val(a);
                        }
                        if self.is_const_one(a) {
                            return Simplified::Val(b);
                        }
                    }
                    BinOpKind::Div | BinOpKind::Sdiv => {
                        if self.is_const_zero(b) || self.is_const_zero(a) {
                            return Simplified::Op(SsaOp::Const(U256::zero()));
                        }
                        if self.is_const_one(b) {
                            return Simplified::Val(a);
                        }
                    }
                    BinOpKind::Mod | BinOpKind::Smod => {
                        if self.is_const_zero(b) || self.is_const_one(b) || self.is_const_zero(a) {
                            return Simplified::Op(SsaOp::Const(U256::zero()));
                        }
                        if kind == BinOpKind::Smod
                            && self.const_val(b).is_some_and(U256::is_all_ones)
                        {
                            return Simplified::Op(SsaOp::Const(U256::zero()));
                        }
                    }
                    BinOpKind::Exp => {
                        if self.is_const_zero(b) || self.is_const_one(a) {
                            return Simplified::Op(SsaOp::Const(U256::from_u64(1)));
                        }
                        if self.is_const_one(b) {
                            return Simplified::Val(a);
                        }
                    }
                    BinOpKind::SignExtend => {
                        if self.is_const_zero(b) {
                            return Simplified::Op(SsaOp::Const(U256::zero()));
                        }
                        if self.const_val(a).is_some_and(|c| c >= U256::from_u64(31)) {
                            return Simplified::Val(b);
                        }
                    }
                    BinOpKind::And => {
                        if a == b {
                            return Simplified::Val(a);
                        }
                        if self.const_val(a).is_some_and(U256::is_all_ones) {
                            return Simplified::Val(b);
                        }
                        if self.const_val(b).is_some_and(U256::is_all_ones) {
                            return Simplified::Val(a);
                        }
                        if let Some(SsaOp::BinOp(BinOpKind::And, x, y)) =
                            self.ctx.defs.get(&a).cloned()
                            && (self.same_val(x, b) || self.same_val(y, b))
                        {
                            return Simplified::Val(a);
                        }
                        if let Some(SsaOp::BinOp(BinOpKind::And, x, y)) =
                            self.ctx.defs.get(&b).cloned()
                            && (self.same_val(x, a) || self.same_val(y, a))
                        {
                            return Simplified::Val(b);
                        }
                    }
                    BinOpKind::Or => {
                        if self.is_const_zero(b) {
                            return Simplified::Val(a);
                        }
                        if self.is_const_zero(a) {
                            return Simplified::Val(b);
                        }
                        if a == b {
                            return Simplified::Val(a);
                        }
                    }
                    BinOpKind::Xor => {
                        if self.is_const_zero(b) {
                            return Simplified::Val(a);
                        }
                        if self.is_const_zero(a) {
                            return Simplified::Val(b);
                        }
                        if a == b {
                            return Simplified::Op(SsaOp::Const(U256::zero()));
                        }
                    }
                    BinOpKind::Byte => {
                        if self.is_const_zero(b) {
                            return Simplified::Op(SsaOp::Const(U256::zero()));
                        }
                        if self.const_val(a).is_some_and(|c| c >= U256::from_u64(32)) {
                            return Simplified::Op(SsaOp::Const(U256::zero()));
                        }
                    }
                    BinOpKind::Shl | BinOpKind::Shr => {
                        if self.is_const_zero(b) {
                            return Simplified::Val(a);
                        }
                        if self.is_const_zero(a) {
                            return Simplified::Op(SsaOp::Const(U256::zero()));
                        }
                        if self.const_val(b).is_some_and(|c| c.shift_amount() >= 256) {
                            return Simplified::Op(SsaOp::Const(U256::zero()));
                        }
                    }
                    BinOpKind::Sar => {
                        if self.is_const_zero(b) {
                            return Simplified::Val(a);
                        }
                        if self.is_const_zero(a) {
                            return Simplified::Op(SsaOp::Const(U256::zero()));
                        }
                    }
                    BinOpKind::Lt | BinOpKind::Gt | BinOpKind::Slt | BinOpKind::Sgt => {
                        if a == b {
                            return Simplified::Op(SsaOp::Const(U256::zero()));
                        }
                    }
                    BinOpKind::Eq => {
                        if a == b {
                            return Simplified::Op(SsaOp::Const(U256::from_u64(1)));
                        }
                    }
                }
                Simplified::Op(SsaOp::BinOp(kind, a, b))
            }
            SsaOp::AddMod(a, b, m) => {
                if self.is_const_zero(m) || self.is_const_one(m) {
                    return Simplified::Op(SsaOp::Const(U256::zero()));
                }
                if let (Some(ca), Some(cb), Some(cm)) =
                    (self.const_val(a), self.const_val(b), self.const_val(m))
                {
                    return Simplified::Op(SsaOp::Const(ca.add_mod(cb, cm)));
                }
                Simplified::Op(SsaOp::AddMod(a, b, m))
            }
            SsaOp::MulMod(a, b, m) => {
                if self.is_const_zero(m)
                    || self.is_const_one(m)
                    || self.is_const_zero(a)
                    || self.is_const_zero(b)
                {
                    return Simplified::Op(SsaOp::Const(U256::zero()));
                }
                if self.is_const_one(a) {
                    return Simplified::Op(SsaOp::BinOp(BinOpKind::Mod, b, m));
                }
                if self.is_const_one(b) {
                    return Simplified::Op(SsaOp::BinOp(BinOpKind::Mod, a, m));
                }
                if let (Some(ca), Some(cb), Some(cm)) =
                    (self.const_val(a), self.const_val(b), self.const_val(m))
                {
                    return Simplified::Op(SsaOp::Const(ca.mul_mod(cb, cm)));
                }
                Simplified::Op(SsaOp::MulMod(a, b, m))
            }
            SsaOp::Not(inner) => {
                if let Some(c) = self.const_val(inner) {
                    return Simplified::Op(SsaOp::Const(c.bit_not()));
                }
                if let Some(SsaOp::Not(inner_inner)) = self.ctx.defs.get(&inner).cloned() {
                    return Simplified::Val(inner_inner);
                }
                Simplified::Op(SsaOp::Not(inner))
            }
            SsaOp::Clz(inner) => {
                if let Some(c) = self.const_val(inner) {
                    return Simplified::Op(SsaOp::Const(U256::from_u64(c.leading_zeros() as u64)));
                }
                Simplified::Op(SsaOp::Clz(inner))
            }
            SsaOp::IsZero(inner) => {
                if let Some(c) = self.const_val(inner) {
                    let folded = if c.is_zero() {
                        U256::from_u64(1)
                    } else {
                        U256::zero()
                    };
                    return Simplified::Op(SsaOp::Const(folded));
                }
                if let Some(SsaOp::IsZero(inner_inner)) = self.ctx.defs.get(&inner).cloned()
                    && self.is_boolean(inner_inner)
                {
                    return Simplified::Val(inner_inner);
                }
                Simplified::Op(SsaOp::IsZero(inner))
            }
            other => Simplified::Op(other),
        }
    }

    fn apply_op(&mut self, op: SsaOp) -> SsaVal {
        match self.simplify_op(op) {
            Simplified::Val(val) => val,
            Simplified::Op(op) => self.intern_op(op),
        }
    }

    fn lift_binop(&mut self, kind: BinOpKind) {
        // EVM pops the top operand first (`a = mu_s[0]`, `b = mu_s[1]`).
        // Shifts are special: stack top is the shift amount, next is the value.
        let a = self.pop();
        let b = self.pop();
        let (lhs, rhs) = match kind {
            BinOpKind::Shl | BinOpKind::Shr | BinOpKind::Sar => (b, a),
            _ => (a, b),
        };
        let val = self.apply_op(SsaOp::BinOp(kind, lhs, rhs));
        self.push_val(val);
    }

    fn resolve_jump_target(&self, dest: SsaVal, kind: EdgeKind) -> usize {
        if let Some(target) = self.const_val(dest).and_then(U256::as_usize)
            && self.cfg.blocks.contains_key(&target)
        {
            return target;
        }
        if let Some(block) = self.cfg.blocks.get(&self.block_pc) {
            for edge in &block.edges {
                if edge.kind == kind {
                    return edge.target_pc;
                }
            }
        }
        UNRESOLVED_TARGET
    }

    fn lift_instruction(&mut self, insn: &Instruction) -> bool {
        let byte = insn.opcode.byte;
        match byte {
            0x5f => self.push_op(SsaOp::Const(U256::zero())),
            0x60..=0x7f => {
                let word = insn.imm_as_word32().map(U256).unwrap_or_default();
                self.push_op(SsaOp::Const(word));
            }
            0x80..=0x8f => {
                let depth = (byte - 0x7f) as usize;
                self.ensure_depth(depth);
                let value = self.stack[self.stack.len() - depth];
                self.push_val(value);
            }
            0x90..=0x9f => {
                let depth = (byte - 0x8f) as usize;
                self.ensure_depth(depth + 1);
                let top = self.stack.len() - 1;
                let other = top - depth;
                self.stack.swap(top, other);
            }
            0x50 => {
                let _ = self.pop();
            }
            0x01 => self.lift_binop(BinOpKind::Add),
            0x02 => self.lift_binop(BinOpKind::Mul),
            0x03 => self.lift_binop(BinOpKind::Sub),
            0x04 => self.lift_binop(BinOpKind::Div),
            0x05 => self.lift_binop(BinOpKind::Sdiv),
            0x06 => self.lift_binop(BinOpKind::Mod),
            0x07 => self.lift_binop(BinOpKind::Smod),
            0x08 => {
                let a = self.pop();
                let b = self.pop();
                let m = self.pop();
                let val = self.apply_op(SsaOp::AddMod(a, b, m));
                self.push_val(val);
            }
            0x09 => {
                let a = self.pop();
                let b = self.pop();
                let m = self.pop();
                let val = self.apply_op(SsaOp::MulMod(a, b, m));
                self.push_val(val);
            }
            0x0a => self.lift_binop(BinOpKind::Exp),
            0x0b => self.lift_binop(BinOpKind::SignExtend),
            0x10 => self.lift_binop(BinOpKind::Lt),
            0x11 => self.lift_binop(BinOpKind::Gt),
            0x12 => self.lift_binop(BinOpKind::Slt),
            0x13 => self.lift_binop(BinOpKind::Sgt),
            0x14 => self.lift_binop(BinOpKind::Eq),
            0x15 => {
                let value = self.pop();
                let out = self.apply_op(SsaOp::IsZero(value));
                self.push_val(out);
            }
            0x16 => self.lift_binop(BinOpKind::And),
            0x17 => self.lift_binop(BinOpKind::Or),
            0x18 => self.lift_binop(BinOpKind::Xor),
            0x19 => {
                let value = self.pop();
                let out = self.apply_op(SsaOp::Not(value));
                self.push_val(out);
            }
            0x1a => self.lift_binop(BinOpKind::Byte),
            0x1b => self.lift_binop(BinOpKind::Shl),
            0x1c => self.lift_binop(BinOpKind::Shr),
            0x1d => self.lift_binop(BinOpKind::Sar),
            0x1e => {
                let value = self.pop();
                let out = self.apply_op(SsaOp::Clz(value));
                self.push_val(out);
            }
            0x33 => self.push_op(SsaOp::Caller),
            0x34 => self.push_op(SsaOp::CallValue),
            0x35 => {
                let offset = self.pop();
                let out = self.apply_op(SsaOp::CallDataLoad(offset));
                self.push_val(out);
            }
            0x20 => {
                let offset = self.pop();
                let size = self.pop();
                let out = self.apply_op(SsaOp::Keccak256(offset, size));
                self.push_val(out);
            }
            0x51 => {
                let offset = self.pop();
                if let Some(c) = self.const_val(offset)
                    && let Some(value) = self.mem.get(&c.0).copied()
                {
                    self.push_val(value);
                } else {
                    let out = self.apply_op(SsaOp::Opaque("mload", vec![offset]));
                    self.push_val(out);
                }
            }
            0x52 => {
                let offset = self.pop();
                let value = self.pop();
                if let Some(c) = self.const_val(offset) {
                    self.invalidate_mem_range(&c.0);
                    self.mem.insert(c.0, value);
                } else {
                    self.mem.clear();
                }
                self.stmts.push(SsaStmt::MStore {
                    off: offset,
                    val: value,
                });
            }
            0x54 => {
                let slot = self.pop();
                let out = self.apply_op(SsaOp::SLoad(slot));
                self.push_val(out);
            }
            0x55 => {
                let slot = self.pop();
                let val = self.pop();
                self.stmts.push(SsaStmt::SStore { slot, val });
            }
            0xa0..=0xa4 => {
                let topic_count = (byte - 0xa0) as usize;
                let off = self.pop();
                let len = self.pop();
                let mut topics = Vec::with_capacity(topic_count);
                for _ in 0..topic_count {
                    topics.push(self.pop());
                }
                self.stmts.push(SsaStmt::Log { topics, off, len });
            }
            0x00 => {
                self.stmts.push(SsaStmt::Stop);
                return true;
            }
            0xf3 => {
                let off = self.pop();
                let len = self.pop();
                self.stmts.push(SsaStmt::Return { off, len });
                return true;
            }
            0xfd => {
                let off = self.pop();
                let len = self.pop();
                self.stmts.push(SsaStmt::Revert { off, len });
                return true;
            }
            0x56 => {
                let dest = self.pop();
                let target = self.resolve_jump_target(dest, EdgeKind::Jump);
                self.stmts.push(SsaStmt::Jump(target));
                return true;
            }
            0x57 => {
                let dest = self.pop();
                let cond = self.pop();
                let t = self.resolve_jump_target(dest, EdgeKind::ConditionalJumpTrue);
                let f = self
                    .cfg
                    .blocks
                    .get(&self.block_pc)
                    .and_then(|block| {
                        block
                            .edges
                            .iter()
                            .find(|edge| edge.kind == EdgeKind::ConditionalJumpFalse)
                            .map(|edge| edge.target_pc)
                    })
                    .unwrap_or(UNRESOLVED_TARGET);
                self.stmts.push(SsaStmt::Branch { cond, t, f });
                return true;
            }
            0x5b => {}
            0xfe => {
                let _ = self.apply_op(SsaOp::Opaque("invalid", Vec::new()));
                return true;
            }
            0xff => {
                let beneficiary = self.pop();
                let _ = self.apply_op(SsaOp::Opaque("selfdestruct", vec![beneficiary]));
                return true;
            }
            _ => {
                let inputs = usize::from(insn.opcode.inputs);
                let mut args = Vec::with_capacity(inputs);
                for _ in 0..inputs {
                    args.push(self.pop());
                }
                // Unmodeled/opaque opcodes may write memory (copies, calls, MCOPY, ...).
                self.mem.clear();
                let outputs = usize::from(insn.opcode.outputs);
                let name = insn.opcode.name;
                for _ in 0..outputs {
                    let out = self.apply_op(SsaOp::Opaque(name, args.clone()));
                    self.push_val(out);
                }
                if outputs == 0 {
                    let _ = self.apply_op(SsaOp::Opaque(name, args));
                }
            }
        }
        false
    }

    fn run(mut self) -> (Vec<SsaStmt>, Vec<SsaVal>) {
        for insn in self.insns {
            if self.lift_instruction(insn) || self.overflowed {
                break;
            }
        }
        if self.overflowed {
            let val = self.fresh();
            let op = SsaOp::Opaque("stack_overflow", Vec::new());
            self.ctx.defs.insert(val, op.clone());
            self.stmts.push(SsaStmt::Assign(val, op));
        }
        (self.stmts, self.stack)
    }
}

fn lift_block<'src>(
    ctx: &mut LiftContext,
    block: &BasicBlock,
    insns: &'src [Instruction],
    cfg: &'src ControlFlowGraph,
    input_stack: &[SsaVal],
) -> (Vec<SsaStmt>, Vec<SsaVal>) {
    let start = block.insn_start.min(insns.len());
    let end = block.insn_end.min(insns.len());
    if start > end {
        return (Vec::new(), input_stack.to_vec());
    }
    let slice = &insns[start..end];
    let lifter = BlockLifter::new(ctx, block.start_pc, slice, cfg, input_stack);
    lifter.run()
}

// ---------------------------------------------------------------------------
// CFG helpers: RPO, predecessors, dominators and natural loops.
// ---------------------------------------------------------------------------

struct CsrGraph {
    node_pcs: Vec<usize>,
    offsets: Vec<usize>,
    edges: Vec<usize>,
}

fn build_csr_graph(cfg: &ControlFlowGraph) -> (CsrGraph, Vec<&BasicBlock>, HashMap<usize, usize>) {
    let max_pc = cfg.blocks.keys().next_back().copied().unwrap_or(0);
    let dense = max_pc < (1 << 16);
    let mut dense_ids = if dense {
        vec![usize::MAX; max_pc + 1]
    } else {
        Vec::new()
    };
    let mut sparse_ids = HashMap::new();
    let mut node_blocks = Vec::with_capacity(cfg.blocks.len());
    let mut node_pcs = Vec::with_capacity(cfg.blocks.len());
    for (&pc, block) in &cfg.blocks {
        let id = node_blocks.len();
        node_blocks.push(block);
        node_pcs.push(pc);
        if dense {
            dense_ids[pc] = id;
        } else {
            sparse_ids.insert(pc, id);
        }
    }
    let lookup = |pc: usize| -> Option<usize> {
        if dense {
            dense_ids.get(pc).copied().filter(|&id| id != usize::MAX)
        } else {
            sparse_ids.get(&pc).copied()
        }
    };
    let mut offsets = Vec::with_capacity(node_blocks.len() + 1);
    offsets.push(0);
    let mut edges = Vec::with_capacity(node_blocks.len());
    let mut local = Vec::new();
    for block in &node_blocks {
        local.clear();
        for edge in &block.edges {
            if let Some(target_id) = lookup(edge.target_pc)
                && !local.contains(&target_id)
            {
                local.push(target_id);
            }
        }
        edges.extend_from_slice(&local);
        offsets.push(edges.len());
    }
    let entry_pc = if cfg.blocks.contains_key(&0) {
        0
    } else {
        *cfg.blocks.keys().next().unwrap_or(&0)
    };
    let entry_id = lookup(entry_pc).unwrap_or(0);
    let mut pc_to_node = HashMap::new();
    pc_to_node.insert(entry_pc, entry_id);
    (
        CsrGraph {
            node_pcs,
            offsets,
            edges,
        },
        node_blocks,
        pc_to_node,
    )
}

fn reachable_rpo_csr(graph: &CsrGraph, entry_id: usize) -> Vec<usize> {
    let n = graph.node_pcs.len();
    if n == 0 || entry_id >= n {
        return Vec::new();
    }
    let mut visited = vec![false; n];
    let mut order = Vec::with_capacity(n);
    visited[entry_id] = true;
    let mut stack: Vec<(usize, usize)> = vec![(entry_id, graph.offsets[entry_id])];
    while let Some((node, edge_pos)) = stack.last_mut() {
        let node = *node;
        let end = graph.offsets[node + 1];
        if *edge_pos < end {
            let succ = graph.edges[*edge_pos];
            *edge_pos += 1;
            if !visited[succ] {
                visited[succ] = true;
                stack.push((succ, graph.offsets[succ]));
            }
        } else {
            stack.pop();
            order.push(node);
        }
    }
    order.reverse();
    order
}

fn build_rank_graph_csr(
    graph: &CsrGraph,
    rpo_nodes: &[usize],
    rpo_pcs: &[usize],
) -> (Vec<Vec<usize>>, Vec<Vec<usize>>) {
    let n = rpo_nodes.len();
    let mut node_to_rank = vec![usize::MAX; graph.node_pcs.len()];
    for (rank, &node) in rpo_nodes.iter().enumerate() {
        node_to_rank[node] = rank;
    }
    let mut succ_ranks = vec![Vec::new(); n];
    let mut pred_ranks = vec![Vec::new(); n];
    for (rank, &node) in rpo_nodes.iter().enumerate() {
        for &succ_node in &graph.edges[graph.offsets[node]..graph.offsets[node + 1]] {
            let succ_rank = node_to_rank[succ_node];
            if succ_rank != usize::MAX && !succ_ranks[rank].contains(&succ_rank) {
                succ_ranks[rank].push(succ_rank);
                pred_ranks[succ_rank].push(rank);
            }
        }
    }
    for list in pred_ranks.iter_mut() {
        list.sort_by_key(|&rank_idx| rpo_pcs[rank_idx]);
    }
    (succ_ranks, pred_ranks)
}

fn idom_intersect_rank(mut a: usize, mut b: usize, idom: &[Option<usize>]) -> usize {
    let max_steps = idom.len().saturating_add(2);
    for _ in 0..max_steps {
        if a == b {
            return a;
        }
        if a > b {
            let parent = idom[a].unwrap_or(a);
            if parent == a {
                return a;
            }
            a = parent;
        } else {
            let parent = idom[b].unwrap_or(b);
            if parent == b {
                return b;
            }
            b = parent;
        }
    }
    a
}

/// Cooper-Harvey-Kennedy immediate dominators: O(E) storage instead of O(V^2)
/// dominator sets, so long straight-line CFGs stay linear in memory.
fn compute_idom_ranked(pred_ranks: &[Vec<usize>]) -> Vec<Option<usize>> {
    let n = pred_ranks.len();
    let mut idom: Vec<Option<usize>> = vec![None; n];
    if n == 0 {
        return idom;
    }
    idom[0] = Some(0);
    let mut changed = true;
    while changed {
        changed = false;
        for node in 1..n {
            let mut new_idom = None;
            for &pred in &pred_ranks[node] {
                if idom[pred].is_none() {
                    continue;
                }
                new_idom = Some(match new_idom {
                    None => pred,
                    Some(current) => idom_intersect_rank(pred, current, &idom),
                });
            }
            if let Some(new_idom) = new_idom
                && idom[node] != Some(new_idom)
            {
                idom[node] = Some(new_idom);
                changed = true;
            }
        }
    }
    idom
}

fn dominator_intervals_ranked(idom: &[Option<usize>]) -> (Vec<usize>, Vec<usize>) {
    let n = idom.len();
    let mut children = vec![Vec::new(); n];
    for (node, parent) in idom.iter().enumerate() {
        if let Some(parent) = parent
            && *parent != node
        {
            children[*parent].push(node);
        }
    }
    let mut tin = vec![0usize; n];
    let mut tout = vec![0usize; n];
    let mut seen = vec![false; n];
    let mut timer = 0usize;
    let mut stack = vec![(0usize, false)];
    while let Some((node, exiting)) = stack.pop() {
        if exiting {
            tout[node] = timer;
            timer += 1;
            continue;
        }
        if seen[node] {
            continue;
        }
        seen[node] = true;
        tin[node] = timer;
        timer += 1;
        stack.push((node, true));
        for &kid in children[node].iter().rev() {
            stack.push((kid, false));
        }
    }
    (tin, tout)
}

fn detect_loops(
    rpo: &[usize],
    succ_ranks: &[Vec<usize>],
    pred_ranks: &[Vec<usize>],
    idom: &[Option<usize>],
) -> Vec<LoopInfo> {
    let n = rpo.len();
    if n == 0 {
        return Vec::new();
    }
    let (tin, tout) = dominator_intervals_ranked(idom);
    let mut back_edges: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for src in 0..n {
        for &header in &succ_ranks[src] {
            if tin[header] <= tin[src] && tout[src] <= tout[header] {
                back_edges.entry(header).or_default().push(src);
            }
        }
    }

    let mut loops = Vec::new();
    for (header, latches) in back_edges {
        let mut body = BTreeSet::new();
        body.insert(header);
        let mut queue = VecDeque::new();
        for latch in &latches {
            if body.insert(*latch) {
                queue.push_back(*latch);
            }
        }
        while let Some(node) = queue.pop_front() {
            for &pred in &pred_ranks[node] {
                if body.insert(pred) {
                    queue.push_back(pred);
                }
            }
        }
        loops.push(LoopInfo {
            header: rpo[header],
            back_edges: latches
                .iter()
                .map(|&latch| (rpo[latch], rpo[header]))
                .collect(),
            body: body.iter().map(|&rank_idx| rpo[rank_idx]).collect(),
        });
    }
    loops.sort_by_key(|info| info.header);
    loops
}

// ---------------------------------------------------------------------------
// Trivial-phi simplification, DCE and final program assembly.
// ---------------------------------------------------------------------------

fn rebuild_defs(blocks: &[SsaBlock]) -> BTreeMap<SsaVal, SsaOp> {
    let mut defs = BTreeMap::new();
    for block in blocks {
        for stmt in &block.stmts {
            if let SsaStmt::Assign(val, op) = stmt {
                defs.insert(*val, op.clone());
            }
        }
    }
    defs
}

fn apply_global_subst(blocks: &mut [SsaBlock], subst: &BTreeMap<SsaVal, SsaVal>) {
    let resolve = |mut val: SsaVal| -> SsaVal {
        let mut steps = 0;
        while let Some(&next) = subst.get(&val) {
            if next == val || steps > 64 {
                break;
            }
            val = next;
            steps += 1;
        }
        val
    };
    for block in blocks.iter_mut() {
        for stmt in block.stmts.iter_mut() {
            stmt.map_vals(&mut |val| resolve(val));
        }
        for val in block.exit_stack.iter_mut() {
            *val = resolve(*val);
        }
        block
            .stmts
            .retain(|stmt| !matches!(stmt, SsaStmt::Assign(val, _) if subst.contains_key(val)));
    }
}

fn simplify_trivial_phis(blocks: &mut [SsaBlock]) {
    for _ in 0..MAX_PHI_SIMPLIFY_PASSES {
        let defs = rebuild_defs(blocks);
        let const_of = |val: SsaVal| -> Option<U256> {
            match defs.get(&val) {
                Some(SsaOp::Const(c)) => Some(*c),
                _ => None,
            }
        };
        let mut subst: BTreeMap<SsaVal, SsaVal> = BTreeMap::new();
        let mut fold_to_const: BTreeMap<SsaVal, U256> = BTreeMap::new();
        for block in blocks.iter() {
            for stmt in &block.stmts {
                if let SsaStmt::Assign(val, SsaOp::Phi(entries)) = stmt
                    && let Some((_, first)) = entries.first()
                {
                    if *first != *val && entries.iter().all(|(_, operand)| operand == first) {
                        subst.insert(*val, *first);
                    } else if let Some(first_const) = const_of(*first)
                        && entries.iter().all(|(_, operand)| {
                            operand == val || const_of(*operand) == Some(first_const)
                        })
                    {
                        // Both branches produced the same literal; keep the phi's value
                        // number but define it as a constant at the merge block (safe
                        // dominance) instead of a predecessor-local constant assignment.
                        fold_to_const.insert(*val, first_const);
                    }
                }
            }
        }
        // Resolve substitution chains and drop cyclic phi groups so no
        // definition is removed while still referenced by a cycle.
        let mut resolved_subst: BTreeMap<SsaVal, SsaVal> = BTreeMap::new();
        for (&val, &first) in &subst {
            let mut current = first;
            let mut seen = BTreeSet::new();
            seen.insert(val);
            let mut acyclic = true;
            while let Some(&next) = subst.get(&current) {
                if next == current || !seen.insert(current) {
                    acyclic = false;
                    break;
                }
                current = next;
            }
            if acyclic && current != val && !seen.contains(&current) {
                resolved_subst.insert(val, current);
            }
        }
        if resolved_subst.is_empty() && fold_to_const.is_empty() {
            break;
        }
        if !fold_to_const.is_empty() {
            for block in blocks.iter_mut() {
                for stmt in block.stmts.iter_mut() {
                    if let SsaStmt::Assign(val, op) = stmt
                        && let Some(c) = fold_to_const.get(val)
                    {
                        *op = SsaOp::Const(*c);
                    }
                }
            }
        }
        if !resolved_subst.is_empty() {
            apply_global_subst(blocks, &resolved_subst);
        }
    }
}

fn run_dce(blocks: &mut [SsaBlock]) {
    let mut defs: BTreeMap<SsaVal, SsaOp> = BTreeMap::new();
    let mut roots: BTreeSet<SsaVal> = BTreeSet::new();
    for block in blocks.iter() {
        for stmt in &block.stmts {
            match stmt {
                SsaStmt::Assign(val, op) => {
                    defs.insert(*val, op.clone());
                    if !op.is_pure() {
                        // Impure assignments are always kept and root their operands.
                        for operand in op.operands() {
                            roots.insert(operand);
                        }
                    }
                }
                other => other.use_vals(&mut roots),
            }
        }
    }

    let mut live: BTreeSet<SsaVal> = BTreeSet::new();
    let mut worklist: VecDeque<SsaVal> = roots.into_iter().collect();
    while let Some(val) = worklist.pop_front() {
        if !live.insert(val) {
            continue;
        }
        if let Some(op) = defs.get(&val) {
            for operand in op.operands() {
                if !live.contains(&operand) {
                    worklist.push_back(operand);
                }
            }
        }
    }

    for block in blocks.iter_mut() {
        block.stmts.retain(|stmt| match stmt {
            SsaStmt::Assign(val, op) => !op.is_pure() || live.contains(val),
            _ => true,
        });
    }
}

fn lift_ssa(insns: &[Instruction], cfg: &ControlFlowGraph) -> LiftedProgram {
    if cfg.blocks.is_empty() {
        return LiftedProgram {
            entry_pc: 0,
            rpo: Vec::new(),
            blocks: Vec::new(),
            defs: BTreeMap::new(),
            loops: Vec::new(),
        };
    }
    let (graph, node_blocks, entry_hint) = build_csr_graph(cfg);
    let entry_pc = entry_hint.keys().next().copied().unwrap_or(0);
    let entry_id = entry_hint.get(&entry_pc).copied().unwrap_or(0);
    let rpo_nodes = reachable_rpo_csr(&graph, entry_id);
    let rpo: Vec<usize> = rpo_nodes.iter().map(|&node| graph.node_pcs[node]).collect();
    let n = rpo.len();
    let (succ_ranks, pred_ranks) = build_rank_graph_csr(&graph, &rpo_nodes, &rpo);
    let entry_rank = rpo_nodes.iter().position(|&node| node == entry_id);
    drop(entry_hint);
    drop(graph);

    let mut ctx = LiftContext::new();
    let mut block_in_stacks: Vec<Option<Vec<SsaVal>>> = (0..n).map(|_| None).collect();
    let mut edge_stacks: Vec<Vec<Option<Vec<SsaVal>>>> = pred_ranks
        .iter()
        .map(|preds| (0..preds.len()).map(|_| None).collect())
        .collect();
    let mut lifted: Vec<Option<(Vec<SsaStmt>, Vec<SsaVal>)>> = (0..n).map(|_| None).collect();
    let mut queued = vec![false; n];
    let mut lift_counts = vec![0usize; n];
    let mut pending: VecDeque<usize> = VecDeque::new();
    if let Some(entry_rank) = entry_rank {
        block_in_stacks[entry_rank] = Some(Vec::new());
        pending.push_back(entry_rank);
        queued[entry_rank] = true;
    }
    let mut lifts = 0usize;
    let mut work = 0usize;

    while let Some(rank_idx) = pending.pop_front() {
        queued[rank_idx] = false;
        let pc = rpo[rank_idx];
        if lifts >= MAX_BLOCK_LIFTS || ctx.next_val as usize >= MAX_TOTAL_VALUES {
            break;
        }
        if lift_counts[rank_idx] >= MAX_BLOCK_RELIFTS {
            continue;
        }
        lift_counts[rank_idx] += 1;
        let block = node_blocks[rpo_nodes[rank_idx]];
        let block_insns = block.insn_end.saturating_sub(block.insn_start);
        if work.saturating_add(block_insns) > MAX_LIFT_INSN_WORK {
            break;
        }
        work += block_insns;
        lifts += 1;
        let input_stack = block_in_stacks[rank_idx].clone().unwrap_or_default();
        let (body_stmts, exit_stack) = lift_block(&mut ctx, block, insns, cfg, &input_stack);
        let mut stmts = ctx.head_stmts(pc);
        stmts.extend(body_stmts);
        lifted[rank_idx] = Some((stmts, exit_stack.clone()));

        for &succ_rank in &succ_ranks[rank_idx] {
            let succ_pc = rpo[succ_rank];
            let pred_slot = pred_ranks[succ_rank]
                .binary_search_by_key(&pc, |&pred_rank| rpo[pred_rank])
                .expect("CFG edge must have a matching predecessor slot");
            let previous = edge_stacks[succ_rank][pred_slot].replace(exit_stack.clone());
            let mut dirty = previous.as_ref() != Some(&exit_stack);
            let max_depth = edge_stacks[succ_rank]
                .iter()
                .filter_map(|stack| stack.as_ref().map(Vec::len))
                .max()
                .unwrap_or(0);
            let mut merged_stack = Vec::with_capacity(max_depth);
            for slot in 0..max_depth {
                let mut incoming: Vec<(usize, SsaVal)> = Vec::new();
                if succ_pc == entry_pc {
                    let value = ctx.pad_for(succ_pc, slot);
                    incoming.push((VIRTUAL_ENTRY_PRED, value));
                }
                for (slot_idx, &pred_rank) in pred_ranks[succ_rank].iter().enumerate() {
                    if let Some(stack) = edge_stacks[succ_rank][slot_idx].as_ref() {
                        let value = if slot < stack.len() {
                            stack[slot]
                        } else {
                            dirty = true;
                            ctx.pad_for(succ_pc, slot)
                        };
                        incoming.push((rpo[pred_rank], value));
                    }
                }
                let first = incoming.first().map(|(_, value)| *value);
                let all_same = match first {
                    Some(first_val) => incoming.iter().all(|(_, value)| *value == first_val),
                    None => true,
                };
                let merged = if let Some(phi_val) = ctx.phis.get(&(succ_pc, slot)).copied() {
                    let old = ctx.phi_incoming.get(&(succ_pc, slot));
                    if old != Some(&incoming) {
                        dirty = true;
                    }
                    ctx.phi_incoming.insert((succ_pc, slot), incoming.clone());
                    ctx.defs.insert(phi_val, SsaOp::Phi(incoming));
                    phi_val
                } else if all_same {
                    first.unwrap_or_else(|| ctx.pad_for(succ_pc, slot))
                } else {
                    let phi_val = ctx.phi_for(succ_pc, slot);
                    ctx.phi_incoming.insert((succ_pc, slot), incoming.clone());
                    ctx.defs.insert(phi_val, SsaOp::Phi(incoming));
                    dirty = true;
                    phi_val
                };
                merged_stack.push(merged);
            }
            let old_stack_matches = block_in_stacks[succ_rank].as_ref() == Some(&merged_stack);
            if !old_stack_matches {
                block_in_stacks[succ_rank] = Some(merged_stack);
                dirty = true;
            }
            if dirty && !queued[succ_rank] {
                pending.push_back(succ_rank);
                queued[succ_rank] = true;
            }
        }
    }
    drop(node_blocks);

    let mut blocks: Vec<SsaBlock> = Vec::with_capacity(n);
    for (rank_idx, &pc) in rpo.iter().enumerate() {
        let Some((stmts, exit_stack)) = lifted[rank_idx].take() else {
            continue;
        };
        blocks.push(SsaBlock {
            start_pc: pc,
            predecessors: pred_ranks[rank_idx]
                .iter()
                .map(|&rank_idx| rpo[rank_idx])
                .collect(),
            successors: succ_ranks[rank_idx]
                .iter()
                .map(|&rank_idx| rpo[rank_idx])
                .collect(),
            stmts,
            exit_stack,
        });
    }
    drop(block_in_stacks);
    drop(edge_stacks);
    drop(lifted);

    simplify_trivial_phis(&mut blocks);
    run_dce(&mut blocks);
    let defs = rebuild_defs(&blocks);
    let idom = compute_idom_ranked(&pred_ranks);
    let loops = detect_loops(&rpo, &succ_ranks, &pred_ranks, &idom);

    LiftedProgram {
        entry_pc,
        rpo,
        blocks,
        defs,
        loops,
    }
}

// ---------------------------------------------------------------------------
// Deterministic pseudo-Solidity pretty-printer & control-flow structuring.
// ---------------------------------------------------------------------------

struct Formatter<'a> {
    defs: &'a BTreeMap<SsaVal, SsaOp>,
}

impl Formatter<'_> {
    fn val(&self, val: SsaVal) -> String {
        match self.defs.get(&val) {
            Some(SsaOp::Const(c)) => c.to_hex(),
            Some(SsaOp::Arg(index)) => format!("arg{index}"),
            _ => format!("v{}", val.0),
        }
    }

    fn op(&self, op: &SsaOp) -> String {
        match op {
            SsaOp::Const(c) => c.to_hex(),
            SsaOp::Arg(index) => format!("arg{index}"),
            SsaOp::BinOp(kind, a, b) => {
                format!("({} {} {})", self.val(*a), kind.symbol(), self.val(*b))
            }
            SsaOp::AddMod(a, b, m) => format!(
                "addmod({}, {}, {})",
                self.val(*a),
                self.val(*b),
                self.val(*m)
            ),
            SsaOp::MulMod(a, b, m) => format!(
                "mulmod({}, {}, {})",
                self.val(*a),
                self.val(*b),
                self.val(*m)
            ),
            SsaOp::Not(v) => format!("not({})", self.val(*v)),
            SsaOp::Clz(v) => format!("clz({})", self.val(*v)),
            SsaOp::IsZero(v) => format!("iszero({})", self.val(*v)),
            SsaOp::CallDataLoad(v) => format!("calldataload({})", self.val(*v)),
            SsaOp::CallValue => "callvalue".to_string(),
            SsaOp::Caller => "caller".to_string(),
            SsaOp::SLoad(v) => format!("sload({})", self.val(*v)),
            SsaOp::Keccak256(off, size) => {
                format!("keccak256({}, {})", self.val(*off), self.val(*size))
            }
            SsaOp::Phi(entries) => {
                let parts: Vec<String> = entries
                    .iter()
                    .map(|(pred, val)| format!("bb{}: {}", render_pc(*pred), self.val(*val)))
                    .collect();
                format!("phi({})", parts.join(", "))
            }
            SsaOp::Opaque(name, args) => {
                let parts: Vec<String> = args.iter().map(|arg| self.val(*arg)).collect();
                format!("{name}({})", parts.join(", "))
            }
        }
    }

    fn stmt(&self, stmt: &SsaStmt) -> String {
        match stmt {
            SsaStmt::Assign(val, op) => format!("v{} = {};", val.0, self.op(op)),
            SsaStmt::SStore { slot, val } => {
                format!("sstore({}, {});", self.val(*slot), self.val(*val))
            }
            SsaStmt::MStore { off, val } => {
                format!("mstore({}, {});", self.val(*off), self.val(*val))
            }
            SsaStmt::Log { topics, off, len } => {
                let parts: Vec<String> = topics.iter().map(|t| self.val(*t)).collect();
                format!(
                    "log{}({}, {}, [{}]);",
                    topics.len(),
                    self.val(*off),
                    self.val(*len),
                    parts.join(", ")
                )
            }
            SsaStmt::Return { off, len } => {
                format!("return({}, {});", self.val(*off), self.val(*len))
            }
            SsaStmt::Revert { off, len } => {
                format!("revert({}, {});", self.val(*off), self.val(*len))
            }
            SsaStmt::Stop => "stop;".to_string(),
            SsaStmt::Branch { cond, t, f } => {
                format!(
                    "if ({}) goto bb{} else goto bb{};",
                    self.val(*cond),
                    render_pc(*t),
                    render_pc(*f)
                )
            }
            SsaStmt::Jump(target) => format!("goto bb{};", render_pc(*target)),
        }
    }
}

fn render_pc(pc: usize) -> String {
    if pc == UNRESOLVED_TARGET {
        "?".to_string()
    } else {
        pc.to_string()
    }
}

fn format_ssa_block(block: &SsaBlock, defs: &BTreeMap<SsaVal, SsaOp>) -> String {
    let formatter = Formatter { defs };
    let mut out = String::new();
    out.push_str(&format!("bb{}:\n", block.start_pc));
    for stmt in &block.stmts {
        out.push_str("  ");
        out.push_str(&formatter.stmt(stmt));
        out.push('\n');
    }
    out
}

fn find_diamond_merge(blocks: &BlockTable<'_>, t: usize, f: usize) -> Option<usize> {
    if t == f || t == UNRESOLVED_TARGET || f == UNRESOLVED_TARGET {
        return None;
    }
    let tb = blocks.get(t)?;
    let fb = blocks.get(f)?;
    if tb.successors.len() == 1 && fb.successors.len() == 1 {
        let tm = tb.successors[0];
        let fm = fb.successors[0];
        if tm == fm && tm != t && tm != f {
            return Some(tm);
        }
    }
    None
}

fn branch_targets(block: &SsaBlock) -> Option<(SsaVal, usize, usize)> {
    block.stmts.iter().find_map(|stmt| match stmt {
        SsaStmt::Branch { cond, t, f } => Some((*cond, *t, *f)),
        _ => None,
    })
}

enum BlockTable<'a> {
    Dense {
        items: Vec<Option<&'a SsaBlock>>,
        rendered: Vec<bool>,
    },
    Sparse {
        items: HashMap<usize, &'a SsaBlock>,
        rendered: HashSet<usize>,
    },
}

impl<'a> BlockTable<'a> {
    fn new(blocks: &'a [SsaBlock]) -> Self {
        let max_pc = blocks.iter().map(|block| block.start_pc).max().unwrap_or(0);
        if max_pc < (1 << 16) {
            let mut items = vec![None; max_pc + 1];
            for block in blocks {
                items[block.start_pc] = Some(block);
            }
            Self::Dense {
                items,
                rendered: vec![false; max_pc + 1],
            }
        } else {
            Self::Sparse {
                items: blocks.iter().map(|block| (block.start_pc, block)).collect(),
                rendered: HashSet::with_capacity(blocks.len()),
            }
        }
    }

    fn get(&self, pc: usize) -> Option<&'a SsaBlock> {
        match self {
            Self::Dense { items, .. } => items.get(pc).copied().flatten(),
            Self::Sparse { items, .. } => items.get(&pc).copied(),
        }
    }

    fn is_rendered(&self, pc: usize) -> bool {
        match self {
            Self::Dense { rendered, .. } => rendered.get(pc).copied().unwrap_or(false),
            Self::Sparse { rendered, .. } => rendered.contains(&pc),
        }
    }

    fn mark_rendered(&mut self, pc: usize) {
        match self {
            Self::Dense { rendered, .. } => {
                if let Some(slot) = rendered.get_mut(pc) {
                    *slot = true;
                }
            }
            Self::Sparse { rendered, .. } => {
                rendered.insert(pc);
            }
        }
    }
}

struct RenderState<'a> {
    program: &'a LiftedProgram,
    formatter: Formatter<'a>,
    blocks: BlockTable<'a>,
    out: String,
    call_depth: usize,
}

impl<'a> RenderState<'a> {
    fn indent(&mut self, depth: usize) {
        for _ in 0..depth {
            self.out.push_str("  ");
        }
    }

    fn line(&mut self, depth: usize, text: &str) {
        self.indent(depth);
        self.out.push_str(text);
        self.out.push('\n');
    }

    fn block_label(&mut self, depth: usize, pc: usize) {
        self.indent(depth);
        let _ = writeln!(self.out, "bb{pc}:");
    }

    fn emit_stmts(&mut self, depth: usize, block: &SsaBlock, skip_branch: bool) {
        for stmt in &block.stmts {
            if skip_branch && matches!(stmt, SsaStmt::Branch { .. }) {
                continue;
            }
            let text = self.formatter.stmt(stmt);
            self.line(depth, &text);
        }
    }

    fn emit_region(
        &mut self,
        pc: usize,
        depth: usize,
        stop: &BTreeSet<usize>,
        active_headers: &BTreeSet<usize>,
        out_instructions: &mut String,
    ) {
        if self.call_depth >= MAX_RENDER_RECURSION {
            return;
        }
        self.call_depth += 1;
        self.emit_region_inner(pc, depth, stop, active_headers, out_instructions);
        self.call_depth -= 1;
    }

    fn emit_region_inner(
        &mut self,
        pc: usize,
        depth: usize,
        stop: &BTreeSet<usize>,
        active_headers: &BTreeSet<usize>,
        out_instructions: &mut String,
    ) {
        let _ = out_instructions;
        if stop.contains(&pc) || self.blocks.is_rendered(pc) || pc == UNRESOLVED_TARGET {
            return;
        }
        let Some(block) = self.blocks.get(pc) else {
            return;
        };
        if let Some(loop_info) = self.program.loops.iter().find(|info| info.header == pc)
            && !active_headers.contains(&pc)
        {
            self.emit_loop(loop_info, depth, stop, active_headers);
            return;
        }
        self.blocks.mark_rendered(pc);
        self.block_label(depth, pc);

        if let Some((cond, t, f)) = branch_targets(block)
            && let Some(merge) = find_diamond_merge(&self.blocks, t, f)
        {
            self.emit_stmts(depth + 1, block, true);
            let cond_text = self.formatter.val(cond);
            self.line(depth, &format!("if ({cond_text}) {{"));
            let mut branch_stop = stop.clone();
            branch_stop.insert(merge);
            self.emit_region_body(t, depth + 1, &branch_stop, active_headers);
            self.line(depth, "} else {");
            self.emit_region_body(f, depth + 1, &branch_stop, active_headers);
            self.line(depth, "}");
            self.emit_region(merge, depth, stop, active_headers, out_instructions);
            return;
        }

        self.emit_stmts(depth + 1, block, false);
        if let Some((_, t, f)) = branch_targets(block) {
            for succ in [f, t] {
                if !stop.contains(&succ) && !self.blocks.is_rendered(succ) {
                    self.emit_region(succ, depth, stop, active_headers, out_instructions);
                }
            }
        } else {
            for &succ in &block.successors {
                if !stop.contains(&succ) && !self.blocks.is_rendered(succ) {
                    self.emit_region(succ, depth, stop, active_headers, out_instructions);
                }
            }
        }
    }

    fn emit_region_body(
        &mut self,
        pc: usize,
        depth: usize,
        stop: &BTreeSet<usize>,
        active_headers: &BTreeSet<usize>,
    ) {
        let mut dummy = String::new();
        self.emit_region(pc, depth, stop, active_headers, &mut dummy);
    }

    fn emit_loop(
        &mut self,
        loop_info: &LoopInfo,
        depth: usize,
        stop: &BTreeSet<usize>,
        active_headers: &BTreeSet<usize>,
    ) {
        let header = loop_info.header;
        let Some(block) = self.blocks.get(header) else {
            return;
        };
        self.blocks.mark_rendered(header);
        let mut header_stmts = Vec::new();
        for stmt in &block.stmts {
            if !matches!(stmt, SsaStmt::Branch { .. }) {
                header_stmts.push(self.formatter.stmt(stmt));
            }
        }
        let (cond_text, body_target, exit_target) =
            if let Some((cond, t, f)) = branch_targets(block) {
                let t_in = loop_info.body.contains(&t) && t != header;
                let f_in = loop_info.body.contains(&f) && f != header;
                let cond_val = self.formatter.val(cond);
                if t_in && !f_in {
                    (cond_val, Some(t), Some(f))
                } else if f_in && !t_in {
                    (format!("!{cond_val}"), Some(f), Some(t))
                } else if t_in {
                    (cond_val, Some(t), Some(f))
                } else {
                    ("true".to_string(), None, Some(f))
                }
            } else {
                ("true".to_string(), None, None)
            };
        for line in header_stmts {
            self.line(depth + 1, &line);
        }
        self.line(depth, &format!("while ({cond_text}) {{"));
        let mut loop_stop = stop.clone();
        loop_stop.insert(header);
        for &node in &loop_info.body {
            if let Some(node_block) = self.blocks.get(node) {
                for succ in &node_block.successors {
                    if !loop_info.body.contains(succ) {
                        loop_stop.insert(*succ);
                    }
                }
            }
        }
        let mut active = active_headers.clone();
        active.insert(header);
        if let Some(target) = body_target {
            self.emit_region_body(target, depth + 1, &loop_stop, &active);
        } else {
            // Body may start at the header itself; emit its inline statements.
            self.emit_stmts(depth + 1, block, true);
        }
        self.line(depth, "}");
        if let Some(exit) = exit_target
            && !stop.contains(&exit)
            && !self.blocks.is_rendered(exit)
        {
            let mut dummy = String::new();
            self.emit_region(exit, depth, stop, active_headers, &mut dummy);
        }
    }
}

fn render_program(program: &LiftedProgram) -> String {
    let mut state = RenderState {
        program,
        formatter: Formatter {
            defs: &program.defs,
        },
        blocks: BlockTable::new(&program.blocks),
        out: String::with_capacity(program.blocks.len().saturating_mul(16)),
        call_depth: 0,
    };
    let stop = BTreeSet::new();
    let active = BTreeSet::new();
    let mut dummy = String::new();
    state.emit_region(program.entry_pc, 0, &stop, &active, &mut dummy);
    for block in &program.blocks {
        if !state.blocks.is_rendered(block.start_pc) {
            state.emit_region(block.start_pc, 0, &stop, &active, &mut dummy);
        }
    }
    state.out
}

// ---------------------------------------------------------------------------
// Tiny two-pass test assembler.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Item {
    Op(u8),
    PushBytes(Vec<u8>),
    PushLabel(&'static str),
    Label(&'static str),
}

fn op(byte: u8) -> Item {
    Item::Op(byte)
}

fn push_u8(value: u8) -> Item {
    Item::PushBytes(vec![value])
}

fn push_u16(value: u16) -> Item {
    Item::PushBytes(value.to_be_bytes().to_vec())
}

fn push_bytes(bytes: &[u8]) -> Item {
    Item::PushBytes(bytes.to_vec())
}

fn push_label(name: &'static str) -> Item {
    Item::PushLabel(name)
}

fn label(name: &'static str) -> Item {
    Item::Label(name)
}

fn assemble(items: &[Item]) -> Vec<u8> {
    let mut labels: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut pc = 0usize;
    for item in items {
        match item {
            Item::Op(_) => pc += 1,
            Item::PushBytes(bytes) => pc += 1 + bytes.len(),
            Item::PushLabel(_) => pc += 3,
            Item::Label(name) => {
                labels.insert(name, pc);
            }
        }
    }
    let mut code = Vec::with_capacity(pc);
    for item in items {
        match item {
            Item::Op(byte) => code.push(*byte),
            Item::PushBytes(bytes) => {
                let width = bytes.len();
                code.push(0x5f + width as u8);
                code.extend_from_slice(bytes);
            }
            Item::PushLabel(name) => {
                let offset = labels.get(name).copied().unwrap_or(0);
                code.push(0x61);
                code.extend_from_slice(&(offset as u16).to_be_bytes());
            }
            Item::Label(_) => {}
        }
    }
    code
}

fn lift_assembly(items: &[Item]) -> (Vec<u8>, LiftedProgram) {
    let code = assemble(items);
    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let program = lift_ssa(&insns, &cfg);
    (code, program)
}

fn find_block(program: &LiftedProgram, pc: usize) -> &SsaBlock {
    program
        .blocks
        .iter()
        .find(|block| block.start_pc == pc)
        .unwrap_or_else(|| panic!("missing block at pc {pc}"))
}

// ---------------------------------------------------------------------------
// Research test suite.
// ---------------------------------------------------------------------------

#[test]
fn u256_folds_wrapping_arithmetic_and_shifts() {
    let two = U256::from_u64(2);
    let three = U256::from_u64(3);
    assert_eq!(two.add(three), U256::from_u64(5));
    assert_eq!(two.sub(three), U256::from_bytes_be(&[0xff; 32]));
    assert_eq!(three.sub(two), U256::from_u64(1));
    assert_eq!(three.mul(two), U256::from_u64(6));
    assert_eq!(three.div_rem(two).0, U256::from_u64(1));
    assert_eq!(three.div_rem(two).1, U256::from_u64(1));
    assert_eq!(three.div_rem(U256::zero()).0, U256::zero());
    assert_eq!(three.div_rem(U256::zero()).1, U256::zero());
    assert_eq!(
        U256::from_u64(1).shl_n(256),
        U256::zero(),
        "oversized shifts clamp to zero"
    );
    assert_eq!(U256::from_u64(1).shl_n(65).shr_n(65), U256::from_u64(1));
    assert_eq!(
        U256::from_u64(0).sub(U256::from_u64(1)),
        U256::from_bytes_be(&[0xff; 32])
    );
    let mut max_minus_one = [0xffu8; 32];
    max_minus_one[31] = 0xfe;
    assert_eq!(
        U256::from_bytes_be(&[0xff; 32]).mul(U256::from_u64(2)),
        U256::from_bytes_be(&max_minus_one)
    );
    assert!(!U256::from_u64(2).bit(0));
    assert!(U256::from_u64(2).bit(1));
    assert_eq!(
        BinOpKind::Lt.eval(two, three),
        U256::from_u64(1),
        "comparisons fold to bool words"
    );
    assert_eq!(BinOpKind::Gt.eval(two, three), U256::zero());
    assert_eq!(BinOpKind::Eq.eval(two, two), U256::from_u64(1));
}

#[test]
fn lifts_pure_arithmetic_function_and_folds_constants() {
    // calldata[4] + calldata[36], stored at memory[0] and returned.
    let items = [
        push_u8(0x04),
        op(0x35), // CALLDATALOAD
        push_u8(0x24),
        op(0x35), // CALLDATALOAD
        op(0x01), // ADD
        push_u8(0x00),
        op(0x52), // MSTORE
        push_u8(0x20),
        push_u8(0x00),
        op(0xf3), // RETURN
    ];
    let (_code, program) = lift_assembly(&items);
    let block = find_block(&program, 0);
    assert!(
        block
            .stmts
            .iter()
            .any(|stmt| matches!(stmt, SsaStmt::Assign(_, SsaOp::CallDataLoad(_))))
    );
    assert!(
        block
            .stmts
            .iter()
            .any(|stmt| matches!(stmt, SsaStmt::Assign(_, SsaOp::BinOp(BinOpKind::Add, _, _))))
    );
    assert!(
        block
            .stmts
            .iter()
            .any(|stmt| matches!(stmt, SsaStmt::MStore { .. }))
    );
    let ret = block
        .stmts
        .iter()
        .find_map(|stmt| match stmt {
            SsaStmt::Return { off, len } => Some((*off, *len)),
            _ => None,
        })
        .expect("return statement");
    assert_eq!(program.defs.get(&ret.0), Some(&SsaOp::Const(U256::zero())));
    assert_eq!(
        program.defs.get(&ret.1),
        Some(&SsaOp::Const(U256::from_u64(0x20)))
    );
    let rendered = render_program(&program);
    assert!(rendered.contains("calldataload(0x4)"));
    assert!(rendered.contains("calldataload(0x24)"));
    assert!(rendered.contains("+"));
    assert!(rendered.contains("mstore"));
    assert!(rendered.contains("return"));

    // Constant folding on 256-bit words.
    let folded_items = [
        push_u8(0x07),
        push_u8(0x05),
        op(0x01), // ADD -> 0x0c
        push_u8(0x00),
        op(0x52),
        op(0x00),
    ];
    let (_code, folded) = lift_assembly(&folded_items);
    let block = find_block(&folded, 0);
    let stored = block
        .stmts
        .iter()
        .find_map(|stmt| match stmt {
            SsaStmt::MStore { val, .. } => Some(*val),
            _ => None,
        })
        .expect("mstore");
    assert_eq!(
        folded.defs.get(&stored),
        Some(&SsaOp::Const(U256::from_u64(0x0c)))
    );
    assert!(
        !block
            .stmts
            .iter()
            .any(|stmt| matches!(stmt, SsaStmt::Assign(_, SsaOp::BinOp(BinOpKind::Add, _, _))))
    );
    let block_text = format_ssa_block(block, &folded.defs);
    assert!(block_text.contains("bb0:"));
    assert!(block_text.contains("mstore(0x0, 0xc);"));

    // Identities: ADD(x, 0) -> x, ISZERO(ISZERO(...)) folding.
    let identity_items = [
        push_u8(0x07),
        push_u8(0x00),
        op(0x01), // ADD(x, 0) -> 0x07
        op(0x15), // ISZERO -> 0
        op(0x15), // ISZERO -> 1 (not a bool_op, stays double-iszero of constant)
        push_u8(0x00),
        op(0x52),
        op(0x00),
    ];
    let (_code, identity_program) = lift_assembly(&identity_items);
    let block = find_block(&identity_program, 0);
    let stored = block
        .stmts
        .iter()
        .find_map(|stmt| match stmt {
            SsaStmt::MStore { val, .. } => Some(*val),
            _ => None,
        })
        .expect("mstore");
    assert_eq!(
        identity_program.defs.get(&stored),
        Some(&SsaOp::Const(U256::from_u64(1)))
    );
    assert!(
        !block
            .stmts
            .iter()
            .any(|stmt| matches!(stmt, SsaStmt::Assign(_, SsaOp::BinOp(BinOpKind::Add, _, _))))
    );
}

#[test]
fn simplifies_boolean_double_negation_and_idempotent_and() {
    let items = [
        push_u8(0x04),
        op(0x35), // x = calldataload(4)
        push_u8(0x05),
        op(0x11), // x > 5 (boolean)
        op(0x15), // iszero -> !b
        op(0x15), // iszero(iszero(b)) -> b
        push_u8(0xff),
        op(0x16), // b & 0xff
        push_u8(0xff),
        op(0x16), // (b & 0xff) & 0xff -> b & 0xff
        push_u8(0x00),
        op(0x52), // MSTORE keeps the result live
        op(0x00),
    ];
    let (_code, program) = lift_assembly(&items);
    let block = find_block(&program, 0);
    let and_count = block
        .stmts
        .iter()
        .filter(|stmt| matches!(stmt, SsaStmt::Assign(_, SsaOp::BinOp(BinOpKind::And, _, _))))
        .count();
    assert_eq!(and_count, 1, "AND(AND(x, m), m) collapses to AND(x, m)");
    let iszero_count = block
        .stmts
        .iter()
        .filter(|stmt| matches!(stmt, SsaStmt::Assign(_, SsaOp::IsZero(_))))
        .count();
    assert_eq!(iszero_count, 0, "ISZERO(ISZERO(bool_op)) collapses");
    assert!(
        block
            .stmts
            .iter()
            .any(|stmt| matches!(stmt, SsaStmt::Assign(_, SsaOp::BinOp(BinOpKind::Gt, _, _))))
    );
}

#[test]
fn synthesizes_phi_at_if_else_merge_and_collapses_trivial_phi() {
    let items = [
        push_u8(0x04),
        op(0x35), // cond = calldata[4]
        push_label("true"),
        op(0x57), // JUMPI
        push_u8(0x02),
        push_label("merge"),
        op(0x56), // JUMP
        label("true"),
        op(0x5b), // JUMPDEST
        push_u8(0x03),
        label("merge"),
        op(0x5b), // JUMPDEST
        push_u8(0x00),
        op(0x52), // MSTORE
        push_u8(0x20),
        push_u8(0x00),
        op(0xf3), // RETURN
    ];
    let (_code, program) = lift_assembly(&items);
    let phi_stmts: Vec<(SsaVal, Vec<(usize, SsaVal)>)> = program
        .blocks
        .iter()
        .flat_map(|block| block.stmts.iter())
        .filter_map(|stmt| match stmt {
            SsaStmt::Assign(val, SsaOp::Phi(entries)) => Some((*val, entries.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(phi_stmts.len(), 1, "diamond merge produces exactly one phi");
    let (_phi_val, entries) = &phi_stmts[0];
    assert_eq!(entries.len(), 2, "phi has one incoming value per branch");
    let rendered = render_program(&program);
    assert!(
        rendered.contains("if ("),
        "structured if emitted: {rendered}"
    );
    assert!(rendered.contains("} else {"), "structured else emitted");

    // Both branches produce the same constant -> trivial phi collapses.
    let same_items = [
        push_u8(0x04),
        op(0x35),
        push_label("true"),
        op(0x57),
        push_u8(0x03),
        push_label("merge"),
        op(0x56),
        label("true"),
        op(0x5b),
        push_u8(0x03),
        label("merge"),
        op(0x5b),
        push_u8(0x00),
        op(0x52),
        push_u8(0x20),
        push_u8(0x00),
        op(0xf3),
    ];
    let (_code, same_program) = lift_assembly(&same_items);
    assert!(
        !same_program
            .blocks
            .iter()
            .flat_map(|block| block.stmts.iter())
            .any(|stmt| matches!(stmt, SsaStmt::Assign(_, SsaOp::Phi(_)))),
        "phi(x, x) must collapse to x"
    );
    let merge_pc = same_program
        .blocks
        .iter()
        .find(|block| {
            block
                .stmts
                .iter()
                .any(|stmt| matches!(stmt, SsaStmt::MStore { .. }))
        })
        .map(|block| block.start_pc)
        .expect("merge block");
    let merge_block = find_block(&same_program, merge_pc);
    let stored = merge_block
        .stmts
        .iter()
        .find_map(|stmt| match stmt {
            SsaStmt::MStore { val, .. } => Some(*val),
            _ => None,
        })
        .expect("mstore at merge");
    assert_eq!(
        same_program.defs.get(&stored),
        Some(&SsaOp::Const(U256::from_u64(3)))
    );
}

#[test]
fn lifts_erc20_balance_of() {
    let mask160 = U256::from_bytes_be(&[0xff; 20]);
    let mask_bytes = vec![0xffu8; 20];
    let items = [
        push_u8(0x04),
        op(0x35), // CALLDATALOAD(4): address argument
        push_bytes(&mask_bytes),
        op(0x16), // AND 160-bit mask
        push_u8(0x00),
        op(0x52),      // MSTORE key at mem[0]
        push_u8(0x00), // mapping slot 0
        push_u8(0x20),
        op(0x52), // MSTORE slot at mem[0x20]
        push_u8(0x40),
        push_u8(0x00),
        op(0x20), // KECCAK256(0, 0x40)
        op(0x54), // SLOAD
        push_u8(0x00),
        op(0x52), // MSTORE balance at mem[0]
        push_u8(0x20),
        push_u8(0x00),
        op(0xf3), // RETURN
    ];
    let (_code, program) = lift_assembly(&items);
    let block = find_block(&program, 0);
    assert!(block.stmts.iter().any(|stmt| matches!(
        stmt,
        SsaStmt::Assign(_, SsaOp::CallDataLoad(off))
            if program.defs.get(off) == Some(&SsaOp::Const(U256::from_u64(4)))
    )));
    let and_val = block
        .stmts
        .iter()
        .find_map(|stmt| match stmt {
            SsaStmt::Assign(val, SsaOp::BinOp(BinOpKind::And, a, b))
                if program.defs.get(a) == Some(&SsaOp::Const(mask160))
                    || program.defs.get(b) == Some(&SsaOp::Const(mask160)) =>
            {
                Some(*val)
            }
            _ => None,
        })
        .expect("address & ((1 << 160) - 1)");
    assert!(program.defs.contains_key(&and_val));

    let keccak = block
        .stmts
        .iter()
        .find_map(|stmt| match stmt {
            SsaStmt::Assign(val, SsaOp::Keccak256(off, size))
                if program.defs.get(off) == Some(&SsaOp::Const(U256::zero()))
                    && program.defs.get(size) == Some(&SsaOp::Const(U256::from_u64(0x40))) =>
            {
                Some(*val)
            }
            _ => None,
        })
        .expect("keccak256(0, 0x40)");
    assert!(block.stmts.iter().any(|stmt| matches!(
        stmt,
        SsaStmt::Assign(_, SsaOp::SLoad(slot)) if *slot == keccak
    )));
    assert!(
        block
            .stmts
            .iter()
            .any(|stmt| matches!(stmt, SsaStmt::MStore { .. }))
    );
    let (ret_off, ret_len) = block
        .stmts
        .iter()
        .find_map(|stmt| match stmt {
            SsaStmt::Return { off, len } => Some((*off, *len)),
            _ => None,
        })
        .expect("return");
    assert_eq!(
        program.defs.get(&ret_off),
        Some(&SsaOp::Const(U256::zero()))
    );
    assert_eq!(
        program.defs.get(&ret_len),
        Some(&SsaOp::Const(U256::from_u64(0x20)))
    );
    let rendered = render_program(&program);
    assert!(rendered.contains("calldataload(0x4)"));
    assert!(rendered.contains("keccak256"));
    assert!(rendered.contains("sload"));
    assert!(rendered.contains("mstore"));
    assert!(rendered.contains("return"));
}

#[test]
fn lifts_nonpayable_transfer_like_update() {
    let items = [
        op(0x34), // CALLVALUE
        op(0x15), // ISZERO
        push_label("ok"),
        op(0x57), // JUMPI
        push_u8(0x00),
        push_u8(0x00),
        op(0xfd), // REVERT
        label("ok"),
        op(0x5b), // JUMPDEST
        push_u8(0x04),
        op(0x35), // CALLDATALOAD(4): amount
        push_u8(0x00),
        op(0x54), // SLOAD slot 0: balance
        op(0x03), // SUB: balance - amount (top is balance)
        push_u8(0x00),
        op(0x55), // SSTORE slot 0
        push_u8(0x11),
        push_u8(0x22),
        push_u8(0x33),
        push_u8(0x00), // len
        push_u8(0x00), // off
        op(0xa3),      // LOG3
        op(0x00),      // STOP
    ];
    let (_code, program) = lift_assembly(&items);
    let has_callvalue = program
        .defs
        .values()
        .any(|op| matches!(op, SsaOp::CallValue));
    assert!(has_callvalue, "CALLVALUE guard lifted");
    let has_guard_branch = program.blocks.iter().any(|block| {
        block.stmts.iter().any(|stmt| match stmt {
            SsaStmt::Branch { cond, .. } => matches!(
                program.defs.get(cond),
                Some(SsaOp::IsZero(inner))
                    if matches!(program.defs.get(inner), Some(SsaOp::CallValue))
            ),
            _ => false,
        })
    });
    assert!(has_guard_branch, "ISZERO(CALLVALUE) branch lifted");
    assert!(
        program
            .blocks
            .iter()
            .flat_map(|block| block.stmts.iter())
            .any(|stmt| matches!(stmt, SsaStmt::Revert { .. })),
        "revert path preserved"
    );
    let sub_val = program
        .blocks
        .iter()
        .flat_map(|block| block.stmts.iter())
        .find_map(|stmt| match stmt {
            SsaStmt::Assign(val, SsaOp::BinOp(BinOpKind::Sub, _, _)) => Some(*val),
            _ => None,
        })
        .expect("balance subtraction");
    assert!(program.blocks.iter().any(|block| {
        block.stmts.iter().any(|stmt| match stmt {
            SsaStmt::SStore { slot, val } => {
                *val == sub_val && program.defs.get(slot) == Some(&SsaOp::Const(U256::zero()))
            }
            _ => false,
        })
    }));
    let log_topics = program
        .blocks
        .iter()
        .flat_map(|block| block.stmts.iter())
        .find_map(|stmt| match stmt {
            SsaStmt::Log { topics, .. } => Some(topics.len()),
            _ => None,
        });
    assert_eq!(log_topics, Some(3));
    assert!(
        program
            .blocks
            .iter()
            .any(|block| { block.stmts.iter().any(|stmt| matches!(stmt, SsaStmt::Stop)) })
    );
    assert!(program.blocks.iter().any(|block| {
        block.stmts.iter().any(|stmt| {
            matches!(
                stmt,
                SsaStmt::Assign(_, SsaOp::CallDataLoad(off))
                    if program.defs.get(off) == Some(&SsaOp::Const(U256::from_u64(4)))
            )
        })
    }));
}

#[test]
fn detects_counting_loop_and_terminates_phi_lifting() {
    let items = [
        push_u8(0x00), // i = 0
        label("loop"),
        op(0x5b),         // JUMPDEST
        push_u16(0x0005), // limit 5
        op(0x81),         // DUP2: duplicate i
        op(0x10),         // LT: i < 5
        push_label("body"),
        op(0x57), // JUMPI
        push_u8(0x00),
        op(0x52), // MSTORE i
        push_u8(0x20),
        push_u8(0x00),
        op(0xf3), // RETURN
        label("body"),
        op(0x5b), // JUMPDEST
        push_u8(0x01),
        op(0x01), // ADD: i + 1
        push_label("loop"),
        op(0x56), // JUMP back
    ];
    let (_code, program) = lift_assembly(&items);
    assert_eq!(program.loops.len(), 1, "one natural loop detected");
    let loop_info = &program.loops[0];
    assert!(!loop_info.back_edges.is_empty());
    assert!(loop_info.body.len() >= 2);
    let header = loop_info.header;
    let header_block = find_block(&program, header);
    let phi_count = program
        .blocks
        .iter()
        .flat_map(|block| block.stmts.iter())
        .filter(|stmt| matches!(stmt, SsaStmt::Assign(_, SsaOp::Phi(_))))
        .count();
    assert!(phi_count >= 1, "loop header carries a phi node");
    most_phi_operands_are_two(&program);
    assert!(header_block.start_pc == header);
    let rendered = render_program(&program);
    assert!(
        rendered.contains("while ("),
        "loop structured as while: {rendered}"
    );
    assert!(rendered.contains("+"), "loop increment rendered");
}

fn most_phi_operands_are_two(program: &LiftedProgram) {
    let entries = program
        .blocks
        .iter()
        .flat_map(|block| block.stmts.iter())
        .find_map(|stmt| match stmt {
            SsaStmt::Assign(_, SsaOp::Phi(incoming)) => Some(incoming.clone()),
            _ => None,
        })
        .expect("loop phi");
    assert_eq!(entries.len(), 2, "entry + back-edge incoming values");
}

#[test]
fn handles_malformed_and_underflow_bytecode_deterministically() {
    let sample_items: Vec<Vec<Item>> = vec![
        vec![],
        vec![op(0x00)],
        vec![push_u8(0x00)],                     // STOP only after push
        vec![op(0x01)],                          // ADD underflow
        vec![op(0x01), op(0x00)],                // ADD underflow then STOP
        vec![op(0x56)],                          // JUMP underflow
        vec![op(0x57)],                          // JUMPI underflow
        vec![op(0x8f)],                          // DUP16 underflow
        vec![op(0x9f)],                          // SWAP16 underflow
        vec![op(0x0c), op(0xfe)],                // unknown + INVALID
        vec![op(0xff)],                          // SELFDESTRUCT underflow
        vec![push_u8(0x00), op(0x51), op(0x00)], // MLOAD
    ];
    for items in sample_items {
        let code = assemble(&items);
        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        let first = lift_ssa(&insns, &cfg);
        let second = lift_ssa(&insns, &cfg);
        assert_eq!(first, second, "lifting must be deterministic");
        let _ = render_program(&first);
    }

    // Truncated PUSH immediate at EOF is padded by disasm and must not panic.
    let truncated = [0x61u8, 0x00];
    let insns = disassemble(&truncated);
    let cfg = ControlFlowGraph::build(&insns);
    let program = lift_ssa(&insns, &cfg);
    assert!(!program.blocks.is_empty());

    // Underflow materializes symbolic Arg inputs cleanly (kept live by MSTORE).
    let underflow_code = [0x01, 0x5f, 0x52, 0x00];
    let insns = disassemble(&underflow_code);
    let cfg = ControlFlowGraph::build(&insns);
    let program = lift_ssa(&insns, &cfg);
    let block = find_block(&program, 0);
    assert!(
        block
            .stmts
            .iter()
            .any(|stmt| matches!(stmt, SsaStmt::Assign(_, SsaOp::Arg(_)))),
        "underflow produces Arg values"
    );
    let add = block
        .stmts
        .iter()
        .any(|stmt| matches!(stmt, SsaStmt::Assign(_, SsaOp::BinOp(BinOpKind::Add, _, _))));
    assert!(add, "underflow still lifts ADD symbolically");
}

#[test]
fn dce_removes_unused_pure_assignments_but_keeps_side_effects() {
    let items = [
        push_u8(0x02),
        push_u8(0x03),
        op(0x01), // 5 (used)
        push_u8(0x09),
        op(0x50), // POP unused push
        push_u8(0x00),
        op(0x54), // unused SLOAD
        op(0x50), // POP
        push_u8(0x00),
        op(0x52), // MSTORE (side effect)
        push_u8(0x20),
        push_u8(0x00),
        op(0xf3), // RETURN (side effect)
    ];
    let (_code, program) = lift_assembly(&items);
    let block = find_block(&program, 0);
    assert!(
        block
            .stmts
            .iter()
            .any(|stmt| matches!(stmt, SsaStmt::MStore { .. }))
    );
    assert!(
        block
            .stmts
            .iter()
            .any(|stmt| matches!(stmt, SsaStmt::Return { .. }))
    );
    assert!(
        !program
            .blocks
            .iter()
            .flat_map(|b| b.stmts.iter())
            .any(|stmt| matches!(stmt, SsaStmt::Assign(_, SsaOp::SLoad(_)))),
        "unused SLOAD assignment removed by DCE"
    );
}

// ---------------------------------------------------------------------------
// Red-team hardening regressions and differential interpreter tests.
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
enum ExecOutcome {
    Stop,
    Return(Vec<u8>),
    Revert(Vec<u8>),
    Invalid,
    SelfDestruct(U256),
}

#[derive(Debug, PartialEq, Eq)]
struct ExecTrace {
    outcome: ExecOutcome,
    storage: BTreeMap<U256, U256>,
    memory: BTreeMap<U256, u8>,
    logs: Vec<(Vec<U256>, Vec<u8>)>,
}

#[derive(Debug, Clone)]
struct ExecInputs {
    calldata: Vec<u8>,
    callvalue: U256,
    caller: U256,
    initial_storage: BTreeMap<U256, U256>,
    args: Vec<U256>,
}

impl ExecInputs {
    fn with_calldata(calldata: Vec<u8>) -> Self {
        Self {
            calldata,
            callvalue: U256::zero(),
            caller: U256::zero(),
            initial_storage: BTreeMap::new(),
            args: Vec::new(),
        }
    }
}

const MAX_EXEC_STEPS: usize = 50_000;
const MAX_MEMORY_OFFSET: u64 = 1_000_000_000;

fn bounded_usize(word: U256) -> Option<usize> {
    let value = word.low_u64()?;
    if value > MAX_MEMORY_OFFSET {
        None
    } else {
        usize::try_from(value).ok()
    }
}

fn memory_store_word(memory: &mut BTreeMap<U256, u8>, offset: U256, value: U256) {
    for (i, byte) in value.0.iter().enumerate() {
        memory.insert(offset.add(U256::from_u64(i as u64)), *byte);
    }
}

fn memory_load_word(memory: &BTreeMap<U256, u8>, offset: U256) -> U256 {
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = memory
            .get(&offset.add(U256::from_u64(i as u64)))
            .copied()
            .unwrap_or(0);
    }
    U256(out)
}

fn memory_load_slice(memory: &BTreeMap<U256, u8>, offset: U256, len: U256) -> Vec<u8> {
    let length = bounded_usize(len).unwrap_or(0);
    let mut out = Vec::with_capacity(length.min(1 << 20));
    for i in 0..length {
        out.push(
            memory
                .get(&offset.add(U256::from_u64(i as u64)))
                .copied()
                .unwrap_or(0),
        );
    }
    out
}

fn load_calldata_word(calldata: &[u8], offset: U256) -> U256 {
    let Some(offset) = bounded_usize(offset) else {
        return U256::zero();
    };
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let pos = offset.saturating_add(i);
        if let Some(byte) = calldata.get(pos) {
            *slot = *byte;
        }
    }
    U256(out)
}

struct RefVm<'a> {
    insns: &'a [Instruction],
    pc_to_idx: BTreeMap<usize, usize>,
    jumpdests: BTreeSet<usize>,
    stack: Vec<U256>,
    memory: BTreeMap<U256, u8>,
    storage: BTreeMap<U256, U256>,
    logs: Vec<(Vec<U256>, Vec<u8>)>,
    inputs: &'a ExecInputs,
}

impl<'a> RefVm<'a> {
    fn new(insns: &'a [Instruction], inputs: &'a ExecInputs) -> Self {
        let mut pc_to_idx = BTreeMap::new();
        let mut jumpdests = BTreeSet::new();
        for (idx, insn) in insns.iter().enumerate() {
            pc_to_idx.insert(insn.pc, idx);
            if insn.opcode.byte == 0x5b {
                jumpdests.insert(insn.pc);
            }
        }
        Self {
            insns,
            pc_to_idx,
            jumpdests,
            stack: Vec::new(),
            memory: BTreeMap::new(),
            storage: inputs.initial_storage.clone(),
            logs: Vec::new(),
            inputs,
        }
    }

    fn pop(&mut self) -> Option<U256> {
        self.stack.pop()
    }

    fn push(&mut self, value: U256) -> bool {
        if self.stack.len() >= MAX_STACK_DEPTH {
            return false;
        }
        self.stack.push(value);
        true
    }

    fn run(mut self) -> ExecTrace {
        let mut pc = self.insns.first().map(|insn| insn.pc).unwrap_or(0);
        let mut outcome = ExecOutcome::Invalid;
        for _ in 0..MAX_EXEC_STEPS {
            let Some(&idx) = self.pc_to_idx.get(&pc) else {
                break;
            };
            let insn = &self.insns[idx];
            let next_pc = insn.pc + insn.byte_len();
            let mut jump_to = Some(next_pc);
            let byte = insn.opcode.byte;
            match byte {
                0x00 => {
                    outcome = ExecOutcome::Stop;
                    jump_to = None;
                }
                0x5f => {
                    if !self.push(U256::zero()) {
                        break;
                    }
                }
                0x60..=0x7f => {
                    let word = insn.imm_as_word32().map(U256).unwrap_or_default();
                    if !self.push(word) {
                        break;
                    }
                }
                0x80..=0x8f => {
                    let depth = (byte - 0x7f) as usize;
                    if self.stack.len() < depth {
                        break;
                    }
                    let value = self.stack[self.stack.len() - depth];
                    if !self.push(value) {
                        break;
                    }
                }
                0x90..=0x9f => {
                    let depth = (byte - 0x8f) as usize;
                    if self.stack.len() < depth + 1 {
                        break;
                    }
                    let top = self.stack.len() - 1;
                    let other = top - depth;
                    self.stack.swap(top, other);
                }
                0x50 => {
                    if self.pop().is_none() {
                        break;
                    }
                }
                0x01..=0x0b => {
                    let Some(a) = self.pop() else { break };
                    let Some(b) = self.pop() else { break };
                    let value = match byte {
                        0x01 => a.add(b),
                        0x02 => a.mul(b),
                        0x03 => a.sub(b),
                        0x04 => a.div_rem(b).0,
                        0x05 => a.sdiv(b),
                        0x06 => a.div_rem(b).1,
                        0x07 => a.smod(b),
                        0x0a => a.exp(b),
                        0x0b => b.sign_extend(a.as_usize().unwrap_or(usize::MAX)),
                        _ => {
                            // ADDMOD / MULMOD need a third operand.
                            let Some(m) = self.pop() else { break };
                            if byte == 0x08 {
                                a.add_mod(b, m)
                            } else {
                                a.mul_mod(b, m)
                            }
                        }
                    };
                    if !self.push(value) {
                        break;
                    }
                }
                0x10..=0x1e => {
                    let value = match byte {
                        0x15 => {
                            let Some(a) = self.pop() else { break };
                            if a.is_zero() {
                                U256::from_u64(1)
                            } else {
                                U256::zero()
                            }
                        }
                        0x19 => {
                            let Some(a) = self.pop() else { break };
                            a.bit_not()
                        }
                        0x1e => {
                            let Some(a) = self.pop() else { break };
                            U256::from_u64(a.leading_zeros() as u64)
                        }
                        _ => {
                            let Some(a) = self.pop() else { break };
                            let Some(b) = self.pop() else { break };
                            let bool_word = |flag: bool| U256::from_u64(u64::from(flag));
                            match byte {
                                0x10 => bool_word(a < b),
                                0x11 => bool_word(a > b),
                                0x12 => bool_word(a.signed_lt(b)),
                                0x13 => bool_word(b.signed_lt(a)),
                                0x14 => bool_word(a == b),
                                0x16 => a.bit_and(b),
                                0x17 => a.bit_or(b),
                                0x18 => a.bit_xor(b),
                                0x1a => b.byte_at(a.as_usize().unwrap_or(usize::MAX)),
                                0x1b => b.shl_n(a.shift_amount()),
                                0x1c => b.shr_n(a.shift_amount()),
                                0x1d => b.sar_n(a.shift_amount()),
                                _ => break,
                            }
                        }
                    };
                    if !self.push(value) {
                        break;
                    }
                }
                0x33 => {
                    if !self.push(self.inputs.caller) {
                        break;
                    }
                }
                0x34 => {
                    if !self.push(self.inputs.callvalue) {
                        break;
                    }
                }
                0x35 => {
                    let Some(offset) = self.pop() else { break };
                    let value = load_calldata_word(&self.inputs.calldata, offset);
                    if !self.push(value) {
                        break;
                    }
                }
                0x51 => {
                    let Some(offset) = self.pop() else { break };
                    let value = memory_load_word(&self.memory, offset);
                    if !self.push(value) {
                        break;
                    }
                }
                0x52 => {
                    let Some(offset) = self.pop() else { break };
                    let Some(value) = self.pop() else { break };
                    memory_store_word(&mut self.memory, offset, value);
                }
                0x53 => {
                    let Some(offset) = self.pop() else { break };
                    let Some(value) = self.pop() else { break };
                    let Some(slot) = offset.as_usize() else { break };
                    if slot > MAX_MEMORY_OFFSET as usize {
                        break;
                    }
                    self.memory.insert(offset, value.0[31]);
                }
                0x54 => {
                    let Some(slot) = self.pop() else { break };
                    let value = self.storage.get(&slot).copied().unwrap_or_default();
                    if !self.push(value) {
                        break;
                    }
                }
                0x55 => {
                    let Some(slot) = self.pop() else { break };
                    let Some(value) = self.pop() else { break };
                    self.storage.insert(slot, value);
                }
                0x56 => {
                    let Some(dest) = self.pop() else { break };
                    let Some(dest) = dest.as_usize() else { break };
                    if !self.jumpdests.contains(&dest) || !self.pc_to_idx.contains_key(&dest) {
                        break;
                    }
                    jump_to = Some(dest);
                }
                0x57 => {
                    let Some(dest) = self.pop() else { break };
                    let Some(cond) = self.pop() else { break };
                    if !cond.is_zero() {
                        let Some(dest) = dest.as_usize() else { break };
                        if !self.jumpdests.contains(&dest) || !self.pc_to_idx.contains_key(&dest) {
                            break;
                        }
                        jump_to = Some(dest);
                    }
                }
                0x5b => {}
                0xa0..=0xa4 => {
                    let topic_count = (byte - 0xa0) as usize;
                    let Some(off) = self.pop() else { break };
                    let Some(len) = self.pop() else { break };
                    let mut topics = Vec::with_capacity(topic_count);
                    for _ in 0..topic_count {
                        let Some(topic) = self.pop() else { break };
                        topics.push(topic);
                    }
                    let data = memory_load_slice(&self.memory, off, len);
                    self.logs.push((topics, data));
                }
                0xf3 => {
                    let Some(off) = self.pop() else { break };
                    let Some(len) = self.pop() else { break };
                    outcome = ExecOutcome::Return(memory_load_slice(&self.memory, off, len));
                    jump_to = None;
                }
                0xfd => {
                    let Some(off) = self.pop() else { break };
                    let Some(len) = self.pop() else { break };
                    outcome = ExecOutcome::Revert(memory_load_slice(&self.memory, off, len));
                    jump_to = None;
                }
                0xfe => {
                    outcome = ExecOutcome::Invalid;
                    jump_to = None;
                }
                0xff => {
                    let Some(beneficiary) = self.pop() else { break };
                    outcome = ExecOutcome::SelfDestruct(beneficiary);
                    jump_to = None;
                }
                _ => break,
            }
            match jump_to {
                Some(next) => pc = next,
                None => {
                    return ExecTrace {
                        outcome,
                        storage: self.storage,
                        memory: self.memory,
                        logs: self.logs,
                    };
                }
            }
        }
        ExecTrace {
            outcome,
            storage: self.storage,
            memory: self.memory,
            logs: self.logs,
        }
    }
}

fn run_reference(insns: &[Instruction], inputs: &ExecInputs) -> ExecTrace {
    RefVm::new(insns, inputs).run()
}

fn ssaval(
    val: SsaVal,
    env: &BTreeMap<SsaVal, U256>,
    defs: &BTreeMap<SsaVal, SsaOp>,
    inputs: &ExecInputs,
) -> U256 {
    if let Some(value) = env.get(&val) {
        return *value;
    }
    match defs.get(&val) {
        Some(SsaOp::Const(c)) => *c,
        Some(SsaOp::Arg(index)) => inputs.args.get(*index).copied().unwrap_or_default(),
        _ => U256::zero(),
    }
}

fn run_ssa(program: &LiftedProgram, inputs: &ExecInputs) -> ExecTrace {
    let blocks: BTreeMap<usize, &SsaBlock> = program
        .blocks
        .iter()
        .map(|block| (block.start_pc, block))
        .collect();
    let mut env: BTreeMap<SsaVal, U256> = BTreeMap::new();
    let mut memory: BTreeMap<U256, u8> = BTreeMap::new();
    let mut storage = inputs.initial_storage.clone();
    let mut logs = Vec::new();
    let mut pc = program.entry_pc;
    let mut prev_pc: Option<usize> = None;
    let mut outcome = ExecOutcome::Invalid;

    for _ in 0..MAX_EXEC_STEPS {
        let Some(block) = blocks.get(&pc).copied() else {
            break;
        };
        let mut next_pc = UNRESOLVED_TARGET;
        let mut halted = false;
        let mut explicit_control = false;
        for stmt in &block.stmts {
            match stmt {
                SsaStmt::Assign(val, SsaOp::Phi(entries)) => {
                    let chosen = entries
                        .iter()
                        .find(|(pred, _)| Some(*pred) == prev_pc)
                        .map(|(_, value)| *value)
                        .or_else(|| entries.first().map(|(_, value)| *value))
                        .unwrap_or(*val);
                    let value = if chosen == *val {
                        env.get(val).copied().unwrap_or_default()
                    } else {
                        ssaval(chosen, &env, &program.defs, inputs)
                    };
                    env.insert(*val, value);
                }
                SsaStmt::Assign(val, op) => match op {
                    SsaOp::Phi(_) => {}
                    SsaOp::Opaque(name, args) => {
                        let arg = |i: usize| {
                            args.get(i)
                                .map(|v| ssaval(*v, &env, &program.defs, inputs))
                                .unwrap_or_default()
                        };
                        match *name {
                            "invalid" | "stack_overflow" => {
                                outcome = ExecOutcome::Invalid;
                                halted = true;
                            }
                            "selfdestruct" => {
                                outcome = ExecOutcome::SelfDestruct(arg(0));
                                halted = true;
                            }
                            "mload" => {
                                let value = memory_load_word(&memory, arg(0));
                                env.insert(*val, value);
                            }
                            "MSTORE8" => {
                                let offset = arg(0);
                                let value = arg(1);
                                if bounded_usize(offset).is_some() {
                                    memory.insert(offset, value.0[31]);
                                }
                                env.insert(*val, U256::zero());
                            }
                            _ => {
                                env.insert(*val, U256::zero());
                            }
                        }
                    }
                    SsaOp::Const(c) => {
                        env.insert(*val, *c);
                    }
                    SsaOp::Arg(index) => {
                        let value = inputs.args.get(*index).copied().unwrap_or_default();
                        env.insert(*val, value);
                    }
                    SsaOp::BinOp(kind, a, b) => {
                        let lhs = ssaval(*a, &env, &program.defs, inputs);
                        let rhs = ssaval(*b, &env, &program.defs, inputs);
                        env.insert(*val, kind.eval(lhs, rhs));
                    }
                    SsaOp::AddMod(a, b, m) => {
                        let av = ssaval(*a, &env, &program.defs, inputs);
                        let bv = ssaval(*b, &env, &program.defs, inputs);
                        let mv = ssaval(*m, &env, &program.defs, inputs);
                        env.insert(*val, av.add_mod(bv, mv));
                    }
                    SsaOp::MulMod(a, b, m) => {
                        let av = ssaval(*a, &env, &program.defs, inputs);
                        let bv = ssaval(*b, &env, &program.defs, inputs);
                        let mv = ssaval(*m, &env, &program.defs, inputs);
                        env.insert(*val, av.mul_mod(bv, mv));
                    }
                    SsaOp::Not(a) => {
                        let av = ssaval(*a, &env, &program.defs, inputs);
                        env.insert(*val, av.bit_not());
                    }
                    SsaOp::Clz(a) => {
                        let av = ssaval(*a, &env, &program.defs, inputs);
                        env.insert(*val, U256::from_u64(av.leading_zeros() as u64));
                    }
                    SsaOp::IsZero(a) => {
                        let av = ssaval(*a, &env, &program.defs, inputs);
                        let folded = if av.is_zero() {
                            U256::from_u64(1)
                        } else {
                            U256::zero()
                        };
                        env.insert(*val, folded);
                    }
                    SsaOp::CallDataLoad(a) => {
                        let off = ssaval(*a, &env, &program.defs, inputs);
                        let value = load_calldata_word(&inputs.calldata, off);
                        env.insert(*val, value);
                    }
                    SsaOp::CallValue => {
                        env.insert(*val, inputs.callvalue);
                    }
                    SsaOp::Caller => {
                        env.insert(*val, inputs.caller);
                    }
                    SsaOp::SLoad(a) => {
                        let slot = ssaval(*a, &env, &program.defs, inputs);
                        let value = storage.get(&slot).copied().unwrap_or_default();
                        env.insert(*val, value);
                    }
                    SsaOp::Keccak256(_, _) => {
                        env.insert(*val, U256::zero());
                    }
                },
                SsaStmt::SStore { slot, val } => {
                    let slot_v = ssaval(*slot, &env, &program.defs, inputs);
                    let val_v = ssaval(*val, &env, &program.defs, inputs);
                    storage.insert(slot_v, val_v);
                }
                SsaStmt::MStore { off, val } => {
                    let off_v = ssaval(*off, &env, &program.defs, inputs);
                    let val_v = ssaval(*val, &env, &program.defs, inputs);
                    memory_store_word(&mut memory, off_v, val_v);
                }
                SsaStmt::Log { topics, off, len } => {
                    let topic_vals: Vec<U256> = topics
                        .iter()
                        .map(|t| ssaval(*t, &env, &program.defs, inputs))
                        .collect();
                    let off_v = ssaval(*off, &env, &program.defs, inputs);
                    let len_v = ssaval(*len, &env, &program.defs, inputs);
                    let data = memory_load_slice(&memory, off_v, len_v);
                    logs.push((topic_vals, data));
                }
                SsaStmt::Return { off, len } => {
                    let off_v = ssaval(*off, &env, &program.defs, inputs);
                    let len_v = ssaval(*len, &env, &program.defs, inputs);
                    outcome = ExecOutcome::Return(memory_load_slice(&memory, off_v, len_v));
                    halted = true;
                }
                SsaStmt::Revert { off, len } => {
                    let off_v = ssaval(*off, &env, &program.defs, inputs);
                    let len_v = ssaval(*len, &env, &program.defs, inputs);
                    outcome = ExecOutcome::Revert(memory_load_slice(&memory, off_v, len_v));
                    halted = true;
                }
                SsaStmt::Stop => {
                    outcome = ExecOutcome::Stop;
                    halted = true;
                }
                SsaStmt::Branch { cond, t, f } => {
                    let cond_v = ssaval(*cond, &env, &program.defs, inputs);
                    next_pc = if cond_v.is_zero() { *f } else { *t };
                    explicit_control = true;
                }
                SsaStmt::Jump(target) => {
                    next_pc = *target;
                    explicit_control = true;
                }
            }
            if halted {
                break;
            }
        }
        if halted {
            break;
        }
        if !explicit_control {
            next_pc = block
                .successors
                .first()
                .copied()
                .unwrap_or(UNRESOLVED_TARGET);
        }
        if next_pc == UNRESOLVED_TARGET {
            break;
        }
        prev_pc = Some(pc);
        pc = next_pc;
    }

    ExecTrace {
        outcome,
        storage,
        memory,
        logs,
    }
}

fn reference_and_ssa_trace(items: &[Item], inputs: &ExecInputs) -> (ExecTrace, ExecTrace) {
    let code = assemble(items);
    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let program = lift_ssa(&insns, &cfg);
    let reference = run_reference(&insns, inputs);
    let lifted = run_ssa(&program, inputs);
    assert_eq!(lifted, reference, "lifted SSA diverged from reference EVM");
    (reference, lifted)
}

fn push_word(word: U256) -> Vec<Item> {
    let bytes = word.0;
    let first = bytes.iter().position(|&b| b != 0);
    match first {
        None => vec![op(0x5f)],
        Some(start) => vec![Item::PushBytes(bytes[start..].to_vec())],
    }
}

#[test]
fn evm_arithmetic_edge_cases_operand_order_and_zero_divisors() {
    // Build a small program that stores the result of an operation into storage[0].
    let store_result = |prefix: &[Item]| -> Vec<Item> {
        let mut items = prefix.to_vec();
        items.push(push_u8(0x00)); // slot
        items.push(op(0x55)); // SSTORE
        items.push(op(0x00)); // STOP
        items
    };
    let check = |items: Vec<Item>, expected: U256| -> LiftedProgram {
        let inputs = ExecInputs::with_calldata(Vec::new());
        let (reference, _) = reference_and_ssa_trace(&items, &inputs);
        assert_eq!(reference.outcome, ExecOutcome::Stop);
        assert_eq!(reference.storage.get(&U256::zero()), Some(&expected));
        let code = assemble(&items);
        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        let program = lift_ssa(&insns, &cfg);
        let stored = program
            .blocks
            .iter()
            .flat_map(|block| block.stmts.iter())
            .find_map(|stmt| match stmt {
                SsaStmt::SStore { val, .. } => Some(*val),
                _ => None,
            })
            .expect("sstore result");
        assert_eq!(
            program.defs.get(&stored),
            Some(&SsaOp::Const(expected)),
            "constant folding should produce {expected:?}"
        );
        program
    };

    let max = U256::all_ones();
    let min_signed = U256::from_bytes_be(&[
        0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0,
    ]);
    let neg_six = [0xffu8; 32]
        .iter()
        .copied()
        .enumerate()
        .map(|(i, b)| if i == 31 { 0xfa } else { b })
        .collect::<Vec<_>>();
    let neg_six = U256::from_bytes_be(&neg_six);
    let neg_five = U256::from_bytes_be(&[
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xfb,
    ]);

    // Zero divisors and zero moduli must fold to zero without panicking.
    for div_op in [0x04u8, 0x05, 0x06, 0x07] {
        let mut items = vec![push_u8(0x00)];
        items.extend(push_word(U256::from_u64(5)));
        items.push(op(div_op));
        check(store_result(&items), U256::zero());
    }
    for mod_op in [0x08u8, 0x09] {
        let mut items = vec![push_u8(0x00)]; // modulus
        items.extend(push_word(U256::from_u64(5)));
        items.extend(push_word(U256::from_u64(7)));
        items.push(op(mod_op));
        check(store_result(&items), U256::zero());
    }

    // Wrapping arithmetic mod 2^256.
    let mut items = push_word(max);
    items.extend(push_word(U256::from_u64(1)));
    items.push(op(0x01)); // max + 1 = 0
    check(store_result(&items), U256::zero());

    let mut items = push_word(U256::from_u64(1));
    items.push(op(0x5f));
    items.push(op(0x03)); // 0 - 1 = max
    check(store_result(&items), max);

    let mut items = push_word(max);
    items.extend(push_word(U256::from_u64(2)));
    items.push(op(0x02)); // max * 2 = max - 1
    check(store_result(&items), max.sub(U256::from_u64(1)));

    // Non-commutative operand order: top of stack is the first EVM operand.
    let mut items = push_word(U256::from_u64(3));
    items.extend(push_word(U256::from_u64(5)));
    items.push(op(0x03)); // 5 - 3 = 2
    check(store_result(&items), U256::from_u64(2));

    let mut items = push_word(U256::from_u64(3));
    items.extend(push_word(U256::from_u64(10)));
    items.push(op(0x04)); // 10 / 3 = 3
    check(store_result(&items), U256::from_u64(3));

    let mut items = push_word(U256::from_u64(3));
    items.extend(push_word(U256::from_u64(10)));
    items.push(op(0x06)); // 10 % 3 = 1
    check(store_result(&items), U256::from_u64(1));

    let mut items = push_word(U256::from_u64(5));
    items.extend(push_word(U256::from_u64(3)));
    items.push(op(0x10)); // 3 < 5 = 1
    check(store_result(&items), U256::from_u64(1));

    let mut items = push_word(U256::from_u64(5));
    items.extend(push_word(U256::from_u64(3)));
    items.push(op(0x11)); // 3 > 5 = 0
    check(store_result(&items), U256::zero());

    let mut items = push_word(U256::from_u64(1));
    items.extend(push_word(U256::from_u64(4)));
    items.push(op(0x1b)); // SHL: value=1, shift=4
    check(store_result(&items), U256::from_u64(16));

    let mut items = push_word(U256::from_u64(16));
    items.extend(push_word(U256::from_u64(4)));
    items.push(op(0x1c)); // SHR: value=16, shift=4
    check(store_result(&items), U256::from_u64(1));

    let neg_eight = U256::all_ones().shl_n(3).bit_or(U256::from_u64(8).neg());
    let mut items = push_word(neg_eight);
    items.extend(push_word(U256::from_u64(1)));
    items.push(op(0x1d)); // SAR value=-8, shift=1 => -4
    check(store_result(&items), U256::from_u64(4).neg());

    let word = U256::from_bytes_be(&[
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10,
    ]);
    let mut items = push_word(word);
    items.extend(push_word(U256::from_u64(1)));
    items.push(op(0x1a)); // BYTE index=1 => 0x22
    check(store_result(&items), U256::from_u64(0x22));

    let mut items = push_word(U256::from_u64(0x80));
    items.extend(push_word(U256::from_u64(0)));
    items.push(op(0x0b)); // SIGNEXTEND byte 0 of 0x80 => ...ff80
    check(
        store_result(&items),
        U256::from_u64(0x80).bit_or(U256::all_ones().shl_n(8)),
    );

    let mut items = push_word(U256::from_u64(3));
    items.extend(push_word(U256::from_u64(2)));
    items.push(op(0x0a)); // EXP base=2 exponent=3 => 8
    check(store_result(&items), U256::from_u64(8));

    let mut items = vec![push_u8(0x00)];
    items.push(op(0x5f));
    items.push(op(0x0a)); // EXP 0^0 = 1
    check(store_result(&items), U256::from_u64(1));

    let mut items = push_word(U256::from_u64(3));
    items.extend(push_word(neg_six));
    items.push(op(0x05)); // SDIV -6 / 3 = -2
    check(store_result(&items), U256::from_u64(2).neg());

    let mut items = push_word(U256::from_u64(3));
    items.extend(push_word(neg_five));
    items.push(op(0x07)); // SMOD -5 % 3 = -2
    check(store_result(&items), U256::from_u64(2).neg());

    let mut items = push_word(U256::from_u64(1).neg());
    items.extend(push_word(min_signed));
    items.push(op(0x05)); // INT_MIN / -1 wraps to INT_MIN
    check(store_result(&items), min_signed);

    // ADDMOD/MULMOD carry paths and wraparound modulus.
    let mut items = push_word(U256::from_u64(7)); // m
    items.extend(push_word(U256::from_u64(5))); // b
    items.extend(push_word(U256::from_u64(6))); // a
    items.push(op(0x08)); // (6 + 5) % 7 = 4
    check(store_result(&items), U256::from_u64(4));

    let mut items = push_word(U256::from_u64(11));
    items.extend(push_word(U256::from_u64(9)));
    items.extend(push_word(U256::from_u64(8)));
    items.push(op(0x09)); // 8 * 9 % 11 = 6
    check(store_result(&items), U256::from_u64(6));

    let mut items = push_word(U256::from_u64(9));
    items.extend(push_word(max));
    items.extend(push_word(U256::from_u64(2)));
    items.push(op(0x08)); // (2 + max) % 9 = (2^256 + 1) % 9
    check(store_result(&items), U256::from_u64(8));

    // NOT and CLZ.
    let mut items = vec![push_u8(0x00)];
    items.push(op(0x19));
    check(store_result(&items), U256::all_ones());

    let mut items = vec![push_u8(0x01)];
    items.push(op(0x1e));
    check(store_result(&items), U256::from_u64(255));
}

#[test]
fn u256_property_identities_hold_for_adversarial_words() {
    let mut state = 0x1234_5678_9abc_def0u64;
    let mut next_word = || {
        let mut bytes = [0u8; 32];
        for chunk in bytes.chunks_mut(8) {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            chunk.copy_from_slice(&state.to_be_bytes());
        }
        U256(bytes)
    };
    let edges = [
        U256::zero(),
        U256::from_u64(1),
        U256::from_u64(2),
        U256::from_u64(3),
        U256::from_u64(7),
        U256::from_u64(256),
        U256::all_ones(),
        U256::all_ones().sub(U256::from_u64(1)),
        U256::from_u64(1).shl_n(255),
    ];
    let mut words = edges.to_vec();
    for _ in 0..80 {
        words.push(next_word());
    }
    for &a in &words {
        assert_eq!(a.add(U256::zero()), a);
        assert_eq!(a.sub(U256::zero()), a);
        assert_eq!(a.mul(U256::zero()), U256::zero());
        assert_eq!(a.div_rem(U256::zero()), (U256::zero(), U256::zero()));
        assert_eq!(a.sdiv(U256::zero()), U256::zero());
        assert_eq!(a.smod(U256::zero()), U256::zero());
        assert_eq!(a.add_mod(a, U256::zero()), U256::zero());
        assert_eq!(a.mul_mod(a, U256::zero()), U256::zero());
        assert_eq!(a.bit_and(a.bit_not()), U256::zero());
        assert_eq!(a.bit_or(a.bit_not()), U256::all_ones());
        assert_eq!(a.bit_not().bit_not(), a);
        assert_eq!(a.exp(U256::zero()), U256::from_u64(1));
        assert_eq!(a.shl_n(0), a);
        assert_eq!(a.shr_n(0), a);
        assert_eq!(a.shl_n(256), U256::zero());
        assert_eq!(a.shr_n(256), U256::zero());
        assert_eq!(
            a.sar_n(256),
            if a.is_negative() {
                U256::all_ones()
            } else {
                U256::zero()
            }
        );
        assert_eq!(
            a.add_mod(U256::from_u64(1), U256::from_u64(1)),
            U256::zero()
        );
        assert_eq!(
            a.mul_mod(U256::from_u64(1), U256::from_u64(1)),
            U256::zero()
        );
        assert!(a.leading_zeros() <= 256);
        if a.is_zero() {
            assert_eq!(a.leading_zeros(), 256);
        } else {
            let lz = a.leading_zeros();
            assert!(a.bit(255 - lz));
        }
        // add_mod result must equal (a + b) mod m in the non-overflowing reference case.
        let b = next_word();
        if let Some(m) = a.low_u64().filter(|&v| v > 0) {
            let modulus = U256::from_u64(m);
            let expected = a.div_rem(modulus).1.add(b.div_rem(modulus).1);
            let expected = expected.div_rem(modulus).1;
            assert_eq!(a.add_mod(b, modulus), expected);
            let expected_mul = a
                .div_rem(modulus)
                .1
                .mul(b.div_rem(modulus).1)
                .div_rem(modulus)
                .1;
            assert_eq!(a.mul_mod(b, modulus), expected_mul);
        }
    }
    for i in 0..words.len() {
        let a = words[i];
        let b = words[(i * 17 + 3) % words.len()];
        // a = q * b + r with 0 <= r < b for non-zero b.
        if !b.is_zero() {
            let (q, r) = a.div_rem(b);
            assert!(r < b);
            assert_eq!(q.mul(b).add(r), a);
        }
        assert_eq!(a.add(b), b.add(a));
        assert_eq!(a.mul(b), b.mul(a));
        assert_eq!(a.sub(a), U256::zero());
        assert_eq!(a.bit_and(b), b.bit_and(a));
        assert_eq!(a.bit_or(b), b.bit_or(a));
        assert_eq!(a.bit_xor(b), b.bit_xor(a));
        // Signed comparisons agree with the two's-complement ordering rules.
        let a_neg = a.is_negative();
        let b_neg = b.is_negative();
        assert_eq!(a.signed_lt(b), if a_neg != b_neg { a_neg } else { a < b });
        // Negation round-trips for every 256-bit word.
        assert_eq!(a.neg().neg(), a);
        assert_eq!(a.sdiv(b), {
            if b.is_zero() { U256::zero() } else { a.sdiv(b) }
        });
    }
    // Division corner cases.
    let min_signed = U256::from_u64(1).shl_n(255);
    assert_eq!(min_signed.sdiv(U256::all_ones()), min_signed);
    assert_eq!(min_signed.sdiv(U256::from_u64(1)), min_signed);
    assert_eq!(
        min_signed.sdiv(U256::from_u64(1).shl_n(1)),
        U256::from_u64(1).shl_n(254).neg()
    );
    assert_eq!(
        U256::from_u64(1).neg().sdiv(U256::from_u64(2)),
        U256::zero()
    );
    assert_eq!(
        U256::from_u64(1).neg().smod(U256::from_u64(3)),
        U256::from_u64(1).neg()
    );
    // add_mod_reduced overflow path at the top of the word.
    let modulus = U256::all_ones();
    assert_eq!(
        modulus
            .sub(U256::from_u64(1))
            .add_mod(U256::from_u64(2), modulus),
        U256::from_u64(1)
    );
    assert_eq!(max_mul_check(), U256::all_ones().sub(U256::from_u64(1)));
}

fn max_mul_check() -> U256 {
    U256::all_ones().mul(U256::from_u64(2))
}

#[test]
fn differential_random_straight_line_programs() {
    let binops = [
        0x01u8, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x0a, 0x0b, 0x10, 0x11, 0x12, 0x13, 0x14, 0x16,
        0x17, 0x18, 0x1a, 0x1b, 0x1c, 0x1d,
    ];
    let ternaries = [0x08u8, 0x09];
    let unaries = [0x15u8, 0x19, 0x1e];
    let mut rng = 0xdead_beef_cafe_babeu64;
    let mut next = || {
        rng = rng
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        rng
    };
    let edge_words = [
        U256::zero(),
        U256::from_u64(1),
        U256::from_u64(2),
        U256::from_u64(3),
        U256::from_u64(31),
        U256::from_u64(32),
        U256::from_u64(255),
        U256::from_u64(256),
        U256::from_u64(7),
        U256::all_ones(),
        U256::from_u64(1).shl_n(255),
        U256::from_u64(1).neg(),
    ];
    let random_word = |next: &mut dyn FnMut() -> u64| {
        let mut bytes = [0u8; 32];
        for chunk in bytes.chunks_mut(8) {
            chunk.copy_from_slice(&next().to_be_bytes());
        }
        U256(bytes)
    };

    for program_idx in 0..120 {
        let mut code: Vec<u8> = Vec::new();
        let mut depth = 0usize;
        let push_value = |code: &mut Vec<u8>, word: U256| {
            for item in push_word(word) {
                match item {
                    Item::Op(byte) => code.push(byte),
                    Item::PushBytes(bytes) => {
                        code.push(0x5f + bytes.len() as u8);
                        code.extend_from_slice(&bytes);
                    }
                    _ => unreachable!(),
                }
            }
        };
        // Seed with two concrete/symbolic values.
        push_value(&mut code, edge_words[(next() as usize) % edge_words.len()]);
        depth += 1;
        code.push(0x60);
        code.push((next() % 64) as u8);
        code.push(0x35);
        depth += 1;

        let step_count = 12 + (next() % 20) as usize;
        for _ in 0..step_count {
            let choice = next() % 100;
            if choice < 18 || depth == 0 {
                let word = if next() % 3 == 0 {
                    edge_words[(next() as usize) % edge_words.len()]
                } else {
                    random_word(&mut next)
                };
                push_value(&mut code, word);
                depth += 1;
            } else if choice < 28 {
                code.push(0x60);
                code.push(((next() % 4) * 32) as u8);
                code.push(0x35); // CALLDATALOAD
                depth += 1;
            } else if choice < 34 {
                code.push(if next() % 2 == 0 { 0x34 } else { 0x33 });
                depth += 1;
            } else if choice < 62 && depth >= 2 {
                let op = binops[(next() as usize) % binops.len()];
                code.push(op);
                depth -= 1;
            } else if choice < 68 && depth >= 3 {
                code.push(ternaries[(next() as usize) % ternaries.len()]);
                depth -= 2;
            } else if choice < 76 {
                code.push(unaries[(next() as usize) % unaries.len()]);
            } else if choice < 86 && depth >= 1 {
                let k = 1 + (next() as usize % depth.min(16));
                code.push(0x7f + k as u8);
                depth += 1;
            } else if choice < 93 && depth >= 2 {
                let k = 1 + (next() as usize % (depth - 1).min(16));
                code.push(0x8f + k as u8);
            } else if choice < 97 && depth >= 1 {
                code.push(0x50);
                depth -= 1;
            } else {
                push_value(&mut code, edge_words[(next() as usize) % edge_words.len()]);
                depth += 1;
            }
        }
        if depth == 0 {
            push_value(&mut code, U256::from_u64(program_idx));
        }
        // Alternate between SSTORE(0, result) and RETURN(0, mstore(0, result)).
        let return_mode = program_idx % 3 == 0;
        code.push(0x5f); // offset / slot 0
        if return_mode {
            code.push(0x52); // MSTORE(0, result)
            code.push(0x60);
            code.push(0x20);
            code.push(0x5f);
            code.push(0xf3); // RETURN(0, 32)
        } else {
            code.push(0x55); // SSTORE(0, result)
            code.push(0x00);
        }

        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        let program = lift_ssa(&insns, &cfg);
        let program_again = lift_ssa(&insns, &ControlFlowGraph::build(&insns));
        assert_eq!(program, program_again, "lifting must be deterministic");

        for input_variant in 0..3 {
            let calldata: Vec<u8> = (0..96)
                .map(|i| ((i as u64 * 13 + program_idx * 7 + input_variant * 29) & 0xff) as u8)
                .collect();
            let mut inputs = ExecInputs::with_calldata(calldata);
            inputs.callvalue =
                U256::from_u64(program_idx + input_variant + 1).mul(U256::from_u64(0x1234567));
            inputs.caller = random_word(&mut next);
            if input_variant == 0 {
                inputs.callvalue = U256::zero();
            }
            let reference = run_reference(&insns, &inputs);
            let lifted = run_ssa(&program, &inputs);
            assert_eq!(
                lifted, reference,
                "program {program_idx} variant {input_variant} diverged"
            );
        }
    }
}

fn label_positions(items: &[Item]) -> BTreeMap<&'static str, usize> {
    let mut labels = BTreeMap::new();
    let mut pc = 0usize;
    for item in items {
        match item {
            Item::Op(_) => pc += 1,
            Item::PushBytes(bytes) => pc += 1 + bytes.len(),
            Item::PushLabel(_) => pc += 3,
            Item::Label(name) => {
                labels.insert(*name, pc);
            }
        }
    }
    labels
}

fn calldata_words(words: &[U256]) -> Vec<u8> {
    let mut out = Vec::with_capacity(words.len() * 32);
    for word in words {
        out.extend_from_slice(&word.0);
    }
    out
}

fn find_phi(program: &LiftedProgram) -> Option<(SsaVal, Vec<(usize, SsaVal)>)> {
    program
        .blocks
        .iter()
        .flat_map(|block| block.stmts.iter())
        .find_map(|stmt| match stmt {
            SsaStmt::Assign(val, SsaOp::Phi(entries)) => Some((*val, entries.clone())),
            _ => None,
        })
}

#[test]
fn differential_three_way_merge_and_nested_diamonds() {
    let three_way = [
        push_u8(0x00),
        op(0x35), // c1 = calldata[0]
        push_label("a"),
        op(0x57),
        push_u8(0x20),
        op(0x35), // c2 = calldata[32]
        push_label("b"),
        op(0x57),
        push_u8(0x11), // c path
        push_label("merge"),
        op(0x56),
        label("a"),
        op(0x5b),
        push_u8(0x22),
        push_label("merge"),
        op(0x56),
        label("b"),
        op(0x5b),
        push_u8(0x33),
        label("merge"),
        op(0x5b),
        push_u8(0x00),
        op(0x55), // SSTORE(0, value)
        op(0x00),
    ];
    let labels = label_positions(&three_way);
    let (_, program) = lift_assembly(&three_way);
    let (_phi_val, entries) = find_phi(&program).expect("3-way merge phi");
    assert_eq!(entries.len(), 3, "one phi input per predecessor");
    let preds: BTreeSet<usize> = entries.iter().map(|(pred, _)| *pred).collect();
    assert!(preds.contains(&labels["a"]));
    assert!(preds.contains(&labels["b"]));
    assert!(!preds.contains(&labels["merge"]));

    let cases = [
        (U256::zero(), U256::zero(), U256::from_u64(0x11)),
        (U256::zero(), U256::from_u64(1), U256::from_u64(0x33)),
        (U256::from_u64(1), U256::zero(), U256::from_u64(0x22)),
        (U256::from_u64(1), U256::from_u64(1), U256::from_u64(0x22)),
    ];
    for (c1, c2, expected) in cases {
        let inputs = ExecInputs::with_calldata(calldata_words(&[c1, c2]));
        let (reference, _) = reference_and_ssa_trace(&three_way, &inputs);
        assert_eq!(reference.storage.get(&U256::zero()), Some(&expected));
    }

    let nested = [
        push_u8(0x00),
        op(0x35), // c1
        push_label("outer_true"),
        op(0x57),
        // outer false: 0x30
        push_u8(0x30),
        push_label("merge"),
        op(0x56),
        label("outer_true"),
        op(0x5b),
        push_u8(0x20),
        op(0x35), // c2
        push_label("inner_true"),
        op(0x57),
        // inner false: 0x10
        push_u8(0x10),
        push_label("merge"),
        op(0x56),
        label("inner_true"),
        op(0x5b),
        push_u8(0x20),
        push_label("merge"),
        op(0x56),
        label("merge"),
        op(0x5b),
        push_u8(0x00),
        op(0x55),
        op(0x00),
    ];
    let (_, nested_program) = lift_assembly(&nested);
    let (_phi, nested_entries) = find_phi(&nested_program).expect("nested merge phi");
    assert_eq!(nested_entries.len(), 3, "three reachable paths into merge");
    let nested_cases = [
        (U256::zero(), U256::zero(), U256::from_u64(0x30)),
        (U256::from_u64(1), U256::zero(), U256::from_u64(0x10)),
        (U256::from_u64(1), U256::from_u64(1), U256::from_u64(0x20)),
    ];
    for (c1, c2, expected) in nested_cases {
        let inputs = ExecInputs::with_calldata(calldata_words(&[c1, c2]));
        let (reference, _) = reference_and_ssa_trace(&nested, &inputs);
        assert_eq!(reference.storage.get(&U256::zero()), Some(&expected));
    }
    let rendered = render_program(&nested_program);
    assert!(
        rendered.contains("if ("),
        "structured branch rendered: {rendered}"
    );
    assert!(
        rendered.contains("0x10"),
        "branch body statements rendered: {rendered}"
    );
}

#[test]
fn differential_counting_loop_and_entry_backedge() {
    let loop_items = [
        push_u8(0x00), // i = 0
        label("loop"),
        op(0x5b),
        push_u16(0x0005),
        op(0x81), // DUP2 i
        op(0x10), // i < 5
        push_label("body"),
        op(0x57),
        push_u8(0x00),
        op(0x52), // MSTORE i at 0
        push_u8(0x20),
        push_u8(0x00),
        op(0xf3), // RETURN
        label("body"),
        op(0x5b),
        push_u8(0x01),
        op(0x01), // i + 1
        push_label("loop"),
        op(0x56),
    ];
    let inputs = ExecInputs::with_calldata(Vec::new());
    let (reference, lifted) = reference_and_ssa_trace(&loop_items, &inputs);
    assert_eq!(
        reference.outcome,
        ExecOutcome::Return(vec![
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 5
        ])
    );
    assert_eq!(lifted, reference);

    // Entry block that is itself a loop header with an uninitialized stack slot:
    // the virtual entry edge must produce a stable phi instead of endless SSA churn.
    let entry_loop = [
        label("entry"),
        op(0x5b), // pc 0 JUMPDEST
        push_u8(0x01),
        push_u8(0x00),
        op(0x35), // calldata condition
        push_label("entry"),
        op(0x57),
        push_u8(0x00),
        op(0x52),
        push_u8(0x20),
        push_u8(0x00),
        op(0xf3),
    ];
    let inputs = ExecInputs::with_calldata(calldata_words(&[U256::zero()]));
    let (reference, _) = reference_and_ssa_trace(&entry_loop, &inputs);
    assert!(matches!(reference.outcome, ExecOutcome::Return(_)));

    // Entry loop that actually consumes its incoming stack slot keeps a
    // virtual-entry phi and stabilizes with a self-referential back-edge.
    let entry_slot_loop = [
        label("entry"),
        op(0x5b),
        op(0x80), // DUP1 incoming stack slot (underflow Arg on first entry)
        op(0x15), // ISZERO
        push_label("entry"),
        op(0x57),
        push_u8(0x00),
        op(0x52),
        push_u8(0x20),
        push_u8(0x00),
        op(0xf3),
    ];
    let (_, entry_program) = lift_assembly(&entry_slot_loop);
    let (_, entries) = find_phi(&entry_program).expect("entry-slot loop carries a phi");
    assert!(
        entries.iter().any(|(pred, _)| *pred == VIRTUAL_ENTRY_PRED),
        "phi merges the virtual entry stack"
    );
    assert!(entries.len() <= MAX_STACK_DEPTH + 1);
}

#[test]
fn phi_ignores_unreachable_dead_predecessors() {
    let items = [
        push_u8(0x00),
        op(0x35),
        push_label("a"),
        op(0x57),
        // fallthrough path F
        push_u8(0x11),
        push_label("merge"),
        op(0x56),
        label("a"),
        op(0x5b),
        push_u8(0x22),
        push_label("merge"),
        op(0x56),
        op(0x00), // STOP: dead code follows
        label("dead"),
        op(0x5b),
        push_u8(0x33),
        push_label("merge"),
        op(0x56),
        label("merge"),
        op(0x5b),
        push_u8(0x00),
        op(0x55),
        op(0x00),
    ];
    let labels = label_positions(&items);
    let (_, program) = lift_assembly(&items);
    let dead_pc = labels["dead"];
    let merge_pc = labels["merge"];
    assert!(
        !program.blocks.iter().any(|block| block.start_pc == dead_pc),
        "dead block must not be lifted"
    );
    let merge_block = find_block(&program, merge_pc);
    assert_eq!(merge_block.predecessors.len(), 2);
    assert!(!merge_block.predecessors.contains(&dead_pc));
    let phi = merge_block
        .stmts
        .iter()
        .find_map(|stmt| match stmt {
            SsaStmt::Assign(_, SsaOp::Phi(entries)) => Some(entries.clone()),
            _ => None,
        })
        .expect("reachable two-way phi");
    assert_eq!(phi.len(), 2);
    assert!(!phi.iter().any(|(pred, _)| *pred == dead_pc));
    let rendered = render_program(&program);
    assert!(!rendered.contains("0x33"), "dead block omitted: {rendered}");
}

#[test]
fn dce_preserves_every_side_effecting_opcode_and_transitive_dependencies() {
    let mut items = Vec::new();
    // SSTORE
    items.extend(push_word(U256::from_u64(7)));
    items.push(push_u8(0x00));
    items.push(op(0x55));
    // MSTORE
    items.extend(push_word(U256::from_u64(9)));
    items.push(push_u8(0x20));
    items.push(op(0x52));
    // MSTORE8, plus two identical repeated writes that must not be deduplicated.
    items.extend(push_word(U256::from_u64(0xaa)));
    items.push(push_u16(0x0100));
    items.push(op(0x53));
    for _ in 0..2 {
        items.extend(push_word(U256::from_u64(0xbb)));
        items.push(push_u8(0x40));
        items.push(op(0x53));
    }
    // TSTORE
    items.extend(push_word(U256::from_u64(0x55)));
    items.push(push_u8(0x00));
    items.push(op(0x5d));
    // MCOPY
    for _ in 0..3 {
        items.push(push_u8(0x00));
    }
    items.push(op(0x5e));
    // LOG0..LOG4
    for n in 0..=4u8 {
        for t in 0..n {
            items.push(push_u8(0x11 + t));
        }
        items.push(push_u8(0x00)); // size
        items.push(push_u8(0x00)); // offset (top)
        items.push(op(0xa0 + n));
    }
    // Copy-family memory effects.
    for _ in 0..3 {
        items.push(push_u8(0x00));
    }
    items.push(op(0x37)); // CALLDATACOPY
    for _ in 0..3 {
        items.push(push_u8(0x00));
    }
    items.push(op(0x39)); // CODECOPY
    for _ in 0..3 {
        items.push(push_u8(0x00));
    }
    items.push(op(0x3e)); // RETURNDATACOPY
    for _ in 0..4 {
        items.push(push_u8(0x00));
    }
    items.push(op(0x3c)); // EXTCODECOPY
    // Duplicate CALL invocations must both survive.
    for _ in 0..2 {
        for _ in 0..7 {
            items.push(push_u8(0x00));
        }
        items.push(op(0xf1));
        items.push(op(0x50)); // POP unused output
    }
    for _ in 0..7 {
        items.push(push_u8(0x00));
    }
    items.push(op(0xf2)); // CALLCODE
    items.push(op(0x50));
    for _ in 0..6 {
        items.push(push_u8(0x00));
    }
    items.push(op(0xf4)); // DELEGATECALL
    items.push(op(0x50));
    for _ in 0..6 {
        items.push(push_u8(0x00));
    }
    items.push(op(0xfa)); // STATICCALL
    items.push(op(0x50));
    for _ in 0..3 {
        items.push(push_u8(0x00));
    }
    items.push(op(0xf0)); // CREATE
    items.push(op(0x50));
    for _ in 0..4 {
        items.push(push_u8(0x00));
    }
    items.push(op(0xf5)); // CREATE2
    items.push(op(0x50));
    items.push(op(0x00));

    let (_, program) = lift_assembly(&items);
    let opaque_counts = |name: &str| -> usize {
        program
            .blocks
            .iter()
            .flat_map(|block| block.stmts.iter())
            .filter(|stmt| matches!(stmt, SsaStmt::Assign(_, SsaOp::Opaque(n, _)) if *n == name))
            .count()
    };
    assert!(program.blocks.iter().any(|block| {
        block
            .stmts
            .iter()
            .any(|stmt| matches!(stmt, SsaStmt::SStore { .. }))
    }));
    assert!(program.blocks.iter().any(|block| {
        block
            .stmts
            .iter()
            .any(|stmt| matches!(stmt, SsaStmt::MStore { .. }))
    }));
    assert_eq!(opaque_counts("MSTORE8"), 3, "duplicate MSTORE8 kept");
    assert_eq!(opaque_counts("TSTORE"), 1);
    assert_eq!(opaque_counts("MCOPY"), 1);
    assert_eq!(opaque_counts("CALL"), 2, "duplicate CALL kept");
    assert_eq!(opaque_counts("CALLCODE"), 1);
    assert_eq!(opaque_counts("DELEGATECALL"), 1);
    assert_eq!(opaque_counts("STATICCALL"), 1);
    assert_eq!(opaque_counts("CREATE"), 1);
    assert_eq!(opaque_counts("CREATE2"), 1);
    assert_eq!(opaque_counts("CALLDATACOPY"), 1);
    assert_eq!(opaque_counts("CODECOPY"), 1);
    assert_eq!(opaque_counts("RETURNDATACOPY"), 1);
    assert_eq!(opaque_counts("EXTCODECOPY"), 1);
    let mut log_arity = program
        .blocks
        .iter()
        .flat_map(|block| block.stmts.iter())
        .filter_map(|stmt| match stmt {
            SsaStmt::Log { topics, .. } => Some(topics.len()),
            _ => None,
        })
        .collect::<Vec<_>>();
    log_arity.sort_unstable();
    assert_eq!(log_arity, vec![0, 1, 2, 3, 4]);

    // Terminal side effects are preserved too.
    let terminals: Vec<(Vec<Item>, &str)> = vec![
        (vec![push_u8(0x20), push_u8(0x00), op(0xf3)], "return"),
        (vec![push_u8(0x00), push_u8(0x00), op(0xfd)], "revert"),
        (vec![op(0x00)], "stop"),
        (vec![push_u8(0x42), op(0xff)], "selfdestruct"),
        (vec![op(0xfe)], "invalid"),
    ];
    for (terminal_items, kind) in terminals {
        let (_, terminal_program) = lift_assembly(&terminal_items);
        let present = match kind {
            "return" => terminal_program.blocks.iter().any(|block| {
                block
                    .stmts
                    .iter()
                    .any(|stmt| matches!(stmt, SsaStmt::Return { .. }))
            }),
            "revert" => terminal_program.blocks.iter().any(|block| {
                block
                    .stmts
                    .iter()
                    .any(|stmt| matches!(stmt, SsaStmt::Revert { .. }))
            }),
            "stop" => terminal_program
                .blocks
                .iter()
                .any(|block| block.stmts.iter().any(|stmt| matches!(stmt, SsaStmt::Stop))),
            "selfdestruct" => terminal_program.blocks.iter().any(|block| {
                block.stmts.iter().any(|stmt| {
                    matches!(stmt, SsaStmt::Assign(_, SsaOp::Opaque("selfdestruct", _)))
                })
            }),
            "invalid" => terminal_program.blocks.iter().any(|block| {
                block
                    .stmts
                    .iter()
                    .any(|stmt| matches!(stmt, SsaStmt::Assign(_, SsaOp::Opaque("invalid", _))))
            }),
            _ => unreachable!(),
        };
        assert!(present, "terminal side effect preserved: {kind}");
    }

    // Transitive dependencies of a side effect survive while unrelated pure work is removed.
    let dependency_items = [
        push_u8(0x00),
        op(0x35), // x = calldata[0]
        push_u8(0x01),
        op(0x01), // x + 1
        push_u8(0x03),
        op(0x02), // (x + 1) * 3
        push_u8(0x00),
        op(0x55), // SSTORE(0, result)
        push_u8(0x20),
        op(0x35), // unused calldata[32] - 5
        push_u8(0x05),
        op(0x03),
        op(0x50), // POP
        op(0x00),
    ];
    let inputs = ExecInputs::with_calldata(calldata_words(&[U256::from_u64(4)]));
    let (reference, _) = reference_and_ssa_trace(&dependency_items, &inputs);
    assert_eq!(
        reference.storage.get(&U256::zero()),
        Some(&U256::from_u64(15))
    );
    let (_, dependency_program) = lift_assembly(&dependency_items);
    assert!(
        dependency_program
            .defs
            .values()
            .any(|op| matches!(op, SsaOp::BinOp(BinOpKind::Add, _, _)))
    );
    assert!(
        dependency_program
            .defs
            .values()
            .any(|op| matches!(op, SsaOp::BinOp(BinOpKind::Mul, _, _)))
    );
    assert!(
        !dependency_program
            .defs
            .values()
            .any(|op| matches!(op, SsaOp::BinOp(BinOpKind::Sub, _, _)))
    );
}

#[test]
fn memory_forwarding_and_mutable_reads_are_sound() {
    let word_a = U256::from_bytes_be(&[0x11; 32]);
    let word_b = U256::from_bytes_be(&[0x22; 32]);

    // MSTORE8 overwriting one byte must invalidate the cached full word.
    let mut items = push_word(word_a);
    items.push(push_u8(0x00));
    items.push(op(0x52));
    items.push(push_u8(0xff));
    items.push(push_u8(0x00));
    items.push(op(0x53));
    items.push(push_u8(0x00));
    items.push(op(0x51));
    items.push(push_u8(0x00));
    items.push(op(0x55));
    items.push(op(0x00));
    let inputs = ExecInputs::with_calldata(Vec::new());
    let (reference, _) = reference_and_ssa_trace(&items, &inputs);
    let mut expected_bytes = [0x11u8; 32];
    expected_bytes[0] = 0xff;
    assert_eq!(
        reference.storage.get(&U256::zero()),
        Some(&U256(expected_bytes))
    );
    let (_, program) = lift_assembly(&items);
    assert!(program.blocks.iter().any(|block| {
        block
            .stmts
            .iter()
            .any(|stmt| matches!(stmt, SsaStmt::Assign(_, SsaOp::Opaque("MSTORE8", _))))
    }));
    assert!(program.blocks.iter().any(|block| {
        block
            .stmts
            .iter()
            .any(|stmt| matches!(stmt, SsaStmt::Assign(_, SsaOp::Opaque("mload", _))))
    }));

    // Overlapping constant-offset MSTORE invalidates any partially-overlapping word.
    let mut items = push_word(word_a);
    items.push(push_u8(0x00));
    items.push(op(0x52));
    items.extend(push_word(word_b));
    items.push(push_u8(0x01));
    items.push(op(0x52));
    items.push(push_u8(0x00));
    items.push(op(0x51));
    items.push(push_u8(0x00));
    items.push(op(0x55));
    items.push(op(0x00));
    let (reference, _) = reference_and_ssa_trace(&items, &inputs);
    let mut overlap = [0x11u8; 32];
    for byte in overlap.iter_mut().skip(1) {
        *byte = 0x22;
    }
    assert_eq!(reference.storage.get(&U256::zero()), Some(&U256(overlap)));

    // A dynamic-offset MSTORE may alias any offset and must clear the cache.
    let mut items = push_word(word_a);
    items.push(push_u8(0x00));
    items.push(op(0x52));
    items.extend(push_word(word_b));
    items.push(push_u8(0x00));
    items.push(op(0x35)); // symbolic offset from calldata
    items.push(op(0x52));
    items.push(push_u8(0x00));
    items.push(op(0x51));
    items.push(push_u8(0x00));
    items.push(op(0x55));
    items.push(op(0x00));
    let dynamic_inputs = ExecInputs::with_calldata(calldata_words(&[U256::zero()]));
    let (reference, _) = reference_and_ssa_trace(&items, &dynamic_inputs);
    assert_eq!(reference.storage.get(&U256::zero()), Some(&word_b));

    // Same-offset overwrite still forwards the latest value.
    let mut items = push_word(word_a);
    items.push(push_u8(0x00));
    items.push(op(0x52));
    items.extend(push_word(word_b));
    items.push(push_u8(0x00));
    items.push(op(0x52));
    items.push(push_u8(0x00));
    items.push(op(0x51));
    items.push(push_u8(0x00));
    items.push(op(0x55));
    items.push(op(0x00));
    let (reference, _) = reference_and_ssa_trace(&items, &inputs);
    assert_eq!(reference.storage.get(&U256::zero()), Some(&word_b));

    // SLOAD must not be aliased across an intervening SSTORE in the same block.
    let items = vec![
        push_u8(0x00),
        op(0x54), // v1 = sload(0)
        push_u8(0x07),
        push_u8(0x00),
        op(0x55), // sstore(0, 7)
        push_u8(0x00),
        op(0x54), // v2 = sload(0)
        op(0x01), // v1 + v2
        push_u8(0x00),
        op(0x55),
        op(0x00),
    ];
    let mut storage_inputs = ExecInputs::with_calldata(Vec::new());
    storage_inputs
        .initial_storage
        .insert(U256::zero(), U256::from_u64(5));
    let (reference, _) = reference_and_ssa_trace(&items, &storage_inputs);
    assert_eq!(
        reference.storage.get(&U256::zero()),
        Some(&U256::from_u64(12))
    );

    // Keccak calls with identical operands separated by memory writes must stay distinct.
    let items = vec![
        push_u8(0x20),
        push_u8(0x00),
        op(0x20),
        push_u8(0x00),
        op(0x55),
        push_u8(0x01),
        push_u8(0x40),
        op(0x52),
        push_u8(0x20),
        push_u8(0x00),
        op(0x20),
        push_u8(0x00),
        op(0x55),
        op(0x00),
    ];
    let (_, program) = lift_assembly(&items);
    let keccak_vals: BTreeSet<SsaVal> = program
        .blocks
        .iter()
        .flat_map(|block| block.stmts.iter())
        .filter_map(|stmt| match stmt {
            SsaStmt::Assign(val, SsaOp::Keccak256(_, _)) => Some(*val),
            _ => None,
        })
        .collect();
    assert_eq!(
        keccak_vals.len(),
        2,
        "distinct keccak reads get fresh SSA values"
    );
}

fn build_diamond_chain(diamond_count: usize) -> Vec<u8> {
    let mut code = Vec::new();
    for _ in 0..diamond_count {
        let base = code.len();
        // 0: JUMPDEST
        // 1: PUSH1 0 (condition)
        // 3: PUSH2 true_pc
        // 6: JUMPI
        // 7: PUSH2 merge_pc
        // 10: JUMP
        // 11: true_pc: JUMPDEST
        // 12: merge_pc: JUMPDEST
        code.push(0x5b);
        code.push(0x60);
        code.push(0x00);
        let true_pc = base + 11;
        code.push(0x61);
        code.extend_from_slice(&(true_pc as u16).to_be_bytes());
        code.push(0x57);
        let merge_pc = base + 12;
        code.push(0x61);
        code.extend_from_slice(&(merge_pc as u16).to_be_bytes());
        code.push(0x56);
        code.push(0x5b);
        code.push(0x5b);
    }
    code.push(0x00);
    code
}

#[test]
fn adversarial_bombs_stack_limits_truncation_and_24kib_cfgs_are_bounded() {
    use std::time::{Duration, Instant};

    // 52-byte DUP1/ADD doubling bomb.
    let mut bomb = vec![0x60, 0x01];
    for _ in 0..25 {
        bomb.push(0x80);
        bomb.push(0x01);
    }
    assert_eq!(bomb.len(), 52);
    let start = Instant::now();
    let insns = disassemble(&bomb);
    let cfg = ControlFlowGraph::build(&insns);
    let program = lift_ssa(&insns, &cfg);
    let _ = render_program(&program);
    assert!(
        start.elapsed() < Duration::from_millis(200),
        "52-byte bomb exceeded latency budget"
    );
    assert_eq!(program.blocks.len(), 1);

    // Stack overflow above EVM's 1024-slot limit must halt cleanly and bound memory.
    let mut overflow_code = vec![0x5f];
    overflow_code.extend(std::iter::repeat_n(0x80u8, 2000));
    let insns = disassemble(&overflow_code);
    let cfg = ControlFlowGraph::build(&insns);
    let program = lift_ssa(&insns, &cfg);
    assert!(
        program
            .blocks
            .iter()
            .any(|block| block.stmts.iter().any(|stmt| {
                matches!(stmt, SsaStmt::Assign(_, SsaOp::Opaque("stack_overflow", _)))
            })),
        "stack overflow is marked as a side-effecting halt"
    );
    assert!(
        program
            .blocks
            .iter()
            .all(|block| block.exit_stack.len() <= MAX_STACK_DEPTH)
    );

    // Every truncated PUSH1..PUSH32 at EOF is zero-padded without panicking.
    for width in 1..=32u8 {
        let code = [0x5f + width, 0xaa];
        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        let first = lift_ssa(&insns, &cfg);
        let second = lift_ssa(&insns, &cfg);
        assert_eq!(first, second);
        let _ = render_program(&first);
    }

    // 24 KiB of JUMPDESTs: linear CFG chain that must not blow the dominator sets
    // or the recursive DFS / renderer stack.
    let chain = vec![0x5bu8; 24 * 1024];
    let chain_start = Instant::now();
    let insns = disassemble(&chain);
    let cfg = ControlFlowGraph::build(&insns);
    let program = lift_ssa(&insns, &cfg);
    let rendered = render_program(&program);
    let chain_elapsed = chain_start.elapsed();
    assert_eq!(program.blocks.len(), 24 * 1024);
    assert!(!rendered.is_empty());
    assert!(
        chain_elapsed < Duration::from_millis(200),
        "24 KiB JUMPDEST chain took {chain_elapsed:?}"
    );

    // 24 KiB single straight-line block of PUSH/POP pairs.
    let mut line = Vec::with_capacity(24 * 1024);
    while line.len() < 24 * 1024 {
        line.extend_from_slice(&[0x60, 0x01, 0x50]);
    }
    line.truncate(24 * 1024);
    let line_start = Instant::now();
    let insns = disassemble(&line);
    let cfg = ControlFlowGraph::build(&insns);
    let program = lift_ssa(&insns, &cfg);
    let _ = render_program(&program);
    let line_elapsed = line_start.elapsed();
    assert_eq!(program.blocks.len(), 1);
    assert!(
        line_elapsed < Duration::from_millis(200),
        "24 KiB straight-line block took {line_elapsed:?}"
    );

    // 24 KiB diamond CFG with thousands of blocks and structured branches.
    let diamonds = build_diamond_chain(24 * 1024 / 13);
    assert!(diamonds.len() <= 24 * 1024);
    let diamond_start = Instant::now();
    let insns = disassemble(&diamonds);
    let cfg = ControlFlowGraph::build(&insns);
    let program = lift_ssa(&insns, &cfg);
    let _ = render_program(&program);
    let diamond_elapsed = diamond_start.elapsed();
    assert!(program.blocks.len() > 7000);
    assert!(program.loops.is_empty());
    assert!(
        diamond_elapsed < Duration::from_millis(200),
        "24 KiB diamond CFG took {diamond_elapsed:?}"
    );
}
