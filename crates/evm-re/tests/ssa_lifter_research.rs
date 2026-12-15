//! Stage-3 research prototype: EVM stack-to-SSA lifting, phi synthesis,
//! algebraic simplification, dead-code elimination and control-flow structuring.
//!
//! This file is intentionally self-contained (zero new crate dependencies) so it can be
//! reviewed and promoted into `crates/evm-re/src/ssa/` in Wave 2 without touching Wave-1
//! source paths. It lifts `evm_re::{disasm, cfg}` output into a deterministic SSA IR.

use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::disasm::{Instruction, disassemble};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

const UNRESOLVED_TARGET: usize = usize::MAX;
const MAX_BLOCK_LIFTS: usize = 4096;
const MAX_PHI_SIMPLIFY_PASSES: usize = 64;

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
    Mod,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Lt,
    Gt,
    Eq,
}

impl BinOpKind {
    fn symbol(self) -> &'static str {
        match self {
            BinOpKind::Add => "+",
            BinOpKind::Sub => "-",
            BinOpKind::Mul => "*",
            BinOpKind::Div => "/",
            BinOpKind::Mod => "%",
            BinOpKind::And => "&",
            BinOpKind::Or => "|",
            BinOpKind::Xor => "^",
            BinOpKind::Shl => "<<",
            BinOpKind::Shr => ">>",
            BinOpKind::Lt => "<",
            BinOpKind::Gt => ">",
            BinOpKind::Eq => "==",
        }
    }

    fn eval(self, lhs: U256, rhs: U256) -> U256 {
        let bool_word = |v: bool| U256::from_u64(u64::from(v));
        match self {
            BinOpKind::Add => lhs.add(rhs),
            BinOpKind::Sub => lhs.sub(rhs),
            BinOpKind::Mul => lhs.mul(rhs),
            BinOpKind::Div => lhs.div_rem(rhs).0,
            BinOpKind::Mod => lhs.div_rem(rhs).1,
            BinOpKind::And => lhs.bit_and(rhs),
            BinOpKind::Or => lhs.bit_or(rhs),
            BinOpKind::Xor => lhs.bit_xor(rhs),
            BinOpKind::Shl => lhs.shl_n(rhs.shift_amount()),
            BinOpKind::Shr => lhs.shr_n(rhs.shift_amount()),
            BinOpKind::Lt => bool_word(lhs < rhs),
            BinOpKind::Gt => bool_word(lhs > rhs),
            BinOpKind::Eq => bool_word(lhs == rhs),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum SsaOp {
    Const(U256),
    Arg(usize),
    BinOp(BinOpKind, SsaVal, SsaVal),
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
            SsaOp::IsZero(a) | SsaOp::CallDataLoad(a) | SsaOp::SLoad(a) => vec![*a],
            SsaOp::Phi(entries) => entries.iter().map(|(_, value)| *value).collect(),
            SsaOp::Opaque(_, args) => args.clone(),
        }
    }

    fn is_pure(&self) -> bool {
        !matches!(self, SsaOp::Opaque(_, _))
    }

    fn map_operands(&mut self, f: &mut impl FnMut(SsaVal) -> SsaVal) {
        match self {
            SsaOp::Const(_) | SsaOp::Arg(_) | SsaOp::CallValue | SsaOp::Caller => {}
            SsaOp::BinOp(_, a, b) | SsaOp::Keccak256(a, b) => {
                *a = f(*a);
                *b = f(*b);
            }
            SsaOp::IsZero(a) | SsaOp::CallDataLoad(a) | SsaOp::SLoad(a) => {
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
        for ((block, _slot), (val, arg_index)) in &self.pads {
            if *block == block_pc {
                out.push(SsaStmt::Assign(*val, SsaOp::Arg(*arg_index)));
            }
        }
        for ((block, slot), val) in &self.phis {
            if *block == block_pc {
                let incoming = self
                    .phi_incoming
                    .get(&(*block, *slot))
                    .cloned()
                    .unwrap_or_default();
                out.push(SsaStmt::Assign(*val, SsaOp::Phi(incoming)));
            }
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
        self.stack.push(val);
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
            Some(SsaOp::BinOp(
                BinOpKind::Lt | BinOpKind::Gt | BinOpKind::Eq,
                _,
                _
            )) | Some(SsaOp::IsZero(_))
        )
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
                    BinOpKind::Div => {
                        if self.is_const_one(b) {
                            return Simplified::Val(a);
                        }
                        if self.is_const_zero(a) {
                            return Simplified::Op(SsaOp::Const(U256::zero()));
                        }
                    }
                    BinOpKind::Mod => {
                        if self.is_const_one(b) || self.is_const_zero(a) {
                            return Simplified::Op(SsaOp::Const(U256::zero()));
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
                    BinOpKind::Shl | BinOpKind::Shr => {
                        if self.is_const_zero(b) {
                            return Simplified::Val(a);
                        }
                        if self.is_const_zero(a) {
                            return Simplified::Op(SsaOp::Const(U256::zero()));
                        }
                    }
                    BinOpKind::Lt | BinOpKind::Gt => {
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
            BinOpKind::Shl | BinOpKind::Shr => (b, a),
            _ => (a, b),
        };
        let val = self.apply_op(SsaOp::BinOp(kind, lhs, rhs));
        self.stack.push(val);
    }

    fn resolve_jump_target(&self, dest: SsaVal, kind: EdgeKind) -> usize {
        if let Some(target) = self.const_val(dest).and_then(U256::as_usize) {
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
                self.stack.push(value);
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
            0x06 => self.lift_binop(BinOpKind::Mod),
            0x10 => self.lift_binop(BinOpKind::Lt),
            0x11 => self.lift_binop(BinOpKind::Gt),
            0x14 => self.lift_binop(BinOpKind::Eq),
            0x15 => {
                let value = self.pop();
                let out = self.apply_op(SsaOp::IsZero(value));
                self.stack.push(out);
            }
            0x16 => self.lift_binop(BinOpKind::And),
            0x17 => self.lift_binop(BinOpKind::Or),
            0x18 => self.lift_binop(BinOpKind::Xor),
            0x1b => self.lift_binop(BinOpKind::Shl),
            0x1c => self.lift_binop(BinOpKind::Shr),
            0x33 => self.push_op(SsaOp::Caller),
            0x34 => self.push_op(SsaOp::CallValue),
            0x35 => {
                let offset = self.pop();
                let out = self.apply_op(SsaOp::CallDataLoad(offset));
                self.stack.push(out);
            }
            0x20 => {
                let offset = self.pop();
                let size = self.pop();
                let out = self.apply_op(SsaOp::Keccak256(offset, size));
                self.stack.push(out);
            }
            0x51 => {
                let offset = self.pop();
                if let Some(c) = self.const_val(offset)
                    && let Some(value) = self.mem.get(&c.0).copied()
                {
                    self.stack.push(value);
                } else {
                    let out = self.apply_op(SsaOp::Opaque("mload", vec![offset]));
                    self.stack.push(out);
                }
            }
            0x52 => {
                let offset = self.pop();
                let value = self.pop();
                if let Some(c) = self.const_val(offset) {
                    self.mem.insert(c.0, value);
                }
                self.stmts.push(SsaStmt::MStore {
                    off: offset,
                    val: value,
                });
            }
            0x54 => {
                let slot = self.pop();
                let out = self.apply_op(SsaOp::SLoad(slot));
                self.stack.push(out);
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
                let t = if let Some(target) = self.const_val(dest).and_then(U256::as_usize) {
                    target
                } else if let Some(block) = self.cfg.blocks.get(&self.block_pc) {
                    block
                        .edges
                        .iter()
                        .find(|edge| edge.kind == EdgeKind::ConditionalJumpTrue)
                        .map_or(UNRESOLVED_TARGET, |edge| edge.target_pc)
                } else {
                    UNRESOLVED_TARGET
                };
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
                let outputs = usize::from(insn.opcode.outputs);
                let name = insn.opcode.name;
                for _ in 0..outputs {
                    let out = self.apply_op(SsaOp::Opaque(name, args.clone()));
                    self.stack.push(out);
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
            if self.lift_instruction(insn) {
                break;
            }
        }
        (self.stmts, self.stack)
    }
}

fn lift_block<'src>(
    ctx: &mut LiftContext,
    block_pc: usize,
    insns: &'src [Instruction],
    cfg: &'src ControlFlowGraph,
    input_stack: &[SsaVal],
) -> (Vec<SsaStmt>, Vec<SsaVal>) {
    let block = match cfg.blocks.get(&block_pc) {
        Some(block) => block,
        None => return (Vec::new(), input_stack.to_vec()),
    };
    let slice = &insns[block.insn_start..block.insn_end];
    let lifter = BlockLifter::new(ctx, block_pc, slice, cfg, input_stack);
    lifter.run()
}

// ---------------------------------------------------------------------------
// CFG helpers: RPO, predecessors, dominators and natural loops.
// ---------------------------------------------------------------------------

fn successors_of(cfg: &ControlFlowGraph, block_pc: usize) -> Vec<usize> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    if let Some(block) = cfg.blocks.get(&block_pc) {
        for edge in &block.edges {
            if cfg.blocks.contains_key(&edge.target_pc) && seen.insert(edge.target_pc) {
                out.push(edge.target_pc);
            }
        }
    }
    out
}

fn reachable_rpo(cfg: &ControlFlowGraph, entry_pc: usize) -> Vec<usize> {
    let mut visited = BTreeSet::new();
    let mut order = Vec::new();
    fn visit(
        cfg: &ControlFlowGraph,
        pc: usize,
        visited: &mut BTreeSet<usize>,
        order: &mut Vec<usize>,
    ) {
        if !cfg.blocks.contains_key(&pc) || !visited.insert(pc) {
            return;
        }
        for succ in successors_of(cfg, pc) {
            visit(cfg, succ, visited, order);
        }
        order.push(pc);
    }
    visit(cfg, entry_pc, &mut visited, &mut order);
    order.reverse();
    order
}

fn predecessors_map(cfg: &ControlFlowGraph, rpo: &[usize]) -> BTreeMap<usize, Vec<usize>> {
    let reachable: BTreeSet<usize> = rpo.iter().copied().collect();
    let mut preds: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for &pc in rpo {
        preds.entry(pc).or_default();
    }
    for &pred in rpo {
        for succ in successors_of(cfg, pred) {
            if reachable.contains(&succ) {
                let entry = preds.entry(succ).or_default();
                if !entry.contains(&pred) {
                    entry.push(pred);
                }
            }
        }
    }
    for list in preds.values_mut() {
        list.sort_unstable();
    }
    preds
}

fn compute_dominators(
    rpo: &[usize],
    preds: &BTreeMap<usize, Vec<usize>>,
    entry_pc: usize,
) -> BTreeMap<usize, BTreeSet<usize>> {
    let all: BTreeSet<usize> = rpo.iter().copied().collect();
    let mut dom: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for &pc in rpo {
        if pc == entry_pc {
            let mut set = BTreeSet::new();
            set.insert(pc);
            dom.insert(pc, set);
        } else {
            dom.insert(pc, all.clone());
        }
    }
    let mut changed = true;
    while changed {
        changed = false;
        for &pc in rpo {
            if pc == entry_pc {
                continue;
            }
            let pc_preds = preds.get(&pc).cloned().unwrap_or_default();
            let mut iter = pc_preds.iter();
            let mut new_set = match iter.next() {
                Some(first) => dom.get(first).cloned().unwrap_or_default(),
                None => BTreeSet::new(),
            };
            for pred in iter {
                if let Some(pred_dom) = dom.get(pred) {
                    new_set = new_set.intersection(pred_dom).copied().collect();
                }
            }
            new_set.insert(pc);
            if dom.get(&pc) != Some(&new_set) {
                dom.insert(pc, new_set);
                changed = true;
            }
        }
    }
    dom
}

fn detect_loops(
    rpo: &[usize],
    preds: &BTreeMap<usize, Vec<usize>>,
    dom: &BTreeMap<usize, BTreeSet<usize>>,
) -> Vec<LoopInfo> {
    let mut back_edges: BTreeMap<usize, Vec<(usize, usize)>> = BTreeMap::new();
    // Build successor lists from predecessors for a canonical forward traversal.
    let mut succs: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (&target, sources) in preds {
        for &src in sources {
            succs.entry(src).or_default().push(target);
        }
    }
    for &src in rpo {
        if let Some(targets) = succs.get(&src) {
            for &header in targets {
                if dom
                    .get(&src)
                    .is_some_and(|dominators| dominators.contains(&header))
                {
                    back_edges.entry(header).or_default().push((src, header));
                }
            }
        }
    }

    let mut loops = Vec::new();
    for (header, edges) in back_edges {
        let mut body = BTreeSet::new();
        body.insert(header);
        let mut queue = VecDeque::new();
        for (latch, _) in &edges {
            if body.insert(*latch) {
                queue.push_back(*latch);
            }
        }
        while let Some(node) = queue.pop_front() {
            if let Some(node_preds) = preds.get(&node) {
                for &pred in node_preds {
                    if body.insert(pred) {
                        queue.push_back(pred);
                    }
                }
            }
        }
        loops.push(LoopInfo {
            header,
            back_edges: edges,
            body,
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
        if subst.is_empty() && fold_to_const.is_empty() {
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
        if !subst.is_empty() {
            apply_global_subst(blocks, &subst);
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
    let entry_pc = if cfg.blocks.contains_key(&0) {
        0
    } else {
        *cfg.blocks.keys().next().unwrap_or(&0)
    };
    let rpo = reachable_rpo(cfg, entry_pc);
    let rank: BTreeMap<usize, usize> = rpo.iter().enumerate().map(|(idx, &pc)| (pc, idx)).collect();
    let preds_map = predecessors_map(cfg, &rpo);
    let mut ctx = LiftContext::new();
    let mut block_in_stacks: BTreeMap<usize, Vec<SsaVal>> = BTreeMap::new();
    let mut edge_stacks: BTreeMap<(usize, usize), Vec<SsaVal>> = BTreeMap::new();
    let mut lifted: BTreeMap<usize, (Vec<SsaStmt>, Vec<SsaVal>)> = BTreeMap::new();
    let mut pending: BTreeSet<(usize, usize)> = BTreeSet::new();
    block_in_stacks.insert(entry_pc, Vec::new());
    pending.insert((rank.get(&entry_pc).copied().unwrap_or(0), entry_pc));
    let mut lifts = 0usize;

    while let Some(item) = pending.iter().next().copied() {
        pending.remove(&item);
        let pc = item.1;
        if lifts >= MAX_BLOCK_LIFTS {
            break;
        }
        lifts += 1;
        let input_stack = block_in_stacks.get(&pc).cloned().unwrap_or_default();
        let (body_stmts, exit_stack) = lift_block(&mut ctx, pc, insns, cfg, &input_stack);
        let mut stmts = ctx.head_stmts(pc);
        stmts.extend(body_stmts);
        lifted.insert(pc, (stmts, exit_stack.clone()));

        let succs = successors_of(cfg, pc);
        for succ in succs {
            let previous = edge_stacks.insert((succ, pc), exit_stack.clone());
            let mut dirty = previous.as_ref() != Some(&exit_stack);
            let max_depth = {
                let mut depth = 0usize;
                for pred in preds_map.get(&succ).into_iter().flatten() {
                    if let Some(stack) = edge_stacks.get(&(succ, *pred)) {
                        depth = depth.max(stack.len());
                    }
                }
                depth
            };
            let mut merged_stack = Vec::with_capacity(max_depth);
            for slot in 0..max_depth {
                let mut incoming: Vec<(usize, SsaVal)> = Vec::new();
                for &pred in preds_map.get(&succ).into_iter().flatten() {
                    if let Some(stack) = edge_stacks.get(&(succ, pred)) {
                        let value = if slot < stack.len() {
                            stack[slot]
                        } else {
                            dirty = true;
                            ctx.pad_for(succ, slot)
                        };
                        incoming.push((pred, value));
                    }
                }
                let first = incoming.first().map(|(_, value)| *value);
                let all_same = match first {
                    Some(first_val) => incoming.iter().all(|(_, value)| *value == first_val),
                    None => true,
                };
                let merged = if let Some(phi_val) = ctx.phis.get(&(succ, slot)).copied() {
                    let old = ctx.phi_incoming.get(&(succ, slot)).cloned();
                    if old.as_ref() != Some(&incoming) {
                        dirty = true;
                    }
                    ctx.phi_incoming.insert((succ, slot), incoming.clone());
                    ctx.defs.insert(phi_val, SsaOp::Phi(incoming));
                    phi_val
                } else if all_same {
                    first.unwrap_or_else(|| ctx.pad_for(succ, slot))
                } else {
                    let phi_val = ctx.phi_for(succ, slot);
                    ctx.phi_incoming.insert((succ, slot), incoming.clone());
                    ctx.defs.insert(phi_val, SsaOp::Phi(incoming));
                    dirty = true;
                    phi_val
                };
                merged_stack.push(merged);
            }
            let old_stack = block_in_stacks.get(&succ);
            if old_stack != Some(&merged_stack) {
                block_in_stacks.insert(succ, merged_stack);
                dirty = true;
            }
            if dirty && let Some(rank) = rank.get(&succ).copied() {
                pending.insert((rank, succ));
            }
        }
    }

    let mut blocks: Vec<SsaBlock> = Vec::new();
    for &pc in &rpo {
        let Some((stmts, exit_stack)) = lifted.remove(&pc) else {
            continue;
        };
        blocks.push(SsaBlock {
            start_pc: pc,
            predecessors: preds_map.get(&pc).cloned().unwrap_or_default(),
            successors: successors_of(cfg, pc),
            stmts,
            exit_stack,
        });
    }

    simplify_trivial_phis(&mut blocks);
    run_dce(&mut blocks);
    let defs = rebuild_defs(&blocks);
    let dom = compute_dominators(&rpo, &preds_map, entry_pc);
    let loops = detect_loops(&rpo, &preds_map, &dom);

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
                    .map(|(pred, val)| format!("bb{pred}: {}", self.val(*val)))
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

fn find_diamond_merge(program: &LiftedProgram, t: usize, f: usize) -> Option<usize> {
    if t == f || t == UNRESOLVED_TARGET || f == UNRESOLVED_TARGET {
        return None;
    }
    let block_map: BTreeMap<usize, &SsaBlock> = program
        .blocks
        .iter()
        .map(|block| (block.start_pc, block))
        .collect();
    let tb = block_map.get(&t)?;
    let fb = block_map.get(&f)?;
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

struct RenderState<'a> {
    program: &'a LiftedProgram,
    formatter: Formatter<'a>,
    blocks: BTreeMap<usize, &'a SsaBlock>,
    rendered: BTreeSet<usize>,
    out: String,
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
        let _ = out_instructions;
        if stop.contains(&pc) || self.rendered.contains(&pc) || pc == UNRESOLVED_TARGET {
            return;
        }
        let Some(block) = self.blocks.get(&pc).copied() else {
            return;
        };
        if let Some(loop_info) = self.program.loops.iter().find(|info| info.header == pc)
            && !active_headers.contains(&pc)
        {
            self.emit_loop(loop_info, depth, stop, active_headers);
            return;
        }
        self.rendered.insert(pc);
        self.line(depth, &format!("bb{pc}:"));

        if let Some((cond, t, f)) = branch_targets(block)
            && let Some(merge) = find_diamond_merge(self.program, t, f)
        {
            self.emit_stmts(depth + 1, block, true);
            let cond_text = self.formatter.val(cond);
            self.line(depth, &format!("if ({cond_text}) {{"));
            let mut branch_stop = stop.clone();
            branch_stop.insert(merge);
            self.rendered.insert(t);
            self.emit_region_body(t, depth + 1, &branch_stop, active_headers);
            self.line(depth, "} else {");
            self.rendered.insert(f);
            self.emit_region_body(f, depth + 1, &branch_stop, active_headers);
            self.line(depth, "}");
            self.emit_region(merge, depth, stop, active_headers, out_instructions);
            return;
        }

        self.emit_stmts(depth + 1, block, false);
        let mut next_candidates = Vec::new();
        if let Some((_, t, f)) = branch_targets(block) {
            next_candidates.push(f);
            next_candidates.push(t);
        } else {
            next_candidates.extend(block.successors.iter().copied());
        }
        for succ in next_candidates {
            if !stop.contains(&succ) && !self.rendered.contains(&succ) {
                self.emit_region(succ, depth, stop, active_headers, out_instructions);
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
        let Some(block) = self.blocks.get(&header).copied() else {
            return;
        };
        self.rendered.insert(header);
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
            if let Some(node_block) = self.blocks.get(&node) {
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
            && !self.rendered.contains(&exit)
        {
            let mut dummy = String::new();
            self.emit_region(exit, depth, stop, active_headers, &mut dummy);
        }
    }
}

fn render_program(program: &LiftedProgram) -> String {
    let blocks: BTreeMap<usize, &SsaBlock> = program
        .blocks
        .iter()
        .map(|block| (block.start_pc, block))
        .collect();
    let mut state = RenderState {
        program,
        formatter: Formatter {
            defs: &program.defs,
        },
        blocks,
        rendered: BTreeSet::new(),
        out: String::new(),
    };
    let stop = BTreeSet::new();
    let active = BTreeSet::new();
    let mut dummy = String::new();
    state.emit_region(program.entry_pc, 0, &stop, &active, &mut dummy);
    for block in &program.blocks {
        if !state.rendered.contains(&block.start_pc) {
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
