//! Stage-3 research prototype: a lightweight, deterministic composite
//! interval/bitmask/equality abstract interpreter for EVM CFG feasibility.
//!
//! This file is intentionally standalone (test-only) so the prototype stays
//! conflict-free with Wave-1 library work. It reuses the public `disasm`/`cfg`
//! APIs to run sound branch-condition refinement, contradiction detection,
//! join, and loop widening over 256-bit EVM words.

#![allow(clippy::needless_range_loop)]

use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::disasm::{Instruction, disassemble};
use evm_re::selector::analyze_dispatch_and_events;
use serde::Serialize;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

// ---------------------------------------------------------------------------
// Minimal 256-bit unsigned integer (little-endian limbs, EVM wrap-around ops).
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Default, Hash, PartialEq, Eq)]
struct U256([u64; 4]);

impl U256 {
    const ZERO: Self = Self([0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0]);
    const MAX: Self = Self([u64::MAX; 4]);

    fn from_u64(v: u64) -> Self {
        Self([v, 0, 0, 0])
    }

    fn from_be_bytes(bytes: [u8; 32]) -> Self {
        let mut limbs = [0u64; 4];
        for i in 0..4 {
            let off = (3 - i) * 8;
            let mut b = [0u8; 8];
            b.copy_from_slice(&bytes[off..off + 8]);
            limbs[i] = u64::from_be_bytes(b);
        }
        Self(limbs)
    }

    fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            let off = (3 - i) * 8;
            out[off..off + 8].copy_from_slice(&self.0[i].to_be_bytes());
        }
        out
    }

    fn is_zero(self) -> bool {
        self.0 == [0, 0, 0, 0]
    }

    fn bit(self, i: u32) -> bool {
        if i >= 256 {
            return false;
        }
        let limb = (i / 64) as usize;
        let shift = i % 64;
        ((self.0[limb] >> shift) & 1) != 0
    }

    fn set_bit(&mut self, i: u32) {
        if i < 256 {
            let limb = (i / 64) as usize;
            let shift = i % 64;
            self.0[limb] |= 1u64 << shift;
        }
    }

    fn low_bits(n: u32) -> Self {
        if n == 0 {
            return Self::ZERO;
        }
        if n >= 256 {
            return Self::MAX;
        }
        let mut out = Self::ZERO;
        for i in 0..n {
            out.set_bit(i);
        }
        out
    }

    fn pow2(n: u32) -> Self {
        let mut out = Self::ZERO;
        if n < 256 {
            out.set_bit(n);
        }
        out
    }

    fn mask_bits(n: u32) -> Self {
        Self::low_bits(n)
    }

    fn not(self) -> Self {
        Self([!self.0[0], !self.0[1], !self.0[2], !self.0[3]])
    }

    fn bitand(self, rhs: Self) -> Self {
        Self([
            self.0[0] & rhs.0[0],
            self.0[1] & rhs.0[1],
            self.0[2] & rhs.0[2],
            self.0[3] & rhs.0[3],
        ])
    }

    fn bitor(self, rhs: Self) -> Self {
        Self([
            self.0[0] | rhs.0[0],
            self.0[1] | rhs.0[1],
            self.0[2] | rhs.0[2],
            self.0[3] | rhs.0[3],
        ])
    }

    fn bitxor(self, rhs: Self) -> Self {
        Self([
            self.0[0] ^ rhs.0[0],
            self.0[1] ^ rhs.0[1],
            self.0[2] ^ rhs.0[2],
            self.0[3] ^ rhs.0[3],
        ])
    }

    fn overflowing_add(self, rhs: Self) -> (Self, bool) {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let sum = self.0[i] as u128 + rhs.0[i] as u128 + carry;
            out[i] = sum as u64;
            carry = sum >> 64;
        }
        (Self(out), carry != 0)
    }

    fn checked_add(self, rhs: Self) -> Option<Self> {
        let (v, overflow) = self.overflowing_add(rhs);
        if overflow { None } else { Some(v) }
    }

    fn wrapping_add(self, rhs: Self) -> Self {
        self.overflowing_add(rhs).0
    }

    fn overflowing_sub(self, rhs: Self) -> (Self, bool) {
        let mut out = [0u64; 4];
        let mut borrow = 0u128;
        for i in 0..4 {
            let lhs = self.0[i] as u128;
            let sub = rhs.0[i] as u128 + borrow;
            if lhs >= sub {
                out[i] = (lhs - sub) as u64;
                borrow = 0;
            } else {
                out[i] = ((1u128 << 64) + lhs - sub) as u64;
                borrow = 1;
            }
        }
        (Self(out), borrow != 0)
    }

    fn checked_sub(self, rhs: Self) -> Option<Self> {
        let (v, borrow) = self.overflowing_sub(rhs);
        if borrow { None } else { Some(v) }
    }

    fn wrapping_sub(self, rhs: Self) -> Self {
        self.overflowing_sub(rhs).0
    }

    fn wrapping_mul(self, rhs: Self) -> Self {
        let mut out = [0u64; 4];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..(4 - i) {
                let prod = self.0[i] as u128 * rhs.0[j] as u128 + out[i + j] as u128 + carry;
                out[i + j] = prod as u64;
                carry = prod >> 64;
            }
        }
        Self(out)
    }

    fn div_rem(self, rhs: Self) -> Option<(Self, Self)> {
        if rhs.is_zero() {
            return None;
        }
        let mut q = Self::ZERO;
        let mut r = Self::ZERO;
        for i in (0..256).rev() {
            r = r.shl(1);
            if self.bit(i) {
                r.0[0] |= 1;
            }
            if r >= rhs {
                r = r.wrapping_sub(rhs);
                q.set_bit(i);
            }
        }
        Some((q, r))
    }

    fn shl(self, shift: u32) -> Self {
        if shift >= 256 {
            return Self::ZERO;
        }
        if shift == 0 {
            return self;
        }
        let limb_shift = (shift / 64) as usize;
        let bit_shift = shift % 64;
        let mut out = [0u64; 4];
        for i in limb_shift..4 {
            let src = i - limb_shift;
            out[i] = self.0[src] << bit_shift;
            if bit_shift > 0 && src > 0 {
                out[i] |= self.0[src - 1] >> (64 - bit_shift);
            }
        }
        Self(out)
    }

    fn shr(self, shift: u32) -> Self {
        if shift >= 256 {
            return Self::ZERO;
        }
        if shift == 0 {
            return self;
        }
        let limb_shift = (shift / 64) as usize;
        let bit_shift = shift % 64;
        let mut out = [0u64; 4];
        for i in 0..(4 - limb_shift) {
            let src = i + limb_shift;
            out[i] = self.0[src] >> bit_shift;
            if bit_shift > 0 && src + 1 < 4 {
                out[i] |= self.0[src + 1] << (64 - bit_shift);
            }
        }
        Self(out)
    }

    fn hex(self) -> String {
        format!("0x{}", hex::encode(self.to_be_bytes()))
    }
}

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for U256 {
    fn cmp(&self, other: &Self) -> Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&other.0[i]) {
                Ordering::Equal => continue,
                ord => return ord,
            }
        }
        Ordering::Equal
    }
}
impl fmt::Debug for U256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.hex())
    }
}
impl fmt::Display for U256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.hex())
    }
}

// ---------------------------------------------------------------------------
// Composite abstract domain: known bits + unsigned interval + symbolic facts.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum SymId {
    Caller,
    Origin,
    Address,
    CallValue,
    CallDataSize,
    CodeSize,
    GasPrice,
    ChainId,
    Number,
    Timestamp,
    SelfBalance,
    Coinbase,
    CallDataLoad(Option<U256>),
    ShiftRight { shift: u32, value: Box<SymId> },
    ShiftLeft { shift: u32, value: Box<SymId> },
    BitAnd { mask: U256, value: Box<SymId> },
    AddConst { value: Box<SymId>, delta: U256 },
    SubConst { value: Box<SymId>, delta: U256 },
}

impl SymId {
    fn wrapped(&self) -> Self {
        self.clone()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum SymFact {
    Eq(SymId, U256),
    Neq(SymId, U256),
    EqSym(SymId, SymId),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AndSource {
    source_sym: Option<SymId>,
    mask: U256,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AbsVal {
    known_zeros: U256,
    known_ones: U256,
    min: U256,
    max: U256,
    sym: Option<SymId>,
    eq_const: Option<U256>,
    neq_const: BTreeSet<U256>,
    eq_syms: BTreeSet<SymId>,
    and_source: Option<AndSource>,
    bottom: bool,
}

impl AbsVal {
    fn bottom() -> Self {
        let mut v = Self::top();
        v.bottom = true;
        v
    }

    fn top() -> Self {
        Self {
            known_zeros: U256::ZERO,
            known_ones: U256::ZERO,
            min: U256::ZERO,
            max: U256::MAX,
            sym: None,
            eq_const: None,
            neq_const: BTreeSet::new(),
            eq_syms: BTreeSet::new(),
            and_source: None,
            bottom: false,
        }
    }

    fn exact(k: U256) -> Self {
        Self {
            known_zeros: k.not(),
            known_ones: k,
            min: k,
            max: k,
            sym: None,
            eq_const: Some(k),
            neq_const: BTreeSet::new(),
            eq_syms: BTreeSet::new(),
            and_source: None,
            bottom: false,
        }
    }

    fn boolean() -> Self {
        Self {
            known_zeros: U256::MAX.bitxor(U256::ONE),
            known_ones: U256::ZERO,
            min: U256::ZERO,
            max: U256::ONE,
            sym: None,
            eq_const: None,
            neq_const: BTreeSet::new(),
            eq_syms: BTreeSet::new(),
            and_source: None,
            bottom: false,
        }
    }

    fn is_bottom(&self) -> bool {
        self.bottom
    }

    fn is_zero(&self) -> bool {
        !self.bottom && self.max.is_zero()
    }

    fn is_nonzero(&self) -> bool {
        !self.bottom
            && (self.min > U256::ZERO
                || self.known_ones != U256::ZERO
                || self.eq_const.is_some_and(|v| !v.is_zero()))
    }

    fn exact_const(&self) -> Option<U256> {
        if self.bottom {
            None
        } else if self.min == self.max {
            Some(self.min)
        } else {
            None
        }
    }

    fn numeric(&self) -> Self {
        let mut v = self.clone();
        v.sym = None;
        v.eq_syms.clear();
        v.and_source = None;
        v
    }

    fn may_equal(&self, k: U256) -> bool {
        if self.bottom {
            return false;
        }
        if k < self.min || k > self.max {
            return false;
        }
        if self.known_zeros.bitand(k) != U256::ZERO {
            return false;
        }
        if self.known_ones.bitand(k) != self.known_ones {
            return false;
        }
        if let Some(e) = self.eq_const
            && e != k
        {
            return false;
        }
        !self.neq_const.contains(&k)
    }

    fn normalize(mut self) -> Self {
        if self.bottom {
            return self;
        }
        loop {
            if self.known_zeros.bitand(self.known_ones) != U256::ZERO {
                return Self::bottom();
            }
            if self.min > self.max {
                return Self::bottom();
            }
            // Known bits bound the numeric range: forced ones give a lower bound,
            // all non-forced-zero bits give an upper bound.
            let forced_min = self.known_ones;
            let allowed_max = self.known_zeros.not();
            if self.min < forced_min {
                self.min = forced_min;
            }
            if self.max > allowed_max {
                self.max = allowed_max;
            }
            if self.min > self.max {
                return Self::bottom();
            }
            if let Some(e) = self.eq_const {
                if e < self.min
                    || e > self.max
                    || e.bitand(self.known_zeros) != U256::ZERO
                    || e.bitand(self.known_ones) != self.known_ones
                    || self.neq_const.contains(&e)
                {
                    return Self::bottom();
                }
                self.min = e;
                self.max = e;
                self.known_zeros = e.not();
                self.known_ones = e;
            }
            if self.min == self.max {
                let e = self.min;
                if e.bitand(self.known_zeros) != U256::ZERO
                    || e.bitand(self.known_ones) != self.known_ones
                    || self.neq_const.contains(&e)
                {
                    return Self::bottom();
                }
                self.known_zeros = e.not();
                self.known_ones = e;
                self.eq_const = Some(e);
                break;
            }
            let mut changed = false;
            let neqs: Vec<U256> = self.neq_const.iter().copied().collect();
            for n in neqs {
                if self.min == n {
                    if self.min == self.max {
                        return Self::bottom();
                    }
                    self.min = self.min.checked_add(U256::ONE).unwrap_or(U256::MAX);
                    changed = true;
                }
                if self.max == n {
                    if self.min == self.max {
                        return Self::bottom();
                    }
                    self.max = self.max.checked_sub(U256::ONE).unwrap_or(U256::ZERO);
                    changed = true;
                }
                if self.min > self.max {
                    return Self::bottom();
                }
            }
            if !changed {
                break;
            }
        }
        if self.min != self.max {
            self.eq_const = None;
        }
        self
    }

    /// Intersect this value's constraints with another constraint (lattice meet).
    fn constrain(&self, other: &AbsVal) -> AbsVal {
        if self.bottom || other.bottom {
            return AbsVal::bottom();
        }
        let mut r = self.clone();
        r.known_zeros = r.known_zeros.bitor(other.known_zeros);
        r.known_ones = r.known_ones.bitor(other.known_ones);
        if other.min > r.min {
            r.min = other.min;
        }
        if other.max < r.max {
            r.max = other.max;
        }
        r.neq_const.extend(other.neq_const.iter().copied());
        r.eq_syms.extend(other.eq_syms.iter().cloned());
        match (r.eq_const, other.eq_const) {
            (Some(a), Some(b)) if a != b => return AbsVal::bottom(),
            (None, Some(b)) => r.eq_const = Some(b),
            _ => {}
        }
        if r.sym.is_none() {
            r.sym = other.sym.clone();
        }
        if r.and_source.is_none() {
            r.and_source = other.and_source.clone();
        }
        r.normalize()
    }

    /// Sound over-approximating join (lattice join).
    fn join(&self, other: &AbsVal) -> AbsVal {
        if self.bottom {
            return other.clone();
        }
        if other.bottom {
            return self.clone();
        }
        let mut r = AbsVal {
            known_zeros: self.known_zeros.bitand(other.known_zeros),
            known_ones: self.known_ones.bitand(other.known_ones),
            min: if self.min < other.min {
                self.min
            } else {
                other.min
            },
            max: if self.max > other.max {
                self.max
            } else {
                other.max
            },
            sym: if self.sym == other.sym {
                self.sym.clone()
            } else {
                None
            },
            eq_const: if self.eq_const == other.eq_const {
                self.eq_const
            } else {
                None
            },
            neq_const: self
                .neq_const
                .intersection(&other.neq_const)
                .copied()
                .collect(),
            eq_syms: self.eq_syms.intersection(&other.eq_syms).cloned().collect(),
            and_source: if self.and_source == other.and_source {
                self.and_source.clone()
            } else {
                None
            },
            bottom: false,
        };
        // If the hull is a singleton, restore exact known bits.
        if r.min == r.max {
            let e = r.min;
            r.known_zeros = e.not();
            r.known_ones = e;
            r.eq_const = Some(e);
        }
        r.normalize()
    }

    /// Sound widening operator: interval growth snaps to 0 / MAX, facts drop.
    fn widen(&self, new: &AbsVal) -> AbsVal {
        if self.bottom {
            return new.clone();
        }
        if new.bottom {
            return self.clone();
        }
        let mut r = self.join(new);
        if r.bottom {
            return r;
        }
        r.min = if new.min < self.min {
            U256::ZERO
        } else {
            self.min
        };
        r.max = if new.max > self.max {
            U256::MAX
        } else {
            self.max
        };
        if r.min > r.max {
            r.min = U256::ZERO;
            r.max = U256::MAX;
        }
        // Widening drops relational facts so each bound can change only finitely many times.
        r.sym = if self.sym == new.sym {
            self.sym.clone()
        } else {
            None
        };
        r.eq_const = if self.eq_const == new.eq_const {
            self.eq_const
        } else {
            None
        };
        r.and_source = None;
        r.normalize()
    }

    // ---- Domain constructors / known-bit and interval transfer functions ----

    fn add(&self, other: &AbsVal) -> AbsVal {
        if self.bottom || other.bottom {
            return AbsVal::bottom();
        }
        if let Some(z) = self.exact_const()
            && z.is_zero()
        {
            return other.clone();
        }
        if let Some(z) = other.exact_const()
            && z.is_zero()
        {
            return self.clone();
        }
        if let (Some(a), Some(b)) = (self.exact_const(), other.exact_const()) {
            return AbsVal::exact(a.wrapping_add(b));
        }
        let mut out = AbsVal::top();
        let min_sum = self.min.checked_add(other.min);
        let max_sum = self.max.checked_add(other.max);
        match (min_sum, max_sum) {
            // No modular wrap is possible, so the interval transfer is exact.
            (Some(lo), Some(hi)) => {
                out.min = lo;
                out.max = hi;
            }
            // Wrap-around is possible: keep the full 256-bit hull. Never prune
            // `x + 1 == 0` when `x` may be `U256::MAX`.
            _ => {
                out.min = U256::ZERO;
                out.max = U256::MAX;
            }
        }
        if let Some(sym) = self.sym.clone()
            && let Some(delta) = other.exact_const()
        {
            out.sym = Some(SymId::AddConst {
                value: Box::new(sym),
                delta,
            });
        } else if let Some(sym) = other.sym.clone()
            && let Some(delta) = self.exact_const()
        {
            out.sym = Some(SymId::AddConst {
                value: Box::new(sym),
                delta,
            });
        }
        out.normalize()
    }

    fn sub(&self, other: &AbsVal) -> AbsVal {
        if self.bottom || other.bottom {
            return AbsVal::bottom();
        }
        if let Some(z) = other.exact_const()
            && z.is_zero()
        {
            return self.clone();
        }
        if let (Some(a), Some(b)) = (self.exact_const(), other.exact_const()) {
            return AbsVal::exact(a.wrapping_sub(b));
        }
        let mut out = AbsVal::top();
        if self.min >= other.max {
            // No unsigned underflow is possible.
            let lo = self.min.wrapping_sub(other.max);
            let hi = self.max.wrapping_sub(other.min);
            out.min = lo;
            out.max = hi;
        }
        if let Some(sym) = self.sym.clone()
            && let Some(delta) = other.exact_const()
        {
            out.sym = Some(SymId::SubConst {
                value: Box::new(sym),
                delta,
            });
        }
        out.normalize()
    }

    fn mul(&self, other: &AbsVal) -> AbsVal {
        if self.bottom || other.bottom {
            return AbsVal::bottom();
        }
        if self.exact_const() == Some(U256::ZERO) || other.exact_const() == Some(U256::ZERO) {
            return AbsVal::exact(U256::ZERO);
        }
        if self.exact_const() == Some(U256::ONE) {
            return other.clone();
        }
        if other.exact_const() == Some(U256::ONE) {
            return self.clone();
        }
        if let (Some(a), Some(b)) = (self.exact_const(), other.exact_const()) {
            return AbsVal::exact(a.wrapping_mul(b));
        }
        AbsVal::top()
    }

    fn div(&self, other: &AbsVal) -> AbsVal {
        if self.bottom || other.bottom {
            return AbsVal::bottom();
        }
        if other.exact_const() == Some(U256::ZERO) {
            return AbsVal::exact(U256::ZERO);
        }
        if let (Some(a), Some(b)) = (self.exact_const(), other.exact_const()) {
            return match a.div_rem(b) {
                Some((q, _)) => AbsVal::exact(q),
                None => AbsVal::exact(U256::ZERO),
            };
        }
        if self.exact_const() == Some(U256::ZERO) {
            return AbsVal::exact(U256::ZERO);
        }
        if other.min > U256::ZERO && self.max < other.min {
            return AbsVal::exact(U256::ZERO);
        }
        AbsVal::top()
    }

    fn modulo(&self, other: &AbsVal) -> AbsVal {
        if self.bottom || other.bottom {
            return AbsVal::bottom();
        }
        if other.exact_const() == Some(U256::ZERO) {
            return AbsVal::exact(U256::ZERO);
        }
        if let (Some(a), Some(b)) = (self.exact_const(), other.exact_const()) {
            return match a.div_rem(b) {
                Some((_, r)) => AbsVal::exact(r),
                None => AbsVal::exact(U256::ZERO),
            };
        }
        if let Some(d) = other.exact_const() {
            let mut out = self.clone();
            out.sym = None;
            out.eq_const = None;
            out.neq_const.clear();
            out.and_source = None;
            out.min = U256::ZERO;
            out.max = d.wrapping_sub(U256::ONE);
            out.known_zeros = U256::ZERO;
            out.known_ones = U256::ZERO;
            return out.normalize();
        }
        AbsVal::top()
    }

    fn bit_and(&self, other: &AbsVal) -> AbsVal {
        if self.bottom || other.bottom {
            return AbsVal::bottom();
        }
        if let (Some(a), Some(b)) = (self.exact_const(), other.exact_const()) {
            return AbsVal::exact(a.bitand(b));
        }
        let mut out = AbsVal::top();
        out.known_zeros = self.known_zeros.bitor(other.known_zeros);
        out.known_ones = self.known_ones.bitand(other.known_ones);
        out.max = if self.max < other.max {
            self.max
        } else {
            other.max
        };
        out.min = U256::ZERO;
        let mask = self.exact_const().or_else(|| other.exact_const());
        let sym = self.sym.clone().or_else(|| other.sym.clone());
        if let Some(mask) = mask
            && let Some(sym) = sym.clone()
        {
            out.sym = Some(SymId::BitAnd {
                mask,
                value: Box::new(sym.wrapped()),
            });
            out.and_source = Some(AndSource {
                source_sym: Some(sym),
                mask,
            });
        }
        out.normalize()
    }

    fn bit_or(&self, other: &AbsVal) -> AbsVal {
        if self.bottom || other.bottom {
            return AbsVal::bottom();
        }
        if let (Some(a), Some(b)) = (self.exact_const(), other.exact_const()) {
            return AbsVal::exact(a.bitor(b));
        }
        let mut out = AbsVal::top();
        out.known_zeros = self.known_zeros.bitand(other.known_zeros);
        out.known_ones = self.known_ones.bitor(other.known_ones);
        let min_lo = if self.min > other.min {
            self.min
        } else {
            other.min
        };
        out.min = min_lo;
        out.max = U256::MAX;
        out.normalize()
    }

    fn bit_xor(&self, other: &AbsVal) -> AbsVal {
        if self.bottom || other.bottom {
            return AbsVal::bottom();
        }
        if let (Some(a), Some(b)) = (self.exact_const(), other.exact_const()) {
            return AbsVal::exact(a.bitxor(b));
        }
        let mut out = AbsVal::top();
        let known_self = self.known_zeros.bitor(self.known_ones);
        let known_other = other.known_zeros.bitor(other.known_ones);
        let _both_known = known_self.bitand(known_other);
        out.known_ones = self
            .known_ones
            .bitand(other.known_zeros)
            .bitor(self.known_zeros.bitand(other.known_ones));
        out.known_zeros = self
            .known_zeros
            .bitand(other.known_zeros)
            .bitor(self.known_ones.bitand(other.known_ones));
        out.normalize()
    }

    fn bit_not(&self) -> AbsVal {
        if self.bottom {
            return self.clone();
        }
        if let Some(a) = self.exact_const() {
            return AbsVal::exact(a.not());
        }
        let mut out = AbsVal::top();
        out.known_ones = self.known_zeros;
        out.known_zeros = self.known_ones;
        out.min = self.max.not();
        out.max = self.min.not();
        out.normalize()
    }
}

// ---------------------------------------------------------------------------
// Condition predicates with provenance for branch refinement.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum BoolCond {
    Eq(AbsVal, AbsVal),
    Lt(AbsVal, AbsVal),
    Gt(AbsVal, AbsVal),
    IsZero(AbsVal),
    NonZero(AbsVal),
    Not(Box<BoolCond>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct StackVal {
    val: AbsVal,
    cond: Option<Box<BoolCond>>,
}

impl StackVal {
    fn from_val(val: AbsVal) -> Self {
        Self { val, cond: None }
    }
}

// ---------------------------------------------------------------------------
// Abstract states: operand stack + symbolic environment + symbolic facts.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct State {
    stack: Vec<StackVal>,
    sym_env: BTreeMap<SymId, AbsVal>,
    facts: BTreeSet<SymFact>,
    sym_eq: BTreeSet<(SymId, SymId)>,
    bottom: bool,
}

impl State {
    fn new() -> Self {
        Self {
            stack: Vec::new(),
            sym_env: BTreeMap::new(),
            facts: BTreeSet::new(),
            sym_eq: BTreeSet::new(),
            bottom: false,
        }
    }

    fn bottom() -> Self {
        let mut s = Self::new();
        s.bottom = true;
        s
    }

    fn is_bottom(&self) -> bool {
        self.bottom
    }

    fn pop(&mut self) -> StackVal {
        self.stack
            .pop()
            .unwrap_or_else(|| StackVal::from_val(AbsVal::top()))
    }

    fn push(&mut self, sv: StackVal) {
        self.stack.push(sv);
        if self.stack.len() > 256 {
            let drop_n = self.stack.len() - 256;
            self.stack.drain(0..drop_n);
        }
    }

    fn env_value(&self, sym: SymId, base: AbsVal) -> AbsVal {
        let mut v = base;
        v.sym = Some(sym.clone());
        if let Some(existing) = self.sym_env.get(&sym) {
            let mut constraint = existing.numeric();
            constraint.sym = Some(sym);
            v = v.constrain(&constraint);
        }
        v
    }

    fn sym_class(&self, sym: &SymId) -> BTreeSet<SymId> {
        let mut class = BTreeSet::new();
        class.insert(sym.clone());
        let mut changed = true;
        while changed {
            changed = false;
            for (a, b) in &self.sym_eq {
                if class.contains(a) && class.insert(b.clone()) {
                    changed = true;
                }
                if class.contains(b) && class.insert(a.clone()) {
                    changed = true;
                }
            }
        }
        class
    }

    fn refine_sym(&mut self, sym: &SymId, constraint: &AbsVal) {
        if self.bottom {
            return;
        }
        if constraint.is_bottom() {
            self.bottom = true;
            return;
        }
        let constraint = constraint.numeric();
        let class = self.sym_class(sym);
        let mut merged = constraint.clone();
        for s in &class {
            if let Some(old) = self.sym_env.get(s) {
                merged = merged.constrain(&old.numeric());
                if merged.is_bottom() {
                    self.bottom = true;
                    return;
                }
            }
        }
        if merged.is_bottom() {
            self.bottom = true;
            return;
        }
        for s in &class {
            let mut value = merged.clone();
            value.sym = Some(s.clone());
            self.sym_env.insert(s.clone(), value);
            if let Some(k) = merged.exact_const() {
                self.facts.insert(SymFact::Eq(s.clone(), k));
            }
            for n in &merged.neq_const {
                if merged.exact_const().is_none_or(|e| e != *n) {
                    self.facts.insert(SymFact::Neq(s.clone(), *n));
                }
            }
        }
        for slot in &mut self.stack {
            let Some(slot_sym) = slot.val.sym.clone() else {
                continue;
            };
            if !class.contains(&slot_sym) {
                continue;
            }
            let mut numeric = merged.clone();
            numeric.sym = None;
            numeric.and_source = None;
            let mut updated = slot.val.constrain(&numeric);
            if updated.is_bottom() {
                self.bottom = true;
                return;
            }
            updated.sym = Some(slot_sym);
            slot.val = updated;
        }
    }

    fn add_eq_const(&mut self, sym: &SymId, k: U256) {
        self.facts.insert(SymFact::Eq(sym.clone(), k));
        self.refine_sym(sym, &AbsVal::exact(k));
    }

    fn add_neq_const(&mut self, sym: &SymId, k: U256) {
        self.facts.insert(SymFact::Neq(sym.clone(), k));
        // Check explicit fact contradictions first.
        for fact in &self.facts {
            if let SymFact::Eq(s, v) = fact
                && s == sym
                && *v == k
            {
                self.bottom = true;
                return;
            }
        }
        let mut constraint = AbsVal::top();
        constraint.neq_const.insert(k);
        let constraint = constraint.normalize();
        if constraint.is_bottom() {
            self.bottom = true;
            return;
        }
        self.refine_sym(sym, &constraint);
    }

    fn add_eq_sym(&mut self, a: &SymId, b: &SymId) {
        if a == b {
            return;
        }
        let pair = if a < b {
            (a.clone(), b.clone())
        } else {
            (b.clone(), a.clone())
        };
        self.sym_eq.insert(pair);
        self.facts.insert(SymFact::EqSym(a.clone(), b.clone()));
        let class = self.sym_class(a);
        let mut merged = AbsVal::top();
        for s in &class {
            if let Some(v) = self.sym_env.get(s) {
                merged = merged.constrain(&v.numeric());
                if merged.is_bottom() {
                    self.bottom = true;
                    return;
                }
            }
        }
        self.refine_sym(a, &merged);
    }

    fn add_interval(&mut self, sym: &SymId, min: U256, max: U256) {
        let mut constraint = AbsVal::top();
        constraint.min = min;
        constraint.max = max;
        let constraint = constraint.normalize();
        self.refine_sym(sym, &constraint);
    }

    fn assume_bool_cond(&mut self, cond: &BoolCond, truth: bool) {
        if self.bottom {
            return;
        }
        match cond {
            BoolCond::Not(inner) => self.assume_bool_cond(inner, !truth),
            BoolCond::Eq(a, b) => {
                if truth {
                    self.assume_eq(a, b);
                } else {
                    self.assume_neq(a, b);
                }
            }
            BoolCond::Lt(a, b) => self.assume_lt(a, b, truth),
            BoolCond::Gt(a, b) => self.assume_lt(b, a, truth),
            BoolCond::IsZero(a) => {
                let zero = AbsVal::exact(U256::ZERO);
                if truth {
                    self.assume_eq(a, &zero);
                } else {
                    self.assume_neq(a, &zero);
                }
            }
            BoolCond::NonZero(a) => {
                let zero = AbsVal::exact(U256::ZERO);
                if truth {
                    self.assume_neq(a, &zero);
                } else {
                    self.assume_eq(a, &zero);
                }
            }
        }
    }

    fn assume_eq(&mut self, a: &AbsVal, b: &AbsVal) {
        if self.bottom {
            return;
        }
        let common = a.numeric().constrain(&b.numeric());
        if common.is_bottom() {
            self.bottom = true;
            return;
        }
        if let (Some(sa), Some(sb)) = (&a.sym, &b.sym) {
            if sa == sb {
                self.refine_sym(sa, &common);
            } else {
                self.add_eq_sym(sa, sb);
                self.refine_sym(sa, &common);
            }
        } else if let Some(sa) = &a.sym {
            self.refine_sym(sa, &common);
        } else if let Some(sb) = &b.sym {
            self.refine_sym(sb, &common);
        }
        self.propagate_and_sources(a, &common);
        self.propagate_and_sources(b, &common);
    }

    fn propagate_and_sources(&mut self, operand: &AbsVal, common: &AbsVal) {
        let Some(src) = &operand.and_source else {
            return;
        };
        let Some(sym) = src.source_sym.clone() else {
            return;
        };
        let mut constraint = AbsVal::top();
        constraint.known_zeros = common.known_zeros.bitand(src.mask);
        constraint.known_ones = common.known_ones.bitand(src.mask);
        let constraint = constraint.normalize();
        if constraint.is_bottom() {
            self.bottom = true;
            return;
        }
        self.refine_sym(&sym, &constraint);
    }

    fn assume_neq(&mut self, a: &AbsVal, b: &AbsVal) {
        if self.bottom {
            return;
        }
        if let (Some(sa), Some(sb)) = (&a.sym, &b.sym)
            && sa == sb
        {
            self.bottom = true;
            return;
        }
        if let (Some(ka), Some(kb)) = (a.exact_const(), b.exact_const())
            && ka == kb
        {
            self.bottom = true;
            return;
        }
        if let (Some(ea), Some(eb)) = (a.eq_const, b.eq_const)
            && ea == eb
        {
            self.bottom = true;
            return;
        }
        if let Some(kb) = b.exact_const() {
            if let Some(sa) = &a.sym {
                self.add_neq_const(sa, kb);
            }
            if a.exact_const() == Some(kb) {
                self.bottom = true;
                return;
            }
        }
        if let Some(ka) = a.exact_const()
            && let Some(sb) = &b.sym
        {
            self.add_neq_const(sb, ka);
        }
        // If one side is an AND-mask with a single possible bit and the other is 0,
        // a non-zero result forces that source bit to 1.
        if let Some(src) = &a.and_source
            && b.exact_const() == Some(U256::ZERO)
            && src.mask == U256::ONE
            && let Some(sym) = src.source_sym.clone()
        {
            let mut constraint = AbsVal::top();
            constraint.known_ones = U256::ONE;
            self.refine_sym(&sym, &constraint);
        }
    }

    fn assume_lt(&mut self, a: &AbsVal, b: &AbsVal, truth: bool) {
        if self.bottom {
            return;
        }
        if truth {
            // a < b
            if let (Some(ka), Some(kb)) = (a.exact_const(), b.exact_const())
                && ka >= kb
            {
                self.bottom = true;
                return;
            }
            if a.min >= b.max {
                self.bottom = true;
                return;
            }
            let mut a_new = a.numeric();
            let mut b_new = b.numeric();
            if b.max.is_zero() {
                self.bottom = true;
                return;
            }
            let a_cap = b.max.wrapping_sub(U256::ONE);
            if a_new.max > a_cap {
                a_new.max = a_cap;
            }
            a_new = a_new.normalize();
            if a_new.is_bottom() {
                self.bottom = true;
                return;
            }
            let Some(b_floor) = a.min.checked_add(U256::ONE) else {
                self.bottom = true;
                return;
            };
            if b_new.min < b_floor {
                b_new.min = b_floor;
            }
            b_new = b_new.normalize();
            if b_new.is_bottom() {
                self.bottom = true;
                return;
            }
            if let Some(sa) = &a.sym {
                self.refine_sym(sa, &a_new);
            }
            if let Some(sb) = &b.sym {
                self.refine_sym(sb, &b_new);
            }
            self.propagate_and_sources(a, &a_new);
            self.propagate_and_sources(b, &b_new);
        } else {
            // a >= b
            if let (Some(ka), Some(kb)) = (a.exact_const(), b.exact_const())
                && ka < kb
            {
                self.bottom = true;
                return;
            }
            if a.max < b.min {
                self.bottom = true;
                return;
            }
            let mut a_new = a.numeric();
            let mut b_new = b.numeric();
            if a_new.min < b.min {
                a_new.min = b.min;
            }
            a_new = a_new.normalize();
            if a_new.is_bottom() {
                self.bottom = true;
                return;
            }
            if b_new.max > a.max {
                b_new.max = a.max;
            }
            b_new = b_new.normalize();
            if b_new.is_bottom() {
                self.bottom = true;
                return;
            }
            if let Some(sa) = &a.sym {
                self.refine_sym(sa, &a_new);
            }
            if let Some(sb) = &b.sym {
                self.refine_sym(sb, &b_new);
            }
        }
    }

    /// Refine the state for the taken branch (`cond != 0`).
    fn assume_true(&mut self, sv: &StackVal) {
        self.assume_branch(sv, true);
    }

    /// Refine the state for the not-taken branch (`cond == 0`).
    fn assume_false(&mut self, sv: &StackVal) {
        self.assume_branch(sv, false);
    }

    /// Refine the state for a branch on a stack value's truthiness (`cond != 0`).
    fn assume_branch(&mut self, sv: &StackVal, truth: bool) {
        if self.bottom {
            return;
        }
        // First refine the branch value itself (interval / symbolic facts).
        let zero = AbsVal::exact(U256::ZERO);
        if truth {
            if sv.val.is_zero() {
                self.bottom = true;
                return;
            }
            let mut nonzero = AbsVal::top();
            nonzero.min = U256::ONE;
            nonzero = nonzero.normalize();
            if let Some(sym) = &sv.val.sym {
                self.add_neq_const(sym, U256::ZERO);
            }
            // Directly constrain non-symbolic values too.
            let mut checked = sv.val.numeric().constrain(&nonzero);
            if checked.is_bottom() {
                self.bottom = true;
                return;
            }
            checked.sym = sv.val.sym.clone();
            self.propagate_and_sources(&sv.val, &checked);
        } else {
            if sv.val.is_nonzero() {
                self.bottom = true;
                return;
            }
            if let Some(sym) = &sv.val.sym {
                self.add_eq_const(sym, U256::ZERO);
            } else {
                let checked = sv.val.numeric().constrain(&zero);
                if checked.is_bottom() {
                    self.bottom = true;
                    return;
                }
            }
            let common = sv.val.numeric().constrain(&zero);
            if common.is_bottom() {
                self.bottom = true;
                return;
            }
            self.propagate_and_sources(&sv.val, &common);
        }
        if let Some(pred) = &sv.cond {
            self.assume_bool_cond(pred, truth);
        }
    }

    fn join(&self, other: &State) -> State {
        if self.bottom {
            return other.clone();
        }
        if other.bottom {
            return self.clone();
        }
        let mut out = State::new();
        if self.stack.len() == other.stack.len() {
            for (a, b) in self.stack.iter().zip(other.stack.iter()) {
                let val = a.val.join(&b.val);
                let cond = if a.cond == b.cond {
                    a.cond.clone()
                } else {
                    None
                };
                out.stack.push(StackVal { val, cond });
            }
        } else {
            let len = self.stack.len().max(other.stack.len());
            for _ in 0..len {
                out.stack.push(StackVal::from_val(AbsVal::top()));
            }
        }
        let keys: BTreeSet<SymId> = self
            .sym_env
            .keys()
            .filter(|k| other.sym_env.contains_key(*k))
            .cloned()
            .collect();
        for k in keys {
            if let (Some(a), Some(b)) = (self.sym_env.get(&k), other.sym_env.get(&k)) {
                let mut v = a.join(b);
                v.sym = Some(k.clone());
                out.sym_env.insert(k, v);
            }
        }
        out.facts = self.facts.intersection(&other.facts).cloned().collect();
        out.sym_eq = self.sym_eq.intersection(&other.sym_eq).cloned().collect();
        out
    }

    fn widen(&self, new: &State) -> State {
        if self.bottom {
            return new.clone();
        }
        if new.bottom {
            return self.clone();
        }
        let mut out = self.join(new);
        if out.bottom {
            return out;
        }
        if self.stack.len() == new.stack.len() && self.stack.len() == out.stack.len() {
            for (i, slot) in out.stack.iter_mut().enumerate() {
                let widened = self.stack[i].val.widen(&new.stack[i].val);
                slot.val = widened;
                slot.cond = None;
            }
        }
        let keys: BTreeSet<SymId> = self
            .sym_env
            .keys()
            .filter(|k| new.sym_env.contains_key(*k))
            .cloned()
            .collect();
        for k in keys {
            if let (Some(a), Some(b)) = (self.sym_env.get(&k), new.sym_env.get(&k)) {
                let mut v = a.widen(b);
                v.sym = Some(k.clone());
                out.sym_env.insert(k, v);
            }
        }
        // Widening rapidly converges facts to the intersection of both sides.
        out.facts = self.facts.intersection(&new.facts).cloned().collect();
        out.sym_eq = self.sym_eq.intersection(&new.sym_eq).cloned().collect();
        out
    }

    /// Enforce entry assumptions (selector equality and calldata-size bounds).
    fn apply_assumptions(&mut self, assumptions: &EntryAssumptions) {
        if let Some(min) = assumptions.min_calldatasize {
            self.add_interval(&SymId::CallDataSize, min, U256::MAX);
        }
        if let Some(max) = assumptions.max_calldatasize {
            self.add_interval(&SymId::CallDataSize, U256::ZERO, max);
        }
        if let Some(sel) = assumptions.selector {
            self.add_eq_const(&selector_sym(), sel);
        }
        for (sym, val) in &assumptions.extra_eq {
            self.add_eq_const(sym, *val);
        }
    }
}

fn selector_sym() -> SymId {
    SymId::ShiftRight {
        shift: 0xe0,
        value: Box::new(SymId::CallDataLoad(Some(U256::ZERO))),
    }
}

fn address_val(sym: SymId) -> AbsVal {
    let bound = U256::mask_bits(160);
    let mut v = AbsVal::top();
    v.known_zeros = bound.not();
    v.max = bound;
    v.sym = Some(sym);
    v.normalize()
}

fn iszero_val(a: AbsVal) -> AbsVal {
    if let Some(k) = a.exact_const() {
        return AbsVal::exact(if k.is_zero() { U256::ONE } else { U256::ZERO });
    }
    if a.is_nonzero() {
        return AbsVal::exact(U256::ZERO);
    }
    if a.is_zero() {
        return AbsVal::exact(U256::ONE);
    }
    AbsVal::boolean()
}

fn eval_eq(a: &AbsVal, b: &AbsVal) -> AbsVal {
    if a.bottom || b.bottom {
        return AbsVal::bottom();
    }
    if let Some(sa) = &a.sym
        && Some(sa) == b.sym.as_ref()
    {
        return AbsVal::exact(U256::ONE);
    }
    if let (Some(x), Some(y)) = (a.exact_const(), b.exact_const()) {
        return AbsVal::exact(if x == y { U256::ONE } else { U256::ZERO });
    }
    if a.known_ones.bitand(b.known_zeros) != U256::ZERO
        || a.known_zeros.bitand(b.known_ones) != U256::ZERO
    {
        return AbsVal::exact(U256::ZERO);
    }
    if a.max < b.min || b.max < a.min {
        return AbsVal::exact(U256::ZERO);
    }
    if let Some(x) = a.exact_const()
        && (x < b.min || x > b.max || b.neq_const.contains(&x))
    {
        return AbsVal::exact(U256::ZERO);
    }
    if let Some(y) = b.exact_const()
        && (y < a.min || y > a.max || a.neq_const.contains(&y))
    {
        return AbsVal::exact(U256::ZERO);
    }
    AbsVal::boolean()
}

fn eval_lt(a: &AbsVal, b: &AbsVal) -> AbsVal {
    if a.bottom || b.bottom {
        return AbsVal::bottom();
    }
    if a.sym.is_some() && a.sym == b.sym {
        return AbsVal::exact(U256::ZERO);
    }
    if let (Some(x), Some(y)) = (a.exact_const(), b.exact_const()) {
        return AbsVal::exact(if x < y { U256::ONE } else { U256::ZERO });
    }
    if a.max < b.min {
        return AbsVal::exact(U256::ONE);
    }
    if a.min >= b.max {
        return AbsVal::exact(U256::ZERO);
    }
    AbsVal::boolean()
}

fn eval_gt(a: &AbsVal, b: &AbsVal) -> AbsVal {
    if a.bottom || b.bottom {
        return AbsVal::bottom();
    }
    if a.sym.is_some() && a.sym == b.sym {
        return AbsVal::exact(U256::ZERO);
    }
    if let (Some(x), Some(y)) = (a.exact_const(), b.exact_const()) {
        return AbsVal::exact(if x > y { U256::ONE } else { U256::ZERO });
    }
    if a.min > b.max {
        return AbsVal::exact(U256::ONE);
    }
    if a.max <= b.min {
        return AbsVal::exact(U256::ZERO);
    }
    AbsVal::boolean()
}

fn eval_shl(shift: &AbsVal, value: &AbsVal) -> AbsVal {
    if shift.bottom || value.bottom {
        return AbsVal::bottom();
    }
    let Some(s) = shift.exact_const() else {
        return AbsVal::top();
    };
    if s >= U256::from_u64(256) {
        return AbsVal::exact(U256::ZERO);
    }
    let s = s.to_be_bytes()[24..32]
        .iter()
        .fold(0u32, |acc, b| (acc << 8) | *b as u32);
    if let Some(v) = value.exact_const() {
        return AbsVal::exact(v.shl(s));
    }
    let mut out = AbsVal::top();
    out.known_zeros = value.known_zeros.shl(s).bitor(U256::low_bits(s));
    out.known_ones = value.known_ones.shl(s);
    if let Some(sym) = &value.sym {
        out.sym = Some(SymId::ShiftLeft {
            shift: s,
            value: Box::new(sym.wrapped()),
        });
    }
    // Only propagate the numeric interval when overflow is provably impossible.
    if value.max <= U256::MAX.shr(s) {
        out.min = value.min.shl(s);
        out.max = value.max.shl(s);
    }
    out.normalize()
}

fn eval_shr(shift: &AbsVal, value: &AbsVal) -> AbsVal {
    if shift.bottom || value.bottom {
        return AbsVal::bottom();
    }
    let Some(s) = shift.exact_const() else {
        let mut out = AbsVal::top();
        if !value.max.is_zero() {
            out.max = value.max;
        }
        return out;
    };
    if s >= U256::from_u64(256) {
        return AbsVal::exact(U256::ZERO);
    }
    let s = s.to_be_bytes()[24..32]
        .iter()
        .fold(0u32, |acc, b| (acc << 8) | *b as u32);
    if let Some(v) = value.exact_const() {
        return AbsVal::exact(v.shr(s));
    }
    let mut out = AbsVal::top();
    let high_mask = if s == 0 {
        U256::ZERO
    } else {
        U256::MAX.bitxor(U256::MAX.shr(s))
    };
    out.known_zeros = value.known_zeros.shr(s).bitor(high_mask);
    out.known_ones = value.known_ones.shr(s);
    out.min = value.min.shr(s);
    out.max = value.max.shr(s);
    if let Some(sym) = &value.sym {
        out.sym = Some(SymId::ShiftRight {
            shift: s,
            value: Box::new(sym.wrapped()),
        });
    }
    out.normalize()
}

fn eval_byte(index: &AbsVal, value: &AbsVal) -> AbsVal {
    if index.bottom || value.bottom {
        return AbsVal::bottom();
    }
    let Some(i) = index.exact_const() else {
        let mut out = AbsVal::top();
        out.known_zeros = U256::mask_bits(8).not();
        out.max = U256::from_u64(255);
        return out.normalize();
    };
    let idx_bytes = i.to_be_bytes();
    if idx_bytes[..31].iter().any(|b| *b != 0) || idx_bytes[31] >= 32 {
        return AbsVal::exact(U256::ZERO);
    }
    let idx = idx_bytes[31] as u32;
    let shift = (31 - idx) * 8;
    let shifted = eval_shr(&AbsVal::exact(U256::from_u64(shift as u64)), value);
    shifted.bit_and(&AbsVal::exact(U256::from_u64(0xff)))
}

// ---------------------------------------------------------------------------
// Abstract interpreter over EVM instructions.
// ---------------------------------------------------------------------------

struct AbstractInterp<'a> {
    insns: &'a [Instruction],
    cfg: &'a ControlFlowGraph,
}

impl<'a> AbstractInterp<'a> {
    fn new(insns: &'a [Instruction], cfg: &'a ControlFlowGraph) -> Self {
        Self { insns, cfg }
    }

    fn env_sym(&self, state: &State, sym: SymId, base: AbsVal) -> StackVal {
        StackVal::from_val(state.env_value(sym, base))
    }

    /// Execute all non-branch instructions in a block, returning the stack state
    /// before its terminator and the terminal opcode byte.
    fn exec_block(&self, state: &mut State, block_pc: usize) -> Option<u8> {
        let block = self.cfg.blocks.get(&block_pc)?;
        let slice = &self.insns[block.insn_start..block.insn_end];
        let last_idx = slice.len().saturating_sub(1);
        for (i, insn) in slice.iter().enumerate() {
            let b = insn.opcode.byte;
            if i == last_idx && matches!(b, 0x00 | 0x56 | 0x57 | 0xf3 | 0xfd | 0xfe | 0xff) {
                return Some(b);
            }
            self.exec_insn(state, insn);
            if state.bottom {
                return Some(b);
            }
        }
        slice.last().map(|i| i.opcode.byte)
    }

    fn exec_insn(&self, state: &mut State, insn: &Instruction) {
        let b = insn.opcode.byte;
        match b {
            0x00 | 0xf3 | 0xfd | 0xfe | 0xff | 0x56 | 0x57 => {}
            0x5f => state.push(StackVal::from_val(AbsVal::exact(U256::ZERO))),
            0x60..=0x7f => {
                if let Some(w) = insn.imm_as_word32() {
                    state.push(StackVal::from_val(AbsVal::exact(U256::from_be_bytes(w))));
                } else {
                    state.push(StackVal::from_val(AbsVal::top()));
                }
            }
            0x5b => {}
            0x50 => {
                state.pop();
            }
            0x80..=0x8f => {
                let depth = (b - 0x80) as usize;
                if state.stack.len() > depth {
                    let v = state.stack[state.stack.len() - 1 - depth].clone();
                    state.push(v);
                } else {
                    state.push(StackVal::from_val(AbsVal::top()));
                }
            }
            0x90..=0x9f => {
                let depth = (b - 0x90 + 1) as usize;
                if state.stack.len() > depth {
                    let top = state.stack.len() - 1;
                    state.stack.swap(top, top - depth);
                }
            }
            0x01 | 0x03 | 0x02 | 0x04 | 0x06 => {
                let a = state.pop();
                let c = state.pop();
                let val = match b {
                    0x01 => c.val.add(&a.val),
                    0x03 => a.val.sub(&c.val),
                    0x02 => c.val.mul(&a.val),
                    0x04 => a.val.div(&c.val),
                    0x06 => a.val.modulo(&c.val),
                    _ => AbsVal::top(),
                };
                if val.is_bottom() {
                    state.bottom = true;
                }
                state.push(StackVal::from_val(val));
            }
            0x10 | 0x11 => {
                let a = state.pop();
                let c = state.pop();
                let (val, cond) = if b == 0x10 {
                    (
                        eval_lt(&a.val, &c.val),
                        BoolCond::Lt(a.val.clone(), c.val.clone()),
                    )
                } else {
                    (
                        eval_gt(&a.val, &c.val),
                        BoolCond::Gt(a.val.clone(), c.val.clone()),
                    )
                };
                state.push(StackVal {
                    val,
                    cond: Some(Box::new(cond)),
                });
            }
            0x14 => {
                let a = state.pop();
                let c = state.pop();
                let val = eval_eq(&a.val, &c.val);
                state.push(StackVal {
                    val,
                    cond: Some(Box::new(BoolCond::Eq(a.val, c.val))),
                });
            }
            0x15 => {
                let a = state.pop();
                let val = iszero_val(a.val.clone());
                let cond = match a.cond {
                    Some(inner) => BoolCond::Not(inner),
                    None => BoolCond::IsZero(a.val),
                };
                state.push(StackVal {
                    val,
                    cond: Some(Box::new(cond)),
                });
            }
            0x16..=0x18 => {
                let a = state.pop();
                let c = state.pop();
                let val = match b {
                    0x16 => c.val.bit_and(&a.val),
                    0x17 => c.val.bit_or(&a.val),
                    0x18 => c.val.bit_xor(&a.val),
                    _ => AbsVal::top(),
                };
                state.push(StackVal::from_val(val));
            }
            0x19 => {
                let a = state.pop();
                state.push(StackVal::from_val(a.val.bit_not()));
            }
            0x1a => {
                let index = state.pop();
                let value = state.pop();
                state.push(StackVal::from_val(eval_byte(&index.val, &value.val)));
            }
            0x1b => {
                let shift = state.pop();
                let value = state.pop();
                state.push(StackVal::from_val(eval_shl(&shift.val, &value.val)));
            }
            0x1c => {
                let shift = state.pop();
                let value = state.pop();
                state.push(StackVal::from_val(eval_shr(&shift.val, &value.val)));
            }
            0x30 => {
                let sv = self.env_sym(state, SymId::Address, address_val(SymId::Address));
                state.push(sv);
            }
            0x32 => {
                let sv = self.env_sym(state, SymId::Origin, address_val(SymId::Origin));
                state.push(sv);
            }
            0x33 => {
                let sv = self.env_sym(state, SymId::Caller, address_val(SymId::Caller));
                state.push(sv);
            }
            0x34 => {
                let sym = SymId::CallValue;
                let mut base = AbsVal::top();
                base.sym = Some(sym.clone());
                state.push(StackVal::from_val(state.env_value(sym, base)));
            }
            0x35 => {
                let offset = state.pop();
                let key = offset.val.exact_const();
                let sym = SymId::CallDataLoad(key);
                let mut base = AbsVal::top();
                base.sym = Some(sym.clone());
                let value = state.env_value(sym, base);
                state.push(StackVal::from_val(value));
            }
            0x36 => {
                let sym = SymId::CallDataSize;
                let mut base = AbsVal::top();
                base.sym = Some(sym.clone());
                state.push(StackVal::from_val(state.env_value(sym, base)));
            }
            0x38 => {
                let sym = SymId::CodeSize;
                let mut base = AbsVal::top();
                base.sym = Some(sym.clone());
                state.push(StackVal::from_val(state.env_value(sym, base)));
            }
            0x3a => {
                let sym = SymId::GasPrice;
                let mut base = AbsVal::top();
                base.sym = Some(sym.clone());
                state.push(StackVal::from_val(state.env_value(sym, base)));
            }
            0x40 => {
                let _ = state.pop();
                state.push(StackVal::from_val(AbsVal::top()));
            }
            0x41 => {
                let sv = self.env_sym(state, SymId::Coinbase, address_val(SymId::Coinbase));
                state.push(sv);
            }
            0x42 => {
                let sym = SymId::Timestamp;
                let mut base = AbsVal::top();
                base.sym = Some(sym.clone());
                state.push(StackVal::from_val(state.env_value(sym, base)));
            }
            0x43 => {
                let sym = SymId::Number;
                let mut base = AbsVal::top();
                base.sym = Some(sym.clone());
                state.push(StackVal::from_val(state.env_value(sym, base)));
            }
            0x46 => {
                let sym = SymId::ChainId;
                let mut base = AbsVal::top();
                base.sym = Some(sym.clone());
                state.push(StackVal::from_val(state.env_value(sym, base)));
            }
            0x47 => {
                let sym = SymId::SelfBalance;
                let mut base = AbsVal::top();
                base.sym = Some(sym.clone());
                state.push(StackVal::from_val(state.env_value(sym, base)));
            }
            0x58 => {
                state.push(StackVal::from_val(AbsVal::exact(U256::from_u64(
                    insn.pc as u64,
                ))));
            }
            _ => {
                for _ in 0..insn.opcode.inputs {
                    state.pop();
                }
                for _ in 0..insn.opcode.outputs {
                    state.push(StackVal::from_val(AbsVal::top()));
                }
            }
        }
    }

    fn run(&self, entry_pc: usize, assumptions: &EntryAssumptions) -> FeasibilityReport {
        let mut state0 = State::new();
        state0.apply_assumptions(assumptions);
        if state0.bottom || !self.cfg.blocks.contains_key(&entry_pc) {
            return FeasibilityReport::empty(entry_pc, self.cfg);
        }

        // Status per CFG edge, keyed deterministically by (from_pc, edge_index).
        let mut edge_status: BTreeMap<(usize, usize), EdgeStatus> = BTreeMap::new();
        for (&pc, block) in &self.cfg.blocks {
            for idx in 0..block.edges.len() {
                edge_status.insert((pc, idx), EdgeStatus::Unreachable);
            }
        }
        let mut reached_blocks: BTreeSet<usize> = BTreeSet::new();
        let mut entry_states: BTreeMap<usize, State> = BTreeMap::new();
        let mut visits: BTreeMap<usize, usize> = BTreeMap::new();
        let mut queue: VecDeque<(usize, State)> = VecDeque::new();
        let mut iterations = 0usize;
        let mut truncated = false;

        entry_states.insert(entry_pc, state0.clone());
        reached_blocks.insert(entry_pc);
        queue.push_back((entry_pc, state0));

        while let Some((block_pc, incoming)) = queue.pop_front() {
            if iterations >= MAX_PRUNE_STEPS {
                truncated = true;
                break;
            }
            iterations += 1;
            let count = visits.entry(block_pc).or_insert(0);
            *count += 1;
            if *count > MAX_BLOCK_VISITS {
                continue;
            }
            let mut state = incoming;
            if state.bottom {
                continue;
            }
            reached_blocks.insert(block_pc);
            let Some(last_b) = self.exec_block(&mut state, block_pc) else {
                continue;
            };
            if state.bottom {
                continue;
            }
            let Some(block) = self.cfg.blocks.get(&block_pc) else {
                continue;
            };

            // Process outgoing edges.
            let has_jumpi = last_b == 0x57;
            let mut branch_cond: Option<StackVal> = None;
            if has_jumpi {
                // JUMPI pops destination (top) then condition (second).
                let _dest = state.pop();
                branch_cond = Some(state.pop());
            }
            for (edge_idx, edge) in block.edges.iter().enumerate() {
                let key = (block_pc, edge_idx);
                match edge.kind {
                    EdgeKind::ConditionalJumpTrue | EdgeKind::ConditionalJumpFalse => {
                        let truth = edge.kind == EdgeKind::ConditionalJumpTrue;
                        let Some(cond_sv) = branch_cond.as_ref() else {
                            edge_status.insert(key, EdgeStatus::InfeasibleContradiction);
                            continue;
                        };
                        let mut next = state.clone();
                        if truth {
                            next.assume_true(cond_sv);
                        } else {
                            next.assume_false(cond_sv);
                        }
                        if next.bottom {
                            edge_status.insert(key, EdgeStatus::InfeasibleContradiction);
                            continue;
                        }
                        edge_status.insert(key, EdgeStatus::Feasible);
                        if self.cfg.blocks.contains_key(&edge.target_pc) {
                            self.propagate(
                                &mut queue,
                                &mut entry_states,
                                &mut visits,
                                edge.target_pc,
                                next,
                            );
                        }
                    }
                    EdgeKind::Jump | EdgeKind::Fallthrough => {
                        if state.bottom {
                            edge_status.insert(key, EdgeStatus::InfeasibleContradiction);
                            continue;
                        }
                        edge_status.insert(key, EdgeStatus::Feasible);
                        if self.cfg.blocks.contains_key(&edge.target_pc) {
                            self.propagate(
                                &mut queue,
                                &mut entry_states,
                                &mut visits,
                                edge.target_pc,
                                state.clone(),
                            );
                        }
                    }
                }
            }
        }

        let mut edges = Vec::new();
        let mut feasible_edges = 0usize;
        let mut infeasible_edges = 0usize;
        for (&from_pc, block) in &self.cfg.blocks {
            for (idx, edge) in block.edges.iter().enumerate() {
                let status = edge_status
                    .get(&(from_pc, idx))
                    .cloned()
                    .unwrap_or(EdgeStatus::Unreachable);
                let feasible = matches!(status, EdgeStatus::Feasible);
                if feasible {
                    feasible_edges += 1;
                } else {
                    infeasible_edges += 1;
                }
                edges.push(EdgeReport {
                    from_pc,
                    to_pc: edge.target_pc,
                    kind: format!("{:?}", edge.kind),
                    feasible,
                    reason: status.reason().to_string(),
                });
            }
        }
        let dead_blocks: Vec<usize> = self
            .cfg
            .blocks
            .keys()
            .copied()
            .filter(|pc| !reached_blocks.contains(pc))
            .collect();
        FeasibilityReport {
            entry_pc,
            assumed_selector: assumptions.selector.map(|v| v.hex()),
            assumed_min_calldatasize: assumptions.min_calldatasize.map(|v| v.hex()),
            block_count: self.cfg.blocks.len(),
            edge_count: edges.len(),
            feasible_edges,
            infeasible_edges,
            dead_blocks,
            edges,
            iterations,
            truncated,
        }
    }

    fn propagate(
        &self,
        queue: &mut VecDeque<(usize, State)>,
        entry_states: &mut BTreeMap<usize, State>,
        visits: &mut BTreeMap<usize, usize>,
        target_pc: usize,
        incoming: State,
    ) {
        if incoming.bottom {
            return;
        }
        let next_visits = visits.get(&target_pc).copied().unwrap_or(0) + 1;
        let merged = match entry_states.get(&target_pc) {
            None => incoming,
            Some(old) => {
                let joined = old.join(&incoming);
                if joined == *old {
                    return;
                }
                if next_visits > WIDEN_AFTER {
                    old.widen(&incoming)
                } else {
                    joined
                }
            }
        };
        if merged.is_bottom() || merged == *entry_states.get(&target_pc).unwrap_or(&State::bottom())
        {
            return;
        }
        entry_states.insert(target_pc, merged.clone());
        queue.push_back((target_pc, merged));
    }
}

const MAX_PRUNE_STEPS: usize = 40_000;
const MAX_BLOCK_VISITS: usize = 24;
const WIDEN_AFTER: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EdgeStatus {
    Feasible,
    InfeasibleContradiction,
    Unreachable,
}

impl EdgeStatus {
    fn reason(self) -> &'static str {
        match self {
            EdgeStatus::Feasible => "feasible",
            EdgeStatus::InfeasibleContradiction => "branch_contradiction",
            EdgeStatus::Unreachable => "unreachable_block",
        }
    }
}

#[derive(Clone, Debug, Default)]
struct EntryAssumptions {
    selector: Option<U256>,
    min_calldatasize: Option<U256>,
    max_calldatasize: Option<U256>,
    extra_eq: Vec<(SymId, U256)>,
}

impl EntryAssumptions {
    fn inside_selector(selector: u32) -> Self {
        Self {
            selector: Some(U256::from_u64(selector as u64)),
            min_calldatasize: Some(U256::from_u64(4)),
            ..Self::default()
        }
    }
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
struct EdgeReport {
    from_pc: usize,
    to_pc: usize,
    kind: String,
    feasible: bool,
    reason: String,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
struct FeasibilityReport {
    entry_pc: usize,
    assumed_selector: Option<String>,
    assumed_min_calldatasize: Option<String>,
    block_count: usize,
    edge_count: usize,
    feasible_edges: usize,
    infeasible_edges: usize,
    dead_blocks: Vec<usize>,
    edges: Vec<EdgeReport>,
    iterations: usize,
    truncated: bool,
}

impl FeasibilityReport {
    fn empty(entry_pc: usize, cfg: &ControlFlowGraph) -> Self {
        Self {
            entry_pc,
            assumed_selector: None,
            assumed_min_calldatasize: None,
            block_count: cfg.blocks.len(),
            edge_count: 0,
            feasible_edges: 0,
            infeasible_edges: 0,
            dead_blocks: cfg.blocks.keys().copied().collect(),
            edges: Vec::new(),
            iterations: 0,
            truncated: false,
        }
    }

    fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("feasibility report JSON")
    }

    fn edge(&self, from_pc: usize, to_pc: usize) -> Option<&EdgeReport> {
        self.edges
            .iter()
            .find(|e| e.from_pc == from_pc && e.to_pc == to_pc)
    }
}

fn analyze_feasibility(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    entry_pc: usize,
    assumptions: &EntryAssumptions,
) -> FeasibilityReport {
    AbstractInterp::new(insns, cfg).run(entry_pc, assumptions)
}

// ---------------------------------------------------------------------------
// Tiny test assembler (labels resolved to PUSH2 targets).
// ---------------------------------------------------------------------------

struct Asm {
    bytes: Vec<u8>,
    labels: BTreeMap<String, usize>,
    fixups: Vec<(usize, String)>,
}

impl Asm {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            labels: BTreeMap::new(),
            fixups: Vec::new(),
        }
    }

    fn op(&mut self, b: u8) -> &mut Self {
        self.bytes.push(b);
        self
    }

    fn push_u8(&mut self, v: u8) -> &mut Self {
        self.bytes.push(0x60);
        self.bytes.push(v);
        self
    }

    fn push_u32(&mut self, v: u32) -> &mut Self {
        self.bytes.push(0x63);
        self.bytes.extend_from_slice(&v.to_be_bytes());
        self
    }

    fn push_u256(&mut self, v: U256) -> &mut Self {
        self.bytes.push(0x7f);
        self.bytes.extend_from_slice(&v.to_be_bytes());
        self
    }

    fn push0(&mut self) -> &mut Self {
        self.bytes.push(0x5f);
        self
    }

    fn jumpdest(&mut self, name: &str) -> &mut Self {
        self.labels.insert(name.to_string(), self.bytes.len());
        self.bytes.push(0x5b);
        self
    }

    fn push_label(&mut self, name: &str) -> &mut Self {
        self.bytes.push(0x61);
        let off = self.bytes.len();
        self.bytes.extend_from_slice(&[0, 0]);
        self.fixups.push((off, name.to_string()));
        self
    }

    fn jump(&mut self, name: &str) -> &mut Self {
        self.push_label(name);
        self.bytes.push(0x56);
        self
    }

    fn jumpi(&mut self, name: &str) -> &mut Self {
        self.push_label(name);
        self.bytes.push(0x57);
        self
    }

    fn finish(mut self) -> Vec<u8> {
        for (off, name) in &self.fixups {
            let target = *self
                .labels
                .get(name)
                .unwrap_or_else(|| panic!("undefined label {name}"));
            assert!(target <= u16::MAX as usize, "target out of PUSH2 range");
            let bytes = (target as u16).to_be_bytes();
            self.bytes[*off] = bytes[0];
            self.bytes[*off + 1] = bytes[1];
        }
        self.bytes
    }
}

fn run_code(code: &[u8], entry_pc: usize, assumptions: &EntryAssumptions) -> FeasibilityReport {
    let insns = disassemble(code);
    let cfg = ControlFlowGraph::build(&insns);
    analyze_feasibility(&insns, &cfg, entry_pc, assumptions)
}

fn run_code_with_cfg(
    code: &[u8],
    entry_pc: usize,
    assumptions: &EntryAssumptions,
) -> (FeasibilityReport, Vec<Instruction>, ControlFlowGraph) {
    let insns = disassemble(code);
    let cfg = ControlFlowGraph::build(&insns);
    let report = analyze_feasibility(&insns, &cfg, entry_pc, assumptions);
    (report, insns, cfg)
}

// ---------------------------------------------------------------------------
// Offline research test suite.
// ---------------------------------------------------------------------------

#[test]
fn u256_wrap_and_bit_helpers() {
    assert_eq!(U256::MAX.wrapping_add(U256::ONE), U256::ZERO);
    assert!(U256::MAX.checked_add(U256::ONE).is_none());
    assert_eq!(U256::ZERO.wrapping_sub(U256::ONE), U256::MAX);
    assert_eq!(U256::from_u64(1).shl(255), U256::pow2(255));
    assert_eq!(U256::pow2(255).shr(255), U256::ONE);
    assert_eq!(
        U256::from_u64(0x1234).hex(),
        format!("0x{:064x}", 0x1234u64)
    );
    assert_eq!(U256::low_bits(160), U256::pow2(160).wrapping_sub(U256::ONE));
    assert_eq!(
        U256::from_u64(7).div_rem(U256::from_u64(3)).unwrap().0,
        U256::from_u64(2)
    );
    assert_eq!(
        U256::from_u64(7).bitand(U256::from_u64(3)),
        U256::from_u64(3)
    );
}

#[test]
fn composite_domain_known_bits_and_interval() {
    let caller = address_val(SymId::Caller);
    assert_eq!(caller.max, U256::pow2(160).wrapping_sub(U256::ONE));
    assert_eq!(caller.min, U256::ZERO);
    assert_eq!(caller.known_zeros, U256::mask_bits(160).not());
    assert!(caller.may_equal(U256::from_u64(1)));
    assert!(!caller.may_equal(U256::pow2(160)));

    let z = iszero_val(caller.clone());
    assert_eq!(z.min, U256::ZERO);
    assert_eq!(z.max, U256::ONE);
    assert_eq!(z.known_zeros, U256::ONE.not());
    assert!(z.may_equal(U256::ZERO));
    assert!(z.may_equal(U256::ONE));
    assert!(!z.may_equal(U256::from_u64(2)));

    let k = AbsVal::exact(U256::from_u64(0x2a));
    assert_eq!(k.min, U256::from_u64(0x2a));
    assert_eq!(k.max, U256::from_u64(0x2a));
    assert_eq!(k.known_ones, U256::from_u64(0x2a));
    assert_eq!(k.known_zeros, U256::from_u64(0x2a).not());
    assert!(!k.is_bottom());
}

#[test]
fn equality_fact_contradiction_detects_bottom() {
    let a = AbsVal::exact(U256::from_u64(1));
    let b = AbsVal::exact(U256::from_u64(2));
    assert!(a.constrain(&b).is_bottom());
    assert!(a.join(&b).may_equal(U256::from_u64(1)));
    assert!(a.join(&b).may_equal(U256::from_u64(2)));

    let mut state = State::new();
    state.add_eq_const(&SymId::Caller, U256::from_u64(1));
    state.add_eq_const(&SymId::Caller, U256::from_u64(2));
    assert!(state.is_bottom());
    assert!(
        state
            .facts
            .contains(&SymFact::Eq(SymId::Caller, U256::from_u64(1)))
    );
    assert!(
        state
            .facts
            .contains(&SymFact::Eq(SymId::Caller, U256::from_u64(2)))
    );
}

#[test]
fn neq_conflict_and_interval_contradiction_bottom() {
    let mut state = State::new();
    state.add_eq_const(&SymId::Caller, U256::from_u64(5));
    state.add_neq_const(&SymId::Caller, U256::from_u64(5));
    assert!(state.is_bottom());
    assert!(
        state
            .facts
            .contains(&SymFact::Neq(SymId::Caller, U256::from_u64(5)))
    );

    let mut state = State::new();
    state.add_interval(&SymId::Caller, U256::from_u64(10), U256::MAX);
    state.add_interval(&SymId::Caller, U256::ZERO, U256::from_u64(9));
    assert!(state.is_bottom());

    let x_lt_10 = AbsVal {
        min: U256::ZERO,
        max: U256::from_u64(9),
        ..AbsVal::top()
    }
    .normalize();
    let x_ge_10 = AbsVal {
        min: U256::from_u64(10),
        max: U256::MAX,
        ..AbsVal::top()
    }
    .normalize();
    assert!(x_lt_10.constrain(&x_ge_10).is_bottom());
}

#[test]
fn eq_sym_fact_merges_and_propagates_constraints() {
    let mut state = State::new();
    let a = AbsVal {
        sym: Some(SymId::Caller),
        ..AbsVal::top()
    };
    let b = AbsVal {
        sym: Some(SymId::Origin),
        ..AbsVal::top()
    };
    state.add_eq_const(&SymId::Caller, U256::from_u64(7));
    state.assume_bool_cond(&BoolCond::Eq(a, b), true);
    assert!(!state.is_bottom());
    assert!(
        state
            .facts
            .contains(&SymFact::EqSym(SymId::Caller, SymId::Origin))
    );
    // Origin is now known equal to Caller == 7.
    assert_eq!(
        state
            .sym_env
            .get(&SymId::Origin)
            .and_then(AbsVal::exact_const),
        Some(U256::from_u64(7))
    );
    // A conflicting constraint on the equal class must become Bottom.
    state.add_eq_const(&SymId::Origin, U256::from_u64(8));
    assert!(state.is_bottom());
}

#[test]
fn known_bits_prune_and_mask_above_255() {
    // (x & 0xff) > 255 is impossible for every 256-bit x.
    let mask = AbsVal::exact(U256::from_u64(0xff));
    let x = AbsVal::top();
    let masked = x.bit_and(&mask);
    assert_eq!(masked.max, U256::from_u64(0xff));
    assert_eq!(masked.known_zeros, U256::from_u64(0xff).not());
    let gt = eval_gt(&masked, &AbsVal::exact(U256::from_u64(255)));
    assert_eq!(gt.exact_const(), Some(U256::ZERO));

    // End-to-end: `if ((x & 0xff) > 255) SELFDESTRUCT` prunes the dead branch.
    let mut asm = Asm::new();
    asm.push_u8(0xff); // right operand of GT (255)
    asm.push_u8(0xff);
    asm.push0(); // CALLDATALOAD(0)
    asm.op(0x35);
    asm.op(0x16); // AND -> x & 0xff
    asm.op(0x11); // GT -> (x & 0xff) > 255
    asm.jumpi("dead");
    asm.op(0x00);
    asm.jumpdest("dead");
    asm.push0();
    asm.op(0xff); // SELFDESTRUCT
    let code = asm.finish();
    let (report, _insns, cfg) = run_code_with_cfg(&code, 0, &EntryAssumptions::default());
    let dead_pc = *cfg.blocks.keys().next_back().unwrap();
    assert!(report.dead_blocks.contains(&dead_pc));
    assert!(
        report
            .edges
            .iter()
            .any(|e| e.to_pc == dead_pc && !e.feasible && e.reason == "branch_contradiction")
    );
}

#[test]
fn and_mask_branch_refines_source_known_bits() {
    let mask = AbsVal::exact(U256::from_u64(0x0f));
    let caller = address_val(SymId::Caller);
    let masked = caller.bit_and(&mask);
    assert!(masked.and_source.is_some());

    let mut state = State::new();
    let cond = BoolCond::Eq(masked.clone(), AbsVal::exact(U256::ZERO));
    state.assume_bool_cond(&cond, true);
    assert!(!state.is_bottom());
    let refined = state.sym_env.get(&SymId::Caller).unwrap();
    assert_eq!(
        refined.known_zeros.bitand(U256::from_u64(0x0f)),
        U256::from_u64(0x0f)
    );
    assert!(!refined.may_equal(U256::from_u64(1)));

    // The other branch (masked != 0) still allows low bits to be set.
    let mut other = State::new();
    let input = StackVal {
        val: masked,
        cond: None,
    };
    other.assume_true(&input);
    assert!(!other.is_bottom());
}

#[test]
fn known_bits_prune_caller_above_160_bits_and_iszero_above_one() {
    let bound = U256::pow2(160).wrapping_sub(U256::ONE);
    let caller = address_val(SymId::Caller);
    assert_eq!(
        eval_gt(&caller, &AbsVal::exact(bound)).exact_const(),
        Some(U256::ZERO)
    );

    // End-to-end: CALLER > 2^160 - 1 cannot branch to SELFDESTRUCT.
    let mut asm = Asm::new();
    asm.push_u256(bound);
    asm.op(0x33); // CALLER
    asm.op(0x11); // GT
    asm.jumpi("dead");
    asm.op(0x00);
    asm.jumpdest("dead");
    asm.push0();
    asm.op(0xff);
    let code = asm.finish();
    let (report, _insns, cfg) = run_code_with_cfg(&code, 0, &EntryAssumptions::default());
    let dead_pc = *cfg.blocks.keys().next_back().unwrap();
    assert!(report.dead_blocks.contains(&dead_pc));

    // End-to-end: ISZERO(x) > 1 can never be true (result is in [0, 1]).
    let mut asm = Asm::new();
    asm.push_u8(1); // right operand of GT (1)
    asm.op(0x33); // CALLER
    asm.op(0x15); // ISZERO -> [0,1]
    asm.op(0x11); // GT -> ISZERO(CALLER) > 1
    asm.jumpi("dead2");
    asm.op(0x00);
    asm.jumpdest("dead2");
    asm.push0();
    asm.op(0xff);
    let code = asm.finish();
    let (report, _insns, cfg) = run_code_with_cfg(&code, 0, &EntryAssumptions::default());
    let dead_pc = *cfg.blocks.keys().next_back().unwrap();
    assert!(report.dead_blocks.contains(&dead_pc));
    assert!(
        report
            .edges
            .iter()
            .any(|e| e.to_pc == dead_pc && !e.feasible)
    );
}

#[test]
fn equality_contradiction_prunes_dead_selfdestruct() {
    // if (CALLER == 1) { if (CALLER == 2) SELFDESTRUCT; }
    let mut asm = Asm::new();
    asm.push_u8(1);
    asm.op(0x33); // CALLER
    asm.op(0x14); // EQ
    asm.jumpi("check2");
    asm.op(0x00); // STOP else
    asm.jumpdest("check2");
    asm.push_u8(2);
    asm.op(0x33); // CALLER again: symbolic environment carries CALLER == 1
    asm.op(0x14); // EQ -> constant false
    asm.jumpi("dead");
    asm.op(0x00);
    asm.jumpdest("dead");
    asm.push0();
    asm.op(0xff); // SELFDESTRUCT
    let code = asm.finish();
    let (report, insns, cfg) = run_code_with_cfg(&code, 0, &EntryAssumptions::default());
    let dead_pc = cfg
        .blocks
        .keys()
        .copied()
        .find(|pc| {
            cfg.blocks.get(pc).is_some_and(|b| {
                insns[b.insn_start..b.insn_end]
                    .iter()
                    .any(|i| i.opcode.byte == 0xff)
            })
        })
        .expect("SELFDESTRUCT block");
    assert!(report.dead_blocks.contains(&dead_pc));
    let dead_edge = report.edges.iter().find(|e| e.to_pc == dead_pc).unwrap();
    assert!(!dead_edge.feasible);
    assert_eq!(dead_edge.reason, "branch_contradiction");
    assert!(
        !report
            .edges
            .iter()
            .any(|e| e.feasible && e.to_pc == dead_pc)
    );
}

#[test]
fn interval_contradiction_prunes_dead_branch() {
    // if (CALLER < 10) { if (!(CALLER < 10)) SELFDESTRUCT; }
    let mut asm = Asm::new();
    asm.push_u8(10);
    asm.op(0x33); // CALLER
    asm.op(0x10); // LT -> CALLER < 10
    asm.jumpi("under");
    asm.op(0x00);
    asm.jumpdest("under");
    asm.push_u8(10);
    asm.op(0x33);
    asm.op(0x10); // CALLER < 10 -> constant true inside interval [0, 9]
    asm.op(0x15); // ISZERO -> false
    asm.jumpi("dead");
    asm.op(0x00);
    asm.jumpdest("dead");
    asm.push0();
    asm.op(0xff);
    let code = asm.finish();
    let (report, insns, cfg) = run_code_with_cfg(&code, 0, &EntryAssumptions::default());
    let dead_pc = cfg
        .blocks
        .keys()
        .copied()
        .find(|pc| {
            cfg.blocks.get(pc).is_some_and(|b| {
                insns[b.insn_start..b.insn_end]
                    .iter()
                    .any(|i| i.opcode.byte == 0xff)
            })
        })
        .unwrap();
    assert!(report.dead_blocks.contains(&dead_pc));
    assert!(
        report
            .edges
            .iter()
            .any(|e| e.to_pc == dead_pc && !e.feasible && e.reason == "branch_contradiction")
    );
    // Feasible branches under CALLER < 10 must still be reachable.
    assert!(report.feasible_edges >= 2);
}

#[test]
fn modular_wrap_add_never_falsely_prunes_zero_equality() {
    // x in {MAX-1, MAX}; x + 1 can wrap to 0 and must keep the equality feasible.
    let x = AbsVal {
        min: U256::MAX.wrapping_sub(U256::ONE),
        max: U256::MAX,
        ..AbsVal::top()
    }
    .normalize();
    let one = AbsVal::exact(U256::ONE);
    let sum = x.add(&one);
    assert!(!sum.is_bottom());
    assert!(sum.may_equal(U256::ZERO));
    assert!(sum.may_equal(U256::MAX));
    assert_ne!(
        eval_eq(&sum, &AbsVal::exact(U256::ZERO)).exact_const(),
        Some(U256::ZERO)
    );

    // End-to-end: if (CALLDATALOAD(0) + 1 == 0) SELFDESTRUCT; the branch is feasible.
    let mut asm = Asm::new();
    asm.push0();
    asm.op(0x35); // CALLDATALOAD(0)
    asm.push_u8(1);
    asm.op(0x01); // ADD
    asm.push0();
    asm.op(0x14); // EQ with 0
    asm.jumpi("wrap_target");
    asm.op(0x00);
    asm.jumpdest("wrap_target");
    asm.push0();
    asm.op(0xff);
    let code = asm.finish();
    let (report, _insns, cfg) = run_code_with_cfg(&code, 0, &EntryAssumptions::default());
    let target_pc = *cfg.blocks.keys().next_back().unwrap();
    assert!(
        report
            .edges
            .iter()
            .any(|e| e.to_pc == target_pc && e.feasible)
    );
    assert!(!report.dead_blocks.contains(&target_pc));
}

#[test]
fn diamond_join_soundness_preserves_gap_values() {
    let a = AbsVal {
        min: U256::ZERO,
        max: U256::from_u64(5),
        ..AbsVal::top()
    }
    .normalize();
    let b = AbsVal {
        min: U256::from_u64(10),
        max: U256::from_u64(20),
        ..AbsVal::top()
    }
    .normalize();
    let joined = a.join(&b);
    assert_eq!(joined.min, U256::ZERO);
    assert_eq!(joined.max, U256::from_u64(20));
    // The hull is deliberately imprecise over the gap: x == 12 stays feasible.
    assert!(joined.may_equal(U256::from_u64(12)));
    assert!(joined.may_equal(U256::from_u64(6)));

    let mut s1 = State::new();
    s1.stack.push(StackVal::from_val(a));
    let mut s2 = State::new();
    s2.stack.push(StackVal::from_val(b));
    let merged = s1.join(&s2);
    assert_eq!(merged.stack[0].val.min, U256::ZERO);
    assert_eq!(merged.stack[0].val.max, U256::from_u64(20));
    assert!(merged.stack[0].val.may_equal(U256::from_u64(12)));
}

#[test]
fn loop_widening_always_terminates_and_json_is_deterministic() {
    // A back-edge incrementing a value forever; widening must converge quickly.
    let mut asm = Asm::new();
    asm.push0(); // initial counter = 0
    asm.jumpdest("loop");
    asm.push_u8(1);
    asm.op(0x01); // ADD (counter += 1)
    asm.op(0x80); // DUP1
    asm.push_u8(200);
    asm.op(0x90); // SWAP1 -> [counter, 200, counter]
    asm.op(0x10); // LT -> counter < 200
    asm.jumpi("loop");
    asm.op(0x50);
    asm.op(0x00);
    let code = asm.finish();
    let (report, insns, cfg) = run_code_with_cfg(&code, 0, &EntryAssumptions::default());
    assert!(report.iterations > 0);
    assert!(report.iterations <= MAX_PRUNE_STEPS);
    assert!(!report.truncated);
    assert!(report.edges.iter().any(|e| e.feasible));
    let json1 = report.to_json();
    let report2 = analyze_feasibility(&insns, &cfg, 0, &EntryAssumptions::default());
    assert_eq!(json1, report2.to_json());

    // Direct widening snaps changing bounds to 0 / MAX.
    let old = AbsVal {
        min: U256::ZERO,
        max: U256::from_u64(5),
        ..AbsVal::top()
    }
    .normalize();
    let new = AbsVal {
        min: U256::ZERO,
        max: U256::from_u64(6),
        ..AbsVal::top()
    }
    .normalize();
    let widened = old.widen(&new);
    assert_eq!(widened.min, U256::ZERO);
    assert_eq!(widened.max, U256::MAX);
}

#[test]
fn dispatcher_calldatasize_and_mutually_exclusive_selector_pruning() {
    // Solidity-style dispatcher with guards inside selector bodies.
    let sel1 = 0x1122_3344u32;
    let sel2 = 0x5566_7788u32;
    let mut asm = Asm::new();
    // entry: if (calldatasize < 4) revert
    asm.push_u8(4);
    asm.op(0x36); // CALLDATASIZE
    asm.op(0x10); // LT -> calldatasize < 4
    asm.jumpi("revert");
    // selector = calldataload(0) >> 224
    asm.push0();
    asm.op(0x35);
    asm.push_u8(0xe0);
    asm.op(0x1c); // SHR
    asm.op(0x80); // DUP1
    asm.push_u32(sel1);
    asm.op(0x14); // EQ
    asm.jumpi("body1");
    asm.push_u32(sel2);
    asm.op(0x14);
    asm.jumpi("body2");
    asm.op(0x00);
    // body1: has a dead calldatasize < 4 check and dead selector == sel2 branch.
    asm.jumpdest("body1");
    asm.push_u8(4);
    asm.op(0x36);
    asm.op(0x10); // calldatasize < 4
    asm.jumpi("dead1");
    asm.push0();
    asm.op(0x35);
    asm.push_u8(0xe0);
    asm.op(0x1c);
    asm.push_u32(sel2);
    asm.op(0x14);
    asm.jumpi("dead2");
    asm.op(0x00);
    asm.jumpdest("dead1");
    asm.push0();
    asm.op(0xff);
    asm.jumpdest("dead2");
    asm.push0();
    asm.op(0xff);
    // body2: normal exit.
    asm.jumpdest("body2");
    asm.op(0x00);
    // revert block
    asm.jumpdest("revert");
    asm.push0();
    asm.push0();
    asm.op(0xfd);
    let code = asm.finish();

    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let dispatch = analyze_dispatch_and_events(&insns, &cfg);
    assert_eq!(dispatch.functions.len(), 2);
    let body1_pc = dispatch
        .functions
        .iter()
        .find(|f| f.selector == format!("0x{sel1:08x}"))
        .unwrap()
        .entry_pc;
    let body2_pc = dispatch
        .functions
        .iter()
        .find(|f| f.selector == format!("0x{sel2:08x}"))
        .unwrap()
        .entry_pc;

    // Entry assumption calldatasize >= 4 prunes the guard's revert branch at PC 0.
    let entry_assumptions = EntryAssumptions {
        min_calldatasize: Some(U256::from_u64(4)),
        ..EntryAssumptions::default()
    };
    let entry_report = analyze_feasibility(&insns, &cfg, 0, &entry_assumptions);
    let revert_pc = cfg
        .blocks
        .keys()
        .copied()
        .find(|pc| cfg.blocks[pc].ends_with_revert)
        .unwrap();
    assert!(entry_report.dead_blocks.contains(&revert_pc));
    assert!(entry_report.edge(0, revert_pc).is_some_and(|e| !e.feasible));

    // Inside selector 1 body: selector == sel1 && calldatasize >= 4.
    let assumptions = EntryAssumptions::inside_selector(sel1);
    let report = analyze_feasibility(&insns, &cfg, body1_pc, &assumptions);
    assert_eq!(report.assumed_selector, Some(format!("0x{:064x}", sel1)));
    let dead1_pc = cfg
        .blocks
        .keys()
        .copied()
        .find(|pc| {
            cfg.blocks[pc].insn_end > cfg.blocks[pc].insn_start
                && insns[cfg.blocks[pc].insn_start..cfg.blocks[pc].insn_end]
                    .iter()
                    .any(|i| i.opcode.byte == 0xff)
                && *pc > body1_pc
                && *pc < body2_pc
        })
        .unwrap();
    // dead1 is the first SELFDESTRUCT block between body1 and body2.
    let dead_blocks: Vec<usize> = cfg
        .blocks
        .keys()
        .copied()
        .filter(|pc| {
            insns[cfg.blocks[pc].insn_start..cfg.blocks[pc].insn_end]
                .iter()
                .any(|i| i.opcode.byte == 0xff)
        })
        .collect();
    assert!(dead_blocks.len() >= 2);
    for dead_pc in dead_blocks {
        assert!(
            report.dead_blocks.contains(&dead_pc),
            "dead selector/calldatasize branch block {dead_pc} must be pruned"
        );
        assert!(
            !report
                .edges
                .iter()
                .any(|e| e.feasible && e.to_pc == dead_pc)
        );
    }
    assert!(!report.dead_blocks.contains(&body1_pc));
    assert!(dead1_pc > body1_pc);
}

#[test]
fn empty_and_truncated_bytecode_are_safe() {
    let report = run_code(&[], 0, &EntryAssumptions::default());
    assert_eq!(report.block_count, 0);
    assert_eq!(report.edge_count, 0);
    assert!(report.edges.is_empty());
    assert!(report.dead_blocks.is_empty());
    let json = report.to_json();
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["block_count"], 0);

    // Truncated PUSH32 at EOF must disassemble safely and never panic.
    let truncated = vec![0x7f, 0x01, 0x02, 0x03];
    let insns = disassemble(&truncated);
    let cfg = ControlFlowGraph::build(&insns);
    let report = analyze_feasibility(&insns, &cfg, 0, &EntryAssumptions::default());
    assert_eq!(report.block_count, 1);
    assert!(report.edge_count == 0 || report.feasible_edges <= report.edge_count);
}

#[test]
fn adversarial_24k_diamond_loop_bytecode_is_bounded() {
    const TARGET_LEN: usize = 24 * 1024;
    let mut asm = Asm::new();
    asm.jumpdest("b0");
    let mut i = 0usize;
    while asm.bytes.len() < TARGET_LEN {
        let cur = format!("b{i}");
        if i > 0 {
            asm.jumpdest(&cur);
        }
        // Diamond-ish conditional branches that all converge, plus a caller mask test.
        asm.op(0x33); // CALLER
        asm.push_u8(1);
        asm.op(0x14); // EQ
        asm.jumpi(&format!("b{}", i + 1));
        asm.op(0x33);
        asm.push_u8(2);
        asm.op(0x10); // LT
        asm.jumpi(&format!("b{}", i + 1));
        asm.push_u8(0xff);
        asm.op(0x33);
        asm.op(0x16);
        asm.jumpi(&format!("b{}", i + 1));
        i += 1;
    }
    asm.jumpdest(&format!("b{i}"));
    asm.jump("b0"); // back-edge loop
    let code = asm.finish();
    assert!(code.len() >= TARGET_LEN, "generated {} bytes", code.len());
    let (report, _insns, _cfg) = run_code_with_cfg(&code, 0, &EntryAssumptions::default());
    assert!(report.block_count > 100);
    assert!(report.iterations <= MAX_PRUNE_STEPS);
    let json1 = report.to_json();
    let report2 = run_code(&code, 0, &EntryAssumptions::default());
    assert!(report2.iterations <= MAX_PRUNE_STEPS);
    assert_eq!(json1, report2.to_json());
}

#[test]
fn bitwise_shifts_and_byte_keep_known_bits() {
    let word = AbsVal::top();
    let sel = eval_shr(&AbsVal::exact(U256::from_u64(0xe0)), &word);
    assert_eq!(sel.max, U256::from_u64(0xffff_ffff));
    assert_eq!(sel.known_zeros, U256::mask_bits(32).not());
    assert!(sel.may_equal(U256::from_u64(0x1122_3344)));

    let shifted = eval_shl(
        &AbsVal::exact(U256::from_u64(4)),
        &AbsVal::exact(U256::from_u64(3)),
    );
    assert_eq!(shifted.exact_const(), Some(U256::from_u64(48)));

    let byte = eval_byte(&AbsVal::exact(U256::from_u64(0)), &AbsVal::top());
    assert_eq!(byte.max, U256::from_u64(0xff));
    assert_eq!(byte.known_zeros, U256::from_u64(0xff).not());
    let mut w = [0u8; 32];
    w[0] = 0xab;
    let byte_const = eval_byte(
        &AbsVal::exact(U256::ZERO),
        &AbsVal::exact(U256::from_be_bytes(w)),
    );
    assert_eq!(byte_const.exact_const(), Some(U256::from_u64(0xab)));
}

#[test]
fn gt_and_lt_branch_refinement_contracts_symbols() {
    let mut state = State::new();
    let caller = address_val(SymId::Caller);
    let ten = AbsVal::exact(U256::from_u64(10));
    state.assume_bool_cond(&BoolCond::Lt(caller.clone(), ten.clone()), true);
    let v = state.sym_env.get(&SymId::Caller).unwrap();
    assert!(v.max <= U256::from_u64(9));

    let mut state2 = State::new();
    state2.assume_bool_cond(&BoolCond::Gt(caller.clone(), ten.clone()), true);
    let v2 = state2.sym_env.get(&SymId::Caller).unwrap();
    assert!(v2.min >= U256::from_u64(11));

    let mut state3 = State::new();
    state3.assume_bool_cond(&BoolCond::Lt(caller.clone(), ten.clone()), false);
    let v3 = state3.sym_env.get(&SymId::Caller).unwrap();
    assert!(v3.min >= U256::from_u64(10));

    // Contradictory refinement becomes Bottom.
    state3.assume_bool_cond(&BoolCond::Lt(caller.clone(), ten), true);
    assert!(state3.is_bottom());

    // NonZero refinement on a symbol tightens the interval away from 0.
    let mut state4 = State::new();
    state4.assume_bool_cond(&BoolCond::NonZero(caller), true);
    assert!(state4.sym_env.get(&SymId::Caller).unwrap().min >= U256::ONE);
}

#[test]
fn report_json_shape_and_determinism() {
    let mut asm = Asm::new();
    asm.push_u8(1);
    asm.op(0x33);
    asm.op(0x14);
    asm.jumpi("a");
    asm.op(0x00);
    asm.jumpdest("a");
    asm.op(0x00);
    let code = asm.finish();
    let r1 = run_code(&code, 0, &EntryAssumptions::default());
    let r2 = run_code(&code, 0, &EntryAssumptions::default());
    assert_eq!(r1, r2);
    let json1 = r1.to_json();
    let json2 = r2.to_json();
    assert_eq!(json1, json2);
    let parsed: serde_json::Value = serde_json::from_str(&json1).unwrap();
    assert_eq!(parsed["entry_pc"], 0);
    assert_eq!(
        parsed["edge_count"].as_u64().unwrap() as usize,
        r1.edges.len()
    );
    assert_eq!(
        parsed["feasible_edges"].as_u64().unwrap() as usize,
        r1.feasible_edges
    );
    assert_eq!(
        parsed["infeasible_edges"].as_u64().unwrap() as usize,
        r1.infeasible_edges
    );
}

#[test]
fn unknown_shift_and_random_ops_do_not_panic_or_overprune() {
    let mut asm = Asm::new();
    // Unknown shift value must not prune a branch.
    asm.op(0x36); // CALLDATASIZE (shift)
    asm.push0();
    asm.op(0x33); // CALLER? compute something; SHL pops shift top?
    asm.op(0x1b);
    asm.jumpi("target");
    asm.op(0x00);
    asm.jumpdest("target");
    asm.op(0x00);
    let code = asm.finish();
    let (report, _insns, cfg) = run_code_with_cfg(&code, 0, &EntryAssumptions::default());
    let target = *cfg.blocks.keys().next_back().unwrap();
    assert!(report.edges.iter().any(|e| e.to_pc == target && e.feasible));
}

#[test]
fn contract_analysis_pipeline_reuse_smoke() {
    // Verify the public pipeline API used by the prototype stays usable for a
    // minimal nonpayable-style contract.
    let mut asm = Asm::new();
    asm.op(0x34); // CALLVALUE
    asm.op(0x15); // ISZERO
    asm.jumpi("ok");
    asm.push0();
    asm.push0();
    asm.op(0xfd);
    asm.jumpdest("ok");
    asm.op(0x00);
    let code = asm.finish();
    let (analysis, insns, cfg) = evm_re::analyze_bytecode(&code);
    assert_eq!(analysis.raw_len, code.len());
    assert!(analysis.block_count >= 2);
    let report = analyze_feasibility(&insns, &cfg, 0, &EntryAssumptions::default());
    assert!(report.feasible_edges >= 1);
}
