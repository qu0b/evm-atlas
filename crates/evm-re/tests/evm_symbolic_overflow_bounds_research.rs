//! Stage-3 research prototype: 256-bit unsigned interval & bit-width prover for
//! unchecked EVM arithmetic and silent narrowing downcasts.
//!
//! This test-only module builds directly on `evm_re::{disasm, cfg}` and stays
//! completely outside the production analyzer. It implements an exact 256-bit
//! `[lo, hi]` interval domain, path-sensitive branch refinement, and four
//! high-signal classifications:
//!   * `ProvablySafeUncheckedArithmetic` (info / zero false positives)
//!   * `UncheckedOverflowableAddOrMul` (high)
//!   * `UncheckedUnderflowableSub` (high)
//!   * `UnsafeSilentNarrowingDowncast` (medium)

use evm_re::cfg::{ControlFlowGraph, EdgeKind};
use evm_re::disasm::{Instruction, disassemble};
use evm_re::metadata::strip_metadata;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Instant;

// ---------------------------------------------------------------------------
// Exact 256-bit unsigned integer
// ---------------------------------------------------------------------------

/// Little-endian 4-limb 256-bit unsigned integer with exact wide arithmetic.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
struct U256([u64; 4]);

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for U256 {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        for i in (0..4).rev() {
            let ord = self.0[i].cmp(&other.0[i]);
            if ord != std::cmp::Ordering::Equal {
                return ord;
            }
        }
        std::cmp::Ordering::Equal
    }
}

impl U256 {
    const ZERO: Self = Self([0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0]);
    const MAX: Self = Self([u64::MAX; 4]);

    const fn from_u64(v: u64) -> Self {
        Self([v, 0, 0, 0])
    }

    fn from_be_bytes(bytes: &[u8]) -> Self {
        let mut out = Self::ZERO;
        let start = bytes.len().saturating_sub(32);
        for &b in &bytes[start..] {
            out = out.shl_wrapping(8);
            out.0[0] |= u64::from(b);
        }
        out
    }

    fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            let limb = self.0[3 - i].to_be_bytes();
            out[i * 8..(i + 1) * 8].copy_from_slice(&limb);
        }
        out
    }

    fn hex(self) -> String {
        let bytes = self.to_be_bytes();
        let first = bytes.iter().position(|&b| b != 0).unwrap_or(32);
        if first == 32 {
            "0x0".to_string()
        } else {
            format!("0x{}", hex::encode(&bytes[first..]))
        }
    }

    fn is_zero(self) -> bool {
        self.0 == [0, 0, 0, 0]
    }

    fn bit(self, idx: u32) -> bool {
        if idx >= 256 {
            return false;
        }
        ((self.0[(idx / 64) as usize] >> (idx % 64)) & 1) != 0
    }

    fn set_bit(&mut self, idx: u32) {
        if idx < 256 {
            self.0[(idx / 64) as usize] |= 1u64 << (idx % 64);
        }
    }

    fn bit_len(self) -> u32 {
        for i in (0..4).rev() {
            if self.0[i] != 0 {
                return (i as u32) * 64 + (64 - self.0[i].leading_zeros());
            }
        }
        0
    }

    fn mask_bits(bits: u32) -> Self {
        if bits == 0 {
            return Self::ZERO;
        }
        if bits >= 256 {
            return Self::MAX;
        }
        let mut out = Self::ZERO;
        let full = bits / 64;
        for i in 0..full as usize {
            out.0[i] = u64::MAX;
        }
        let rem = bits % 64;
        if rem != 0 {
            out.0[full as usize] = (1u64 << rem) - 1;
        }
        out
    }

    fn overflowing_add(self, rhs: Self) -> (Self, bool) {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for (i, slot) in out.iter_mut().enumerate() {
            let sum = u128::from(self.0[i]) + u128::from(rhs.0[i]) + carry;
            *slot = sum as u64;
            carry = sum >> 64;
        }
        (Self(out), carry != 0)
    }

    fn add_overflows(a: Self, b: Self) -> bool {
        a.overflowing_add(b).1
    }

    fn wrapping_add(self, rhs: Self) -> Self {
        self.overflowing_add(rhs).0
    }

    fn overflowing_sub(self, rhs: Self) -> (Self, bool) {
        let mut out = [0u64; 4];
        let mut borrow = 0u128;
        for (i, slot) in out.iter_mut().enumerate() {
            let a = u128::from(self.0[i]);
            let b = u128::from(rhs.0[i]) + borrow;
            if a >= b {
                *slot = (a - b) as u64;
                borrow = 0;
            } else {
                *slot = ((1u128 << 64) + a - b) as u64;
                borrow = 1;
            }
        }
        (Self(out), borrow != 0)
    }

    fn wrapping_sub(self, rhs: Self) -> Self {
        self.overflowing_sub(rhs).0
    }

    fn saturating_sub_one(self) -> Self {
        if self.is_zero() {
            Self::ZERO
        } else {
            self.wrapping_sub(Self::ONE)
        }
    }

    fn checked_add_one(self) -> Option<Self> {
        let (v, ov) = self.overflowing_add(Self::ONE);
        if ov { None } else { Some(v) }
    }

    fn full_mul_512(a: Self, b: Self) -> [u64; 8] {
        let mut out = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let k = i + j;
                let cur = u128::from(out[k]) + u128::from(a.0[i]) * u128::from(b.0[j]) + carry;
                out[k] = cur as u64;
                carry = cur >> 64;
            }
            let mut k = i + 4;
            while carry != 0 && k < 8 {
                let cur = u128::from(out[k]) + carry;
                out[k] = cur as u64;
                carry = cur >> 64;
                k += 1;
            }
        }
        out
    }

    fn mul_overflows(a: Self, b: Self) -> bool {
        let wide = Self::full_mul_512(a, b);
        wide[4..].iter().any(|&limb| limb != 0)
    }

    fn wrapping_mul(self, rhs: Self) -> Self {
        let wide = Self::full_mul_512(self, rhs);
        Self([wide[0], wide[1], wide[2], wide[3]])
    }

    fn bit_and(self, rhs: Self) -> Self {
        Self([
            self.0[0] & rhs.0[0],
            self.0[1] & rhs.0[1],
            self.0[2] & rhs.0[2],
            self.0[3] & rhs.0[3],
        ])
    }

    fn shl_wrapping(self, shift: u32) -> Self {
        if shift == 0 {
            return self;
        }
        if shift >= 256 {
            return Self::ZERO;
        }
        let word = (shift / 64) as usize;
        let bit = shift % 64;
        let mut out = [0u64; 4];
        for (i, slot) in out.iter_mut().enumerate().skip(word) {
            let src = i - word;
            *slot = self.0[src] << bit;
            if bit != 0 && src > 0 {
                *slot |= self.0[src - 1] >> (64 - bit);
            }
        }
        Self(out)
    }

    /// Exact left shift; returns `None` when any set bit would be lost.
    fn shl_exact(self, shift: u32) -> Option<Self> {
        if self.is_zero() {
            return Some(Self::ZERO);
        }
        if shift >= 256 || self.bit_len() + shift > 256 {
            return None;
        }
        Some(self.shl_wrapping(shift))
    }

    fn shr(self, shift: u32) -> Self {
        if shift == 0 {
            return self;
        }
        if shift >= 256 {
            return Self::ZERO;
        }
        let word = (shift / 64) as usize;
        let bit = shift % 64;
        let mut out = [0u64; 4];
        for (i, slot) in out.iter_mut().enumerate().take(4usize.saturating_sub(word)) {
            let src = i + word;
            *slot = self.0[src] >> bit;
            if bit != 0 && src + 1 < 4 {
                *slot |= self.0[src + 1] << (64 - bit);
            }
        }
        Self(out)
    }

    fn div_rem(self, divisor: Self) -> (Self, Self) {
        if divisor.is_zero() {
            return (Self::ZERO, Self::ZERO);
        }
        if self < divisor {
            return (Self::ZERO, self);
        }
        let mut quotient = Self::ZERO;
        let mut remainder = Self::ZERO;
        for i in (0..256u32).rev() {
            let carry = remainder.0[3] >> 63 != 0;
            remainder = remainder.shl_wrapping(1);
            if self.bit(i) {
                remainder.0[0] |= 1;
            }
            if carry || remainder >= divisor {
                let (next, borrow) = remainder.overflowing_sub(divisor);
                // When carry was set, subtracting a 256-bit divisor always
                // consumes the 257th bit, so the new remainder is < divisor.
                let _ = borrow;
                remainder = next;
                quotient.set_bit(i);
            }
        }
        (quotient, remainder)
    }

    fn checked_div(self, divisor: Self) -> Self {
        self.div_rem(divisor).0
    }

    fn checked_mod(self, divisor: Self) -> Self {
        self.div_rem(divisor).1
    }
}

// ---------------------------------------------------------------------------
// Interval domain
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Interval {
    lo: U256,
    hi: U256,
}

impl Interval {
    const FULL: Self = Self {
        lo: U256::ZERO,
        hi: U256::MAX,
    };

    fn constant(c: U256) -> Self {
        Self { lo: c, hi: c }
    }

    fn bounded_hi(hi: U256) -> Self {
        Self { lo: U256::ZERO, hi }
    }

    fn is_constant(self) -> bool {
        self.lo == self.hi
    }

    fn hull(self, other: Self) -> Self {
        Self {
            lo: self.lo.min(other.lo),
            hi: self.hi.max(other.hi),
        }
    }

    fn intersect(self, other: Self) -> Option<Self> {
        let lo = self.lo.max(other.lo);
        let hi = self.hi.min(other.hi);
        if lo <= hi {
            Some(Self { lo, hi })
        } else {
            None
        }
    }
}

fn interval_add(a: Interval, b: Interval) -> (Interval, bool) {
    if U256::add_overflows(a.hi, b.hi) {
        (Interval::FULL, false)
    } else {
        (
            Interval {
                lo: a.lo.wrapping_add(b.lo),
                hi: a.hi.wrapping_add(b.hi),
            },
            true,
        )
    }
}

fn interval_sub(a: Interval, b: Interval) -> (Interval, bool) {
    if a.lo >= b.hi {
        (
            Interval {
                lo: a.lo.wrapping_sub(b.hi),
                hi: a.hi.wrapping_sub(b.lo),
            },
            true,
        )
    } else {
        (Interval::FULL, false)
    }
}

fn interval_mul(a: Interval, b: Interval) -> (Interval, bool) {
    if U256::mul_overflows(a.hi, b.hi) {
        (Interval::FULL, false)
    } else {
        (
            Interval {
                lo: a.lo.wrapping_mul(b.lo),
                hi: a.hi.wrapping_mul(b.hi),
            },
            true,
        )
    }
}

fn interval_shl(shift: U256, value: Interval) -> Interval {
    if shift.is_zero() {
        return value;
    }
    if shift >= U256::from_u64(256) {
        return Interval::constant(U256::ZERO);
    }
    let k = shift_to_u32(shift).unwrap();
    match value.hi.shl_exact(k) {
        Some(hi) => {
            let lo = value.lo.shl_exact(k).unwrap_or(U256::ZERO);
            Interval { lo, hi }
        }
        None => Interval::FULL,
    }
}

fn shift_to_u32(v: U256) -> Option<u32> {
    if v.0[1] == 0 && v.0[2] == 0 && v.0[3] == 0 && v.0[0] <= u64::from(u32::MAX) {
        Some(v.0[0] as u32)
    } else {
        None
    }
}

fn interval_div(a: Interval, b: Interval) -> Interval {
    if let Some(d) = const_divisor(b) {
        if d.is_zero() {
            Interval::constant(U256::ZERO)
        } else {
            Interval {
                lo: a.lo.checked_div(d),
                hi: a.hi.checked_div(d),
            }
        }
    } else {
        Interval::FULL
    }
}

fn interval_mod(a: Interval, b: Interval) -> Interval {
    if let Some(m) = const_divisor(b) {
        if m.is_zero() {
            Interval::constant(U256::ZERO)
        } else {
            Interval::bounded_hi(a.hi.min(m.saturating_sub_one()))
        }
    } else {
        Interval::FULL
    }
}

fn interval_shr(shift: Interval, value: Interval) -> Interval {
    if let Some(k) = const_divisor(shift) {
        if k.is_zero() {
            value
        } else if k >= U256::from_u64(256) {
            Interval::constant(U256::ZERO)
        } else {
            let k32 = shift_to_u32(k).unwrap();
            Interval {
                lo: value.lo.shr(k32),
                hi: value.hi.shr(k32),
            }
        }
    } else {
        Interval::bounded_hi(value.hi)
    }
}

fn interval_and(a: Interval, b: Interval) -> Interval {
    if a.is_constant() && b.is_constant() {
        Interval::constant(a.lo.bit_and(b.lo))
    } else if a.is_constant() {
        Interval::bounded_hi(b.hi.min(a.lo))
    } else if b.is_constant() {
        Interval::bounded_hi(a.hi.min(b.lo))
    } else {
        Interval::bounded_hi(a.hi.min(b.hi))
    }
}

fn width_mask_width(mask: U256) -> Option<u32> {
    [8u32, 16, 32, 64, 96, 128, 160]
        .into_iter()
        .find(|&w| U256::mask_bits(w) == mask)
}

// ---------------------------------------------------------------------------
// Abstract values, predicates and states
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum CmpOp {
    Lt,
    Gt,
    Eq,
    Ne,
    Le,
    Ge,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum BoolExpr {
    Cmp {
        op: CmpOp,
        lhs: Operand,
        rhs: Operand,
    },
    Not(Box<BoolExpr>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Operand {
    id: u64,
    interval: Interval,
    origin: Option<Box<Origin>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Origin {
    None,
    Add {
        pc: usize,
        lhs: Operand,
        rhs: Operand,
    },
    Mul {
        pc: usize,
        lhs: Operand,
        rhs: Operand,
    },
    Sub {
        pc: usize,
        lhs: Operand,
        rhs: Operand,
    },
    Div {
        pc: usize,
        lhs: Operand,
        rhs: Operand,
    },
    Shr {
        pc: usize,
        shift: Option<U256>,
        value: Operand,
    },
    Downcast {
        pc: usize,
        src: Operand,
        width: u32,
        narrowed: bool,
    },
}

impl Origin {
    fn optional(self) -> Option<Box<Self>> {
        match self {
            Origin::None => None,
            other => Some(Box::new(other)),
        }
    }
}

fn snapshot_operand(v: &Val, with_origin: bool) -> Operand {
    Operand {
        id: v.id,
        interval: v.interval,
        origin: if with_origin {
            v.origin.clone().optional()
        } else {
            None
        },
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Val {
    id: u64,
    interval: Interval,
    pred: Option<BoolExpr>,
    origin: Origin,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct State {
    stack: Vec<Val>,
    mem: BTreeMap<U256, Val>,
    next_id: u64,
    feasible: bool,
    guarded_ops: BTreeSet<usize>,
    upper_bounds: BTreeMap<u64, U256>,
    known_ge: BTreeSet<(u64, u64)>,
}

impl State {
    fn empty() -> Self {
        Self {
            stack: Vec::new(),
            mem: BTreeMap::new(),
            next_id: 0,
            feasible: true,
            guarded_ops: BTreeSet::new(),
            upper_bounds: BTreeMap::new(),
            known_ge: BTreeSet::new(),
        }
    }

    fn fresh(&mut self, interval: Interval, pred: Option<BoolExpr>, origin: Origin) -> Val {
        let id = self.next_id;
        self.next_id += 1;
        Val {
            id,
            interval,
            pred,
            origin,
        }
    }

    fn unknown(&mut self) -> Val {
        self.fresh(Interval::FULL, None, Origin::None)
    }

    fn constant(&mut self, c: U256) -> Val {
        self.fresh(Interval::constant(c), None, Origin::None)
    }

    fn pop(&mut self) -> Val {
        self.stack.pop().unwrap_or_else(|| self.unknown())
    }

    fn pop_two(&mut self) -> (Val, Val) {
        let a = self.pop();
        let b = self.pop();
        (a, b)
    }

    fn interval_of(&self, id: u64) -> Option<Interval> {
        for v in self.stack.iter().rev() {
            if v.id == id {
                return Some(v.interval);
            }
        }
        for v in self.mem.values() {
            if v.id == id {
                return Some(v.interval);
            }
        }
        None
    }

    fn refine_id(&mut self, id: u64, new_interval: Interval) -> bool {
        if new_interval.lo > new_interval.hi {
            self.feasible = false;
            return false;
        }
        let mut current = new_interval;
        let mut found = false;
        for v in self.stack.iter_mut() {
            if v.id == id {
                found = true;
                if let Some(inter) = v.interval.intersect(new_interval) {
                    current = inter;
                } else {
                    self.feasible = false;
                    return false;
                }
            }
        }
        for v in self.mem.values_mut() {
            if v.id == id {
                found = true;
                if let Some(inter) = v.interval.intersect(new_interval) {
                    current = inter;
                } else {
                    self.feasible = false;
                    return false;
                }
            }
        }
        if found {
            for v in self.stack.iter_mut() {
                if v.id == id {
                    v.interval = current;
                }
            }
            for v in self.mem.values_mut() {
                if v.id == id {
                    v.interval = current;
                }
            }
            let entry = self.upper_bounds.entry(id).or_insert(current.hi);
            if current.hi < *entry {
                *entry = current.hi;
            }
        }
        true
    }

    fn canonicalize(&mut self) {
        let mut order = Vec::new();
        let mut seen = BTreeSet::new();
        for v in &self.stack {
            collect_val_ids(v, &mut seen, &mut order);
        }
        for v in self.mem.values() {
            collect_val_ids(v, &mut seen, &mut order);
        }
        for &id in self.upper_bounds.keys() {
            if seen.insert(id) {
                order.push(id);
            }
        }
        for &(a, b) in &self.known_ge {
            if seen.insert(a) {
                order.push(a);
            }
            if seen.insert(b) {
                order.push(b);
            }
        }
        let mut map = BTreeMap::new();
        for (idx, id) in order.iter().enumerate() {
            map.insert(*id, idx as u64);
        }
        for v in &mut self.stack {
            remap_val(v, &map);
        }
        for v in self.mem.values_mut() {
            remap_val(v, &map);
        }
        let old_bounds = std::mem::take(&mut self.upper_bounds);
        for (id, hi) in old_bounds {
            if let Some(&new_id) = map.get(&id) {
                self.upper_bounds.insert(new_id, hi);
            }
        }
        let old_ge = std::mem::take(&mut self.known_ge);
        for (a, b) in old_ge {
            if let (Some(&na), Some(&nb)) = (map.get(&a), map.get(&b)) {
                self.known_ge.insert((na, nb));
            }
        }
        self.next_id = map.len() as u64;
    }
}

fn collect_operand_ids(op: &Operand, seen: &mut BTreeSet<u64>, order: &mut Vec<u64>) {
    if seen.insert(op.id) {
        order.push(op.id);
    }
    if let Some(origin) = &op.origin {
        collect_origin_ids(origin, seen, order);
    }
}

fn collect_origin_ids(origin: &Origin, seen: &mut BTreeSet<u64>, order: &mut Vec<u64>) {
    match origin {
        Origin::None => {}
        Origin::Add { lhs, rhs, .. }
        | Origin::Mul { lhs, rhs, .. }
        | Origin::Sub { lhs, rhs, .. }
        | Origin::Div { lhs, rhs, .. } => {
            collect_operand_ids(lhs, seen, order);
            collect_operand_ids(rhs, seen, order);
        }
        Origin::Shr { value, .. } => collect_operand_ids(value, seen, order),
        Origin::Downcast { src, .. } => collect_operand_ids(src, seen, order),
    }
}

fn collect_bool_ids(expr: &BoolExpr, seen: &mut BTreeSet<u64>, order: &mut Vec<u64>) {
    match expr {
        BoolExpr::Cmp { lhs, rhs, .. } => {
            collect_operand_ids(lhs, seen, order);
            collect_operand_ids(rhs, seen, order);
        }
        BoolExpr::Not(inner) => collect_bool_ids(inner, seen, order),
    }
}

fn collect_val_ids(v: &Val, seen: &mut BTreeSet<u64>, order: &mut Vec<u64>) {
    if seen.insert(v.id) {
        order.push(v.id);
    }
    if let Some(pred) = &v.pred {
        collect_bool_ids(pred, seen, order);
    }
    collect_origin_ids(&v.origin, seen, order);
}

fn remap_operand(op: &mut Operand, map: &BTreeMap<u64, u64>) {
    if let Some(&new_id) = map.get(&op.id) {
        op.id = new_id;
    }
    if let Some(origin) = &mut op.origin {
        remap_origin(origin, map);
    }
}

fn remap_origin(origin: &mut Origin, map: &BTreeMap<u64, u64>) {
    match origin {
        Origin::None => {}
        Origin::Add { lhs, rhs, .. }
        | Origin::Mul { lhs, rhs, .. }
        | Origin::Sub { lhs, rhs, .. }
        | Origin::Div { lhs, rhs, .. } => {
            remap_operand(lhs, map);
            remap_operand(rhs, map);
        }
        Origin::Shr { value, .. } => remap_operand(value, map),
        Origin::Downcast { src, .. } => remap_operand(src, map),
    }
}

fn remap_bool(expr: &mut BoolExpr, map: &BTreeMap<u64, u64>) {
    match expr {
        BoolExpr::Cmp { lhs, rhs, .. } => {
            remap_operand(lhs, map);
            remap_operand(rhs, map);
        }
        BoolExpr::Not(inner) => remap_bool(inner, map),
    }
}

fn remap_val(v: &mut Val, map: &BTreeMap<u64, u64>) {
    if let Some(&new_id) = map.get(&v.id) {
        v.id = new_id;
    }
    if let Some(pred) = &mut v.pred {
        remap_bool(pred, map);
    }
    remap_origin(&mut v.origin, map);
}

fn join_states(a: &State, b: &State) -> State {
    if a.stack.len() != b.stack.len() {
        // Unusual stack-height mismatch across incoming edges: fall back to a
        // conservative unknown stack of the larger height.
        let height = a.stack.len().max(b.stack.len());
        let mut out = State::empty();
        for _ in 0..height {
            let v = out.unknown();
            out.stack.push(v);
        }
        out.guarded_ops = a
            .guarded_ops
            .intersection(&b.guarded_ops)
            .copied()
            .collect();
        out.canonicalize();
        return out;
    }
    let mut pair_to_id: BTreeMap<(u64, u64), u64> = BTreeMap::new();
    let mut next_id = 0u64;
    let mut get_id = |pair: (u64, u64)| -> u64 {
        if let Some(&id) = pair_to_id.get(&pair) {
            id
        } else {
            let id = next_id;
            next_id += 1;
            pair_to_id.insert(pair, id);
            id
        }
    };
    let mut out = State {
        stack: Vec::with_capacity(a.stack.len()),
        mem: BTreeMap::new(),
        next_id: 0,
        feasible: true,
        guarded_ops: a
            .guarded_ops
            .intersection(&b.guarded_ops)
            .copied()
            .collect(),
        upper_bounds: BTreeMap::new(),
        known_ge: BTreeSet::new(),
    };
    for (va, vb) in a.stack.iter().zip(b.stack.iter()) {
        let id = get_id((va.id, vb.id));
        out.stack.push(Val {
            id,
            interval: va.interval.hull(vb.interval),
            pred: None,
            origin: Origin::None,
        });
    }
    for (offset, va) in &a.mem {
        if let Some(vb) = b.mem.get(offset) {
            let id = get_id((va.id, vb.id));
            out.mem.insert(
                *offset,
                Val {
                    id,
                    interval: va.interval.hull(vb.interval),
                    pred: None,
                    origin: Origin::None,
                },
            );
        }
    }
    for ((a_id, b_id), joined_id) in &pair_to_id {
        if let (Some(ba), Some(bb)) = (a.upper_bounds.get(a_id), b.upper_bounds.get(b_id)) {
            out.upper_bounds.insert(*joined_id, (*ba).max(*bb));
        }
    }
    let map_a: BTreeMap<u64, u64> = pair_to_id
        .iter()
        .map(|(&(a_id, _), &joined)| (a_id, joined))
        .collect();
    let map_b: BTreeMap<u64, u64> = pair_to_id
        .iter()
        .map(|(&(_, b_id), &joined)| (b_id, joined))
        .collect();
    let ge_a: BTreeSet<(u64, u64)> = a
        .known_ge
        .iter()
        .filter_map(|&(x, y)| Some((*map_a.get(&x)?, *map_a.get(&y)?)))
        .collect();
    let ge_b: BTreeSet<(u64, u64)> = b
        .known_ge
        .iter()
        .filter_map(|&(x, y)| Some((*map_b.get(&x)?, *map_b.get(&y)?)))
        .collect();
    out.known_ge = ge_a.intersection(&ge_b).copied().collect();
    out.next_id = next_id;
    out.canonicalize();
    out
}

fn widen_state(previous: &State, joined: &State) -> State {
    let mut out = joined.clone();
    if previous.stack.len() == out.stack.len() {
        for (prev, cur) in previous.stack.iter().zip(out.stack.iter_mut()) {
            if prev.interval != cur.interval {
                if cur.interval.lo < prev.interval.lo {
                    cur.interval.lo = U256::ZERO;
                }
                if cur.interval.hi > prev.interval.hi {
                    cur.interval.hi = U256::MAX;
                }
            }
        }
    }
    for (offset, cur) in out.mem.iter_mut() {
        if let Some(prev) = previous.mem.get(offset)
            && prev.interval != cur.interval
        {
            if cur.interval.lo < prev.interval.lo {
                cur.interval.lo = U256::ZERO;
            }
            if cur.interval.hi > prev.interval.hi {
                cur.interval.hi = U256::MAX;
            }
        }
    }
    out.canonicalize();
    out
}

// ---------------------------------------------------------------------------
// Branch refinement & guard recognition
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct Constraint {
    op: CmpOp,
    lhs: Operand,
    rhs: Operand,
}

fn negate_cmp(op: &CmpOp) -> CmpOp {
    match op {
        CmpOp::Lt => CmpOp::Ge,
        CmpOp::Ge => CmpOp::Lt,
        CmpOp::Gt => CmpOp::Le,
        CmpOp::Le => CmpOp::Gt,
        CmpOp::Eq => CmpOp::Ne,
        CmpOp::Ne => CmpOp::Eq,
    }
}

fn constraints_from_bool(expr: &BoolExpr, truth: bool, out: &mut Vec<Constraint>) {
    match expr {
        BoolExpr::Not(inner) => constraints_from_bool(inner, !truth, out),
        BoolExpr::Cmp { op, lhs, rhs } => {
            let eff = if truth { op.clone() } else { negate_cmp(op) };
            out.push(Constraint {
                op: eff,
                lhs: lhs.clone(),
                rhs: rhs.clone(),
            });
        }
    }
}

fn operands_match(a: &Operand, b: &Operand) -> bool {
    a.id == b.id || (a.interval.is_constant() && a.interval == b.interval)
}

fn apply_branch(mut state: State, cond: &Val, truth: bool) -> State {
    let mut constraints = Vec::new();
    if let Some(pred) = &cond.pred {
        constraints_from_bool(pred, truth, &mut constraints);
    } else {
        let zero = state.fresh(Interval::constant(U256::ZERO), None, Origin::None);
        let c = Operand {
            id: zero.id,
            interval: zero.interval,
            origin: None,
        };
        let lhs = snapshot_operand(cond, true);
        if truth {
            constraints.push(Constraint {
                op: CmpOp::Ne,
                lhs,
                rhs: c,
            });
        } else {
            constraints.push(Constraint {
                op: CmpOp::Eq,
                lhs,
                rhs: c,
            });
        }
    }
    for c in &constraints {
        apply_constraint(&mut state, c);
        if !state.feasible {
            break;
        }
    }
    state
}

fn apply_constraint(state: &mut State, c: &Constraint) {
    if !state.feasible {
        return;
    }
    let ia = state.interval_of(c.lhs.id).unwrap_or(c.lhs.interval);
    let ib = state.interval_of(c.rhs.id).unwrap_or(c.rhs.interval);

    // Equality-driven SHR zero-extension guard: SHR(w, x) == 0 implies x < 2^w.
    if matches!(c.op, CmpOp::Eq) {
        for (a, b) in [(&c.lhs, &c.rhs), (&c.rhs, &c.lhs)] {
            if b.interval.is_constant()
                && b.interval.lo.is_zero()
                && let Some(Origin::Shr {
                    shift: Some(shift),
                    value,
                    ..
                }) = a.origin.as_deref()
                && let Some(w) = shift_to_u32(*shift)
            {
                let mask = if w >= 256 {
                    U256::MAX
                } else {
                    U256::mask_bits(w)
                };
                let cur = state.interval_of(value.id).unwrap_or(value.interval);
                let refined = Interval {
                    lo: cur.lo,
                    hi: cur.hi.min(mask),
                };
                state.refine_id(value.id, refined);
                let entry = state.upper_bounds.entry(value.id).or_insert(mask);
                if mask < *entry {
                    *entry = mask;
                }
            }
        }
    }

    if c.lhs.id == c.rhs.id {
        match c.op {
            CmpOp::Lt | CmpOp::Gt | CmpOp::Ne => {
                state.feasible = false;
            }
            _ => {}
        }
    } else {
        let mut new_a = ia;
        let mut new_b = ib;
        match c.op {
            CmpOp::Lt => {
                if ia.lo >= ib.hi {
                    state.feasible = false;
                    return;
                }
                new_a.hi = new_a.hi.min(ib.hi.saturating_sub_one());
                if let Some(inc) = ia.lo.checked_add_one() {
                    new_b.lo = new_b.lo.max(inc);
                } else {
                    state.feasible = false;
                    return;
                }
            }
            CmpOp::Ge => {
                if ia.hi < ib.lo {
                    state.feasible = false;
                    return;
                }
                new_a.lo = new_a.lo.max(ib.lo);
                new_b.hi = new_b.hi.min(ia.hi);
            }
            CmpOp::Gt => {
                if ia.hi <= ib.lo {
                    state.feasible = false;
                    return;
                }
                new_b.hi = new_b.hi.min(ia.hi.saturating_sub_one());
                if let Some(inc) = ib.lo.checked_add_one() {
                    new_a.lo = new_a.lo.max(inc);
                } else {
                    state.feasible = false;
                    return;
                }
            }
            CmpOp::Le => {
                if ia.lo > ib.hi {
                    state.feasible = false;
                    return;
                }
                new_a.hi = new_a.hi.min(ib.hi);
                new_b.lo = new_b.lo.max(ia.lo);
            }
            CmpOp::Eq => {
                let lo = ia.lo.max(ib.lo);
                let hi = ia.hi.min(ib.hi);
                if lo > hi {
                    state.feasible = false;
                    return;
                }
                new_a = Interval { lo, hi };
                new_b = Interval { lo, hi };
            }
            CmpOp::Ne => {
                if ia.is_constant() && ib.is_constant() && ia.lo == ib.lo {
                    state.feasible = false;
                    return;
                }
            }
        }
        if new_a.lo > new_a.hi || new_b.lo > new_b.hi {
            state.feasible = false;
            return;
        }
        state.refine_id(c.lhs.id, new_a);
        state.refine_id(c.rhs.id, new_b);
        let eb = state.upper_bounds.entry(c.lhs.id).or_insert(new_a.hi);
        if new_a.hi < *eb {
            *eb = new_a.hi;
        }
        let eb = state.upper_bounds.entry(c.rhs.id).or_insert(new_b.hi);
        if new_b.hi < *eb {
            *eb = new_b.hi;
        }
    }

    // Directed `hi >= lo` relations implied by this branch.
    let mut ge_pairs: Vec<(Operand, Operand)> = Vec::new();
    match c.op {
        CmpOp::Ge | CmpOp::Gt => ge_pairs.push((c.lhs.clone(), c.rhs.clone())),
        CmpOp::Le | CmpOp::Lt => ge_pairs.push((c.rhs.clone(), c.lhs.clone())),
        CmpOp::Eq => {
            ge_pairs.push((c.lhs.clone(), c.rhs.clone()));
            ge_pairs.push((c.rhs.clone(), c.lhs.clone()));
        }
        CmpOp::Ne => {}
    }
    for (hi_op, lo_op) in &ge_pairs {
        if hi_op.id != lo_op.id {
            state.known_ge.insert((hi_op.id, lo_op.id));
        }
        // Solidity 0.8 overflow check: sum >= addend means ADD did not wrap.
        if let Some(Origin::Add { pc, lhs, rhs }) = hi_op.origin.as_deref()
            && (operands_match(lo_op, lhs) || operands_match(lo_op, rhs))
        {
            state.guarded_ops.insert(*pc);
        }
    }

    // Solidity 0.8 multiplication check: DIV(prod, a) == b.
    if matches!(c.op, CmpOp::Eq) {
        check_mul_guard_pair(state, &c.lhs, &c.rhs);
        check_mul_guard_pair(state, &c.rhs, &c.lhs);
    }

    // Downcast guards are recorded through the refined intervals and
    // upper_bounds map; no extra post-operation guard state is needed here.
}

fn check_mul_guard_pair(state: &mut State, div_side: &Operand, other: &Operand) {
    let Some(origin) = div_side.origin.as_deref() else {
        return;
    };
    let Origin::Div {
        lhs: prod,
        rhs: divisor,
        ..
    } = origin
    else {
        return;
    };
    let Some(prod_origin) = prod.origin.as_deref() else {
        return;
    };
    let Origin::Mul { pc, lhs, rhs } = prod_origin else {
        return;
    };
    let divisor_matches_l = operands_match(divisor, lhs);
    let divisor_matches_r = operands_match(divisor, rhs);
    let other_matches_l = operands_match(other, lhs);
    let other_matches_r = operands_match(other, rhs);
    if (divisor_matches_l && other_matches_r) || (divisor_matches_r && other_matches_l) {
        state.guarded_ops.insert(*pc);
    }
}

// ---------------------------------------------------------------------------
// Block execution
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ArithKind {
    Add,
    Mul,
    Sub,
}

impl ArithKind {
    fn opcode_name(self) -> &'static str {
        match self {
            ArithKind::Add => "ADD",
            ArithKind::Mul => "MUL",
            ArithKind::Sub => "SUB",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ArithProof {
    ByInterval,
    ByGuard,
    Potential,
}

#[derive(Clone, Debug)]
struct ArithEvent {
    pc: usize,
    kind: ArithKind,
    opcode: &'static str,
    lhs_interval: Interval,
    rhs_interval: Interval,
    result_interval: Interval,
    proof: ArithProof,
}

#[derive(Clone, Debug)]
struct DowncastSinkCandidate {
    pc: usize,
    width: u32,
    sink: &'static str,
    src_interval: Interval,
}

#[derive(Clone, Default)]
struct BlockEvents {
    arith: Vec<ArithEvent>,
    downcast: Vec<DowncastSinkCandidate>,
}

#[derive(Clone)]
struct EdgeOut {
    target_pc: usize,
    state: State,
}

struct BlockOutcome {
    edges: Vec<EdgeOut>,
    terminal_state: State,
    events: BlockEvents,
}

fn record_downcast_sink(state: &State, val: &Val, sink: &'static str, events: &mut BlockEvents) {
    if let Origin::Downcast {
        pc,
        src,
        width,
        narrowed,
    } = &val.origin
    {
        if !*narrowed {
            return;
        }
        let mask = U256::mask_bits(*width);
        let bound_safe = state.upper_bounds.get(&src.id).is_some_and(|b| *b <= mask);
        let interval_safe = state.interval_of(src.id).is_some_and(|iv| iv.hi <= mask);
        let op_guarded = state.guarded_ops.contains(pc);
        if !bound_safe && !interval_safe && !op_guarded {
            events.downcast.push(DowncastSinkCandidate {
                pc: *pc,
                width: *width,
                sink,
                src_interval: src.interval,
            });
        }
    }
}

fn record_downcast_memory_range(
    state: &State,
    offset: U256,
    size: U256,
    sink: &'static str,
    events: &mut BlockEvents,
) {
    if let Some(end) = offset.checked_add_u256(size) {
        for (key, val) in &state.mem {
            if *key >= offset && *key < end {
                record_downcast_sink(state, val, sink, events);
            }
        }
    } else {
        for (key, val) in &state.mem {
            if *key >= offset {
                record_downcast_sink(state, val, sink, events);
            }
        }
    }
}

trait U256AddExt {
    fn checked_add_u256(self, rhs: U256) -> Option<U256>;
}

impl U256AddExt for U256 {
    fn checked_add_u256(self, rhs: U256) -> Option<U256> {
        let (v, ov) = self.overflowing_add(rhs);
        if ov { None } else { Some(v) }
    }
}

fn saturating_add_small(a: U256, b: u64) -> U256 {
    a.checked_add_u256(U256::from_u64(b)).unwrap_or(U256::MAX)
}

fn ranges_overlap(a: U256, a_len: u64, b: U256, b_len: u64) -> bool {
    let a_end = saturating_add_small(a, a_len.saturating_sub(1));
    let b_end = saturating_add_small(b, b_len.saturating_sub(1));
    a <= b_end && b <= a_end
}

fn run_block(
    insns: &[Instruction],
    block_pc: usize,
    cfg: &ControlFlowGraph,
    mut state: State,
    audit: bool,
) -> BlockOutcome {
    let block = &cfg.blocks[&block_pc];
    let mut events = BlockEvents::default();
    let mut jumpi_cond: Option<Val> = None;
    let mut saw_jumpi = false;

    for insn in &insns[block.insn_start..block.insn_end] {
        let b = insn.opcode.byte;
        let pc = insn.pc;
        match b {
            0x5f => {
                let v = state.constant(U256::ZERO);
                state.stack.push(v);
            }
            0x60..=0x7f => {
                let value = U256::from_be_bytes(&insn.immediate);
                let v = state.constant(value);
                state.stack.push(v);
            }
            0x80..=0x8f => {
                let depth = (b - 0x80) as usize;
                let len = state.stack.len();
                if len > depth {
                    let v = state.stack[len - 1 - depth].clone();
                    state.stack.push(v);
                } else {
                    let v = state.unknown();
                    state.stack.push(v);
                }
            }
            0x90..=0x9f => {
                let depth = (b - 0x90 + 1) as usize;
                let len = state.stack.len();
                if len > depth {
                    state.stack.swap(len - 1, len - 1 - depth);
                }
            }
            0x50 => {
                state.pop();
            }
            0x01..=0x03 => {
                let (a, c) = state.pop_two();
                let kind = match b {
                    0x01 => ArithKind::Add,
                    0x02 => ArithKind::Mul,
                    _ => ArithKind::Sub,
                };
                let lhs_op = snapshot_operand(&a, false);
                let rhs_op = snapshot_operand(&c, false);
                let (res_interval, safe_by_interval) = match kind {
                    ArithKind::Add => interval_add(a.interval, c.interval),
                    ArithKind::Mul => interval_mul(a.interval, c.interval),
                    ArithKind::Sub => interval_sub(a.interval, c.interval),
                };
                let proof = if safe_by_interval {
                    ArithProof::ByInterval
                } else if matches!(kind, ArithKind::Sub) && state.known_ge.contains(&(a.id, c.id)) {
                    ArithProof::ByGuard
                } else {
                    ArithProof::Potential
                };
                let origin = match kind {
                    ArithKind::Add => Origin::Add {
                        pc,
                        lhs: lhs_op.clone(),
                        rhs: rhs_op.clone(),
                    },
                    ArithKind::Mul => Origin::Mul {
                        pc,
                        lhs: lhs_op.clone(),
                        rhs: rhs_op.clone(),
                    },
                    ArithKind::Sub => Origin::Sub {
                        pc,
                        lhs: lhs_op.clone(),
                        rhs: rhs_op.clone(),
                    },
                };
                let result = state.fresh(res_interval, None, origin);
                let ev = ArithEvent {
                    pc,
                    kind,
                    opcode: kind.opcode_name(),
                    lhs_interval: a.interval,
                    rhs_interval: c.interval,
                    result_interval: res_interval,
                    proof,
                };
                events.arith.push(ev);
                state.stack.push(result);
            }
            0x04 => {
                // DIV(a, b) = top a / second b
                let (a, c) = state.pop_two();
                let interval = interval_div(a.interval, c.interval);
                let lhs_origin = match &a.origin {
                    Origin::Mul { .. } => Some(Box::new(a.origin.clone())),
                    _ => None,
                };
                let lhs = Operand {
                    id: a.id,
                    interval: a.interval,
                    origin: lhs_origin,
                };
                let rhs = snapshot_operand(&c, false);
                let origin = Origin::Div { pc, lhs, rhs };
                let result = state.fresh(interval, None, origin);
                state.stack.push(result);
            }
            0x06 => {
                // MOD(a, b)
                let (a, c) = state.pop_two();
                let interval = interval_mod(a.interval, c.interval);
                let result = state.fresh(interval, None, Origin::None);
                state.stack.push(result);
            }
            0x1b => {
                // SHL(shift, value)
                let (shift, value) = state.pop_two();
                let interval = if let Some(k) = const_divisor(shift.interval) {
                    interval_shl(k, value.interval)
                } else {
                    Interval::FULL
                };
                let result = state.fresh(interval, None, Origin::None);
                state.stack.push(result);
            }
            0x1c => {
                // SHR(shift, value)
                let (shift, value) = state.pop_two();
                let shift_const = const_divisor(shift.interval);
                let interval = interval_shr(shift.interval, value.interval);
                let origin = Origin::Shr {
                    pc,
                    shift: shift_const,
                    value: snapshot_operand(&value, false),
                };
                let result = state.fresh(interval, None, origin);
                state.stack.push(result);
            }
            0x1a => {
                // BYTE(index, value)
                let _ = state.pop_two();
                let result = state.fresh(
                    Interval::bounded_hi(U256::from_u64(255)),
                    None,
                    Origin::None,
                );
                state.stack.push(result);
            }
            0x10 | 0x11 | 0x14 => {
                let (a, c) = state.pop_two();
                let op = match b {
                    0x10 => CmpOp::Lt,
                    0x11 => CmpOp::Gt,
                    _ => CmpOp::Eq,
                };
                let pred = BoolExpr::Cmp {
                    op,
                    lhs: snapshot_operand(&a, true),
                    rhs: snapshot_operand(&c, true),
                };
                let result = state.fresh(
                    Interval {
                        lo: U256::ZERO,
                        hi: U256::ONE,
                    },
                    Some(pred),
                    Origin::None,
                );
                state.stack.push(result);
            }
            0x12 | 0x13 => {
                let _ = state.pop_two();
                let result = state.fresh(
                    Interval {
                        lo: U256::ZERO,
                        hi: U256::ONE,
                    },
                    None,
                    Origin::None,
                );
                state.stack.push(result);
            }
            0x15 => {
                let a = state.pop();
                let pred = if let Some(expr) = a.pred.clone() {
                    BoolExpr::Not(Box::new(expr))
                } else {
                    let zero = state.fresh(Interval::constant(U256::ZERO), None, Origin::None);
                    let rhs = Operand {
                        id: zero.id,
                        interval: zero.interval,
                        origin: None,
                    };
                    BoolExpr::Cmp {
                        op: CmpOp::Eq,
                        lhs: snapshot_operand(&a, true),
                        rhs,
                    }
                };
                let result = state.fresh(
                    Interval {
                        lo: U256::ZERO,
                        hi: U256::ONE,
                    },
                    Some(pred),
                    Origin::None,
                );
                state.stack.push(result);
            }
            0x16 => {
                // AND
                let (a, c) = state.pop_two();
                let (mask, src) = if a.interval.is_constant() {
                    (Some(a.interval.lo), c.clone())
                } else if c.interval.is_constant() {
                    (Some(c.interval.lo), a.clone())
                } else {
                    (None, a.clone())
                };
                let interval = interval_and(a.interval, c.interval);
                let origin = if let Some(m) = mask {
                    if let Some(width) = width_mask_width(m) {
                        let narrowed = src.interval.hi > m;
                        Origin::Downcast {
                            pc,
                            src: snapshot_operand(&src, false),
                            width,
                            narrowed,
                        }
                    } else {
                        Origin::None
                    }
                } else {
                    Origin::None
                };
                let result = state.fresh(interval, None, origin);
                state.stack.push(result);
            }
            0x17 | 0x18 => {
                let (a, c) = state.pop_two();
                let interval = if a.interval.is_constant() && c.interval.is_constant() {
                    let v = if b == 0x17 {
                        U256([
                            a.interval.lo.0[0] | c.interval.lo.0[0],
                            a.interval.lo.0[1] | c.interval.lo.0[1],
                            a.interval.lo.0[2] | c.interval.lo.0[2],
                            a.interval.lo.0[3] | c.interval.lo.0[3],
                        ])
                    } else {
                        U256([
                            a.interval.lo.0[0] ^ c.interval.lo.0[0],
                            a.interval.lo.0[1] ^ c.interval.lo.0[1],
                            a.interval.lo.0[2] ^ c.interval.lo.0[2],
                            a.interval.lo.0[3] ^ c.interval.lo.0[3],
                        ])
                    };
                    Interval::constant(v)
                } else {
                    Interval::FULL
                };
                let result = state.fresh(interval, None, Origin::None);
                state.stack.push(result);
            }
            0x19 => {
                let _ = state.pop();
                let result = state.unknown();
                state.stack.push(result);
            }
            0x30 | 0x32 | 0x33 | 0x41 => {
                // ADDRESS, ORIGIN, CALLER, COINBASE are 160-bit addresses.
                let result = state.fresh(
                    Interval::bounded_hi(U256::mask_bits(160)),
                    None,
                    Origin::None,
                );
                state.stack.push(result);
            }
            0x35 | 0x54 | 0x5c => {
                // CALLDATALOAD / SLOAD / TLOAD
                let _ = state.pop();
                let result = state.unknown();
                state.stack.push(result);
            }
            0x36 | 0x38 | 0x3d | 0x42..=0x4a | 0x58 | 0x59 | 0x5a => {
                // Environment / size / block values with unknown full range.
                let result = state.unknown();
                state.stack.push(result);
            }
            0x51 => {
                // MLOAD
                let off = state.pop();
                let val = if off.interval.is_constant() {
                    if let Some(v) = state.mem.get(&off.interval.lo) {
                        let (interval, origin) = (v.interval, v.origin.clone());
                        state.fresh(interval, None, origin)
                    } else {
                        state.unknown()
                    }
                } else {
                    state.unknown()
                };
                state.stack.push(val);
            }
            0x52 => {
                // MSTORE(offset, value) writes a full 32-byte word.
                let off = state.pop();
                let val = state.pop();
                if off.interval.is_constant() {
                    let offv = off.interval.lo;
                    state
                        .mem
                        .retain(|key, _| !ranges_overlap(*key, 32, offv, 32));
                    state.mem.insert(offv, val);
                } else {
                    // Unknown destination may clobber any previously cached word.
                    state.mem.clear();
                }
            }
            0x53 => {
                // MSTORE8(offset, value) only writes one byte and invalidates
                // every cached full-word entry whose range overlaps it.
                let off = state.pop();
                let _ = state.pop();
                if off.interval.is_constant() {
                    let offv = off.interval.lo;
                    state
                        .mem
                        .retain(|key, _| !ranges_overlap(*key, 32, offv, 1));
                } else {
                    state.mem.clear();
                }
            }
            0x55 => {
                // SSTORE(slot, value)
                let slot = state.pop();
                let value = state.pop();
                if audit {
                    record_downcast_sink(&state, &value, "SSTORE", &mut events);
                }
                let _ = slot;
            }
            0x5d => {
                let _slot = state.pop();
                let value = state.pop();
                if audit {
                    record_downcast_sink(&state, &value, "TSTORE", &mut events);
                }
            }
            0x37 | 0x39 | 0x3c | 0x3e | 0x5e => {
                // CALLDATACOPY / CODECOPY / EXTCODECOPY / RETURNDATACOPY / MCOPY:
                // destination may be unknown, so invalidate all cached memory.
                let inputs = insn.opcode.inputs as usize;
                for _ in 0..inputs {
                    state.pop();
                }
                for _ in 0..insn.opcode.outputs {
                    let v = state.unknown();
                    state.stack.push(v);
                }
                state.mem.clear();
            }
            0xf1 | 0xf2 | 0xf4 | 0xfa => {
                // CALL-like: check all consumed arguments as potential sinks.
                let sink = match b {
                    0xf1 => "CALL",
                    0xf2 => "CALLCODE",
                    0xf4 => "DELEGATECALL",
                    _ => "STATICCALL",
                };
                let count = insn.opcode.inputs as usize;
                let mut args = Vec::with_capacity(count);
                for _ in 0..count {
                    args.push(state.pop());
                }
                if audit {
                    for arg in &args {
                        record_downcast_sink(&state, arg, sink, &mut events);
                    }
                }
                // The output buffer may overwrite any cached memory word.
                state.mem.clear();
                let result = state.fresh(
                    Interval {
                        lo: U256::ZERO,
                        hi: U256::ONE,
                    },
                    None,
                    Origin::None,
                );
                state.stack.push(result);
            }
            0xf3 => {
                // RETURN(offset, size)
                let off = state.pop();
                let size = state.pop();
                if audit && off.interval.is_constant() {
                    let sz = if size.interval.is_constant() {
                        size.interval.lo
                    } else {
                        U256::from_u64(32)
                    };
                    record_downcast_memory_range(
                        &state,
                        off.interval.lo,
                        sz,
                        "RETURN",
                        &mut events,
                    );
                }
            }
            0xfd => {
                let _ = state.pop_two();
            }
            0x00 => {}
            0x56 => {
                let _dest = state.pop();
            }
            0x57 => {
                let _dest = state.pop();
                let cond = state.pop();
                jumpi_cond = Some(cond);
                saw_jumpi = true;
            }
            0x5b => {}
            0xa0..=0xa4 => {
                let count = insn.opcode.inputs as usize;
                for _ in 0..count {
                    state.pop();
                }
            }
            0xf0 | 0xf5 => {
                let count = insn.opcode.inputs as usize;
                for _ in 0..count {
                    state.pop();
                }
                let result = state.unknown();
                state.stack.push(result);
            }
            0xff => {
                let _ = state.pop();
            }
            _ => {
                let inputs = insn.opcode.inputs as usize;
                for _ in 0..inputs {
                    state.pop();
                }
                for _ in 0..insn.opcode.outputs {
                    let v = state.unknown();
                    state.stack.push(v);
                }
            }
        }
    }

    let block_ref = &cfg.blocks[&block_pc];
    let mut edges = Vec::new();
    if saw_jumpi {
        let cond = jumpi_cond.unwrap_or_else(|| state.unknown());
        let true_state = apply_branch(state.clone(), &cond, true);
        let false_state = apply_branch(state.clone(), &cond, false);
        for edge in &block_ref.edges {
            match edge.kind {
                EdgeKind::ConditionalJumpTrue if true_state.feasible => {
                    edges.push(EdgeOut {
                        target_pc: edge.target_pc,
                        state: true_state.clone(),
                    });
                }
                EdgeKind::ConditionalJumpFalse if false_state.feasible => {
                    edges.push(EdgeOut {
                        target_pc: edge.target_pc,
                        state: false_state.clone(),
                    });
                }
                _ => {}
            }
        }
    } else {
        for edge in &block_ref.edges {
            if state.feasible {
                edges.push(EdgeOut {
                    target_pc: edge.target_pc,
                    state: state.clone(),
                });
            }
        }
    }

    BlockOutcome {
        edges,
        terminal_state: state,
        events,
    }
}

fn const_divisor(iv: Interval) -> Option<U256> {
    if iv.is_constant() { Some(iv.lo) } else { None }
}

// ---------------------------------------------------------------------------
// CFG dataflow
// ---------------------------------------------------------------------------

fn is_revert_sink(cfg: &ControlFlowGraph, pc: usize, depth: usize) -> bool {
    if depth > 8 {
        return false;
    }
    let Some(block) = cfg.blocks.get(&pc) else {
        return false;
    };
    if block.ends_with_revert {
        return true;
    }
    if block.edges.len() == 1 {
        let edge = &block.edges[0];
        if matches!(edge.kind, EdgeKind::Jump | EdgeKind::Fallthrough) {
            return is_revert_sink(cfg, edge.target_pc, depth + 1);
        }
    }
    false
}

fn compute_block_states(insns: &[Instruction], cfg: &ControlFlowGraph) -> BTreeMap<usize, State> {
    let mut in_states: BTreeMap<usize, State> = BTreeMap::new();
    if insns.is_empty() || !cfg.blocks.contains_key(&0) {
        return in_states;
    }
    let mut loop_headers: BTreeSet<usize> = BTreeSet::new();
    for (start_pc, block) in &cfg.blocks {
        for edge in &block.edges {
            if edge.target_pc <= *start_pc {
                loop_headers.insert(edge.target_pc);
            }
        }
    }
    let mut visits: BTreeMap<usize, usize> = BTreeMap::new();
    let mut work = VecDeque::new();
    in_states.insert(0, State::empty());
    work.push_back(0usize);
    visits.insert(0, 0);
    let mut steps = 0usize;
    while let Some(pc) = work.pop_front() {
        steps += 1;
        if steps > 200_000 {
            break;
        }
        let Some(state) = in_states.get(&pc).cloned() else {
            continue;
        };
        let outcome = run_block(insns, pc, cfg, state, false);
        for edge in outcome.edges {
            if !edge.state.feasible {
                continue;
            }
            if !cfg.blocks.contains_key(&edge.target_pc) {
                continue;
            }
            let mut incoming = edge.state;
            incoming.canonicalize();
            if let Some(old) = in_states.get(&edge.target_pc).cloned() {
                let mut joined = join_states(&old, &incoming);
                let v = visits.entry(edge.target_pc).or_insert(0);
                if *v >= 3 && loop_headers.contains(&edge.target_pc) {
                    joined = widen_state(&old, &joined);
                }
                joined.canonicalize();
                if joined != old {
                    *v += 1;
                    if *v > 256 {
                        // Convergence cap reached: fall back to a maximally
                        // conservative state instead of silently dropping the
                        // wider incoming state.
                        let mut top = State::empty();
                        for _ in 0..joined.stack.len() {
                            let v = top.unknown();
                            top.stack.push(v);
                        }
                        top.canonicalize();
                        if top != old {
                            in_states.insert(edge.target_pc, top);
                            work.push_back(edge.target_pc);
                        }
                    } else {
                        in_states.insert(edge.target_pc, joined);
                        work.push_back(edge.target_pc);
                    }
                }
            } else {
                in_states.insert(edge.target_pc, incoming);
                visits.insert(edge.target_pc, 0);
                work.push_back(edge.target_pc);
            }
        }
    }
    in_states
}

// ---------------------------------------------------------------------------
// Report model
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
enum Classification {
    ProvablySafeUncheckedArithmetic,
    UncheckedOverflowableAddOrMul,
    UncheckedUnderflowableSub,
    UnsafeSilentNarrowingDowncast,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Severity {
    Info,
    Medium,
    High,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct BoundsFinding {
    classification: Classification,
    severity: Severity,
    pc: usize,
    opcode: String,
    lhs: String,
    rhs: String,
    result: String,
    detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct BoundsSummary {
    provably_safe: usize,
    overflowable_add_mul: usize,
    underflowable_sub: usize,
    unsafe_downcast: usize,
    total_findings: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct IntegerBoundsReport {
    findings: Vec<BoundsFinding>,
    safe_certifications: Vec<BoundsFinding>,
    summary: BoundsSummary,
}

impl IntegerBoundsReport {
    fn count(&self, class: &Classification) -> usize {
        self.findings
            .iter()
            .chain(self.safe_certifications.iter())
            .filter(|f| &f.classification == class)
            .count()
    }
}

fn analyze_integer_bounds(raw_bytecode: &[u8]) -> IntegerBoundsReport {
    let (exec, _meta) = strip_metadata(raw_bytecode);
    let insns = disassemble(exec);
    let cfg = ControlFlowGraph::build(&insns);
    let block_states = compute_block_states(&insns, &cfg);

    let mut findings: BTreeMap<(usize, Classification), BoundsFinding> = BTreeMap::new();
    let mut safe: BTreeMap<(usize, Classification), BoundsFinding> = BTreeMap::new();

    for (&pc, state) in &block_states {
        let outcome = run_block(&insns, pc, &cfg, state.clone(), true);

        // Guards that are only recognized at a terminator branch show up in
        // the outgoing edge states. An operation is guarded only if every
        // continuing (non-reverting) predecessor edge agrees it was checked.
        let continuing: Vec<&EdgeOut> = outcome
            .edges
            .iter()
            .filter(|e| !is_revert_sink(&cfg, e.target_pc, 0))
            .collect();
        let common_guarded: Option<BTreeSet<usize>> = if continuing.is_empty() {
            Some(outcome.terminal_state.guarded_ops.clone())
        } else {
            let mut acc: Option<BTreeSet<usize>> = None;
            for edge in &continuing {
                acc = Some(match acc {
                    None => edge.state.guarded_ops.clone(),
                    Some(prev) => prev
                        .intersection(&edge.state.guarded_ops)
                        .copied()
                        .collect(),
                });
            }
            acc
        };
        let common_guarded = common_guarded.unwrap_or_default();

        for ev in outcome.events.arith {
            let guarded = common_guarded.contains(&ev.pc);
            let class = match ev.kind {
                ArithKind::Add | ArithKind::Mul => {
                    if matches!(ev.proof, ArithProof::ByInterval | ArithProof::ByGuard) || guarded {
                        Classification::ProvablySafeUncheckedArithmetic
                    } else {
                        Classification::UncheckedOverflowableAddOrMul
                    }
                }
                ArithKind::Sub => {
                    if matches!(ev.proof, ArithProof::ByInterval | ArithProof::ByGuard) || guarded {
                        Classification::ProvablySafeUncheckedArithmetic
                    } else {
                        Classification::UncheckedUnderflowableSub
                    }
                }
            };
            let (severity, detail) = match class {
                Classification::ProvablySafeUncheckedArithmetic => {
                    let why = if ev.proof == ArithProof::ByGuard || guarded {
                        "control-flow guard proves no wrap"
                    } else {
                        "interval bounds prove no wrap"
                    };
                    (Severity::Info, why.to_string())
                }
                Classification::UncheckedOverflowableAddOrMul => (
                    Severity::High,
                    "operand upper bounds can exceed 2^256-1 and no overflow check dominates"
                        .to_string(),
                ),
                Classification::UncheckedUnderflowableSub => (
                    Severity::High,
                    "operand lower bound is below subtrahend upper bound and no underflow guard dominates"
                        .to_string(),
                ),
                Classification::UnsafeSilentNarrowingDowncast => (Severity::Medium, String::new()),
            };
            let finding = BoundsFinding {
                classification: class.clone(),
                severity,
                pc: ev.pc,
                opcode: ev.opcode.to_string(),
                lhs: format!(
                    "[{}, {}]",
                    ev.lhs_interval.lo.hex(),
                    ev.lhs_interval.hi.hex()
                ),
                rhs: format!(
                    "[{}, {}]",
                    ev.rhs_interval.lo.hex(),
                    ev.rhs_interval.hi.hex()
                ),
                result: format!(
                    "[{}, {}]",
                    ev.result_interval.lo.hex(),
                    ev.result_interval.hi.hex()
                ),
                detail,
            };
            if class == Classification::ProvablySafeUncheckedArithmetic {
                safe.insert((ev.pc, class), finding);
            } else {
                findings.insert((ev.pc, class), finding);
            }
        }

        for dc in outcome.events.downcast {
            let class = Classification::UnsafeSilentNarrowingDowncast;
            let finding = BoundsFinding {
                classification: class.clone(),
                severity: Severity::Medium,
                pc: dc.pc,
                opcode: "AND".to_string(),
                lhs: format!(
                    "[{}, {}]",
                    dc.src_interval.lo.hex(),
                    dc.src_interval.hi.hex()
                ),
                rhs: format!("mask_{}", dc.width),
                result: format!("{} bits", dc.width),
                detail: format!(
                    "AND mask truncates a value whose upper bound exceeds 2^{}-1 before {} without a dominating range check",
                    dc.width, dc.sink
                ),
            };
            findings.insert((dc.pc, class), finding);
        }
    }

    let findings: Vec<BoundsFinding> = findings.into_values().collect();
    let safe_certifications: Vec<BoundsFinding> = safe.into_values().collect();
    let summary = BoundsSummary {
        provably_safe: safe_certifications.len(),
        overflowable_add_mul: findings
            .iter()
            .filter(|f| f.classification == Classification::UncheckedOverflowableAddOrMul)
            .count(),
        underflowable_sub: findings
            .iter()
            .filter(|f| f.classification == Classification::UncheckedUnderflowableSub)
            .count(),
        unsafe_downcast: findings
            .iter()
            .filter(|f| f.classification == Classification::UnsafeSilentNarrowingDowncast)
            .count(),
        total_findings: findings.len(),
    };
    IntegerBoundsReport {
        findings,
        safe_certifications,
        summary,
    }
}

// ---------------------------------------------------------------------------
// Bytecode assembler helper for tests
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

    fn label(&mut self, name: &str) {
        self.labels.insert(name.to_string(), self.code.len());
    }

    fn push_u256(&mut self, v: U256) {
        if v.is_zero() {
            self.code.push(0x5f);
            return;
        }
        let bytes = v.to_be_bytes();
        let first = bytes.iter().position(|&b| b != 0).unwrap();
        let len = 32 - first;
        self.code.push(0x5f + len as u8);
        self.code.extend_from_slice(&bytes[first..]);
    }

    fn push_u64(&mut self, v: u64) {
        self.push_u256(U256::from_u64(v));
    }

    fn push_mask_bits(&mut self, bits: u32) {
        self.push_u256(U256::mask_bits(bits));
    }

    fn push_label(&mut self, name: &str) {
        self.code.push(0x61);
        let pos = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((pos, name.to_string()));
    }

    fn jump_to(&mut self, name: &str) {
        self.push_label(name);
        self.op(0x56);
    }

    fn jumpi_to(&mut self, name: &str) {
        self.push_label(name);
        self.op(0x57);
    }

    fn dup(&mut self, n: u8) {
        self.op(0x7f + n);
    }

    fn swap(&mut self, n: u8) {
        self.op(0x8f + n);
    }

    fn load_calldata(&mut self, offset: u64) {
        self.push_u64(offset);
        self.op(0x35);
    }

    fn emit_revert_block(&mut self, name: &str) {
        self.label(name);
        self.op(0x5b); // JUMPDEST
        self.push_u64(0);
        self.dup(1);
        self.op(0xfd); // REVERT
    }

    fn store_top_to_slot0(&mut self) {
        self.push_u64(0);
        self.op(0x55);
    }

    fn return_top_word(&mut self) {
        self.push_u64(0);
        self.op(0x52); // MSTORE(0, top)
        self.push_u64(32);
        self.push_u64(0);
        self.op(0xf3); // RETURN(0, 32)
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, label) in self.fixups {
            let addr = *self.labels.get(&label).expect("label defined") as u16;
            self.code[pos..pos + 2].copy_from_slice(&addr.to_be_bytes());
        }
        self.code
    }
}

fn with_ipfs_metadata(code: &[u8]) -> Vec<u8> {
    let mut out = code.to_vec();
    // CBOR map {"ipfs": bytes(16)} with harmless-looking filler bytes.
    let mut cbor = vec![0xa1, 0x64, b'i', b'p', b'f', b's', 0x50];
    cbor.extend(std::iter::repeat_n(0x01u8, 16));
    let len = cbor.len() as u16;
    out.extend_from_slice(&cbor);
    out.extend_from_slice(&len.to_be_bytes());
    out
}

// ---------------------------------------------------------------------------
// Unit & soundness tests
// ---------------------------------------------------------------------------

#[test]
fn u256_add_overflow_boundary() {
    assert!(!U256::add_overflows(U256::MAX, U256::ZERO));
    assert!(!U256::add_overflows(
        U256::MAX.wrapping_sub(U256::ONE),
        U256::ONE
    ));
    assert!(U256::add_overflows(U256::MAX, U256::ONE));
    assert!(U256::add_overflows(
        U256::MAX.wrapping_sub(U256::ONE),
        U256::from_u64(2)
    ));
    assert_eq!(
        U256::MAX.wrapping_sub(U256::ONE).wrapping_add(U256::ONE),
        U256::MAX
    );
}

#[test]
fn u256_mul_overflow_exact_boundaries() {
    let u128_max = U256::mask_bits(128);
    let u129_max = U256::mask_bits(129);
    assert!(!U256::mul_overflows(u128_max, u128_max));
    assert!(U256::mul_overflows(u129_max, u128_max));
    assert!(!U256::mul_overflows(U256::MAX, U256::ZERO));
    assert!(!U256::mul_overflows(U256::MAX, U256::ONE));
    assert!(U256::mul_overflows(U256::MAX, U256::from_u64(2)));
    let max64 = U256::from_u64(u64::MAX);
    assert_eq!(
        max64.wrapping_mul(max64),
        U256([1, 0xffff_ffff_ffff_fffe, 0, 0])
    );
}

#[test]
fn u256_shifts_and_masks() {
    assert_eq!(U256::mask_bits(0), U256::ZERO);
    assert_eq!(U256::mask_bits(8), U256::from_u64(0xff));
    assert_eq!(U256::mask_bits(64), U256::from_u64(u64::MAX));
    assert_eq!(U256::mask_bits(128).0, [u64::MAX, u64::MAX, 0, 0]);
    assert_eq!(U256::mask_bits(256), U256::MAX);
    let one = U256::ONE;
    assert_eq!(
        one.shl_exact(255),
        Some(U256([0, 0, 0, 0x8000_0000_0000_0000]))
    );
    assert_eq!(one.shl_exact(256), None);
    assert_eq!(U256::MAX.shl_exact(1), None);
    assert_eq!(U256::ZERO.shl_exact(256), Some(U256::ZERO));
    assert_eq!(U256::MAX.shr(255), U256::ONE);
    assert_eq!(U256::MAX.shr(256), U256::ZERO);
    assert_eq!(U256::from_u64(0x1234).bit_len(), 13);
}

#[test]
fn u256_div_mod_exact() {
    let x = U256::from_u64(1000);
    assert_eq!(x.checked_div(U256::from_u64(7)), U256::from_u64(142));
    assert_eq!(x.checked_mod(U256::from_u64(7)), U256::from_u64(6));
    assert_eq!(U256::MAX.checked_div(U256::MAX), U256::ONE);
    assert_eq!(U256::MAX.checked_mod(U256::MAX), U256::ZERO);
    assert_eq!(
        U256::MAX.checked_div(U256::from_u64(3)),
        U256::mask_bits(256).checked_div(U256::from_u64(3))
    );
    let big = U256::from_u64(123456789);
    assert_eq!(big.checked_mod(U256::from_u64(1000)), U256::from_u64(789));
    assert_eq!(
        U256::from_be_bytes(&[1, 0, 0, 0, 0, 0, 0, 0, 0]).checked_div(U256::from_u64(2)),
        U256::from_u64(0x8000_0000_0000_0000)
    );
    assert_eq!(U256::ZERO.checked_div(U256::ZERO), U256::ZERO);
}

#[test]
fn interval_add_sub_mul_transfer() {
    let a = Interval::bounded_hi(U256::mask_bits(64));
    let (sum, safe) = interval_add(a, a);
    assert!(safe);
    assert_eq!(sum.hi, U256([0xffff_ffff_ffff_fffe, 1, 0, 0]));
    let (ov, safe) = interval_add(Interval::FULL, Interval::bounded_hi(U256::ONE));
    assert!(!safe);
    assert_eq!(ov, Interval::FULL);

    let (diff, safe) = interval_sub(
        Interval {
            lo: U256::from_u64(10),
            hi: U256::from_u64(20),
        },
        Interval {
            lo: U256::from_u64(1),
            hi: U256::from_u64(5),
        },
    );
    assert!(safe);
    assert_eq!(diff.lo, U256::from_u64(5));
    assert_eq!(diff.hi, U256::from_u64(19));
    let (_, safe) = interval_sub(
        Interval::bounded_hi(U256::from_u64(10)),
        Interval::bounded_hi(U256::from_u64(11)),
    );
    assert!(!safe);

    let (prod, safe) = interval_mul(
        Interval::bounded_hi(U256::mask_bits(128)),
        Interval::bounded_hi(U256::mask_bits(128)),
    );
    assert!(safe);
    assert_eq!(
        prod.hi,
        U256::mask_bits(128).wrapping_mul(U256::mask_bits(128))
    );
    let (_, safe) = interval_mul(
        Interval::bounded_hi(U256::mask_bits(129)),
        Interval::bounded_hi(U256::mask_bits(128)),
    );
    assert!(!safe);
}

#[test]
fn interval_shift_div_mod_and_and_transfer() {
    assert_eq!(
        interval_shl(U256::from_u64(4), Interval::constant(U256::from_u64(3))),
        Interval::constant(U256::from_u64(48))
    );
    assert_eq!(
        interval_shl(U256::from_u64(1), Interval::bounded_hi(U256::MAX)),
        Interval::FULL
    );
    assert_eq!(
        interval_shl(U256::from_u64(300), Interval::bounded_hi(U256::MAX)),
        Interval::constant(U256::ZERO)
    );
    let s = interval_shl(U256::from_u64(300), Interval::FULL);
    assert_eq!(s, Interval::constant(U256::ZERO));
    assert_eq!(U256::mask_bits(32), U256::from_u64(0xffff_ffff));
    let mask = U256::mask_bits(32);
    let (lo, hi) = (U256::MAX.shr(32), U256::MAX.shr(32));
    assert_eq!(lo, hi);
    assert_eq!(width_mask_width(mask), Some(32));
    assert_eq!(width_mask_width(U256::mask_bits(160)), Some(160));
    assert_eq!(width_mask_width(U256::from_u64(0xfff)), None);

    let div = Interval {
        lo: U256::from_u64(100),
        hi: U256::from_u64(1000),
    };
    let d = U256::from_u64(7);
    assert_eq!(div.lo.checked_div(d), U256::from_u64(14));
    assert_eq!(div.hi.checked_div(d), U256::from_u64(142));
    let m = U256::from_u64(10);
    assert_eq!(div.hi.min(m.saturating_sub_one()), U256::from_u64(9));
}

#[test]
fn branch_refinement_boundary_lt_vs_gt_false() {
    // LT(x, y) true with y in [0, MAX] refines x.hi to MAX-1.
    let mut st = State::empty();
    let x_val = st.fresh(Interval::FULL, None, Origin::None);
    let y_val = st.fresh(Interval::FULL, None, Origin::None);
    st.stack.push(x_val.clone());
    st.stack.push(y_val.clone());
    let pred = BoolExpr::Cmp {
        op: CmpOp::Lt,
        lhs: snapshot_operand(&x_val, true),
        rhs: snapshot_operand(&y_val, true),
    };
    let cond = st.fresh(Interval::bounded_hi(U256::ONE), Some(pred), Origin::None);
    let refined = apply_branch(st.clone(), &cond, true);
    assert!(refined.feasible);
    assert_eq!(refined.stack[0].interval.hi, U256::MAX.saturating_sub_one());
    // ADD x + 1 is now overflow-free.
    let (_, safe) = interval_add(refined.stack[0].interval, Interval::constant(U256::ONE));
    assert!(safe);

    // GT(x, y) false (x <= y) with y in [0, MAX] leaves x.hi = MAX.
    let pred_gt = BoolExpr::Cmp {
        op: CmpOp::Gt,
        lhs: snapshot_operand(&x_val, true),
        rhs: snapshot_operand(&y_val, true),
    };
    let cond_gt = st.fresh(Interval::bounded_hi(U256::ONE), Some(pred_gt), Origin::None);
    let refined_false = apply_branch(st, &cond_gt, false);
    assert!(refined_false.feasible);
    assert_eq!(refined_false.stack[0].interval.hi, U256::MAX);
    let (_, safe) = interval_add(
        refined_false.stack[0].interval,
        Interval::constant(U256::ONE),
    );
    assert!(!safe);
}

// --- Bytecode-level tests --------------------------------------------------

#[test]
fn unchecked_increment_under_lt_loop_is_provably_safe() {
    let mut a = Asm::new();
    a.push_u64(0); // i = 0
    a.label("loop");
    a.op(0x5b); // JUMPDEST
    a.load_calldata(4); // [i, len]
    a.dup(2); // [i, len, i]
    a.op(0x10); // LT: top i < second len
    a.jumpi_to("body");
    a.label("exit");
    a.op(0x00); // STOP
    a.label("body");
    a.op(0x5b);
    a.push_u64(1);
    a.op(0x01); // ADD(i, 1)
    a.jump_to("loop");
    let code = a.finish();
    let report = analyze_integer_bounds(&code);
    assert!(
        report.findings.is_empty(),
        "findings: {:?}",
        report.findings
    );
    assert_eq!(
        report.count(&Classification::ProvablySafeUncheckedArithmetic),
        1
    );
    assert_eq!(report.summary.overflowable_add_mul, 0);
}

#[test]
fn increment_under_le_len_guard_can_overflow_at_max() {
    let mut a = Asm::new();
    a.load_calldata(0); // i
    a.dup(1); // i, i
    a.load_calldata(32); // i, i, len
    a.swap(1); // i, len, i
    a.op(0x11); // GT: top i > second len
    a.jumpi_to("revert");
    a.push_u64(1);
    a.op(0x01); // unchecked i + 1 on i <= len
    a.op(0x00);
    a.emit_revert_block("revert");
    let code = a.finish();
    let report = analyze_integer_bounds(&code);
    assert_eq!(report.summary.overflowable_add_mul, 1);
    assert_eq!(
        report.findings[0].classification,
        Classification::UncheckedOverflowableAddOrMul
    );
    assert_eq!(report.findings[0].severity, Severity::High);
}

#[test]
fn uint64_add_uint64_is_provably_safe() {
    let mut a = Asm::new();
    a.load_calldata(0);
    a.push_mask_bits(64);
    a.op(0x16); // AND
    a.load_calldata(32);
    a.push_mask_bits(64);
    a.op(0x16); // AND
    a.op(0x01); // ADD
    a.return_top_word();
    let report = analyze_integer_bounds(&a.finish());
    assert!(report.findings.is_empty());
    assert_eq!(
        report.count(&Classification::ProvablySafeUncheckedArithmetic),
        1
    );
}

#[test]
fn uint128_mul_uint128_is_provably_safe() {
    let mut a = Asm::new();
    a.load_calldata(0);
    a.push_mask_bits(128);
    a.op(0x16);
    a.load_calldata(32);
    a.push_mask_bits(128);
    a.op(0x16);
    a.op(0x02); // MUL
    a.return_top_word();
    let report = analyze_integer_bounds(&a.finish());
    assert!(report.findings.is_empty());
    assert_eq!(
        report.count(&Classification::ProvablySafeUncheckedArithmetic),
        1
    );
}

#[test]
fn uint129_mul_uint128_can_overflow() {
    let mut a = Asm::new();
    a.load_calldata(0);
    a.push_mask_bits(129);
    a.op(0x16);
    a.load_calldata(32);
    a.push_mask_bits(128);
    a.op(0x16);
    a.op(0x02); // MUL
    a.op(0x00);
    let report = analyze_integer_bounds(&a.finish());
    assert_eq!(report.summary.overflowable_add_mul, 1);
    assert_eq!(
        report.findings[0].classification,
        Classification::UncheckedOverflowableAddOrMul
    );
}

#[test]
fn unconstrained_calldata_add_is_high() {
    let mut a = Asm::new();
    a.load_calldata(4);
    a.load_calldata(36);
    a.op(0x01);
    a.op(0x00);
    let report = analyze_integer_bounds(&a.finish());
    assert_eq!(report.summary.overflowable_add_mul, 1);
    assert_eq!(report.findings[0].severity, Severity::High);
}

#[test]
fn solidity_08_add_overflow_check_is_clean() {
    let mut a = Asm::new();
    a.load_calldata(0);
    a.dup(1);
    a.load_calldata(32);
    a.op(0x01); // sum
    a.op(0x10); // LT(sum, a)
    a.jumpi_to("revert");
    a.op(0x00);
    a.emit_revert_block("revert");
    let report = analyze_integer_bounds(&a.finish());
    assert!(
        report.findings.is_empty(),
        "findings: {:?}",
        report.findings
    );
}

#[test]
fn solidity_08_mul_overflow_check_is_clean() {
    let mut a = Asm::new();
    a.load_calldata(32); // b
    a.dup(1); // b, b
    a.load_calldata(0); // b, b, a
    a.dup(1); // b, b, a, a
    a.swap(2); // b_keep, a_keep, a_mul, b_mul (duplicate ids preserved)
    a.op(0x02); // MUL: b_keep, a_keep, prod
    a.op(0x04); // DIV(prod, a): b_keep, quotient
    a.op(0x14); // EQ(quotient, b)
    a.jumpi_to("ok");
    a.emit_revert_block("fallthrough");
    a.label("ok");
    a.op(0x5b);
    a.op(0x00);
    let report = analyze_integer_bounds(&a.finish());
    assert!(
        report.findings.is_empty(),
        "findings: {:?}",
        report.findings
    );
    assert_eq!(
        report.count(&Classification::ProvablySafeUncheckedArithmetic),
        1
    );
}

#[test]
fn unguarded_sub_is_high() {
    let mut a = Asm::new();
    a.load_calldata(32); // b
    a.load_calldata(0); // b, a (top a)
    a.op(0x03); // SUB(a, b)
    a.op(0x00);
    let report = analyze_integer_bounds(&a.finish());
    assert_eq!(report.summary.underflowable_sub, 1);
    assert_eq!(
        report.findings[0].classification,
        Classification::UncheckedUnderflowableSub
    );
    assert_eq!(report.findings[0].severity, Severity::High);
}

#[test]
fn sub_guarded_by_lt_revert_is_provably_safe() {
    let mut a = Asm::new();
    a.load_calldata(32); // b
    a.load_calldata(0); // b, a
    a.dup(2); // b, a, b
    a.dup(2); // b, a, b, a
    a.op(0x10); // LT(a, b)
    a.jumpi_to("revert");
    a.op(0x03); // SUB(a, b) on fallthrough where a >= b
    a.op(0x00);
    a.emit_revert_block("revert");
    let report = analyze_integer_bounds(&a.finish());
    assert!(
        report.findings.is_empty(),
        "findings: {:?}",
        report.findings
    );
    assert_eq!(
        report.count(&Classification::ProvablySafeUncheckedArithmetic),
        1
    );
}

#[test]
fn sub_guarded_by_gt_revert_is_provably_safe() {
    let mut a = Asm::new();
    a.load_calldata(32); // b
    a.load_calldata(0); // b, a
    a.dup(1); // b, a, a
    a.dup(3); // b, a, a, b
    a.op(0x11); // GT(b, a)
    a.jumpi_to("revert");
    a.op(0x03); // SUB(a, b)
    a.op(0x00);
    a.emit_revert_block("revert");
    let report = analyze_integer_bounds(&a.finish());
    assert!(
        report.findings.is_empty(),
        "findings: {:?}",
        report.findings
    );
    assert_eq!(
        report.count(&Classification::ProvablySafeUncheckedArithmetic),
        1
    );
}

#[test]
fn and_calldata_mask32_into_sstore_is_unsafe_downcast() {
    let mut a = Asm::new();
    a.load_calldata(4);
    a.push_u256(U256::from_u64(0xffff_ffff));
    a.op(0x16);
    a.store_top_to_slot0();
    a.op(0x00);
    let report = analyze_integer_bounds(&a.finish());
    assert_eq!(report.summary.unsafe_downcast, 1);
    assert_eq!(
        report.findings[0].classification,
        Classification::UnsafeSilentNarrowingDowncast
    );
    assert_eq!(report.findings[0].severity, Severity::Medium);
}

#[test]
fn and_caller_mask160_is_not_flagged() {
    let mut a = Asm::new();
    a.op(0x33); // CALLER, 160-bit
    a.push_mask_bits(160);
    a.op(0x16);
    a.store_top_to_slot0();
    a.op(0x00);
    let report = analyze_integer_bounds(&a.finish());
    assert!(
        report.findings.is_empty(),
        "findings: {:?}",
        report.findings
    );
}

#[test]
fn already_narrowed_and_chain_is_not_flagged() {
    let mut a = Asm::new();
    a.load_calldata(4);
    a.push_mask_bits(8);
    a.op(0x16);
    a.push_mask_bits(8);
    a.op(0x16);
    a.store_top_to_slot0();
    a.op(0x00);
    let report = analyze_integer_bounds(&a.finish());
    assert!(
        report.findings.is_empty(),
        "findings: {:?}",
        report.findings
    );
}

#[test]
fn safecast_gt_guard_is_clean() {
    let mut a = Asm::new();
    a.load_calldata(4); // x
    a.dup(1); // x, x
    a.push_u256(U256::from_u64(0xffff_ffff)); // x, x, mask
    a.swap(1); // x, mask, x
    a.op(0x11); // GT(x, mask)
    a.jumpi_to("revert");
    a.push_u256(U256::from_u64(0xffff_ffff));
    a.op(0x16); // AND(x, mask)
    a.store_top_to_slot0();
    a.op(0x00);
    a.emit_revert_block("revert");
    let report = analyze_integer_bounds(&a.finish());
    assert!(
        report.findings.is_empty(),
        "findings: {:?}",
        report.findings
    );
}

#[test]
fn safecast_shr_guard_is_clean() {
    let mut a = Asm::new();
    a.load_calldata(4); // x
    a.dup(1); // x, x
    a.push_u64(32); // x, x, 32
    a.op(0x1c); // SHR(32, x)
    a.op(0x15); // ISZERO -> x <= 0xffffffff
    a.jumpi_to("body");
    a.op(0x00); // unreachable fallthrough placeholder
    a.emit_revert_block("fallthrough");
    a.label("body");
    a.op(0x5b);
    a.push_u256(U256::from_u64(0xffff_ffff));
    a.op(0x16); // AND(x, mask)
    a.store_top_to_slot0();
    a.op(0x00);
    let report = analyze_integer_bounds(&a.finish());
    assert!(
        report.findings.is_empty(),
        "findings: {:?}",
        report.findings
    );
}

#[test]
fn downcast_into_return_is_flagged() {
    let mut a = Asm::new();
    a.load_calldata(4);
    a.push_mask_bits(32);
    a.op(0x16);
    a.push_u64(0);
    a.op(0x52); // MSTORE(0, masked)
    a.push_u64(32);
    a.push_u64(0);
    a.op(0xf3); // RETURN(0, 32)
    let report = analyze_integer_bounds(&a.finish());
    assert_eq!(report.summary.unsafe_downcast, 1);
    assert_eq!(
        report.findings[0].classification,
        Classification::UnsafeSilentNarrowingDowncast
    );
}

#[test]
fn downcast_into_call_is_flagged() {
    let mut a = Asm::new();
    a.load_calldata(4);
    a.push_mask_bits(32);
    a.op(0x16); // y
    for _ in 0..6 {
        a.push_u64(0);
    }
    a.op(0xf1); // CALL consumes y among arguments
    a.op(0x00);
    let report = analyze_integer_bounds(&a.finish());
    assert_eq!(report.summary.unsafe_downcast, 1);
    assert_eq!(
        report.findings[0].classification,
        Classification::UnsafeSilentNarrowingDowncast
    );
}

#[test]
fn cbor_metadata_is_isolated() {
    let mut a = Asm::new();
    a.op(0x00); // STOP
    let code = a.finish();
    let with_meta = with_ipfs_metadata(&code);
    let stripped_with = analyze_integer_bounds(&with_meta);
    let stripped_without = analyze_integer_bounds(&code);
    assert_eq!(stripped_with, stripped_without);
    let (exec, meta) = strip_metadata(&with_meta);
    assert_eq!(exec.len(), code.len());
    assert!(meta.is_some());
    assert!(stripped_with.findings.is_empty());
}

#[test]
fn trailing_data_section_after_stop_is_unreachable() {
    let mut a = Asm::new();
    a.op(0x00); // STOP
    let mut code = a.finish();
    // Append bytes that would look like unconstrained calldata ADD if executed.
    code.extend_from_slice(&[0x60, 0x04, 0x35, 0x60, 0x24, 0x35, 0x01, 0x00]);
    let report = analyze_integer_bounds(&code);
    assert!(report.findings.is_empty());
}

#[test]
fn deterministic_json_report_is_stable_and_round_trips() {
    let mut a = Asm::new();
    a.load_calldata(4);
    a.load_calldata(36);
    a.op(0x01);
    a.push_mask_bits(32);
    a.op(0x16);
    a.op(0x00);
    let code = a.finish();
    let r1 = analyze_integer_bounds(&code);
    let r2 = analyze_integer_bounds(&code);
    assert_eq!(r1, r2);
    let j1 = serde_json::to_string_pretty(&r1).unwrap();
    let j2 = serde_json::to_string_pretty(&r2).unwrap();
    assert_eq!(j1, j2);
    let parsed: IntegerBoundsReport = serde_json::from_str(&j1).unwrap();
    assert_eq!(parsed, r1);
    assert!(j1.contains("UncheckedOverflowableAddOrMul"));
}

#[test]
fn malformed_and_truncated_bytecode_does_not_panic() {
    for bytes in [
        Vec::new(),
        vec![0x60],
        vec![0x7f, 0x01, 0x02],
        vec![0x5b, 0x57],
        vec![0x35, 0x01, 0x02, 0x03],
        vec![0xff, 0xff, 0xff],
    ] {
        let report = analyze_integer_bounds(&bytes);
        let _ = serde_json::to_string(&report).unwrap();
    }
}

#[test]
fn adversarial_24kib_latency_is_bounded() {
    let mut a = Asm::new();
    a.push_u64(0);
    // A long chain of unchecked increments whose interval stays small, plus
    // repeated range checks to stress dataflow worklist convergence.
    while a.code.len() < 24_000 {
        a.push_u64(1);
        a.op(0x01); // ADD
    }
    a.op(0x00);
    let code = a.finish();
    assert!(code.len() >= 24_000, "generated {} bytes", code.len());
    let start = Instant::now();
    let report = analyze_integer_bounds(&code);
    let elapsed = start.elapsed();
    assert!(
        elapsed.as_millis() < 1000,
        "analysis took {:?} on {} bytes",
        elapsed,
        code.len()
    );
    assert!(
        report.findings.is_empty(),
        "findings: {:?}",
        report.findings
    );
}

// ---------------------------------------------------------------------------
// Red-team adversarial soundness regressions
// ---------------------------------------------------------------------------

fn assert_interval_contains(name: &str, iv: Interval, value: U256) {
    assert!(
        iv.lo <= value && value <= iv.hi,
        "{name}: concrete {} outside [{}, {}]",
        value.hex(),
        iv.lo.hex(),
        iv.hi.hex()
    );
}

struct DeterministicRng(u64);

impl DeterministicRng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn u256(&mut self) -> U256 {
        match self.next() % 8 {
            0 => U256::ZERO,
            1 => U256::ONE,
            2 => U256::MAX,
            3 => U256::MAX.saturating_sub_one(),
            4 => U256::mask_bits((self.next() % 257) as u32),
            5 => {
                let bits = 1 + (self.next() % 255) as u32;
                U256::mask_bits(bits)
            }
            _ => U256([self.next(), self.next(), self.next(), self.next()]),
        }
    }

    fn interval(&mut self) -> Interval {
        let a = self.u256();
        let b = self.u256();
        let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
        match self.next() % 4 {
            0 => Interval::constant(lo),
            1 => Interval::bounded_hi(hi),
            _ => Interval { lo, hi },
        }
    }

    fn sample(&mut self, iv: Interval) -> U256 {
        match self.next() % 5 {
            0 => iv.lo,
            1 => iv.hi,
            _ => {
                let v = self.u256();
                if v < iv.lo {
                    iv.lo
                } else if v > iv.hi {
                    iv.hi
                } else {
                    v
                }
            }
        }
    }
}

#[test]
fn exact_256_mul_square_2_128_overflows_but_2_128_minus_one_is_safe() {
    let two128 = U256::ONE.shl_exact(128).unwrap();
    let (_, safe) = interval_mul(Interval::constant(two128), Interval::constant(two128));
    assert!(!safe);
    assert!(U256::mul_overflows(two128, two128));

    let mut a = Asm::new();
    a.push_u256(two128);
    a.dup(1);
    a.op(0x02); // MUL(2^128, 2^128)
    a.op(0x00);
    let report = analyze_integer_bounds(&a.finish());
    assert_eq!(report.summary.overflowable_add_mul, 1);
    assert_eq!(
        report.findings[0].classification,
        Classification::UncheckedOverflowableAddOrMul
    );

    let m128 = U256::mask_bits(128);
    let (prod, safe) = interval_mul(Interval::bounded_hi(m128), Interval::bounded_hi(m128));
    assert!(safe);
    assert!(!U256::mul_overflows(m128, m128));
    assert_eq!(prod.hi, m128.wrapping_mul(m128));

    let mut b = Asm::new();
    b.push_u256(m128);
    b.dup(1);
    b.op(0x02); // MUL(2^128-1, 2^128-1)
    b.op(0x00);
    let report = analyze_integer_bounds(&b.finish());
    assert!(
        report.findings.is_empty(),
        "findings: {:?}",
        report.findings
    );
    assert_eq!(
        report.count(&Classification::ProvablySafeUncheckedArithmetic),
        1
    );
}

#[test]
fn shl_shr_256_and_div_mod_zero_return_zero_without_panic() {
    assert_eq!(
        interval_shl(U256::from_u64(256), Interval::FULL),
        Interval::constant(U256::ZERO)
    );
    assert_eq!(
        interval_shr(Interval::constant(U256::from_u64(256)), Interval::FULL),
        Interval::constant(U256::ZERO)
    );
    assert_eq!(
        interval_div(Interval::FULL, Interval::constant(U256::ZERO)),
        Interval::constant(U256::ZERO)
    );
    assert_eq!(
        interval_mod(Interval::FULL, Interval::constant(U256::ZERO)),
        Interval::constant(U256::ZERO)
    );

    for opcode in [0x04u8, 0x06, 0x1b, 0x1c] {
        let mut a = Asm::new();
        a.load_calldata(4);
        a.push_u256(U256::from_u64(256));
        a.op(opcode);
        a.op(0x00);
        let report = analyze_integer_bounds(&a.finish());
        assert!(report.findings.is_empty(), "opcode {opcode:#x}: {report:?}");
    }

    let mut div_by_zero = Asm::new();
    div_by_zero.push_u64(0); // divisor (second stack item)
    div_by_zero.load_calldata(4); // dividend (top stack item)
    div_by_zero.op(0x04);
    div_by_zero.op(0x00);
    let report = analyze_integer_bounds(&div_by_zero.finish());
    assert!(
        report.findings.is_empty(),
        "findings: {:?}",
        report.findings
    );
}

#[test]
fn add_u256_max_zero_safe_and_add_u256_max_one_overflows() {
    let mut safe = Asm::new();
    safe.push_u256(U256::MAX);
    safe.push_u64(0);
    safe.op(0x01);
    safe.op(0x00);
    let report = analyze_integer_bounds(&safe.finish());
    assert!(
        report.findings.is_empty(),
        "findings: {:?}",
        report.findings
    );
    assert_eq!(
        report.count(&Classification::ProvablySafeUncheckedArithmetic),
        1
    );

    let mut overflow = Asm::new();
    overflow.push_u256(U256::MAX);
    overflow.push_u64(1);
    overflow.op(0x01);
    overflow.op(0x00);
    let report = analyze_integer_bounds(&overflow.finish());
    assert_eq!(report.summary.overflowable_add_mul, 1);
    assert_eq!(
        report.findings[0].classification,
        Classification::UncheckedOverflowableAddOrMul
    );
}

#[test]
fn lt_iszero_jumpi_body_branch_still_flags_increment() {
    let mut a = Asm::new();
    a.load_calldata(0); // i
    a.dup(1); // i, i
    a.load_calldata(32); // i, i, len
    a.swap(1); // i, len, i (top i, second len)
    a.op(0x10); // LT(i, len)
    a.op(0x15); // ISZERO => i >= len
    a.jumpi_to("body");
    a.op(0x00); // exit STOP
    a.label("body");
    a.op(0x5b);
    a.push_u64(1);
    a.op(0x01); // ADD(i, 1) with i still unbounded above
    a.op(0x00);
    let report = analyze_integer_bounds(&a.finish());
    assert_eq!(report.summary.overflowable_add_mul, 1);
    assert_eq!(
        report.findings[0].classification,
        Classification::UncheckedOverflowableAddOrMul
    );
}

#[test]
fn reversed_lt_b_a_guard_before_sub_still_flags_underflow() {
    let mut a = Asm::new();
    a.load_calldata(32); // b
    a.load_calldata(0); // b, a
    a.dup(1); // b, a, a
    a.dup(3); // b, a, a, b
    a.op(0x10); // LT(b, a): wrong order for guarding SUB(a, b)
    a.jumpi_to("revert");
    a.op(0x03); // SUB(a, b)
    a.op(0x00);
    a.emit_revert_block("revert");
    let report = analyze_integer_bounds(&a.finish());
    assert_eq!(report.summary.underflowable_sub, 1);
    assert_eq!(
        report.findings[0].classification,
        Classification::UncheckedUnderflowableSub
    );
}

#[test]
fn inverted_add_overflow_guard_gt_sum_a_still_flags() {
    let mut a = Asm::new();
    a.load_calldata(0); // a
    a.dup(1); // a, a
    a.load_calldata(32); // a, a, b
    a.op(0x01); // a, sum
    a.op(0x11); // GT(sum, a)
    a.jumpi_to("revert");
    a.op(0x00);
    a.emit_revert_block("revert");
    let report = analyze_integer_bounds(&a.finish());
    assert_eq!(report.summary.overflowable_add_mul, 1);
    assert_eq!(
        report.findings[0].classification,
        Classification::UncheckedOverflowableAddOrMul
    );
}

#[test]
fn non_dominating_lt_guard_after_sub_still_flags() {
    let mut a = Asm::new();
    a.load_calldata(32); // b
    a.load_calldata(0); // b, a
    a.dup(2); // b, a, b
    a.dup(2); // b, a, b, a
    a.op(0x03); // SUB(a, b)
    a.op(0x50); // POP result
    a.op(0x10); // LT(a, b) AFTER the subtraction
    a.jumpi_to("revert");
    a.op(0x00);
    a.emit_revert_block("revert");
    let report = analyze_integer_bounds(&a.finish());
    assert_eq!(report.summary.underflowable_sub, 1);
    assert_eq!(
        report.findings[0].classification,
        Classification::UncheckedUnderflowableSub
    );
    assert_eq!(
        report.count(&Classification::ProvablySafeUncheckedArithmetic),
        0
    );
}

#[test]
fn unconstrained_loop_widening_flags_unbounded_increment() {
    let mut a = Asm::new();
    a.push_u64(0); // i = 0
    a.label("loop");
    a.op(0x5b); // JUMPDEST
    a.push_u64(1);
    a.op(0x01); // ADD(i, 1)
    a.dup(1); // keep loop value
    a.jumpi_to("loop");
    a.op(0x00); // false-branch exit
    let report = analyze_integer_bounds(&a.finish());
    assert_eq!(report.summary.overflowable_add_mul, 1);
    assert_eq!(
        report.findings[0].classification,
        Classification::UncheckedOverflowableAddOrMul
    );
    assert_eq!(
        report.count(&Classification::ProvablySafeUncheckedArithmetic),
        0
    );
}

#[test]
fn shr240_and_u16_and_byte_u8_are_already_narrowed() {
    let mut shr = Asm::new();
    shr.load_calldata(4);
    shr.push_u64(240);
    shr.op(0x1c); // SHR(240, x) is already in [0, 0xffff]
    shr.push_u256(U256::from_u64(0xffff));
    shr.op(0x16);
    shr.store_top_to_slot0();
    shr.op(0x00);
    let report = analyze_integer_bounds(&shr.finish());
    assert!(
        report.findings.is_empty(),
        "findings: {:?}",
        report.findings
    );

    let mut byte = Asm::new();
    byte.load_calldata(4);
    byte.push_u64(0);
    byte.op(0x1a); // BYTE is already in [0, 0xff]
    byte.push_u64(0xff);
    byte.op(0x16);
    byte.store_top_to_slot0();
    byte.op(0x00);
    let report = analyze_integer_bounds(&byte.finish());
    assert!(
        report.findings.is_empty(),
        "findings: {:?}",
        report.findings
    );
}

#[test]
fn u64_mask_downcast_and_inverted_safecast_guard_flag() {
    let mut unguarded = Asm::new();
    unguarded.load_calldata(4);
    unguarded.push_u256(U256::mask_bits(64));
    unguarded.op(0x16);
    unguarded.store_top_to_slot0();
    unguarded.op(0x00);
    let report = analyze_integer_bounds(&unguarded.finish());
    assert_eq!(report.summary.unsafe_downcast, 1);
    assert_eq!(
        report.findings[0].classification,
        Classification::UnsafeSilentNarrowingDowncast
    );

    let mut inverted = Asm::new();
    inverted.load_calldata(4); // x
    inverted.dup(1); // x, x
    inverted.push_u256(U256::mask_bits(64)); // x, x, mask
    inverted.swap(1); // x, mask, x
    inverted.op(0x10); // LT(x, mask): inverted / non-strict guard
    inverted.jumpi_to("revert");
    inverted.push_u256(U256::mask_bits(64));
    inverted.op(0x16);
    inverted.store_top_to_slot0();
    inverted.op(0x00);
    inverted.emit_revert_block("revert");
    let report = analyze_integer_bounds(&inverted.finish());
    assert_eq!(report.summary.unsafe_downcast, 1);
    assert_eq!(
        report.findings[0].classification,
        Classification::UnsafeSilentNarrowingDowncast
    );
}

#[test]
fn overlapping_and_partial_memory_stores_invalidate_cached_words() {
    let mut a = Asm::new();
    a.push_u256(U256::MAX);
    a.push_u64(0);
    a.op(0x52); // MSTORE(0, MAX)
    a.push_u64(0);
    a.push_u64(0);
    a.op(0x53); // MSTORE8(0, 0): overwrites byte 0 of the cached word
    a.push_u64(0);
    a.op(0x51); // MLOAD(0) must no longer be the stale MAX word
    a.push_u256(U256::MAX);
    a.op(0x01); // ADD(mload0, MAX): cannot be certified safe
    a.op(0x00);
    let report = analyze_integer_bounds(&a.finish());
    assert_eq!(
        report.count(&Classification::ProvablySafeUncheckedArithmetic),
        0,
        "report: {report:?}"
    );
    assert_eq!(report.summary.overflowable_add_mul, 1);
}

#[test]
fn unknown_memory_writes_invalidate_cached_words() {
    // Unknown-offset MSTORE clobbers memory 0.
    let mut a = Asm::new();
    a.push_u64(0);
    a.push_u64(0);
    a.op(0x52); // MSTORE(0, 0)
    a.push_u64(0);
    a.load_calldata(4);
    a.op(0x52); // MSTORE(unknown, 0)
    a.push_u64(0);
    a.op(0x51); // MLOAD(0) must be unknown
    a.push_u256(U256::MAX);
    a.op(0x01);
    a.op(0x00);
    let report = analyze_integer_bounds(&a.finish());
    assert_eq!(report.summary.overflowable_add_mul, 1);

    // CALLDATACOPY can overwrite any destination word.
    let mut b = Asm::new();
    b.push_u64(0);
    b.push_u64(0);
    b.op(0x52); // MSTORE(0, 0)
    b.push_u64(0);
    b.push_u64(0);
    b.push_u64(0);
    b.op(0x37); // CALLDATACOPY(0, 0, 0)
    b.push_u64(0);
    b.op(0x51); // MLOAD(0) must be unknown
    b.push_u256(U256::MAX);
    b.op(0x01);
    b.op(0x00);
    let report = analyze_integer_bounds(&b.finish());
    assert_eq!(report.summary.overflowable_add_mul, 1);
}

#[test]
fn randomized_interval_transfer_functions_are_sound() {
    let mut rng = DeterministicRng(0x9e37_79b9_7f4a_7c15);
    for _ in 0..400 {
        let ia = rng.interval();
        let ib = rng.interval();

        let (add_iv, add_safe) = interval_add(ia, ib);
        let (sub_iv, sub_safe) = interval_sub(ia, ib);
        let (mul_iv, mul_safe) = interval_mul(ia, ib);
        let div_iv = interval_div(ia, ib);
        let mod_iv = interval_mod(ia, ib);
        let and_iv = interval_and(ia, ib);
        let shl_iv = if let Some(k) = const_divisor(ia) {
            interval_shl(k, ib)
        } else {
            Interval::FULL
        };
        let shr_iv = interval_shr(ia, ib);

        for _ in 0..6 {
            let x = rng.sample(ia);
            let y = rng.sample(ib);

            if add_safe {
                assert!(!U256::add_overflows(x, y));
            }
            assert_interval_contains("ADD", add_iv, x.wrapping_add(y));

            if sub_safe {
                assert!(!x.overflowing_sub(y).1);
            }
            assert_interval_contains("SUB", sub_iv, x.wrapping_sub(y));

            if mul_safe {
                assert!(!U256::mul_overflows(x, y));
            }
            assert_interval_contains("MUL", mul_iv, x.wrapping_mul(y));

            assert_interval_contains("DIV", div_iv, x.checked_div(y));
            assert_interval_contains("MOD", mod_iv, x.checked_mod(y));
            assert_interval_contains("AND", and_iv, x.bit_and(y));

            let shl = if x >= U256::from_u64(256) {
                U256::ZERO
            } else {
                y.shl_wrapping(shift_to_u32(x).unwrap())
            };
            assert_interval_contains("SHL", shl_iv, shl);

            let shr = if x >= U256::from_u64(256) {
                U256::ZERO
            } else {
                y.shr(shift_to_u32(x).unwrap())
            };
            assert_interval_contains("SHR", shr_iv, shr);
        }
    }
}

#[test]
fn randomized_u256_div_mod_identities() {
    let mut rng = DeterministicRng(0x1234_5678_9abc_def1);
    for _ in 0..400 {
        let a = rng.u256();
        let d = rng.u256();
        let q = a.checked_div(d);
        let r = a.checked_mod(d);
        if d.is_zero() {
            assert_eq!(q, U256::ZERO);
            assert_eq!(r, U256::ZERO);
        } else {
            assert!(r < d);
            assert!(!U256::mul_overflows(q, d));
            let qd = q.wrapping_mul(d);
            assert!(!U256::add_overflows(qd, r));
            assert_eq!(qd.wrapping_add(r), a);
        }
    }
}

#[test]
fn twenty_stage_diamond_is_fast_and_precise() {
    let mut a = Asm::new();
    for stage in 0..20 {
        let true_label = format!("t{stage}");
        let join_label = format!("j{stage}");
        a.load_calldata(0);
        a.push_u64(0);
        a.op(0x14); // EQ
        a.jumpi_to(&true_label);
        a.push_u64(1);
        a.push_u64(2);
        a.op(0x01);
        a.op(0x50);
        a.jump_to(&join_label);
        a.label(&true_label);
        a.op(0x5b);
        a.push_u64(3);
        a.push_u64(4);
        a.op(0x01);
        a.op(0x50);
        a.label(&join_label);
        a.op(0x5b);
    }
    a.op(0x00);
    let code = a.finish();
    let start = Instant::now();
    let report = analyze_integer_bounds(&code);
    let elapsed = start.elapsed();
    assert!(
        report.findings.is_empty(),
        "findings: {:?}",
        report.findings
    );
    assert_eq!(
        report.count(&Classification::ProvablySafeUncheckedArithmetic),
        40
    );
    assert!(
        elapsed.as_millis() < 1000,
        "20-stage diamond took {:?}",
        elapsed
    );
}
