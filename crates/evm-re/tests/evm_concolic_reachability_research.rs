//! Standalone Stage-3 research prototype: a lightweight EVM concolic executor with
//! execution-verified calldata/callvalue/caller witness synthesis.
//!
//! This integration test is intentionally self-contained and lives only in `tests/` so it
//! does not touch the production crate. It reuses `evm_re::disasm` for instruction decoding
//! and `evm_re::keccak256_hex` for bytecode hashing/keccak opcodes.

use evm_re::disasm::{Instruction, disassemble};
use evm_re::keccak256_hex;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

// ---------------------------------------------------------------------------
// Minimal 256-bit unsigned integer (little-endian limbs).
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
struct U256([u64; 4]);

impl U256 {
    const ZERO: Self = Self([0; 4]);
    const ONE: Self = Self([1, 0, 0, 0]);
    const MAX: Self = Self([u64::MAX; 4]);

    fn from_u64(v: u64) -> Self {
        Self([v, 0, 0, 0])
    }

    fn from_be_bytes(bytes: [u8; 32]) -> Self {
        let mut limbs = [0u64; 4];
        for (i, limb) in limbs.iter_mut().enumerate() {
            let start = (3 - i) * 8;
            let mut b = [0u8; 8];
            b.copy_from_slice(&bytes[start..start + 8]);
            *limb = u64::from_be_bytes(b);
        }
        Self(limbs)
    }

    fn from_be_slice(slice: &[u8]) -> Self {
        let mut bytes = [0u8; 32];
        let n = slice.len().min(32);
        bytes[32 - n..].copy_from_slice(&slice[slice.len() - n..]);
        Self::from_be_bytes(bytes)
    }

    fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, limb) in self.0.iter().enumerate() {
            let start = (3 - i) * 8;
            out[start..start + 8].copy_from_slice(&limb.to_be_bytes());
        }
        out
    }

    fn to_u64(self) -> Option<u64> {
        if self.0[1] == 0 && self.0[2] == 0 && self.0[3] == 0 {
            Some(self.0[0])
        } else {
            None
        }
    }

    fn to_usize(self) -> Option<usize> {
        self.to_u64().and_then(|v| usize::try_from(v).ok())
    }

    fn is_zero(self) -> bool {
        self.0 == [0; 4]
    }

    fn wrapping_add(self, other: Self) -> Self {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for ((slot, &lhs), &rhs) in out.iter_mut().zip(&self.0).zip(&other.0) {
            let sum = lhs as u128 + rhs as u128 + carry;
            *slot = sum as u64;
            carry = sum >> 64;
        }
        Self(out)
    }

    fn wrapping_sub(self, other: Self) -> Self {
        let mut out = [0u64; 4];
        let mut borrow = 0u64;
        for ((slot, &lhs), &rhs) in out.iter_mut().zip(&self.0).zip(&other.0) {
            let (d1, b1) = lhs.overflowing_sub(rhs);
            let (d2, b2) = d1.overflowing_sub(borrow);
            *slot = d2;
            borrow = u64::from(b1) + u64::from(b2);
        }
        Self(out)
    }

    fn wrapping_mul(self, other: Self) -> Self {
        let mut out = [0u64; 4];
        for (i, &lhs) in self.0.iter().enumerate() {
            let mut carry = 0u128;
            for (k, slot) in out.iter_mut().enumerate().skip(i) {
                let rhs = other.0[k - i] as u128;
                let prod = lhs as u128 * rhs + *slot as u128 + carry;
                *slot = prod as u64;
                carry = prod >> 64;
            }
        }
        Self(out)
    }

    fn div_mod(self, divisor: Self) -> (Self, Self) {
        if divisor.is_zero() {
            return (Self::ZERO, Self::ZERO);
        }
        if self < divisor {
            return (Self::ZERO, self);
        }
        let mut q = Self::ZERO;
        let mut r = Self::ZERO;
        for bit in (0..256).rev() {
            r = r.shl(1);
            if self.get_bit(bit) {
                r.0[0] |= 1;
            }
            if r >= divisor {
                r = r.wrapping_sub(divisor);
                q.set_bit(bit, true);
            }
        }
        (q, r)
    }

    fn pow(self, mut exp: Self) -> Self {
        let mut base = self;
        let mut result = Self::ONE;
        while !exp.is_zero() {
            if exp.get_bit(0) {
                result = result.wrapping_mul(base);
            }
            base = base.wrapping_mul(base);
            exp = exp.shr(1);
        }
        result
    }

    fn shl(self, shift: u32) -> Self {
        if shift >= 256 {
            return Self::ZERO;
        }
        let word_shift = (shift / 64) as usize;
        let bit_shift = shift % 64;
        let mut out = [0u64; 4];
        for (i, slot) in out.iter_mut().enumerate() {
            let mut val = 0u64;
            if i >= word_shift {
                val |= self.0[i - word_shift].wrapping_shl(bit_shift);
            }
            if bit_shift > 0 && i > word_shift {
                val |= self.0[i - word_shift - 1].wrapping_shr(64 - bit_shift);
            }
            *slot = val;
        }
        Self(out)
    }

    fn shr(self, shift: u32) -> Self {
        if shift >= 256 {
            return Self::ZERO;
        }
        let word_shift = (shift / 64) as usize;
        let bit_shift = shift % 64;
        let mut out = [0u64; 4];
        for (i, slot) in out.iter_mut().enumerate() {
            let mut val = 0u64;
            if i + word_shift < 4 {
                val |= self.0[i + word_shift].wrapping_shr(bit_shift);
            }
            if bit_shift > 0 && i + word_shift + 1 < 4 {
                val |= self.0[i + word_shift + 1].wrapping_shl(64 - bit_shift);
            }
            *slot = val;
        }
        Self(out)
    }

    fn sar(self, shift: u32) -> Self {
        let negative = self.get_bit(255);
        if shift >= 256 {
            return if negative { Self::MAX } else { Self::ZERO };
        }
        let mut out = self.shr(shift);
        if negative {
            for bit in (256 - shift as usize)..256 {
                out.set_bit(bit, true);
            }
        }
        out
    }

    fn and(self, other: Self) -> Self {
        Self([
            self.0[0] & other.0[0],
            self.0[1] & other.0[1],
            self.0[2] & other.0[2],
            self.0[3] & other.0[3],
        ])
    }

    fn or(self, other: Self) -> Self {
        Self([
            self.0[0] | other.0[0],
            self.0[1] | other.0[1],
            self.0[2] | other.0[2],
            self.0[3] | other.0[3],
        ])
    }

    fn xor(self, other: Self) -> Self {
        Self([
            self.0[0] ^ other.0[0],
            self.0[1] ^ other.0[1],
            self.0[2] ^ other.0[2],
            self.0[3] ^ other.0[3],
        ])
    }

    fn not(self) -> Self {
        Self([!self.0[0], !self.0[1], !self.0[2], !self.0[3]])
    }

    fn get_bit(self, bit: usize) -> bool {
        ((self.0[bit / 64] >> (bit % 64)) & 1) != 0
    }

    fn set_bit(&mut self, bit: usize, value: bool) {
        let mask = 1u64 << (bit % 64);
        if value {
            self.0[bit / 64] |= mask;
        } else {
            self.0[bit / 64] &= !mask;
        }
    }

    fn is_negative(self) -> bool {
        self.get_bit(255)
    }

    fn neg(self) -> Self {
        self.not().wrapping_add(Self::ONE)
    }

    fn to_hex(self) -> String {
        format!("0x{self}")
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

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for U256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bytes = self.to_be_bytes();
        let hex = hex::encode(bytes);
        let trimmed = hex.trim_start_matches('0');
        if trimmed.is_empty() {
            write!(f, "0")
        } else {
            write!(f, "{trimmed}")
        }
    }
}

// ---------------------------------------------------------------------------
// Bounded symbolic expressions.
// ---------------------------------------------------------------------------

const SYM_MAX_DEPTH: u16 = 16;
const SYM_MAX_NODES: u32 = 160;

#[derive(Clone, Debug)]
struct SymWord {
    concrete: U256,
    depth: u16,
    nodes: u32,
    kind: SymKind,
}

#[derive(Clone, Copy, Debug)]
enum BinKind {
    Add,
    Sub,
    Xor,
    And,
    Or,
    Shr,
    Shl,
    Eq,
    Lt,
    Gt,
}

#[allow(clippy::enum_variant_names)]
#[derive(Clone, Debug)]
enum SymKind {
    Concrete(U256),
    CalldataWord(u64),
    CalldataSize,
    CallValue,
    Caller,
    Add(Box<SymWord>, Box<SymWord>),
    Sub(Box<SymWord>, Box<SymWord>),
    Xor(Box<SymWord>, Box<SymWord>),
    And(Box<SymWord>, Box<SymWord>),
    Or(Box<SymWord>, Box<SymWord>),
    Not(Box<SymWord>),
    Shr(Box<SymWord>, Box<SymWord>),
    Shl(Box<SymWord>, Box<SymWord>),
    Eq(Box<SymWord>, Box<SymWord>),
    Lt(Box<SymWord>, Box<SymWord>),
    Gt(Box<SymWord>, Box<SymWord>),
    IsZero(Box<SymWord>),
}

impl SymWord {
    fn concrete(value: U256) -> Self {
        Self {
            concrete: value,
            depth: 0,
            nodes: 1,
            kind: SymKind::Concrete(value),
        }
    }

    fn atom(concrete: U256, kind: SymKind) -> Self {
        Self {
            concrete,
            depth: 1,
            nodes: 1,
            kind,
        }
    }

    fn calldata_word(offset: u64, concrete: U256) -> Self {
        Self::atom(concrete, SymKind::CalldataWord(offset))
    }

    fn calldata_size(concrete: U256) -> Self {
        Self::atom(concrete, SymKind::CalldataSize)
    }

    fn call_value(concrete: U256) -> Self {
        Self::atom(concrete, SymKind::CallValue)
    }

    fn caller(concrete: U256) -> Self {
        Self::atom(concrete, SymKind::Caller)
    }

    fn bin(a: SymWord, b: SymWord, op: BinKind, concrete: U256) -> Self {
        if matches!(a.kind, SymKind::Concrete(_)) && matches!(b.kind, SymKind::Concrete(_)) {
            return Self::concrete(concrete);
        }
        let depth = 1 + a.depth.max(b.depth);
        let nodes = 1 + a.nodes + b.nodes;
        if depth > SYM_MAX_DEPTH || nodes > SYM_MAX_NODES {
            return Self::concrete(concrete);
        }
        let a = Box::new(a);
        let b = Box::new(b);
        let kind = match op {
            BinKind::Add => SymKind::Add(a, b),
            BinKind::Sub => SymKind::Sub(a, b),
            BinKind::Xor => SymKind::Xor(a, b),
            BinKind::And => SymKind::And(a, b),
            BinKind::Or => SymKind::Or(a, b),
            BinKind::Shr => SymKind::Shr(a, b),
            BinKind::Shl => SymKind::Shl(a, b),
            BinKind::Eq => SymKind::Eq(a, b),
            BinKind::Lt => SymKind::Lt(a, b),
            BinKind::Gt => SymKind::Gt(a, b),
        };
        Self {
            concrete,
            depth,
            nodes,
            kind,
        }
    }

    fn unary(&self, kind: SymKind, concrete: U256) -> Self {
        if matches!(self.kind, SymKind::Concrete(_)) {
            return Self::concrete(concrete);
        }
        let depth = 1 + self.depth;
        let nodes = 1 + self.nodes;
        if depth > SYM_MAX_DEPTH || nodes > SYM_MAX_NODES {
            return Self::concrete(concrete);
        }
        Self {
            concrete,
            depth,
            nodes,
            kind,
        }
    }

    fn add(self, other: SymWord) -> Self {
        let c = self.concrete.wrapping_add(other.concrete);
        Self::bin(self, other, BinKind::Add, c)
    }

    fn xor(self, other: SymWord) -> Self {
        let c = self.concrete.xor(other.concrete);
        Self::bin(self, other, BinKind::Xor, c)
    }

    fn eq(self, other: SymWord) -> Self {
        let c = if self.concrete == other.concrete {
            U256::ONE
        } else {
            U256::ZERO
        };
        Self::bin(self, other, BinKind::Eq, c)
    }

    fn is_zero(&self) -> Self {
        let c = if self.concrete.is_zero() {
            U256::ONE
        } else {
            U256::ZERO
        };
        self.unary(SymKind::IsZero(Box::new(self.clone())), c)
    }

    fn not(&self) -> Self {
        let c = self.concrete.not();
        self.unary(SymKind::Not(Box::new(self.clone())), c)
    }

    fn const_node(&self) -> Option<U256> {
        match &self.kind {
            SymKind::Concrete(v) => Some(*v),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Lightweight constraint solver and witness model.
// ---------------------------------------------------------------------------

const MAX_WITNESS_CALLDATA: usize = 65_536;

#[derive(Clone, Debug)]
struct WitnessInput {
    calldata: Vec<u8>,
    callvalue: U256,
    caller: U256,
}

impl WitnessInput {
    fn empty() -> Self {
        Self {
            calldata: Vec::new(),
            callvalue: U256::ZERO,
            caller: U256::ZERO,
        }
    }

    fn key(&self) -> (Vec<u8>, U256, U256) {
        (self.calldata.clone(), self.callvalue, self.caller)
    }

    fn calldata_hex(&self) -> String {
        format!("0x{}", hex::encode(&self.calldata))
    }
}

#[derive(Clone, Copy, Debug)]
struct MaskConstraint {
    mask: U256,
    value: U256,
}

impl MaskConstraint {
    fn none() -> Self {
        Self {
            mask: U256::ZERO,
            value: U256::ZERO,
        }
    }

    fn merge(&mut self, mask: U256, value: U256) -> bool {
        if mask.is_zero() {
            return value.is_zero();
        }
        if !value.and(mask.not()).is_zero() {
            return false;
        }
        let overlap = self.mask.and(mask);
        if self.value.and(overlap) != value.and(overlap) {
            return false;
        }
        self.value = self.value.and(mask.not()).or(value.and(mask));
        self.mask = self.mask.or(mask);
        true
    }
}

#[derive(Clone, Copy, Debug)]
struct Bounds {
    min: U256,
    max: U256,
}

impl Bounds {
    fn any() -> Self {
        Self {
            min: U256::ZERO,
            max: U256::MAX,
        }
    }

    fn add_lower(&mut self, value: U256) -> bool {
        if value > self.min {
            self.min = value;
        }
        self.min <= self.max
    }

    fn add_upper(&mut self, value: U256) -> bool {
        if value < self.max {
            self.max = value;
        }
        self.min <= self.max
    }

    fn is_any(&self) -> bool {
        self.min.is_zero() && self.max == U256::MAX
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Target {
    Word(u64),
    CalldataSize,
    CallValue,
    Caller,
}

fn target_of(sym: &SymWord) -> Option<Target> {
    match &sym.kind {
        SymKind::CalldataWord(offset) => Some(Target::Word(*offset)),
        SymKind::CalldataSize => Some(Target::CalldataSize),
        SymKind::CallValue => Some(Target::CallValue),
        SymKind::Caller => Some(Target::Caller),
        _ => None,
    }
}

#[derive(Clone, Debug)]
struct SolverModel {
    seed: WitnessInput,
    words: BTreeMap<u64, MaskConstraint>,
    word_bounds: BTreeMap<u64, Bounds>,
    callvalue: MaskConstraint,
    callvalue_bounds: Bounds,
    caller: MaskConstraint,
    caller_bounds: Bounds,
    calldata_bounds: Bounds,
    forbidden_words: BTreeMap<u64, BTreeSet<U256>>,
    forbidden_callvalue: BTreeSet<U256>,
    forbidden_caller: BTreeSet<U256>,
    forbidden_sizes: BTreeSet<usize>,
    touched_words: BTreeSet<u64>,
}

impl SolverModel {
    fn new(seed: WitnessInput) -> Self {
        Self {
            seed,
            words: BTreeMap::new(),
            word_bounds: BTreeMap::new(),
            callvalue: MaskConstraint::none(),
            callvalue_bounds: Bounds::any(),
            caller: MaskConstraint::none(),
            caller_bounds: Bounds::any(),
            calldata_bounds: Bounds::any(),
            forbidden_words: BTreeMap::new(),
            forbidden_callvalue: BTreeSet::new(),
            forbidden_caller: BTreeSet::new(),
            forbidden_sizes: BTreeSet::new(),
            touched_words: BTreeSet::new(),
        }
    }

    fn add_mask_word(&mut self, offset: u64, mask: U256, value: U256) -> bool {
        let Some(end) = offset.checked_add(32) else {
            return false;
        };
        if !usize::try_from(end)
            .map(|e| e <= MAX_WITNESS_CALLDATA)
            .unwrap_or(false)
        {
            return false;
        }
        self.touched_words.insert(offset);
        let entry = self
            .words
            .entry(offset)
            .or_insert_with(MaskConstraint::none);
        entry.merge(mask, value)
    }

    fn add_mask_scalar(&mut self, target: Target, mask: U256, value: U256) -> bool {
        match target {
            Target::Word(offset) => self.add_mask_word(offset, mask, value),
            Target::CallValue => self.callvalue.merge(mask, value),
            Target::Caller => self.caller.merge(mask, value),
            Target::CalldataSize => {
                if mask == U256::MAX {
                    self.set_size_exact(value)
                } else {
                    false
                }
            }
        }
    }

    fn set_size_exact(&mut self, value: U256) -> bool {
        let Some(len) = value.to_usize() else {
            return false;
        };
        if len > MAX_WITNESS_CALLDATA {
            return false;
        }
        self.calldata_bounds.min = value;
        self.calldata_bounds.max = value;
        true
    }

    fn bounds_mut(&mut self, target: Target) -> Option<&mut Bounds> {
        match target {
            Target::Word(offset) => {
                let end = offset.checked_add(32)?;
                if !usize::try_from(end)
                    .map(|e| e <= MAX_WITNESS_CALLDATA)
                    .unwrap_or(false)
                {
                    return None;
                }
                self.touched_words.insert(offset);
                Some(self.word_bounds.entry(offset).or_insert_with(Bounds::any))
            }
            Target::CalldataSize => Some(&mut self.calldata_bounds),
            Target::CallValue => Some(&mut self.callvalue_bounds),
            Target::Caller => Some(&mut self.caller_bounds),
        }
    }

    fn add_lower(&mut self, target: Target, value: U256) -> bool {
        match self.bounds_mut(target) {
            Some(b) => b.add_lower(value),
            None => false,
        }
    }

    fn add_upper(&mut self, target: Target, value: U256) -> bool {
        match self.bounds_mut(target) {
            Some(b) => b.add_upper(value),
            None => false,
        }
    }

    fn forbid(&mut self, target: Target, value: U256) -> bool {
        match target {
            Target::Word(offset) => {
                self.touched_words.insert(offset);
                if let Some(mc) = self.words.get(&offset)
                    && mc.mask == U256::MAX
                    && mc.value == value
                {
                    return false;
                }
                self.forbidden_words
                    .entry(offset)
                    .or_default()
                    .insert(value);
                true
            }
            Target::CallValue => {
                if self.callvalue.mask == U256::MAX && self.callvalue.value == value {
                    return false;
                }
                self.forbidden_callvalue.insert(value);
                true
            }
            Target::Caller => {
                if self.caller.mask == U256::MAX && self.caller.value == value {
                    return false;
                }
                self.forbidden_caller.insert(value);
                true
            }
            Target::CalldataSize => {
                if self.calldata_bounds.min == value && self.calldata_bounds.max == value {
                    return false;
                }
                if let Some(len) = value.to_usize() {
                    self.forbidden_sizes.insert(len);
                }
                true
            }
        }
    }

    fn assign_expr(&mut self, sym: &SymWord, value: U256) -> bool {
        match &sym.kind {
            SymKind::Concrete(c) => *c == value,
            SymKind::CalldataWord(offset) => self.add_mask_word(*offset, U256::MAX, value),
            SymKind::CalldataSize => self.set_size_exact(value),
            SymKind::CallValue => self.callvalue.merge(U256::MAX, value),
            SymKind::Caller => self.caller.merge(U256::MAX, value),
            SymKind::Not(inner) => self.assign_expr(inner, value.not()),
            SymKind::Add(a, b) => {
                if let Some(c) = a.const_node() {
                    self.assign_expr(b, value.wrapping_sub(c))
                } else if let Some(c) = b.const_node() {
                    self.assign_expr(a, value.wrapping_sub(c))
                } else {
                    false
                }
            }
            SymKind::Sub(a, b) => {
                if let Some(c) = b.const_node() {
                    self.assign_expr(a, value.wrapping_add(c))
                } else if let Some(c) = a.const_node() {
                    self.assign_expr(b, c.wrapping_sub(value))
                } else {
                    false
                }
            }
            SymKind::Xor(a, b) => {
                if let Some(c) = a.const_node() {
                    self.assign_expr(b, value.xor(c))
                } else if let Some(c) = b.const_node() {
                    self.assign_expr(a, value.xor(c))
                } else {
                    false
                }
            }
            SymKind::And(a, b) => {
                if let Some(mask) = a.const_node() {
                    self.assign_mask(b, mask, value)
                } else if let Some(mask) = b.const_node() {
                    self.assign_mask(a, mask, value)
                } else {
                    false
                }
            }
            SymKind::Or(a, b) => {
                if let Some(c) = a.const_node() {
                    if value.and(c) != c {
                        return false;
                    }
                    self.assign_mask(b, c.not(), value.and(c.not()))
                } else if let Some(c) = b.const_node() {
                    if value.and(c) != c {
                        return false;
                    }
                    self.assign_mask(a, c.not(), value.and(c.not()))
                } else {
                    false
                }
            }
            SymKind::Shr(inner, shift) => {
                let Some(s) = shift.const_node() else {
                    return false;
                };
                let Some(sh) = s.to_u64() else {
                    return value.is_zero();
                };
                if sh >= 256 {
                    return value.is_zero();
                }
                let sh = sh as u32;
                let shifted = value.shl(sh);
                if shifted.shr(sh) != value {
                    return false;
                }
                let mask = U256::MAX.shl(sh);
                self.assign_mask(inner, mask, shifted)
            }
            SymKind::Shl(inner, shift) => {
                let Some(s) = shift.const_node() else {
                    return false;
                };
                let Some(sh) = s.to_u64() else {
                    return value.is_zero();
                };
                if sh >= 256 {
                    return value.is_zero();
                }
                let sh = sh as u32;
                require_low_bits_zero(value, sh) && {
                    let mask = U256::MAX.shr(sh);
                    let inner_value = value.shr(sh);
                    self.assign_mask(inner, mask, inner_value)
                }
            }
            SymKind::Eq(_, _) | SymKind::Lt(_, _) | SymKind::Gt(_, _) | SymKind::IsZero(_) => false,
        }
    }

    fn assign_mask(&mut self, sym: &SymWord, mask: U256, value: U256) -> bool {
        if !value.and(mask.not()).is_zero() {
            return false;
        }
        if mask.is_zero() {
            return true;
        }
        if let Some(target) = target_of(sym) {
            return self.add_mask_scalar(target, mask, value);
        }
        match &sym.kind {
            SymKind::Concrete(c) => c.and(mask) == value,
            SymKind::Not(inner) => self.assign_mask(inner, mask, value.not().and(mask)),
            SymKind::And(a, b) => {
                if let Some(inner_mask) = a.const_node() {
                    let combined = mask.and(inner_mask);
                    if !value.and(mask.and(inner_mask.not())).is_zero() {
                        return false;
                    }
                    self.assign_mask(b, combined, value.and(combined))
                } else if let Some(inner_mask) = b.const_node() {
                    let combined = mask.and(inner_mask);
                    if !value.and(mask.and(inner_mask.not())).is_zero() {
                        return false;
                    }
                    self.assign_mask(a, combined, value.and(combined))
                } else {
                    false
                }
            }
            SymKind::Shr(inner, shift) => {
                let Some(s) = shift.const_node().and_then(|v| v.to_u64()) else {
                    return false;
                };
                if s >= 256 {
                    return value.is_zero();
                }
                let sh = s as u32;
                let high = U256::MAX.shl(256 - sh);
                if !value.and(mask).and(high).is_zero() {
                    return false;
                }
                self.assign_mask(inner, mask.shl(sh), value.shl(sh))
            }
            SymKind::Shl(inner, shift) => {
                let Some(s) = shift.const_node().and_then(|v| v.to_u64()) else {
                    return false;
                };
                if s >= 256 {
                    return value.is_zero();
                }
                let sh = s as u32;
                require_low_bits_zero(value.and(mask), sh)
                    && self.assign_mask(inner, mask.shr(sh), value.shr(sh))
            }
            _ => false,
        }
    }

    fn materialize(&self) -> Option<WitnessInput> {
        let mut required_len = 0usize;
        for &offset in &self.touched_words {
            let end = offset.checked_add(32)?;
            let end = usize::try_from(end).ok()?;
            if end > MAX_WITNESS_CALLDATA {
                return None;
            }
            required_len = required_len.max(end);
        }

        let min_len = self.calldata_bounds.min.to_usize()?;
        if min_len > MAX_WITNESS_CALLDATA {
            return None;
        }
        let max_len = self
            .calldata_bounds
            .max
            .to_usize()
            .map(|v| v.min(MAX_WITNESS_CALLDATA))
            .unwrap_or(MAX_WITNESS_CALLDATA);
        if min_len > max_len {
            return None;
        }

        let mut chosen_len = required_len.max(min_len);
        loop {
            if chosen_len > max_len {
                return None;
            }
            if !self.forbidden_sizes.contains(&chosen_len) {
                break;
            }
            chosen_len += 1;
        }

        let mut fixed_mask = vec![0u8; chosen_len];
        let mut fixed_value = vec![0u8; chosen_len];

        for &offset in &self.touched_words {
            let offset_usize = usize::try_from(offset).ok()?;
            if offset_usize + 32 > chosen_len {
                return None;
            }

            let base = self
                .words
                .get(&offset)
                .copied()
                .unwrap_or_else(MaskConstraint::none);

            let mut extra_mask_bytes = [0u8; 32];
            let mut extra_value_bytes = [0u8; 32];
            for j in 0..32 {
                let idx = offset_usize + j;
                let fm = fixed_mask[idx];
                extra_mask_bytes[j] = fm;
                extra_value_bytes[j] = fixed_value[idx] & fm;
            }
            let extra_mask = U256::from_be_bytes(extra_mask_bytes);
            let extra_value = U256::from_be_bytes(extra_value_bytes);

            let mut merged = base;
            if !merged.merge(extra_mask, extra_value) {
                return None;
            }

            let bounds = self
                .word_bounds
                .get(&offset)
                .copied()
                .unwrap_or_else(Bounds::any);
            let empty_forbidden = BTreeSet::new();
            let forbidden = self
                .forbidden_words
                .get(&offset)
                .unwrap_or(&empty_forbidden);
            let seed_word = read_calldata_word(&self.seed.calldata, offset_usize);
            let word = choose_value(merged, bounds, seed_word, forbidden)?;

            let numeric_constraint = !bounds.is_any() || !forbidden.is_empty();
            let commit_mask = if numeric_constraint {
                U256::MAX
            } else {
                base.mask.or(extra_mask)
            };
            let value_bytes = word.to_be_bytes();
            let mask_bytes = commit_mask.to_be_bytes();
            for j in 0..32 {
                let bm = mask_bytes[j];
                if bm == 0 {
                    continue;
                }
                let bv = value_bytes[j];
                let idx = offset_usize + j;
                if ((fixed_value[idx] ^ bv) & fixed_mask[idx] & bm) != 0 {
                    return None;
                }
                fixed_mask[idx] |= bm;
                fixed_value[idx] = (fixed_value[idx] & !bm) | (bv & bm);
            }
        }

        let callvalue = choose_value(
            self.callvalue,
            self.callvalue_bounds,
            self.seed.callvalue,
            &self.forbidden_callvalue,
        )?;
        let caller = choose_value(
            self.caller,
            self.caller_bounds,
            self.seed.caller,
            &self.forbidden_caller,
        )?;

        let mut calldata = vec![0u8; chosen_len];
        for i in 0..chosen_len {
            let seed_byte = self.seed.calldata.get(i).copied().unwrap_or(0);
            let fm = fixed_mask[i];
            let fv = fixed_value[i] & fm;
            calldata[i] = (seed_byte & !fm) | fv;
        }

        Some(WitnessInput {
            calldata,
            callvalue,
            caller,
        })
    }
}

fn require_low_bits_zero(value: U256, bits: u32) -> bool {
    if bits == 0 {
        true
    } else if bits >= 256 {
        value.is_zero()
    } else {
        let low_mask = U256::ONE.shl(bits).wrapping_sub(U256::ONE);
        value.and(low_mask).is_zero()
    }
}

fn enforce_constraint(model: &mut SolverModel, sym: &SymWord, want_nonzero: bool) -> bool {
    match &sym.kind {
        SymKind::Concrete(v) => v.is_zero() != want_nonzero,
        SymKind::IsZero(inner) => enforce_constraint(model, inner, !want_nonzero),
        SymKind::Eq(a, b) => {
            if want_nonzero {
                solve_eq(model, a, b)
            } else {
                solve_neq(model, a, b)
            }
        }
        SymKind::Lt(a, b) => {
            if want_nonzero {
                solve_lt(model, a, b)
            } else {
                solve_le(model, b, a)
            }
        }
        SymKind::Gt(a, b) => {
            if want_nonzero {
                solve_lt(model, b, a)
            } else {
                solve_le(model, a, b)
            }
        }
        SymKind::Xor(a, b) => {
            if want_nonzero {
                solve_neq(model, a, b)
            } else {
                solve_eq(model, a, b)
            }
        }
        SymKind::Sub(a, b) => {
            if want_nonzero {
                solve_neq(model, a, b)
            } else {
                solve_eq(model, a, b)
            }
        }
        _ => {
            if want_nonzero {
                solve_neq_const(model, sym, U256::ZERO)
            } else {
                model.assign_expr(sym, U256::ZERO)
            }
        }
    }
}

fn solve_eq(model: &mut SolverModel, a: &SymWord, b: &SymWord) -> bool {
    match (a.const_node(), b.const_node()) {
        (Some(x), Some(y)) => x == y,
        (Some(c), None) => model.assign_expr(b, c),
        (None, Some(c)) => model.assign_expr(a, c),
        (None, None) => false,
    }
}

fn solve_neq(model: &mut SolverModel, a: &SymWord, b: &SymWord) -> bool {
    match (a.const_node(), b.const_node()) {
        (Some(x), Some(y)) => x != y,
        (Some(c), None) => solve_neq_const(model, b, c),
        (None, Some(c)) => solve_neq_const(model, a, c),
        (None, None) => true,
    }
}

fn solve_neq_const(model: &mut SolverModel, sym: &SymWord, value: U256) -> bool {
    if let Some(target) = target_of(sym) {
        return model.forbid(target, value);
    }
    // Unsupported disequality shapes are left unconstrained; every witness is
    // still concretely re-executed and verified, so this cannot create false
    // witnesses.
    true
}

fn solve_lt(model: &mut SolverModel, a: &SymWord, b: &SymWord) -> bool {
    match (a.const_node(), b.const_node()) {
        (Some(x), Some(y)) => x < y,
        (None, Some(c)) => {
            if c.is_zero() {
                return false;
            }
            match target_of(a) {
                Some(target) => model.add_upper(target, c.wrapping_sub(U256::ONE)),
                None => false,
            }
        }
        (Some(c), None) => {
            if c == U256::MAX {
                return false;
            }
            match target_of(b) {
                Some(target) => model.add_lower(target, c.wrapping_add(U256::ONE)),
                None => false,
            }
        }
        (None, None) => false,
    }
}

fn solve_le(model: &mut SolverModel, a: &SymWord, b: &SymWord) -> bool {
    match (a.const_node(), b.const_node()) {
        (Some(x), Some(y)) => x <= y,
        (None, Some(c)) => match target_of(a) {
            Some(target) => model.add_upper(target, c),
            None => false,
        },
        (Some(c), None) => match target_of(b) {
            Some(target) => model.add_lower(target, c),
            None => false,
        },
        (None, None) => false,
    }
}

fn value_satisfies(value: U256, mc: MaskConstraint, bounds: Bounds) -> bool {
    value.and(mc.mask) == mc.value && value >= bounds.min && value <= bounds.max
}

fn choose_value(
    mc: MaskConstraint,
    bounds: Bounds,
    seed: U256,
    forbidden: &BTreeSet<U256>,
) -> Option<U256> {
    if value_satisfies(seed, mc, bounds) && !forbidden.contains(&seed) {
        return Some(seed);
    }
    let mut lower = bounds.min;
    for _ in 0..=forbidden.len() {
        let candidate = find_min_with_mask_ge(lower, mc.mask, mc.value)?;
        if candidate > bounds.max {
            return None;
        }
        if !forbidden.contains(&candidate) {
            return Some(candidate);
        }
        if candidate == U256::MAX {
            return None;
        }
        lower = candidate.wrapping_add(U256::ONE);
    }
    None
}

fn find_min_with_mask_ge(min: U256, mask: U256, value: U256) -> Option<U256> {
    fn rec(bit: i32, min: U256, mask: U256, value: U256, greater: bool) -> Option<U256> {
        if bit < 0 {
            return Some(U256::ZERO);
        }
        let idx = bit as usize;
        let min_bit = min.get_bit(idx);
        let allowed: [bool; 2];
        let options: &[bool] = if mask.get_bit(idx) {
            allowed = [value.get_bit(idx), value.get_bit(idx)];
            &allowed[..1]
        } else {
            allowed = [false, true];
            &allowed[..]
        };
        for &bit_value in options {
            if !greater && !bit_value && min_bit {
                continue;
            }
            let next_greater = greater || (bit_value && !min_bit);
            if let Some(mut low) = rec(bit - 1, min, mask, value, next_greater) {
                if bit_value {
                    low.set_bit(idx, true);
                }
                return Some(low);
            }
        }
        None
    }
    rec(255, min, mask, value, false)
}

// ---------------------------------------------------------------------------
// Concrete + symbolic micro-executor.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Budgets {
    max_steps: usize,
    max_gas: u64,
    max_paths: usize,
    max_worklist: usize,
}

impl Default for Budgets {
    fn default() -> Self {
        Self {
            max_steps: 4096,
            max_gas: 1_000_000,
            max_paths: 192,
            max_worklist: 1024,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Termination {
    Stop,
    Return,
    Revert,
    SelfDestruct,
    Invalid,
    InvalidJump,
    StackUnderflow,
    StackOverflow,
    MemoryLimit,
    StepLimit,
    GasLimit,
}

#[derive(Clone, Debug)]
struct BranchRecord {
    pc: usize,
    condition: SymWord,
    taken: bool,
}

#[derive(Clone, Debug)]
struct ExecutionTrace {
    branches: Vec<BranchRecord>,
    covered_pcs: BTreeSet<usize>,
    target_hits: BTreeSet<usize>,
    selectors: BTreeSet<[u8; 4]>,
    termination: Termination,
    steps: usize,
    gas: u64,
}

struct DecodedCode {
    code: Vec<u8>,
    instructions: Vec<Instruction>,
    by_pc: BTreeMap<usize, Instruction>,
    valid_jumpdests: BTreeSet<usize>,
}

impl DecodedCode {
    fn new(code: &[u8]) -> Self {
        let instructions = disassemble(code);
        let mut by_pc = BTreeMap::new();
        let mut valid_jumpdests = BTreeSet::new();
        for insn in &instructions {
            by_pc.insert(insn.pc, insn.clone());
            if insn.opcode.byte == 0x5b {
                valid_jumpdests.insert(insn.pc);
            }
        }
        Self {
            code: code.to_vec(),
            instructions,
            by_pc,
            valid_jumpdests,
        }
    }
}

fn gas_cost(opcode: u8) -> u64 {
    match opcode {
        0x20 => 30,
        0x35 => 3,
        0x37 | 0x39 | 0x3c | 0x3e => 12,
        0x54 => 100,
        0x55 => 200,
        0x56 | 0x57 => 8,
        0x5c => 100,
        0x5d => 200,
        0xa0..=0xa4 => 375,
        0xf0..=0xf5 | 0xfa => 700,
        _ => 1,
    }
}

fn read_calldata_word(calldata: &[u8], offset: usize) -> U256 {
    let mut bytes = [0u8; 32];
    if offset < calldata.len() {
        let n = (calldata.len() - offset).min(32);
        bytes[..n].copy_from_slice(&calldata[offset..offset + n]);
    }
    U256::from_be_bytes(bytes)
}

fn is_selector_extraction(sym: &SymWord) -> bool {
    match &sym.kind {
        SymKind::Shr(value, shift) => {
            matches!(value.kind, SymKind::CalldataWord(0))
                && shift.const_node() == Some(U256::from_u64(224))
        }
        _ => false,
    }
}

fn collect_selectors(sym: &SymWord, out: &mut BTreeSet<[u8; 4]>) {
    match &sym.kind {
        SymKind::Eq(a, b) => {
            for (sel, other) in [(a.as_ref(), b.as_ref()), (b.as_ref(), a.as_ref())] {
                if is_selector_extraction(sel)
                    && let Some(c) = other.const_node()
                    && let Some(v) = c.to_u64()
                    && v <= u64::from(u32::MAX)
                {
                    out.insert((v as u32).to_be_bytes());
                }
            }
            collect_selectors(a, out);
            collect_selectors(b, out);
        }
        SymKind::Add(a, b)
        | SymKind::Sub(a, b)
        | SymKind::Xor(a, b)
        | SymKind::And(a, b)
        | SymKind::Or(a, b)
        | SymKind::Shr(a, b)
        | SymKind::Shl(a, b)
        | SymKind::Lt(a, b)
        | SymKind::Gt(a, b) => {
            collect_selectors(a, out);
            collect_selectors(b, out);
        }
        SymKind::Not(a) | SymKind::IsZero(a) => collect_selectors(a, out),
        SymKind::Concrete(_)
        | SymKind::CalldataWord(_)
        | SymKind::CalldataSize
        | SymKind::CallValue
        | SymKind::Caller => {}
    }
}

enum StepAction {
    Continue(Option<usize>),
    Halt(Termination),
}

struct ExecState<'a> {
    decoded: &'a DecodedCode,
    input: &'a WitnessInput,
    budgets: &'a Budgets,
    targets: &'a BTreeSet<usize>,
    stack: Vec<SymWord>,
    mem_words: BTreeMap<usize, SymWord>,
    mem_bytes: BTreeMap<usize, u8>,
    storage: BTreeMap<U256, U256>,
    transient: BTreeMap<U256, U256>,
    branches: Vec<BranchRecord>,
    covered_pcs: BTreeSet<usize>,
    target_hits: BTreeSet<usize>,
    selectors: BTreeSet<[u8; 4]>,
    steps: usize,
    gas: u64,
}

const MAX_MEM_OFFSET: usize = 1 << 20;
const MAX_MEM_ENTRIES: usize = 16_384;

impl<'a> ExecState<'a> {
    fn new(
        decoded: &'a DecodedCode,
        input: &'a WitnessInput,
        initial_storage: &BTreeMap<U256, U256>,
        targets: &'a BTreeSet<usize>,
        budgets: &'a Budgets,
    ) -> Self {
        Self {
            decoded,
            input,
            budgets,
            targets,
            stack: Vec::new(),
            mem_words: BTreeMap::new(),
            mem_bytes: BTreeMap::new(),
            storage: initial_storage.clone(),
            transient: BTreeMap::new(),
            branches: Vec::new(),
            covered_pcs: BTreeSet::new(),
            target_hits: BTreeSet::new(),
            selectors: BTreeSet::new(),
            steps: 0,
            gas: 0,
        }
    }

    fn pop(&mut self) -> Result<SymWord, Termination> {
        self.stack.pop().ok_or(Termination::StackUnderflow)
    }

    fn push(&mut self, value: SymWord) -> Result<(), Termination> {
        self.stack.push(value);
        if self.stack.len() > 1024 {
            Err(Termination::StackOverflow)
        } else {
            Ok(())
        }
    }

    fn write_memory_byte(&mut self, offset: usize, byte: u8) -> Result<(), Termination> {
        if offset > MAX_MEM_OFFSET || self.mem_bytes.len() + self.mem_words.len() > MAX_MEM_ENTRIES
        {
            return Err(Termination::MemoryLimit);
        }
        self.mem_bytes.insert(offset, byte);
        Ok(())
    }

    fn memory_slice(&self, offset: usize, size: usize) -> Vec<u8> {
        if offset > MAX_MEM_OFFSET || size > 4096 {
            return vec![0u8; size.min(4096)];
        }
        let mut out = vec![0u8; size];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = self.mem_bytes.get(&(offset + i)).copied().unwrap_or(0);
        }
        out
    }

    fn run(mut self) -> ExecutionTrace {
        let mut pc = 0usize;
        let termination;
        loop {
            if self.steps >= self.budgets.max_steps {
                termination = Termination::StepLimit;
                break;
            }
            if pc >= self.decoded.code.len() {
                termination = Termination::Stop;
                break;
            }
            let Some(insn) = self.decoded.by_pc.get(&pc).cloned() else {
                termination = Termination::Invalid;
                break;
            };
            let cost = gas_cost(insn.opcode.byte);
            if self.gas.saturating_add(cost) > self.budgets.max_gas {
                termination = Termination::GasLimit;
                break;
            }
            self.gas += cost;
            self.steps += 1;
            self.covered_pcs.insert(pc);
            if self.targets.contains(&pc) {
                self.target_hits.insert(pc);
            }
            match self.step(pc, &insn) {
                Ok(StepAction::Continue(next)) => {
                    pc = next.unwrap_or(pc + insn.byte_len());
                }
                Ok(StepAction::Halt(term)) => {
                    termination = term;
                    break;
                }
                Err(term) => {
                    termination = term;
                    break;
                }
            }
            if self.mem_bytes.len() + self.mem_words.len() > MAX_MEM_ENTRIES {
                termination = Termination::MemoryLimit;
                break;
            }
        }
        ExecutionTrace {
            branches: self.branches,
            covered_pcs: self.covered_pcs,
            target_hits: self.target_hits,
            selectors: self.selectors,
            termination,
            steps: self.steps,
            gas: self.gas,
        }
    }

    fn step(&mut self, pc: usize, insn: &Instruction) -> Result<StepAction, Termination> {
        let byte = insn.opcode.byte;
        match byte {
            0x00 => return Ok(StepAction::Halt(Termination::Stop)),
            0x01 => {
                let a = self.pop()?;
                let b = self.pop()?;
                let concrete = a.concrete.wrapping_add(b.concrete);
                self.push(SymWord::bin(a, b, BinKind::Add, concrete))?;
            }
            0x02 => {
                let a = self.pop()?;
                let b = self.pop()?;
                self.push(SymWord::concrete(a.concrete.wrapping_mul(b.concrete)))?;
            }
            0x03 => {
                let a = self.pop()?;
                let b = self.pop()?;
                let concrete = a.concrete.wrapping_sub(b.concrete);
                self.push(SymWord::bin(a, b, BinKind::Sub, concrete))?;
            }
            0x04 => {
                let a = self.pop()?;
                let b = self.pop()?;
                let (q, _) = a.concrete.div_mod(b.concrete);
                self.push(SymWord::concrete(q))?;
            }
            0x05 => {
                let a = self.pop()?;
                let b = self.pop()?;
                let (q, _) = signed_div_mod(a.concrete, b.concrete);
                self.push(SymWord::concrete(q))?;
            }
            0x06 => {
                let a = self.pop()?;
                let b = self.pop()?;
                let (_, r) = a.concrete.div_mod(b.concrete);
                self.push(SymWord::concrete(r))?;
            }
            0x07 => {
                let a = self.pop()?;
                let b = self.pop()?;
                let (_, r) = signed_div_mod(a.concrete, b.concrete);
                self.push(SymWord::concrete(r))?;
            }
            0x08 => {
                let a = self.pop()?;
                let b = self.pop()?;
                let c = self.pop()?;
                let result = if c.concrete.is_zero() {
                    U256::ZERO
                } else {
                    let (_, r) = a.concrete.wrapping_add(b.concrete).div_mod(c.concrete);
                    r
                };
                self.push(SymWord::concrete(result))?;
            }
            0x09 => {
                let a = self.pop()?;
                let b = self.pop()?;
                let c = self.pop()?;
                let result = if c.concrete.is_zero() {
                    U256::ZERO
                } else {
                    let (_, r) = a.concrete.wrapping_mul(b.concrete).div_mod(c.concrete);
                    r
                };
                self.push(SymWord::concrete(result))?;
            }
            0x0a => {
                let a = self.pop()?;
                let b = self.pop()?;
                self.push(SymWord::concrete(a.concrete.pow(b.concrete)))?;
            }
            0x0b => {
                let index = self.pop()?;
                let value = self.pop()?;
                self.push(SymWord::concrete(signextend(
                    index.concrete,
                    value.concrete,
                )))?;
            }
            0x10 => {
                let a = self.pop()?;
                let b = self.pop()?;
                let concrete = if a.concrete < b.concrete {
                    U256::ONE
                } else {
                    U256::ZERO
                };
                self.push(SymWord::bin(a, b, BinKind::Lt, concrete))?;
            }
            0x11 => {
                let a = self.pop()?;
                let b = self.pop()?;
                let concrete = if a.concrete > b.concrete {
                    U256::ONE
                } else {
                    U256::ZERO
                };
                self.push(SymWord::bin(a, b, BinKind::Gt, concrete))?;
            }
            0x12 => {
                let a = self.pop()?;
                let b = self.pop()?;
                let result = signed_lt(a.concrete, b.concrete);
                self.push(SymWord::concrete(if result {
                    U256::ONE
                } else {
                    U256::ZERO
                }))?;
            }
            0x13 => {
                let a = self.pop()?;
                let b = self.pop()?;
                let result = signed_lt(b.concrete, a.concrete);
                self.push(SymWord::concrete(if result {
                    U256::ONE
                } else {
                    U256::ZERO
                }))?;
            }
            0x14 => {
                let a = self.pop()?;
                let b = self.pop()?;
                let concrete = if a.concrete == b.concrete {
                    U256::ONE
                } else {
                    U256::ZERO
                };
                self.push(SymWord::bin(a, b, BinKind::Eq, concrete))?;
            }
            0x15 => {
                let a = self.pop()?;
                self.push(a.is_zero())?;
            }
            0x16 => {
                let a = self.pop()?;
                let b = self.pop()?;
                let concrete = a.concrete.and(b.concrete);
                self.push(SymWord::bin(a, b, BinKind::And, concrete))?;
            }
            0x17 => {
                let a = self.pop()?;
                let b = self.pop()?;
                let concrete = a.concrete.or(b.concrete);
                self.push(SymWord::bin(a, b, BinKind::Or, concrete))?;
            }
            0x18 => {
                let a = self.pop()?;
                let b = self.pop()?;
                let concrete = a.concrete.xor(b.concrete);
                self.push(SymWord::bin(a, b, BinKind::Xor, concrete))?;
            }
            0x19 => {
                let a = self.pop()?;
                self.push(a.not())?;
            }
            0x1a => {
                let index = self.pop()?;
                let value = self.pop()?;
                let result = match index.concrete.to_usize() {
                    Some(i) if i < 32 => value.concrete.to_be_bytes()[i],
                    _ => 0,
                };
                self.push(SymWord::concrete(U256::from_u64(u64::from(result))))?;
            }
            0x1b => {
                let shift = self.pop()?;
                let value = self.pop()?;
                let concrete = value
                    .concrete
                    .shl(shift.concrete.to_u64().unwrap_or(256) as u32);
                self.push(SymWord::bin(value, shift, BinKind::Shl, concrete))?;
            }
            0x1c => {
                let shift = self.pop()?;
                let value = self.pop()?;
                let concrete = value
                    .concrete
                    .shr(shift.concrete.to_u64().unwrap_or(256) as u32);
                self.push(SymWord::bin(value, shift, BinKind::Shr, concrete))?;
            }
            0x1d => {
                let shift = self.pop()?;
                let value = self.pop()?;
                let concrete = value
                    .concrete
                    .sar(shift.concrete.to_u64().unwrap_or(256) as u32);
                self.push(SymWord::concrete(concrete))?;
            }
            0x1e => {
                let value = self.pop()?;
                let clz = match value.concrete.to_be_bytes().iter().position(|b| *b != 0) {
                    Some(i) => {
                        i as u64 * 8 + value.concrete.to_be_bytes()[i].leading_zeros() as u64
                    }
                    None => 256,
                };
                self.push(SymWord::concrete(U256::from_u64(clz)))?;
            }
            0x20 => {
                let offset = self.pop()?;
                let size = self.pop()?;
                let bytes = self.memory_slice(
                    offset.concrete.to_usize().unwrap_or(MAX_MEM_OFFSET + 1),
                    size.concrete.to_usize().unwrap_or(4096),
                );
                let hex_hash = keccak256_hex(&bytes);
                let decoded = hex::decode(&hex_hash[2..]).unwrap_or_else(|_| vec![0u8; 32]);
                self.push(SymWord::concrete(U256::from_be_slice(&decoded)))?;
            }
            0x30 => self.push(SymWord::concrete(U256::from_u64(1)))?,
            0x31 => {
                let _ = self.pop()?;
                self.push(SymWord::concrete(U256::ZERO))?;
            }
            0x32 => self.push(SymWord::concrete(U256::from_u64(2)))?,
            0x33 => self.push(SymWord::caller(self.input.caller))?,
            0x34 => self.push(SymWord::call_value(self.input.callvalue))?,
            0x35 => {
                let offset = self.pop()?;
                let word = if let Some(off) = offset.concrete.to_u64()
                    && off <= MAX_WITNESS_CALLDATA as u64
                {
                    let off_usize = off as usize;
                    SymWord::calldata_word(off, read_calldata_word(&self.input.calldata, off_usize))
                } else {
                    SymWord::concrete(U256::ZERO)
                };
                self.push(word)?;
            }
            0x36 => self.push(SymWord::calldata_size(U256::from_u64(
                self.input.calldata.len() as u64,
            )))?,
            0x37 => {
                let dest = self.pop()?;
                let offset = self.pop()?;
                let size = self.pop()?;
                let dest_off = dest.concrete.to_usize();
                let src_off = offset.concrete.to_usize();
                let len = size.concrete.to_usize();
                if let (Some(d), Some(s), Some(n)) = (dest_off, src_off, len) {
                    if n > 4096 || d > MAX_MEM_OFFSET || s > MAX_WITNESS_CALLDATA {
                        return Err(Termination::MemoryLimit);
                    }
                    for i in 0..n {
                        let b = self
                            .input
                            .calldata
                            .get(s.saturating_add(i))
                            .copied()
                            .unwrap_or(0);
                        self.write_memory_byte(d + i, b)?;
                    }
                }
            }
            0x38 => self.push(SymWord::concrete(U256::from_u64(
                self.decoded.code.len() as u64
            )))?,
            0x39 => {
                let dest = self.pop()?;
                let offset = self.pop()?;
                let size = self.pop()?;
                let dest_off = dest.concrete.to_usize();
                let src_off = offset.concrete.to_usize();
                let len = size.concrete.to_usize();
                if let (Some(d), Some(s), Some(n)) = (dest_off, src_off, len) {
                    if n > 4096 || d > MAX_MEM_OFFSET || s > MAX_MEM_OFFSET {
                        return Err(Termination::MemoryLimit);
                    }
                    for i in 0..n {
                        let b = self
                            .decoded
                            .code
                            .get(s.saturating_add(i))
                            .copied()
                            .unwrap_or(0);
                        self.write_memory_byte(d + i, b)?;
                    }
                }
            }
            0x3a => self.push(SymWord::concrete(U256::from_u64(3)))?,
            0x3b => {
                let _ = self.pop()?;
                self.push(SymWord::concrete(U256::ZERO))?;
            }
            0x3c => {
                for _ in 0..4 {
                    let _ = self.pop()?;
                }
            }
            0x3d => self.push(SymWord::concrete(U256::ZERO))?,
            0x3e => {
                for _ in 0..3 {
                    let _ = self.pop()?;
                }
            }
            0x3f => {
                let _ = self.pop()?;
                self.push(SymWord::concrete(U256::ZERO))?;
            }
            0x40 | 0x49 => {
                let _ = self.pop()?;
                self.push(SymWord::concrete(U256::ZERO))?;
            }
            0x41..=0x48 | 0x4a => self.push(SymWord::concrete(U256::ZERO))?,
            0x50 => {
                let _ = self.pop()?;
            }
            0x51 => {
                let offset = self.pop()?;
                let word = match offset.concrete.to_usize() {
                    Some(off) if off <= MAX_MEM_OFFSET => {
                        if let Some(w) = self.mem_words.get(&off) {
                            w.clone()
                        } else {
                            let bytes = self.memory_slice(off, 32);
                            let mut arr = [0u8; 32];
                            arr.copy_from_slice(&bytes[..32]);
                            SymWord::concrete(U256::from_be_bytes(arr))
                        }
                    }
                    _ => SymWord::concrete(U256::ZERO),
                };
                self.push(word)?;
            }
            0x52 => {
                let offset = self.pop()?;
                let value = self.pop()?;
                let Some(off) = offset.concrete.to_usize() else {
                    return Err(Termination::MemoryLimit);
                };
                if off > MAX_MEM_OFFSET {
                    return Err(Termination::MemoryLimit);
                }
                if self.mem_words.len() + self.mem_bytes.len() > MAX_MEM_ENTRIES {
                    return Err(Termination::MemoryLimit);
                }
                self.mem_words.insert(off, value.clone());
                let bytes = value.concrete.to_be_bytes();
                for (i, b) in bytes.iter().enumerate() {
                    if off + i <= MAX_MEM_OFFSET {
                        self.mem_bytes.insert(off + i, *b);
                    }
                }
            }
            0x53 => {
                let offset = self.pop()?;
                let value = self.pop()?;
                let Some(off) = offset.concrete.to_usize() else {
                    return Err(Termination::MemoryLimit);
                };
                self.write_memory_byte(off, value.concrete.to_be_bytes()[31])?;
            }
            0x54 => {
                let key = self.pop()?;
                let value = self
                    .storage
                    .get(&key.concrete)
                    .copied()
                    .unwrap_or(U256::ZERO);
                self.push(SymWord::concrete(value))?;
            }
            0x55 => {
                let key = self.pop()?;
                let value = self.pop()?;
                self.storage.insert(key.concrete, value.concrete);
            }
            0x56 => {
                let dest = self.pop()?;
                if let Some(target) = dest.concrete.to_usize()
                    && self.decoded.valid_jumpdests.contains(&target)
                {
                    return Ok(StepAction::Continue(Some(target)));
                }
                return Ok(StepAction::Halt(Termination::InvalidJump));
            }
            0x57 => {
                let dest = self.pop()?;
                let condition = self.pop()?;
                let taken = !condition.concrete.is_zero();
                collect_selectors(&condition, &mut self.selectors);
                self.branches.push(BranchRecord {
                    pc,
                    condition,
                    taken,
                });
                if taken {
                    if let Some(target) = dest.concrete.to_usize()
                        && self.decoded.valid_jumpdests.contains(&target)
                    {
                        return Ok(StepAction::Continue(Some(target)));
                    }
                    return Ok(StepAction::Halt(Termination::InvalidJump));
                }
            }
            0x58 => self.push(SymWord::concrete(U256::from_u64(pc as u64)))?,
            0x59 => {
                let mut max_used = 0usize;
                if let Some((&last, _)) = self.mem_words.last_key_value() {
                    max_used = max_used.max(last + 32);
                }
                if let Some((&last, _)) = self.mem_bytes.last_key_value() {
                    max_used = max_used.max(last + 1);
                }
                self.push(SymWord::concrete(U256::from_u64(max_used as u64)))?;
            }
            0x5a => self.push(SymWord::concrete(U256::from_u64(
                self.budgets.max_gas.saturating_sub(self.gas),
            )))?,
            0x5b => {}
            0x5c => {
                let key = self.pop()?;
                let value = self
                    .transient
                    .get(&key.concrete)
                    .copied()
                    .unwrap_or(U256::ZERO);
                self.push(SymWord::concrete(value))?;
            }
            0x5d => {
                let key = self.pop()?;
                let value = self.pop()?;
                self.transient.insert(key.concrete, value.concrete);
            }
            0x5e => {
                let dest = self.pop()?;
                let src = self.pop()?;
                let size = self.pop()?;
                if let (Some(d), Some(s), Some(n)) = (
                    dest.concrete.to_usize(),
                    src.concrete.to_usize(),
                    size.concrete.to_usize(),
                ) {
                    if n > 4096 || d > MAX_MEM_OFFSET || s > MAX_MEM_OFFSET {
                        return Err(Termination::MemoryLimit);
                    }
                    let bytes = self.memory_slice(s, n);
                    for (i, b) in bytes.into_iter().enumerate() {
                        self.write_memory_byte(d + i, b)?;
                    }
                }
            }
            0x5f..=0x7f => {
                let imm = insn.imm_as_word32().unwrap_or([0u8; 32]);
                self.push(SymWord::concrete(U256::from_be_bytes(imm)))?;
            }
            0x80..=0x8f => {
                let depth = usize::from(byte - 0x7f);
                if self.stack.len() < depth {
                    return Err(Termination::StackUnderflow);
                }
                let value = self.stack[self.stack.len() - depth].clone();
                self.push(value)?;
            }
            0x90..=0x9f => {
                let depth = usize::from(byte - 0x8f);
                if self.stack.len() <= depth {
                    return Err(Termination::StackUnderflow);
                }
                let top = self.stack.len() - 1;
                let other = top - depth;
                self.stack.swap(top, other);
            }
            0xa0..=0xa4 => {
                for _ in 0..insn.opcode.inputs {
                    let _ = self.pop()?;
                }
            }
            0xf0 => {
                for _ in 0..3 {
                    let _ = self.pop()?;
                }
                self.push(SymWord::concrete(U256::ZERO))?;
            }
            0xf1 | 0xf2 => {
                for _ in 0..7 {
                    let _ = self.pop()?;
                }
                self.push(SymWord::concrete(U256::ONE))?;
            }
            0xf3 => {
                let _ = self.pop()?;
                let _ = self.pop()?;
                return Ok(StepAction::Halt(Termination::Return));
            }
            0xf4 | 0xfa => {
                for _ in 0..6 {
                    let _ = self.pop()?;
                }
                self.push(SymWord::concrete(U256::ONE))?;
            }
            0xf5 => {
                for _ in 0..4 {
                    let _ = self.pop()?;
                }
                self.push(SymWord::concrete(U256::ZERO))?;
            }
            0xfd => {
                let _ = self.pop()?;
                let _ = self.pop()?;
                return Ok(StepAction::Halt(Termination::Revert));
            }
            0xfe => return Ok(StepAction::Halt(Termination::Invalid)),
            0xff => {
                let _ = self.pop()?;
                return Ok(StepAction::Halt(Termination::SelfDestruct));
            }
            _ => {
                if insn.opcode.name == "UNKNOWN" {
                    return Ok(StepAction::Halt(Termination::Invalid));
                }
                for _ in 0..insn.opcode.inputs {
                    let _ = self.pop()?;
                }
                for _ in 0..insn.opcode.outputs {
                    self.push(SymWord::concrete(U256::ZERO))?;
                }
            }
        }
        Ok(StepAction::Continue(None))
    }
}

fn signed_div_mod(a: U256, b: U256) -> (U256, U256) {
    if b.is_zero() {
        return (U256::ZERO, U256::ZERO);
    }
    let a_neg = a.is_negative();
    let b_neg = b.is_negative();
    let abs_a = if a_neg { a.neg() } else { a };
    let abs_b = if b_neg { b.neg() } else { b };
    let (mut q, mut r) = abs_a.div_mod(abs_b);
    if a_neg != b_neg {
        q = q.neg();
    }
    if a_neg {
        r = r.neg();
    }
    (q, r)
}

fn signed_lt(a: U256, b: U256) -> bool {
    match (a.is_negative(), b.is_negative()) {
        (true, false) => true,
        (false, true) => false,
        _ => a < b,
    }
}

fn signextend(index: U256, value: U256) -> U256 {
    let Some(i) = index.to_usize() else {
        return value;
    };
    if i >= 32 {
        return value;
    }
    let bit_index = i * 8 + 7;
    let sign = value.get_bit(bit_index);
    let mut out = U256::ZERO;
    for bit in 0..=bit_index {
        if value.get_bit(bit) {
            out.set_bit(bit, true);
        }
    }
    if sign {
        for bit in (bit_index + 1)..256 {
            out.set_bit(bit, true);
        }
    }
    out
}

fn execute_trace(
    decoded: &DecodedCode,
    input: &WitnessInput,
    initial_storage: &BTreeMap<U256, U256>,
    targets: &BTreeSet<usize>,
    budgets: &Budgets,
) -> ExecutionTrace {
    ExecState::new(decoded, input, initial_storage, targets, budgets).run()
}

fn verify_witness(
    decoded: &DecodedCode,
    input: &WitnessInput,
    target_pc: usize,
    initial_storage: &BTreeMap<U256, U256>,
    budgets: &Budgets,
) -> bool {
    let targets = BTreeSet::from([target_pc]);
    let trace = execute_trace(decoded, input, initial_storage, &targets, budgets);
    trace.target_hits.contains(&target_pc)
}

// ---------------------------------------------------------------------------
// Concolic driver & deterministic JSON report.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
struct ConcolicConfig {
    target_pcs: BTreeSet<usize>,
    budgets: Budgets,
    initial_storage: BTreeMap<U256, U256>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct VerifiedWitness {
    target_pc: usize,
    calldata: String,
    callvalue: String,
    caller: String,
    path_steps: usize,
    verified: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct TargetResult {
    target_pc: usize,
    status: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct ConcolicReport {
    bytecode_len: usize,
    bytecode_keccak: String,
    paths_explored: usize,
    total_steps: usize,
    total_gas: u64,
    budget_exhausted: bool,
    covered_pc_count: usize,
    static_jumpi_count: usize,
    branch_outcomes_covered: usize,
    branch_outcomes_total: usize,
    branch_coverage_percent: f64,
    discovered_selectors: Vec<String>,
    witnesses: Vec<VerifiedWitness>,
    target_results: Vec<TargetResult>,
}

fn default_target_pcs(decoded: &DecodedCode) -> BTreeSet<usize> {
    decoded
        .instructions
        .iter()
        .filter(|insn| matches!(insn.opcode.byte, 0x55 | 0xf4 | 0xff))
        .map(|insn| insn.pc)
        .collect()
}

fn analyze_concolic(code: &[u8], config: &ConcolicConfig) -> ConcolicReport {
    let decoded = DecodedCode::new(code);
    let targets = if config.target_pcs.is_empty() {
        default_target_pcs(&decoded)
    } else {
        config.target_pcs.clone()
    };

    let mut queue = VecDeque::new();
    let initial = WitnessInput::empty();
    let mut seen_inputs = BTreeSet::new();
    seen_inputs.insert(initial.key());
    queue.push_back(initial);

    let mut covered_branch_outcomes: BTreeSet<(usize, bool)> = BTreeSet::new();
    let mut covered_pcs: BTreeSet<usize> = BTreeSet::new();
    let mut selectors: BTreeSet<[u8; 4]> = BTreeSet::new();
    let mut witness_map: BTreeMap<(usize, Vec<u8>, U256, U256), VerifiedWitness> = BTreeMap::new();
    let mut paths_explored = 0usize;
    let mut total_steps = 0usize;
    let mut total_gas = 0u64;
    let mut budget_exhausted = false;

    while let Some(seed) = queue.pop_front() {
        if paths_explored >= config.budgets.max_paths {
            budget_exhausted = true;
            break;
        }
        paths_explored += 1;
        let trace = execute_trace(
            &decoded,
            &seed,
            &config.initial_storage,
            &targets,
            &config.budgets,
        );
        total_steps += trace.steps;
        total_gas = total_gas.saturating_add(trace.gas);
        covered_pcs.extend(trace.covered_pcs.iter().copied());
        selectors.extend(trace.selectors.iter().copied());
        for branch in &trace.branches {
            covered_branch_outcomes.insert((branch.pc, branch.taken));
        }
        if matches!(
            trace.termination,
            Termination::StepLimit | Termination::GasLimit | Termination::MemoryLimit
        ) {
            budget_exhausted = true;
        }

        for &target_pc in &trace.target_hits {
            if verify_witness(
                &decoded,
                &seed,
                target_pc,
                &config.initial_storage,
                &config.budgets,
            ) {
                let key = (
                    target_pc,
                    seed.calldata.clone(),
                    seed.callvalue,
                    seed.caller,
                );
                witness_map.entry(key).or_insert_with(|| VerifiedWitness {
                    target_pc,
                    calldata: seed.calldata_hex(),
                    callvalue: seed.callvalue.to_hex(),
                    caller: seed.caller.to_hex(),
                    path_steps: trace.steps,
                    verified: true,
                });
            }
        }

        for i in 0..trace.branches.len() {
            let branch = &trace.branches[i];
            if covered_branch_outcomes.contains(&(branch.pc, !branch.taken)) {
                continue;
            }
            let mut model = SolverModel::new(seed.clone());
            let mut solvable = true;
            for (j, prefix_branch) in trace.branches.iter().enumerate().take(i + 1) {
                let want_nonzero = if j == i {
                    !prefix_branch.taken
                } else {
                    prefix_branch.taken
                };
                if !enforce_constraint(&mut model, &prefix_branch.condition, want_nonzero) {
                    solvable = false;
                    break;
                }
            }
            if !solvable {
                continue;
            }
            if let Some(candidate) = model.materialize() {
                let key = candidate.key();
                if seen_inputs.insert(key) {
                    if queue.len() < config.budgets.max_worklist {
                        queue.push_back(candidate);
                    } else {
                        budget_exhausted = true;
                    }
                }
            }
        }
    }

    if !queue.is_empty() {
        budget_exhausted = true;
    }

    let static_jumpi_count = decoded
        .instructions
        .iter()
        .filter(|insn| insn.opcode.byte == 0x57)
        .count();
    let branch_outcomes_total = static_jumpi_count.saturating_mul(2);
    let branch_outcomes_covered = covered_branch_outcomes.len();
    let branch_coverage_percent = if branch_outcomes_total == 0 {
        100.0
    } else {
        let raw = branch_outcomes_covered as f64 * 100.0 / branch_outcomes_total as f64;
        (raw.min(100.0) * 100.0).round() / 100.0
    };

    let witnesses: Vec<VerifiedWitness> = witness_map.into_values().collect();
    let target_results = targets
        .iter()
        .map(|&target_pc| {
            let witnessed = witnesses.iter().any(|w| w.target_pc == target_pc);
            let status = if witnessed {
                "witnessed"
            } else if budget_exhausted {
                "not_found"
            } else {
                "unreachable"
            };
            TargetResult {
                target_pc,
                status: status.to_string(),
            }
        })
        .collect();

    ConcolicReport {
        bytecode_len: code.len(),
        bytecode_keccak: keccak256_hex(code),
        paths_explored,
        total_steps,
        total_gas,
        budget_exhausted,
        covered_pc_count: covered_pcs.len(),
        static_jumpi_count,
        branch_outcomes_covered,
        branch_outcomes_total,
        branch_coverage_percent,
        discovered_selectors: selectors
            .iter()
            .map(|s| format!("0x{}", hex::encode(s)))
            .collect(),
        witnesses,
        target_results,
    }
}

fn report_json(report: &ConcolicReport) -> String {
    serde_json::to_string(report).expect("ConcolicReport serialization is infallible")
}

// ---------------------------------------------------------------------------
// Tiny assembler helper for readable test bytecode.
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

    fn op(&mut self, byte: u8) {
        self.code.push(byte);
    }

    fn push1(&mut self, v: u8) {
        self.code.push(0x60);
        self.code.push(v);
    }

    fn push2(&mut self, v: u16) {
        self.code.push(0x61);
        self.code.extend_from_slice(&v.to_be_bytes());
    }

    fn push4(&mut self, v: u32) {
        self.code.push(0x63);
        self.code.extend_from_slice(&v.to_be_bytes());
    }

    fn label(&mut self, name: &str) {
        self.labels.insert(name.to_string(), self.code.len());
    }

    fn push_label(&mut self, name: &str) {
        self.code.push(0x61);
        let pos = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((pos, name.to_string()));
    }

    fn jumpi(&mut self, label: &str) {
        self.push_label(label);
        self.op(0x57);
    }

    fn jump(&mut self, label: &str) {
        self.push_label(label);
        self.op(0x56);
    }

    fn revert(&mut self) {
        self.op(0x5f);
        self.op(0x5f);
        self.op(0xfd);
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, name) in &self.fixups {
            let target = *self
                .labels
                .get(name)
                .unwrap_or_else(|| panic!("missing assembler label {name}"));
            let bytes = (target as u16).to_be_bytes();
            self.code[*pos] = bytes[0];
            self.code[*pos + 1] = bytes[1];
        }
        self.code
    }
}

fn parse_calldata_word(calldata: &[u8], offset: usize) -> U256 {
    read_calldata_word(calldata, offset)
}

fn parse_hex_u256(s: &str) -> U256 {
    let stripped = s.strip_prefix("0x").unwrap_or(s);
    let padded = if stripped.len() % 2 == 1 {
        format!("0{stripped}")
    } else {
        stripped.to_string()
    };
    let bytes = hex::decode(padded).expect("valid hex witness field");
    U256::from_be_slice(&bytes)
}

fn parse_hex_calldata(s: &str) -> Vec<u8> {
    let stripped = s.strip_prefix("0x").unwrap_or(s);
    if stripped.is_empty() {
        Vec::new()
    } else {
        hex::decode(stripped).expect("valid hex calldata witness")
    }
}

// ---------------------------------------------------------------------------
// Test bytecode builders and offline test suite.
// ---------------------------------------------------------------------------

/// selector == 0x12345678 && arg0 == 0xdeadbeef && arg1 >= 100 && arg1 < 200
/// then SELFDESTRUCT.
fn nested_guard_contract() -> (Vec<u8>, usize) {
    let mut a = Asm::new();
    // selector = calldataload(0) >> 224
    a.push1(0);
    a.op(0x35); // CALLDATALOAD
    a.push1(224);
    a.op(0x1c); // SHR
    a.push4(0x1234_5678);
    a.op(0x14); // EQ
    a.jumpi("ok1");
    a.revert();
    a.label("ok1");
    a.op(0x5b);

    // arg0 == 0xdeadbeef
    a.push1(4);
    a.op(0x35);
    a.push4(0xdead_beef);
    a.op(0x14);
    a.jumpi("ok2");
    a.revert();
    a.label("ok2");
    a.op(0x5b);

    // arg1 >= 100: !(arg1 < 100)
    a.push1(100);
    a.push1(36);
    a.op(0x35);
    a.op(0x10); // LT -> arg1 < 100
    a.op(0x15); // ISZERO -> arg1 >= 100
    a.jumpi("ok3");
    a.revert();
    a.label("ok3");
    a.op(0x5b);

    // arg1 < 200
    a.push1(200);
    a.push1(36);
    a.op(0x35);
    a.op(0x10); // LT -> arg1 < 200
    a.jumpi("ok4");
    a.revert();
    a.label("ok4");
    a.op(0x5b);

    a.op(0x5f); // beneficiary 0
    let sink_pc = a.code.len();
    a.op(0xff); // SELFDESTRUCT
    (a.finish(), sink_pc)
}

#[test]
fn synthesizes_nested_selector_magic_range_selfdestruct_witness() {
    let (code, sink_pc) = nested_guard_contract();
    let config = ConcolicConfig {
        target_pcs: BTreeSet::from([sink_pc]),
        ..ConcolicConfig::default()
    };
    let report = analyze_concolic(&code, &config);
    assert_eq!(report.target_results.len(), 1);
    assert_eq!(report.target_results[0].status, "witnessed");
    let witnesses: Vec<_> = report
        .witnesses
        .iter()
        .filter(|w| w.target_pc == sink_pc)
        .collect();
    assert!(!witnesses.is_empty());
    let any_ok = witnesses.iter().any(|w| {
        let calldata = parse_hex_calldata(&w.calldata);
        if calldata.len() != 68 {
            return false;
        }
        let selector =
            (u32::from_be_bytes([calldata[0], calldata[1], calldata[2], calldata[3]])) as u64;
        let arg0 = parse_calldata_word(&calldata, 4);
        let arg1 = parse_calldata_word(&calldata, 36);
        selector == 0x1234_5678
            && arg0 == U256::from_u64(0xdead_beef)
            && arg1 >= U256::from_u64(100)
            && arg1 < U256::from_u64(200)
            && w.verified
    });
    assert!(any_ok, "expected a valid 68-byte nested witness");
    assert!(
        report
            .discovered_selectors
            .contains(&"0x12345678".to_string())
    );
}

#[test]
fn nested_witness_concretely_re_executes_to_selfdestruct() {
    let (code, sink_pc) = nested_guard_contract();
    let config = ConcolicConfig {
        target_pcs: BTreeSet::from([sink_pc]),
        ..ConcolicConfig::default()
    };
    let report = analyze_concolic(&code, &config);
    let witness = report
        .witnesses
        .iter()
        .find(|w| w.target_pc == sink_pc)
        .expect("witness");
    let input = WitnessInput {
        calldata: parse_hex_calldata(&witness.calldata),
        callvalue: parse_hex_u256(&witness.callvalue),
        caller: parse_hex_u256(&witness.caller),
    };
    let decoded = DecodedCode::new(&code);
    let trace = execute_trace(
        &decoded,
        &input,
        &config.initial_storage,
        &BTreeSet::from([sink_pc]),
        &config.budgets,
    );
    assert!(trace.target_hits.contains(&sink_pc));
    assert_eq!(trace.termination, Termination::SelfDestruct);
}

#[test]
fn synthesizes_payable_callvalue_witness() {
    let mut a = Asm::new();
    a.op(0x5f); // 0
    a.op(0x34); // CALLVALUE
    a.op(0x11); // GT -> callvalue > 0
    a.jumpi("payable");
    a.revert();
    a.label("payable");
    a.op(0x5b);
    a.op(0x5f);
    let sink_pc = a.code.len();
    a.op(0xff);
    let code = a.finish();

    let config = ConcolicConfig {
        target_pcs: BTreeSet::from([sink_pc]),
        ..ConcolicConfig::default()
    };
    let report = analyze_concolic(&code, &config);
    let witness = report
        .witnesses
        .iter()
        .find(|w| w.target_pc == sink_pc)
        .expect("callvalue witness");
    assert!(witness.verified);
    assert!(witness.calldata == "0x");
    let callvalue = parse_hex_u256(&witness.callvalue);
    assert!(callvalue > U256::ZERO);
    assert_eq!(report.target_results[0].status, "witnessed");
}

#[test]
fn synthesizes_calldatasize_expansion_witness() {
    let mut a = Asm::new();
    // CALLDATASIZE >= 68: !(CALLDATASIZE < 68)
    a.push1(68);
    a.op(0x36); // CALLDATASIZE
    a.op(0x10); // LT -> size < 68
    a.op(0x15); // ISZERO -> size >= 68
    a.jumpi("big");
    a.revert();
    a.label("big");
    a.op(0x5b);
    a.op(0x5f);
    let sink_pc = a.code.len();
    a.op(0xff);
    let code = a.finish();

    let config = ConcolicConfig {
        target_pcs: BTreeSet::from([sink_pc]),
        ..ConcolicConfig::default()
    };
    let report = analyze_concolic(&code, &config);
    let witness = report
        .witnesses
        .iter()
        .find(|w| w.target_pc == sink_pc)
        .expect("calldatasize witness");
    let calldata = parse_hex_calldata(&witness.calldata);
    assert!(calldata.len() >= 68);
    assert!(witness.verified);
}

#[test]
fn inverts_xor_guard_witness() {
    let mut a = Asm::new();
    // (arg0 ^ 0x1337) == 0xbeef
    a.push1(4);
    a.op(0x35);
    a.push2(0x1337);
    a.op(0x18); // XOR
    a.push2(0xbeef);
    a.op(0x14); // EQ
    a.jumpi("sink");
    a.revert();
    a.label("sink");
    a.op(0x5b);
    a.op(0x5f);
    let sink_pc = a.code.len();
    a.op(0xff);
    let code = a.finish();

    let config = ConcolicConfig {
        target_pcs: BTreeSet::from([sink_pc]),
        ..ConcolicConfig::default()
    };
    let report = analyze_concolic(&code, &config);
    let witness = report
        .witnesses
        .iter()
        .find(|w| w.target_pc == sink_pc)
        .expect("xor witness");
    let calldata = parse_hex_calldata(&witness.calldata);
    let arg0 = parse_calldata_word(&calldata, 4);
    let expected = U256::from_u64(0x1337).xor(U256::from_u64(0xbeef));
    assert_eq!(arg0, expected);
    assert!(witness.verified);
}

#[test]
fn inverts_add_guard_witness() {
    let mut a = Asm::new();
    // arg0 + 42 == 100
    a.push1(4);
    a.op(0x35);
    a.push1(42);
    a.op(0x01); // ADD
    a.push1(100);
    a.op(0x14); // EQ
    a.jumpi("sink");
    a.revert();
    a.label("sink");
    a.op(0x5b);
    a.op(0x5f);
    let sink_pc = a.code.len();
    a.op(0xff);
    let code = a.finish();

    let config = ConcolicConfig {
        target_pcs: BTreeSet::from([sink_pc]),
        ..ConcolicConfig::default()
    };
    let report = analyze_concolic(&code, &config);
    let witness = report
        .witnesses
        .iter()
        .find(|w| w.target_pc == sink_pc)
        .expect("add witness");
    let calldata = parse_hex_calldata(&witness.calldata);
    assert_eq!(parse_calldata_word(&calldata, 4), U256::from_u64(58));
    assert!(witness.verified);
}

#[test]
fn inverts_sub_guard_witness() {
    let mut b = Asm::new();
    // arg0 - 42 == 58: push 42, then arg0, SUB computes top - second.
    b.push1(42);
    b.push1(4);
    b.op(0x35);
    b.op(0x03); // arg0 - 42
    b.push1(58);
    b.op(0x14);
    b.jumpi("sink");
    b.revert();
    b.label("sink");
    b.op(0x5b);
    b.op(0x5f);
    let sink_pc = b.code.len();
    b.op(0xff);
    let code = b.finish();

    let config = ConcolicConfig {
        target_pcs: BTreeSet::from([sink_pc]),
        ..ConcolicConfig::default()
    };
    let report = analyze_concolic(&code, &config);
    let witness = report
        .witnesses
        .iter()
        .find(|w| w.target_pc == sink_pc)
        .expect("sub witness");
    let calldata = parse_hex_calldata(&witness.calldata);
    assert_eq!(parse_calldata_word(&calldata, 4), U256::from_u64(100));
    assert!(witness.verified);
}

#[test]
fn inverts_and_mask_and_shr_shift_guards() {
    // arg0 has low 8 bits 0x42 and (arg0 >> 8) has low byte 0x99.
    let mut a = Asm::new();
    a.push1(4);
    a.op(0x35);
    a.push1(0xff);
    a.op(0x16); // AND -> low byte
    a.push1(0x42);
    a.op(0x14);
    a.jumpi("mask_ok");
    a.revert();
    a.label("mask_ok");
    a.op(0x5b);

    a.push1(4);
    a.op(0x35);
    a.push1(8);
    a.op(0x1c); // SHR 8
    a.push1(0xff);
    a.op(0x16);
    a.push1(0x99);
    a.op(0x14);
    a.jumpi("shr_ok");
    a.revert();
    a.label("shr_ok");
    a.op(0x5b);

    a.op(0x5f);
    let sink_pc = a.code.len();
    a.op(0xff);
    let code = a.finish();

    let config = ConcolicConfig {
        target_pcs: BTreeSet::from([sink_pc]),
        ..ConcolicConfig::default()
    };
    let report = analyze_concolic(&code, &config);
    let witness = report
        .witnesses
        .iter()
        .find(|w| w.target_pc == sink_pc)
        .expect("mask+shr witness");
    let calldata = parse_hex_calldata(&witness.calldata);
    let arg0 = parse_calldata_word(&calldata, 4);
    assert_eq!(arg0.and(U256::from_u64(0xff)), U256::from_u64(0x42));
    assert_eq!(arg0.shr(8).and(U256::from_u64(0xff)), U256::from_u64(0x99));
    assert!(witness.verified);
}

#[test]
fn contradictory_equality_branch_has_no_witness() {
    let mut a = Asm::new();
    // arg0 == 1 && arg0 == 2 -> SELFDESTRUCT
    a.push1(4);
    a.op(0x35);
    a.push1(1);
    a.op(0x14);
    a.jumpi("first");
    a.revert();
    a.label("first");
    a.op(0x5b);
    a.push1(4);
    a.op(0x35);
    a.push1(2);
    a.op(0x14);
    a.jumpi("sink");
    a.revert();
    a.label("sink");
    a.op(0x5b);
    a.op(0x5f);
    let sink_pc = a.code.len();
    a.op(0xff);
    let code = a.finish();

    let config = ConcolicConfig {
        target_pcs: BTreeSet::from([sink_pc]),
        ..ConcolicConfig::default()
    };
    let report = analyze_concolic(&code, &config);
    assert!(report.witnesses.is_empty());
    assert_eq!(report.target_results.len(), 1);
    assert_eq!(report.target_results[0].status, "unreachable");
    assert!(!report.budget_exhausted);

    // Direct solver check: enforcing arg0 == 1 and arg0 == 2 must fail.
    let mut model = SolverModel::new(WitnessInput::empty());
    let arg0_a = SymWord::calldata_word(4, U256::ZERO);
    let arg0_b = SymWord::calldata_word(4, U256::ZERO);
    assert!(enforce_constraint(
        &mut model,
        &arg0_a.eq(SymWord::concrete(U256::ONE)),
        true
    ));
    assert!(!enforce_constraint(
        &mut model,
        &arg0_b.eq(SymWord::concrete(U256::from_u64(2))),
        true
    ));
}

fn multi_selector_contract() -> (Vec<u8>, Vec<usize>, Vec<u32>) {
    let selectors = vec![0x1111_1111u32, 0x2222_2222, 0x3333_3333, 0x4444_4444];
    let mut a = Asm::new();
    // Calldata shorter than 4 bytes goes to a short-calldata revert.
    a.push1(4);
    a.op(0x36); // CALLDATASIZE
    a.op(0x10); // size < 4
    a.jumpi("short_revert");

    // Dispatcher: compute selector once.
    a.push1(0);
    a.op(0x35);
    a.push1(224);
    a.op(0x1c); // SHR
    let mut sink_pcs = Vec::new();
    for (i, selector) in selectors.iter().enumerate() {
        a.op(0x80); // DUP1
        a.push4(*selector);
        a.op(0x14); // EQ
        a.jumpi(&format!("handler{i}"));
    }
    a.revert();
    a.label("short_revert");
    a.op(0x5b);
    a.revert();
    for i in 0..selectors.len() {
        a.label(&format!("handler{i}"));
        a.op(0x5b);
        a.op(0x5f);
        sink_pcs.push(a.code.len());
        a.op(0xff); // SELFDESTRUCT
    }
    (a.finish(), sink_pcs, selectors)
}

#[test]
fn multi_selector_discovery_from_empty_seed() {
    let (code, sink_pcs, selectors) = multi_selector_contract();
    let config = ConcolicConfig {
        target_pcs: sink_pcs.iter().copied().collect(),
        budgets: Budgets {
            max_paths: 64,
            ..Budgets::default()
        },
        ..ConcolicConfig::default()
    };
    let report = analyze_concolic(&code, &config);
    assert_eq!(report.discovered_selectors.len(), 4);
    for sel in &selectors {
        let hex_sel = format!("0x{sel:08x}");
        assert!(report.discovered_selectors.contains(&hex_sel));
    }
    for &sink_pc in &sink_pcs {
        assert!(
            report
                .witnesses
                .iter()
                .any(|w| w.target_pc == sink_pc && w.verified),
            "missing witness for handler sink pc {sink_pc}"
        );
    }
    assert!(report.branch_outcomes_covered >= 8);
    assert!(report.branch_coverage_percent > 50.0);
}

#[test]
fn multi_selector_witness_calldata_matches_selectors() {
    let (code, sink_pcs, selectors) = multi_selector_contract();
    let config = ConcolicConfig {
        target_pcs: sink_pcs.iter().copied().collect(),
        budgets: Budgets {
            max_paths: 64,
            ..Budgets::default()
        },
        ..ConcolicConfig::default()
    };
    let report = analyze_concolic(&code, &config);
    let mut witnessed_selectors = BTreeSet::new();
    for witness in &report.witnesses {
        let calldata = parse_hex_calldata(&witness.calldata);
        assert!(calldata.len() >= 4);
        let sel = u32::from_be_bytes([calldata[0], calldata[1], calldata[2], calldata[3]]);
        witnessed_selectors.insert(sel);
        assert!(witness.verified);
    }
    for sel in selectors {
        assert!(witnessed_selectors.contains(&sel));
    }
}

#[test]
fn infinite_loop_terminates_under_step_cap() {
    // JUMPDEST; PUSH0; JUMPI? Use PUSH0; PUSH1 0; JUMP -> tight infinite loop.
    let mut a = Asm::new();
    a.label("loop");
    a.op(0x5b);
    a.push1(0);
    a.jump("loop");
    let mut code = a.finish();
    let loop_pc = 0usize;
    // Add a target after the loop (unreachable).
    let target_pc = code.len();
    code.push(0x5b);
    code.push(0x5f);
    code.push(0xff);
    let config = ConcolicConfig {
        target_pcs: BTreeSet::from([target_pc]),
        budgets: Budgets {
            max_steps: 300,
            max_gas: 100_000,
            max_paths: 8,
            max_worklist: 32,
        },
        ..ConcolicConfig::default()
    };
    let report = analyze_concolic(&code, &config);
    assert!(report.budget_exhausted);
    assert!(report.witnesses.is_empty());
    assert!(report.total_steps <= 600);
    assert_eq!(report.target_results[0].status, "not_found");
    assert!(loop_pc == 0);
}

#[test]
fn empty_bytecode_is_handled_cleanly() {
    let config = ConcolicConfig::default();
    let report = analyze_concolic(&[], &config);
    assert_eq!(report.bytecode_len, 0);
    assert_eq!(report.paths_explored, 1);
    assert_eq!(report.total_steps, 0);
    assert!(report.witnesses.is_empty());
    assert_eq!(report.static_jumpi_count, 0);
    assert_eq!(report.branch_coverage_percent, 100.0);
    let json = report_json(&report);
    let parsed: ConcolicReport = serde_json::from_str(&json).expect("report JSON roundtrip");
    assert_eq!(parsed, report);
}

#[test]
fn adversarial_24kib_bytecode_is_bounded_and_panic_free() {
    // Build 24 KiB of adversarial bytecode: a loop, deep DUP/SWAP pressure, and
    // truncated PUSH immediates. Requires bounded latency and zero panics.
    let mut code = Vec::with_capacity(24 * 1024);
    code.extend_from_slice(&[0x5b, 0x5b]); // JUMPDEST JUMPDEST
    let mut i = 0usize;
    while code.len() < 24 * 1024 - 64 {
        match i % 8 {
            0 => code.push(0x80),                                   // DUP1
            1 => code.push(0x60),                                   // PUSH1 + immediate
            2 => code.push(0x81),                                   // DUP2
            3 => code.extend_from_slice(&[0x62, 0x12, 0x34, 0x56]), // PUSH3
            4 => code.extend_from_slice(&[0x90, 0x91]),             // SWAP1 SWAP2
            5 => code.push(0x5b),
            6 => code.extend_from_slice(&[0x60, 0xff]),
            _ => code.extend_from_slice(&[0x7f, 0xff, 0xff]),
        }
        if i % 8 == 1 {
            code.push((i & 0xff) as u8);
        }
        i += 1;
    }
    while code.len() < 24 * 1024 {
        code.push(0x7f); // PUSH32 with truncated tail at end
    }
    code.truncate(24 * 1024);
    assert_eq!(code.len(), 24 * 1024);

    let config = ConcolicConfig {
        target_pcs: BTreeSet::from([0usize]),
        budgets: Budgets {
            max_steps: 256,
            max_gas: 50_000,
            max_paths: 4,
            max_worklist: 16,
        },
        ..ConcolicConfig::default()
    };
    let report = analyze_concolic(&code, &config);
    assert_eq!(report.bytecode_len, 24 * 1024);
    assert!(report.total_steps <= 4 * 256);
    assert!(report.paths_explored <= 4);
}

#[test]
fn symbolic_expression_depth_and_node_caps_hold() {
    let seed = SymWord::calldata_word(4, U256::ZERO);
    let mut expr = seed;
    for i in 0..64u64 {
        expr = expr.add(SymWord::concrete(U256::from_u64(i)));
    }
    assert!(expr.depth <= SYM_MAX_DEPTH);
    assert!(expr.nodes <= SYM_MAX_NODES);
    // Repeatedly duplicating the same expression must still stay bounded.
    let mut doubled = SymWord::calldata_word(8, U256::ZERO);
    for _ in 0..32 {
        let copy = doubled.clone();
        doubled = doubled.xor(copy);
    }
    assert!(doubled.depth <= SYM_MAX_DEPTH);
    assert!(doubled.nodes <= SYM_MAX_NODES);

    let many = SymWord::calldata_word(0, U256::ZERO);
    let mut chain = many.clone();
    for _ in 0..40 {
        let copy = chain.clone();
        chain = chain.add(copy);
    }
    assert!(chain.depth <= SYM_MAX_DEPTH);
    assert!(chain.nodes <= SYM_MAX_NODES);
}

#[test]
fn deterministic_witness_and_json_output() {
    let (code, sink_pc) = nested_guard_contract();
    let config = ConcolicConfig {
        target_pcs: BTreeSet::from([sink_pc]),
        ..ConcolicConfig::default()
    };
    let report_a = analyze_concolic(&code, &config);
    let report_b = analyze_concolic(&code, &config);
    assert_eq!(report_a, report_b);
    let json_a = report_json(&report_a);
    let json_b = report_json(&report_b);
    assert_eq!(json_a, json_b);
    let parsed: ConcolicReport = serde_json::from_str(&json_a).expect("json roundtrip");
    assert_eq!(parsed, report_a);
}

#[test]
fn default_discovery_finds_selfdestruct_and_delegatecall_sinks() {
    // Branch 1 leads to DELEGATECALL, branch 2 leads to SELFDESTRUCT.
    let mut a = Asm::new();
    a.push1(0);
    a.op(0x35);
    a.push1(1);
    a.op(0x14);
    a.jumpi("delegate");
    // fallthrough: selector word != 1 -> selfdestruct
    a.op(0x5f);
    let sd_pc = a.code.len();
    a.op(0xff);
    a.label("delegate");
    a.op(0x5b);
    for _ in 0..6 {
        a.op(0x5f);
    }
    let dc_pc = a.code.len();
    a.op(0xf4); // DELEGATECALL
    a.op(0x00);
    let code = a.finish();

    let config = ConcolicConfig::default();
    let report = analyze_concolic(&code, &config);
    let target_pcs: BTreeSet<usize> = report.target_results.iter().map(|r| r.target_pc).collect();
    assert!(target_pcs.contains(&sd_pc));
    assert!(target_pcs.contains(&dc_pc));
    assert!(
        report
            .witnesses
            .iter()
            .any(|w| w.target_pc == dc_pc && w.verified)
    );
    assert!(
        report
            .witnesses
            .iter()
            .any(|w| w.target_pc == sd_pc && w.verified)
    );
}

#[test]
fn caller_and_storage_target_witness_is_verified() {
    // caller == 0x1234 and SSTORE at pc is the sink.
    let mut a = Asm::new();
    a.op(0x33); // CALLER
    a.push2(0x1234);
    a.op(0x14); // EQ
    a.jumpi("store");
    a.revert();
    a.label("store");
    a.op(0x5b);
    a.op(0x5f);
    a.op(0x5f);
    let sink_pc = a.code.len();
    a.op(0x55); // SSTORE
    a.op(0x00);
    let code = a.finish();

    let config = ConcolicConfig {
        target_pcs: BTreeSet::from([sink_pc]),
        ..ConcolicConfig::default()
    };
    let report = analyze_concolic(&code, &config);
    let witness = report
        .witnesses
        .iter()
        .find(|w| w.target_pc == sink_pc)
        .expect("caller witness");
    assert_eq!(parse_hex_u256(&witness.caller), U256::from_u64(0x1234));
    assert!(witness.verified);

    // The witness must re-execute to the SSTORE pc with the right storage write.
    let decoded = DecodedCode::new(&code);
    let input = WitnessInput {
        calldata: parse_hex_calldata(&witness.calldata),
        callvalue: parse_hex_u256(&witness.callvalue),
        caller: parse_hex_u256(&witness.caller),
    };
    let trace = execute_trace(
        &decoded,
        &input,
        &config.initial_storage,
        &BTreeSet::from([sink_pc]),
        &config.budgets,
    );
    assert!(trace.target_hits.contains(&sink_pc));
    assert_eq!(trace.termination, Termination::Stop);
}
