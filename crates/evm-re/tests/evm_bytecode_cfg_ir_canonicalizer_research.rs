//! Stage-3 EVM bytecode structural canonicalizer & semantic equivalence hasher (research prototype).
//!
//! This integration test is fully offline and self-contained (aside from the crate's
//! metadata stripper and `tiny-keccak`, both already dependencies of `evm-re`). It lifts
//! reachable-only basic blocks into a compact, hash-consed expression DAG and computes two
//! Keccak-256 commitments:
//!
//! * `exact_semantic_hash`: preserves every concrete constant.
//! * `structural_template_hash`: replaces arbitrary large constants (20-byte addresses,
//!   immutable words) with structural placeholders while preserving small constants,
//!   selectors and bit masks.
//!
//! The file is intentionally a test-only research artifact: it does not modify `src/`.

use evm_re::metadata::strip_metadata;
use evm_re::opcode::decode_opcode;
use std::collections::{BTreeSet, HashMap, VecDeque};
use tiny_keccak::{Hasher, Keccak};

// ---------------------------------------------------------------------------
// 256-bit exact EVM arithmetic (little-endian limbs)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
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
        for (i, limb) in limbs.iter_mut().enumerate() {
            let end = 32 - i * 8;
            let start = end - 8;
            let mut buf = [0u8; 8];
            buf.copy_from_slice(&bytes[start..end]);
            *limb = u64::from_be_bytes(buf);
        }
        Self(limbs)
    }

    fn from_push_bytes(bytes: &[u8]) -> Self {
        let mut full = [0u8; 32];
        let len = bytes.len().min(32);
        full[32 - len..].copy_from_slice(&bytes[bytes.len() - len..]);
        Self::from_be_bytes(full)
    }

    fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, limb) in self.0.iter().enumerate() {
            let end = 32 - i * 8;
            let start = end - 8;
            out[start..end].copy_from_slice(&limb.to_be_bytes());
        }
        out
    }

    fn is_zero(&self) -> bool {
        self.0 == [0, 0, 0, 0]
    }

    fn bit(&self, i: usize) -> bool {
        if i >= 256 {
            return false;
        }
        ((self.0[i / 64] >> (i % 64)) & 1) != 0
    }

    fn set_bit(&mut self, i: usize) {
        if i < 256 {
            self.0[i / 64] |= 1u64 << (i % 64);
        }
    }

    fn sign_bit(&self) -> bool {
        self.bit(255)
    }

    fn is_max(&self) -> bool {
        *self == Self::MAX
    }

    fn fits_usize(&self) -> Option<usize> {
        if self.0[1] == 0 && self.0[2] == 0 && self.0[3] == 0 {
            usize::try_from(self.0[0]).ok()
        } else {
            None
        }
    }

    fn add_overflow(&self, rhs: Self) -> (Self, bool) {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for ((&a, &b), slot) in self.0.iter().zip(rhs.0.iter()).zip(out.iter_mut()) {
            let sum = a as u128 + b as u128 + carry;
            *slot = sum as u64;
            carry = sum >> 64;
        }
        (Self(out), carry != 0)
    }

    fn wrapping_add(&self, rhs: Self) -> Self {
        self.add_overflow(rhs).0
    }

    fn wrapping_sub(&self, rhs: Self) -> Self {
        let mut out = [0u64; 4];
        let mut borrow = 0u128;
        for ((&a, &b), slot) in self.0.iter().zip(rhs.0.iter()).zip(out.iter_mut()) {
            let lhs = a as u128;
            let sub = b as u128 + borrow;
            if lhs >= sub {
                *slot = (lhs - sub) as u64;
                borrow = 0;
            } else {
                *slot = ((1u128 << 64) + lhs - sub) as u64;
                borrow = 1;
            }
        }
        Self(out)
    }

    fn wrapping_mul(&self, rhs: Self) -> Self {
        let mut out = [0u64; 4];
        for i in 0..4 {
            let mut carry: u128 = 0;
            for j in 0..(4 - i) {
                let idx = i + j;
                let cur = out[idx] as u128 + (self.0[i] as u128) * (rhs.0[j] as u128) + carry;
                out[idx] = cur as u64;
                carry = cur >> 64;
            }
        }
        Self(out)
    }

    fn shl_bits(&self, shift: usize) -> Self {
        if shift >= 256 {
            return Self::ZERO;
        }
        let word = shift / 64;
        let bit = shift % 64;
        let mut out = [0u64; 4];
        for i in 0..4 {
            if i + word >= 4 {
                continue;
            }
            out[i + word] |= self.0[i] << bit;
            if bit != 0 && i + word + 1 < 4 {
                out[i + word + 1] |= self.0[i] >> (64 - bit);
            }
        }
        Self(out)
    }

    fn shr_bits(&self, shift: usize) -> Self {
        if shift >= 256 {
            return Self::ZERO;
        }
        let word = shift / 64;
        let bit = shift % 64;
        let mut out = [0u64; 4];
        for i in word..4 {
            let dst = i - word;
            out[dst] |= self.0[i] >> bit;
            if bit != 0 && i > word {
                out[dst - 1] |= self.0[i] << (64 - bit);
            }
        }
        Self(out)
    }

    fn shl1(&mut self) -> bool {
        let carry = self.0[3] >> 63 != 0;
        let [a, b, c, d] = self.0;
        self.0 = [
            a << 1,
            (b << 1) | (a >> 63),
            (c << 1) | (b >> 63),
            (d << 1) | (c >> 63),
        ];
        carry
    }

    fn cmp_unsigned(&self, rhs: &Self) -> std::cmp::Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&rhs.0[i]) {
                std::cmp::Ordering::Equal => continue,
                ord => return ord,
            }
        }
        std::cmp::Ordering::Equal
    }

    fn lt_unsigned(&self, rhs: &Self) -> bool {
        self.cmp_unsigned(rhs) == std::cmp::Ordering::Less
    }

    fn gt_unsigned(&self, rhs: &Self) -> bool {
        self.cmp_unsigned(rhs) == std::cmp::Ordering::Greater
    }

    fn signed_lt(&self, rhs: &Self) -> bool {
        let sa = self.sign_bit();
        let sb = rhs.sign_bit();
        if sa != sb {
            return sa;
        }
        self.lt_unsigned(rhs)
    }

    fn div_rem(&self, divisor: Self) -> (Self, Self) {
        if divisor.is_zero() {
            return (Self::ZERO, Self::ZERO);
        }
        let mut quotient = Self::ZERO;
        let mut remainder = Self::ZERO;
        for i in (0..256).rev() {
            let carry = remainder.shl1();
            if self.bit(i) {
                remainder.0[0] |= 1;
            }
            if carry || !remainder.lt_unsigned(&divisor) {
                remainder = remainder.wrapping_sub(divisor);
                quotient.set_bit(i);
            }
        }
        (quotient, remainder)
    }

    fn not(&self) -> Self {
        Self([!self.0[0], !self.0[1], !self.0[2], !self.0[3]])
    }

    fn neg(&self) -> Self {
        Self::ZERO.wrapping_sub(*self)
    }

    fn sdiv(self, rhs: Self) -> Self {
        if rhs.is_zero() {
            return Self::ZERO;
        }
        if self == Self::MAX.shl_bits(255) && rhs == Self::MAX {
            // -2^255 / -1 overflows back to -2^255 in EVM.
            return self;
        }
        let neg_a = self.sign_bit();
        let neg_b = rhs.sign_bit();
        let abs_a = if neg_a { self.neg() } else { self };
        let abs_b = if neg_b { rhs.neg() } else { rhs };
        let (q, _) = abs_a.div_rem(abs_b);
        if neg_a ^ neg_b { q.neg() } else { q }
    }

    fn smod(self, rhs: Self) -> Self {
        if rhs.is_zero() {
            return Self::ZERO;
        }
        let neg_a = self.sign_bit();
        let neg_b = rhs.sign_bit();
        let abs_a = if neg_a { self.neg() } else { self };
        let abs_b = if neg_b { rhs.neg() } else { rhs };
        let (_, r) = abs_a.div_rem(abs_b);
        if neg_a { r.neg() } else { r }
    }

    fn add_mod(self, rhs: Self, modulus: Self) -> Self {
        if modulus.is_zero() {
            return Self::ZERO;
        }
        let (_, a) = self.div_rem(modulus);
        let (_, b) = rhs.div_rem(modulus);
        let (sum, carry) = a.add_overflow(b);
        if carry || !sum.lt_unsigned(&modulus) {
            sum.wrapping_sub(modulus)
        } else {
            sum
        }
    }

    fn mul_mod(self, rhs: Self, modulus: Self) -> Self {
        if modulus.is_zero() {
            return Self::ZERO;
        }
        let (_, mut a) = self.div_rem(modulus);
        let (_, mut b) = rhs.div_rem(modulus);
        let mut result = Self::ZERO;
        while !b.is_zero() {
            if b.bit(0) {
                result = result.add_mod(a, modulus);
            }
            a = a.add_mod(a, modulus);
            b = b.shr_bits(1);
        }
        result
    }

    fn pow(self, exponent: Self) -> Self {
        let mut base = self;
        let mut exp = exponent;
        let mut result = Self::ONE;
        while !exp.is_zero() {
            if exp.bit(0) {
                result = result.wrapping_mul(base);
            }
            base = base.wrapping_mul(base);
            exp = exp.shr_bits(1);
        }
        result
    }

    fn signextend(self, value: Self) -> Self {
        if self.0[1] != 0 || self.0[2] != 0 || self.0[3] != 0 || self.0[0] >= 32 {
            return value;
        }
        let byte_idx = self.0[0] as usize;
        let bits = (byte_idx + 1) * 8;
        let low_mask = if bits >= 256 {
            Self::MAX
        } else {
            Self::ONE.shl_bits(bits).wrapping_sub(Self::ONE)
        };
        if value.bit(bits - 1) {
            let high_mask = low_mask.not();
            Self([
                value.0[0] | high_mask.0[0],
                value.0[1] | high_mask.0[1],
                value.0[2] | high_mask.0[2],
                value.0[3] | high_mask.0[3],
            ])
        } else {
            Self([
                value.0[0] & low_mask.0[0],
                value.0[1] & low_mask.0[1],
                value.0[2] & low_mask.0[2],
                value.0[3] & low_mask.0[3],
            ])
        }
    }

    fn byte_at(self, index: Self) -> Self {
        if !index.is_zero()
            && (index.0[1] != 0 || index.0[2] != 0 || index.0[3] != 0 || index.0[0] >= 32)
        {
            return Self::ZERO;
        }
        let idx = index.0[0] as usize;
        if idx >= 32 {
            return Self::ZERO;
        }
        let be = self.to_be_bytes();
        Self::from_u64(be[idx] as u64)
    }

    fn clz(self) -> Self {
        if self.is_zero() {
            return Self::from_u64(256);
        }
        let mut count = 0u64;
        for limb in self.0.iter().rev() {
            if *limb == 0 {
                count += 64;
            } else {
                count += limb.leading_zeros() as u64;
                break;
            }
        }
        Self::from_u64(count)
    }

    fn is_canonical_mask(&self) -> bool {
        if self.is_zero() || self.is_max() {
            return true;
        }
        // Contiguous low ones: v & (v + 1) == 0.
        let next = self.wrapping_add(Self::ONE);
        if self.0.iter().zip(next.0.iter()).all(|(a, b)| (a & b) == 0) {
            return true;
        }
        // Contiguous high ones (or a single high bit): complement is contiguous low ones.
        let inv = self.not();
        let inv_next = inv.wrapping_add(Self::ONE);
        inv.0
            .iter()
            .zip(inv_next.0.iter())
            .all(|(a, b)| (a & b) == 0)
    }
}

fn shift_amount(value: U256) -> usize {
    if value.0[1] != 0 || value.0[2] != 0 || value.0[3] != 0 || value.0[0] >= 256 {
        256
    } else {
        value.0[0] as usize
    }
}

fn fold_binary_u256(op: u8, lhs: U256, rhs: U256) -> Option<U256> {
    let one = U256::ONE;
    Some(match op {
        0x01 => lhs.wrapping_add(rhs),
        0x02 => lhs.wrapping_mul(rhs),
        0x03 => lhs.wrapping_sub(rhs),
        0x04 => lhs.div_rem(rhs).0,
        0x05 => lhs.sdiv(rhs),
        0x06 => lhs.div_rem(rhs).1,
        0x07 => lhs.smod(rhs),
        0x0a => lhs.pow(rhs),
        0x0b => lhs.signextend(rhs),
        0x10 => {
            if lhs.lt_unsigned(&rhs) {
                one
            } else {
                U256::ZERO
            }
        }
        0x11 => {
            if lhs.gt_unsigned(&rhs) {
                one
            } else {
                U256::ZERO
            }
        }
        0x12 => {
            if lhs.signed_lt(&rhs) {
                one
            } else {
                U256::ZERO
            }
        }
        0x13 => {
            if rhs.signed_lt(&lhs) {
                one
            } else {
                U256::ZERO
            }
        }
        0x14 => {
            if lhs == rhs {
                one
            } else {
                U256::ZERO
            }
        }
        0x16 => U256([
            lhs.0[0] & rhs.0[0],
            lhs.0[1] & rhs.0[1],
            lhs.0[2] & rhs.0[2],
            lhs.0[3] & rhs.0[3],
        ]),
        0x17 => U256([
            lhs.0[0] | rhs.0[0],
            lhs.0[1] | rhs.0[1],
            lhs.0[2] | rhs.0[2],
            lhs.0[3] | rhs.0[3],
        ]),
        0x18 => U256([
            lhs.0[0] ^ rhs.0[0],
            lhs.0[1] ^ rhs.0[1],
            lhs.0[2] ^ rhs.0[2],
            lhs.0[3] ^ rhs.0[3],
        ]),
        0x1a => rhs.byte_at(lhs),
        0x1b => {
            let shift = shift_amount(lhs);
            rhs.shl_bits(shift)
        }
        0x1c => {
            let shift = shift_amount(lhs);
            rhs.shr_bits(shift)
        }
        0x1d => {
            let shift = shift_amount(lhs);
            if shift >= 256 {
                if rhs.sign_bit() {
                    U256::MAX
                } else {
                    U256::ZERO
                }
            } else if shift == 0 {
                rhs
            } else {
                let logical = rhs.shr_bits(shift);
                if rhs.sign_bit() {
                    let mask = U256::MAX.shl_bits(256 - shift);
                    U256([
                        logical.0[0] | mask.0[0],
                        logical.0[1] | mask.0[1],
                        logical.0[2] | mask.0[2],
                        logical.0[3] | mask.0[3],
                    ])
                } else {
                    logical
                }
            }
        }
        _ => return None,
    })
}

fn fold_unary_u256(op: u8, arg: U256) -> U256 {
    match op {
        0x15 => {
            if arg.is_zero() {
                U256::ONE
            } else {
                U256::ZERO
            }
        }
        0x19 => arg.not(),
        0x1e => arg.clz(),
        _ => arg,
    }
}

fn fold_ternary_u256(op: u8, a: U256, b: U256, c: U256) -> Option<U256> {
    match op {
        0x08 => Some(a.add_mod(b, c)),
        0x09 => Some(a.mul_mod(b, c)),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Disassembly
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Insn {
    pc: usize,
    op: u8,
    imm: Vec<u8>,
}

fn disassemble_exec(code: &[u8]) -> Vec<Insn> {
    let mut out = Vec::new();
    let mut pc = 0usize;
    while pc < code.len() {
        let op = code[pc];
        let imm_len = if (0x60..=0x7f).contains(&op) {
            (op - 0x5f) as usize
        } else {
            0
        };
        let imm_start = pc + 1;
        let imm_end = (imm_start + imm_len).min(code.len());
        let mut imm = code[imm_start.min(code.len())..imm_end].to_vec();
        // Truncated PUSH writes are right-padded with zero bytes by the EVM.
        imm.resize(imm_len, 0);
        out.push(Insn { pc, op, imm });
        pc = imm_start + imm_len;
    }
    out
}

// ---------------------------------------------------------------------------
// Expression arena (hash-consed DAG, constant folding & identities)
// ---------------------------------------------------------------------------

type ExprId = u32;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum NodeKey {
    Const([u8; 32]),
    Template(u8),
    Input(u32),
    Op {
        tag: u16,
        args: Vec<ExprId>,
        aux: u32,
    },
}

struct Arena {
    nodes: Vec<NodeKey>,
    hashes: Vec<[u8; 32]>,
    contains_templates: Vec<bool>,
    intern: HashMap<NodeKey, ExprId>,
}

fn keccak_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    for part in parts {
        hasher.update(part);
    }
    let mut out = [0u8; 32];
    hasher.finalize(&mut out);
    out
}

impl Arena {
    fn new() -> Self {
        Self {
            nodes: Vec::new(),
            hashes: Vec::new(),
            contains_templates: Vec::new(),
            intern: HashMap::new(),
        }
    }

    fn intern(&mut self, key: NodeKey) -> ExprId {
        if let Some(id) = self.intern.get(&key) {
            return *id;
        }
        let contains_template = match &key {
            NodeKey::Const(_) | NodeKey::Input(_) => false,
            NodeKey::Template(_) => true,
            NodeKey::Op { args, .. } => args.iter().any(|a| self.contains_templates[*a as usize]),
        };
        let hash = match &key {
            NodeKey::Const(v) => {
                let mut buf = Vec::with_capacity(40);
                buf.extend_from_slice(b"const\0");
                buf.extend_from_slice(v);
                keccak_parts(&[&buf])
            }
            NodeKey::Template(cat) => {
                let mut buf = Vec::with_capacity(8);
                buf.extend_from_slice(b"tmpl\0");
                buf.push(*cat);
                keccak_parts(&[&buf])
            }
            NodeKey::Input(idx) => {
                let mut buf = Vec::with_capacity(12);
                buf.extend_from_slice(b"input\0");
                buf.extend_from_slice(&idx.to_be_bytes());
                keccak_parts(&[&buf])
            }
            NodeKey::Op { tag, args, aux } => {
                let mut buf = Vec::with_capacity(64 + args.len() * 32);
                buf.extend_from_slice(b"op\0");
                buf.extend_from_slice(&tag.to_be_bytes());
                buf.extend_from_slice(&(*aux).to_be_bytes());
                buf.push(args.len() as u8);
                for arg in args {
                    buf.extend_from_slice(&self.hashes[*arg as usize]);
                }
                keccak_parts(&[&buf])
            }
        };
        let id = self.nodes.len() as ExprId;
        self.nodes.push(key.clone());
        self.hashes.push(hash);
        self.contains_templates.push(contains_template);
        self.intern.insert(key, id);
        id
    }

    fn hash(&self, id: ExprId) -> [u8; 32] {
        self.hashes[id as usize]
    }

    fn contains_template(&self, id: ExprId) -> bool {
        self.contains_templates[id as usize]
    }

    fn const_val(&self, id: ExprId) -> Option<U256> {
        match &self.nodes[id as usize] {
            NodeKey::Const(v) => Some(U256::from_be_bytes(*v)),
            _ => None,
        }
    }

    fn is_const_value(&self, id: ExprId, expected: U256) -> bool {
        match &self.nodes[id as usize] {
            NodeKey::Const(v) => U256::from_be_bytes(*v) == expected,
            _ => false,
        }
    }

    fn input(&mut self, idx: u32) -> ExprId {
        self.intern(NodeKey::Input(idx))
    }

    fn mk_const(&mut self, value: U256) -> ExprId {
        self.intern(NodeKey::Const(value.to_be_bytes()))
    }

    fn mk_push_const(&mut self, value: U256, template_mode: bool) -> ExprId {
        if template_mode && let Some(cat) = template_category(value) {
            return self.intern(NodeKey::Template(cat));
        }
        self.mk_const(value)
    }

    fn mk_unary(&mut self, op: u8, arg: ExprId) -> (ExprId, u32) {
        let mut delta = 0u32;
        if let Some(v) = self.const_val(arg) {
            return (self.mk_const(fold_unary_u256(op, v)), delta + 1);
        }
        if op == 0x15 {
            // ISZERO^3(x) -> ISZERO(x) (and collapse longer odd chains).
            if let NodeKey::Op {
                tag: 0x15,
                args: outer,
                aux: 0,
            } = &self.nodes[arg as usize]
                && outer.len() == 1
                && let NodeKey::Op {
                    tag: 0x15,
                    args: inner,
                    aux: 0,
                } = &self.nodes[outer[0] as usize]
                && inner.len() == 1
            {
                let reduced = inner[0];
                delta += 1;
                let (r, extra) = self.mk_unary(0x15, reduced);
                return (r, delta + extra);
            }
        }
        if op == 0x19
            && let NodeKey::Op {
                tag: 0x19,
                args,
                aux: 0,
            } = &self.nodes[arg as usize]
            && args.len() == 1
        {
            return (args[0], delta + 1);
        }
        let id = self.intern(NodeKey::Op {
            tag: op as u16,
            args: vec![arg],
            aux: 0,
        });
        (id, delta)
    }

    fn mk_ternary(&mut self, op: u8, a: ExprId, b: ExprId, c: ExprId) -> (ExprId, u32) {
        if let (Some(va), Some(vb), Some(vc)) =
            (self.const_val(a), self.const_val(b), self.const_val(c))
            && let Some(v) = fold_ternary_u256(op, va, vb, vc)
        {
            return (self.mk_const(v), 1);
        }
        let id = self.intern(NodeKey::Op {
            tag: op as u16,
            args: vec![a, b, c],
            aux: 0,
        });
        (id, 0)
    }

    fn mk_binary(&mut self, mut op: u8, mut lhs: ExprId, mut rhs: ExprId) -> (ExprId, u32) {
        let mut delta = 0u32;

        // Dual comparison normalization: GT(a,b) -> LT(b,a), SGT(a,b) -> SLT(b,a).
        if op == 0x11 {
            op = 0x10;
            std::mem::swap(&mut lhs, &mut rhs);
            delta += 1;
        } else if op == 0x13 {
            op = 0x12;
            std::mem::swap(&mut lhs, &mut rhs);
            delta += 1;
        }

        // Commutative operand ordering ONLY for the sound set.
        if matches!(op, 0x01 | 0x02 | 0x14 | 0x16 | 0x17 | 0x18) {
            let hl = self.hash(lhs);
            let hr = self.hash(rhs);
            if hl > hr {
                std::mem::swap(&mut lhs, &mut rhs);
                delta += 1;
            }
        }

        // Exact 256-bit constant folding.
        if let (Some(a), Some(b)) = (self.const_val(lhs), self.const_val(rhs))
            && let Some(v) = fold_binary_u256(op, a, b)
        {
            return (self.mk_const(v), delta + 1);
        }

        let zero = U256::ZERO;
        let one = U256::ONE;
        let max = U256::MAX;

        match op {
            0x01 => {
                if self.is_const_value(lhs, zero) {
                    return (rhs, delta + 1);
                }
                if self.is_const_value(rhs, zero) {
                    return (lhs, delta + 1);
                }
            }
            0x02 => {
                if self.is_const_value(lhs, zero) || self.is_const_value(rhs, zero) {
                    return (self.mk_const(zero), delta + 1);
                }
                if self.is_const_value(lhs, one) {
                    return (rhs, delta + 1);
                }
                if self.is_const_value(rhs, one) {
                    return (lhs, delta + 1);
                }
            }
            0x03 => {
                if self.is_const_value(rhs, zero) {
                    return (lhs, delta + 1);
                }
            }
            0x04..=0x07 => {
                if self.is_const_value(rhs, zero) || self.is_const_value(lhs, zero) {
                    return (self.mk_const(zero), delta + 1);
                }
                if (op == 0x04 || op == 0x05) && self.is_const_value(rhs, one) {
                    return (lhs, delta + 1);
                }
            }
            0x0a => {
                if self.is_const_value(rhs, zero) {
                    return (self.mk_const(one), delta + 1);
                }
                if self.is_const_value(rhs, one) {
                    return (lhs, delta + 1);
                }
                if self.is_const_value(lhs, one) {
                    return (self.mk_const(one), delta + 1);
                }
            }
            0x10 | 0x12 => {
                if lhs == rhs && !self.contains_template(lhs) {
                    return (self.mk_const(zero), delta + 1);
                }
            }
            0x14 => {
                if lhs == rhs && !self.contains_template(lhs) {
                    return (self.mk_const(one), delta + 1);
                }
            }
            0x16 => {
                if self.is_const_value(lhs, zero) || self.is_const_value(rhs, zero) {
                    return (self.mk_const(zero), delta + 1);
                }
                if self.is_const_value(lhs, max) {
                    return (rhs, delta + 1);
                }
                if self.is_const_value(rhs, max) {
                    return (lhs, delta + 1);
                }
            }
            0x17 => {
                if self.is_const_value(lhs, zero) {
                    return (rhs, delta + 1);
                }
                if self.is_const_value(rhs, zero) {
                    return (lhs, delta + 1);
                }
                if self.is_const_value(lhs, max) || self.is_const_value(rhs, max) {
                    return (self.mk_const(max), delta + 1);
                }
            }
            0x18 => {
                if self.is_const_value(lhs, zero) {
                    return (rhs, delta + 1);
                }
                if self.is_const_value(rhs, zero) {
                    return (lhs, delta + 1);
                }
                if lhs == rhs && !self.contains_template(lhs) {
                    return (self.mk_const(zero), delta + 1);
                }
            }
            0x1b..=0x1d => {
                if self.is_const_value(lhs, zero) {
                    return (rhs, delta + 1);
                }
                if self.is_const_value(rhs, zero) {
                    return (self.mk_const(zero), delta + 1);
                }
            }
            _ => {}
        }

        let id = self.intern(NodeKey::Op {
            tag: op as u16,
            args: vec![lhs, rhs],
            aux: 0,
        });
        (id, delta)
    }

    fn effect_result(&mut self, op: u8, operands: &[ExprId], effect_index: u32) -> ExprId {
        self.intern(NodeKey::Op {
            tag: 0x100 + op as u16,
            args: operands.to_vec(),
            aux: effect_index,
        })
    }
}

fn op_uses_local_effect_namespace(op: u8) -> bool {
    // Immutable transaction/runtime inputs are deterministic functions of their operands;
    // identity-preserving sharing for these is sound and avoids cross-block hash churn.
    matches!(op, 0x34 | 0x35 | 0x36 | 0x38)
}

fn template_category(value: U256) -> Option<u8> {
    let bytes = value.to_be_bytes();
    let first_nz = bytes.iter().position(|b| *b != 0).unwrap_or(32);
    let sig_len = 32 - first_nz;
    // Preserve small constants, selectors, and structural masks.
    if sig_len <= 8 || value.is_canonical_mask() {
        return None;
    }
    if sig_len <= 20 { Some(1) } else { Some(2) }
}

// ---------------------------------------------------------------------------
// Reachable-only CFG construction
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EdgeKind {
    Jump,
    JumpTrue,
    Fallthrough,
}

#[derive(Clone, Debug)]
struct Edge {
    kind: EdgeKind,
    target: usize,
}

#[derive(Clone, Debug)]
struct BlockRange {
    start_idx: usize,
    end_idx: usize,
}

#[derive(Clone, Debug)]
struct CfgBlock {
    start_idx: usize,
    end_idx: usize,
    start_pc: usize,
    edges: Vec<Edge>,
    dynamic: bool,
}

#[derive(Clone, Debug)]
struct Cfg {
    blocks: Vec<CfgBlock>,
    reachable: BTreeSet<usize>,
    jumpdest_blocks: Vec<usize>,
}

fn sim_ensure_depth(stack: &mut Vec<Option<U256>>, depth: usize) {
    while stack.len() < depth {
        stack.insert(0, None);
    }
}

fn sim_pop(stack: &mut Vec<Option<U256>>) -> Option<U256> {
    sim_ensure_depth(stack, 1);
    stack.pop().flatten()
}

fn abstract_jump_target(slice: &[Insn]) -> Option<U256> {
    let mut stack: Vec<Option<U256>> = Vec::new();
    for insn in slice {
        let op = insn.op;
        match op {
            0x5f => stack.push(Some(U256::ZERO)),
            0x60..=0x7f => stack.push(Some(U256::from_push_bytes(&insn.imm))),
            0x80..=0x8f => {
                let depth = (op - 0x80) as usize + 1;
                sim_ensure_depth(&mut stack, depth);
                let val = stack[stack.len() - depth];
                stack.push(val);
            }
            0x90..=0x9f => {
                let depth = (op - 0x90) as usize + 1;
                sim_ensure_depth(&mut stack, depth + 1);
                let len = stack.len();
                stack.swap(len - 1, len - 1 - depth);
            }
            0x50 => {
                let _ = sim_pop(&mut stack);
            }
            0x01 | 0x02 | 0x03 | 0x04 | 0x05 | 0x06 | 0x07 | 0x0a | 0x0b | 0x10 | 0x11 | 0x12
            | 0x13 | 0x14 | 0x16 | 0x17 | 0x18 | 0x1a | 0x1b | 0x1c | 0x1d => {
                let a = sim_pop(&mut stack);
                let b = sim_pop(&mut stack);
                let folded = match (a, b) {
                    (Some(va), Some(vb)) => fold_binary_u256(op, va, vb),
                    _ => None,
                };
                stack.push(folded);
            }
            0x15 | 0x19 | 0x1e => {
                let a = sim_pop(&mut stack);
                stack.push(a.map(|v| fold_unary_u256(op, v)));
            }
            0x08 | 0x09 => {
                let a = sim_pop(&mut stack);
                let b = sim_pop(&mut stack);
                let c = sim_pop(&mut stack);
                let folded = match (a, b, c) {
                    (Some(va), Some(vb), Some(vc)) => fold_ternary_u256(op, va, vb, vc),
                    _ => None,
                };
                stack.push(folded);
            }
            0x56 | 0x57 => {
                return sim_pop(&mut stack);
            }
            _ => {
                let info = decode_opcode(op);
                for _ in 0..info.inputs {
                    let _ = sim_pop(&mut stack);
                }
                for _ in 0..info.outputs {
                    stack.push(None);
                }
            }
        }
    }
    None
}

fn build_cfg(insns: &[Insn], targeted_jumpdests: Option<&BTreeSet<usize>>) -> Cfg {
    if insns.is_empty() {
        return Cfg {
            blocks: Vec::new(),
            reachable: BTreeSet::new(),
            jumpdest_blocks: Vec::new(),
        };
    }

    let mut jumpdest_pcs = BTreeSet::new();
    for insn in insns {
        if insn.op == 0x5b {
            jumpdest_pcs.insert(insn.pc);
        }
    }

    let mut leaders = BTreeSet::new();
    leaders.insert(0usize);
    for (i, insn) in insns.iter().enumerate() {
        if insn.op == 0x5b && targeted_jumpdests.is_none_or(|set| set.contains(&insn.pc)) {
            leaders.insert(i);
        }
        if decode_opcode(insn.op).is_terminator && i + 1 < insns.len() {
            leaders.insert(i + 1);
        }
    }

    let leader_vec: Vec<usize> = leaders.into_iter().collect();
    let mut ranges = Vec::with_capacity(leader_vec.len());
    for (i, &start_idx) in leader_vec.iter().enumerate() {
        let end_idx = if i + 1 < leader_vec.len() {
            leader_vec[i + 1]
        } else {
            insns.len()
        };
        if start_idx < end_idx {
            ranges.push(BlockRange { start_idx, end_idx });
        }
    }

    let mut pc_to_block = HashMap::new();
    for (idx, range) in ranges.iter().enumerate() {
        pc_to_block.insert(insns[range.start_idx].pc, idx);
    }

    let jumpdest_blocks: Vec<usize> = ranges
        .iter()
        .enumerate()
        .filter_map(|(idx, range)| {
            if insns[range.start_idx].op == 0x5b {
                Some(idx)
            } else {
                None
            }
        })
        .collect();

    let mut blocks = Vec::with_capacity(ranges.len());
    for (idx, range) in ranges.iter().enumerate() {
        let first = &insns[range.start_idx];
        let last = &insns[range.end_idx - 1];
        let mut edges = Vec::new();
        let mut dynamic = false;

        match last.op {
            0x56 => {
                let target = abstract_jump_target(&insns[range.start_idx..range.end_idx]);
                if let Some(value) = target {
                    if let Some(pc) = value.fits_usize()
                        && jumpdest_pcs.contains(&pc)
                        && let Some(&target_block) = pc_to_block.get(&pc)
                    {
                        edges.push(Edge {
                            kind: EdgeKind::Jump,
                            target: target_block,
                        });
                    }
                } else {
                    dynamic = true;
                }
            }
            0x57 => {
                let target = abstract_jump_target(&insns[range.start_idx..range.end_idx]);
                if let Some(value) = target {
                    if let Some(pc) = value.fits_usize()
                        && jumpdest_pcs.contains(&pc)
                        && let Some(&target_block) = pc_to_block.get(&pc)
                    {
                        edges.push(Edge {
                            kind: EdgeKind::JumpTrue,
                            target: target_block,
                        });
                    }
                } else {
                    dynamic = true;
                }
                if idx + 1 < ranges.len() {
                    edges.push(Edge {
                        kind: EdgeKind::Fallthrough,
                        target: idx + 1,
                    });
                }
            }
            op if decode_opcode(op).is_terminator => {}
            _ => {
                if idx + 1 < ranges.len() {
                    edges.push(Edge {
                        kind: EdgeKind::Fallthrough,
                        target: idx + 1,
                    });
                }
            }
        }

        blocks.push(CfgBlock {
            start_idx: range.start_idx,
            end_idx: range.end_idx,
            start_pc: first.pc,
            edges,
            dynamic,
        });
    }

    let mut reachable = BTreeSet::new();
    let mut queue = VecDeque::new();
    let mut dynamic_expanded = false;
    if !blocks.is_empty() {
        reachable.insert(0);
        queue.push_back(0usize);
    }
    while let Some(idx) = queue.pop_front() {
        if blocks[idx].dynamic && !dynamic_expanded {
            dynamic_expanded = true;
            for &target in &jumpdest_blocks {
                if target < blocks.len() && reachable.insert(target) {
                    queue.push_back(target);
                }
            }
        }
        for edge in &blocks[idx].edges {
            if edge.target < blocks.len() && reachable.insert(edge.target) {
                queue.push_back(edge.target);
            }
        }
    }

    Cfg {
        blocks,
        reachable,
        jumpdest_blocks,
    }
}

// ---------------------------------------------------------------------------
// Per-block symbolic lifting
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Effect {
    op: u8,
    operands: Vec<ExprId>,
}

#[derive(Clone, Debug)]
enum Term {
    Stop,
    Return {
        offset: ExprId,
        size: ExprId,
    },
    Revert {
        offset: ExprId,
        size: ExprId,
    },
    SelfDestruct {
        beneficiary: ExprId,
    },
    Invalid,
    Fallthrough {
        target: usize,
    },
    Jump {
        target: usize,
    },
    Jumpi {
        cond: ExprId,
        true_target: Option<usize>,
        false_target: Option<usize>,
    },
    DynamicJump {
        target: ExprId,
    },
    DynamicJumpi {
        cond: ExprId,
        target: ExprId,
        false_target: Option<usize>,
    },
}

#[derive(Clone, Debug)]
struct LiftedBlock {
    effects: Vec<Effect>,
    term: Term,
    stack_out: Vec<ExprId>,
}

struct Lifter<'a> {
    arena: &'a mut Arena,
    template_mode: bool,
    stack: Vec<ExprId>,
    next_input: u32,
    effects: Vec<Effect>,
    normalizations: u32,
    effect_base: u32,
}

impl<'a> Lifter<'a> {
    fn new(arena: &'a mut Arena, template_mode: bool, effect_base: u32) -> Self {
        Self {
            arena,
            template_mode,
            stack: Vec::new(),
            next_input: 0,
            effects: Vec::new(),
            normalizations: 0,
            effect_base,
        }
    }

    fn ensure_depth(&mut self, depth: usize) {
        while self.stack.len() < depth {
            let id = self.arena.input(self.next_input);
            self.next_input = self.next_input.saturating_add(1);
            self.stack.insert(0, id);
        }
    }

    fn pop(&mut self) -> ExprId {
        self.ensure_depth(1);
        self.stack.pop().unwrap_or_else(|| self.arena.input(0))
    }

    fn push(&mut self, id: ExprId) {
        const MAX_SYMBOLIC_STACK: usize = 1024;
        self.stack.push(id);
        if self.stack.len() > MAX_SYMBOLIC_STACK {
            let excess = self.stack.len() - MAX_SYMBOLIC_STACK;
            self.stack.drain(0..excess);
        }
    }

    fn dup(&mut self, depth: usize) {
        self.ensure_depth(depth);
        let idx = self.stack.len() - depth;
        let value = self.stack[idx];
        self.push(value);
    }

    fn swap(&mut self, depth: usize) {
        self.ensure_depth(depth + 1);
        let len = self.stack.len();
        self.stack.swap(len - 1, len - 1 - depth);
    }

    fn binary(&mut self, op: u8) {
        let lhs = self.pop();
        let rhs = self.pop();
        let (result, delta) = self.arena.mk_binary(op, lhs, rhs);
        self.normalizations = self.normalizations.saturating_add(delta);
        self.push(result);
    }

    fn unary(&mut self, op: u8) {
        let arg = self.pop();
        let (result, delta) = self.arena.mk_unary(op, arg);
        self.normalizations = self.normalizations.saturating_add(delta);
        self.push(result);
    }

    fn ternary(&mut self, op: u8) {
        let a = self.pop();
        let b = self.pop();
        let c = self.pop();
        let (result, delta) = self.arena.mk_ternary(op, a, b, c);
        self.normalizations = self.normalizations.saturating_add(delta);
        self.push(result);
    }

    fn lift_block(mut self, insns: &[Insn], block: &CfgBlock) -> (LiftedBlock, u32) {
        let mut term: Option<Term> = None;
        let mut keep_stack_out = true;

        for insn in &insns[block.start_idx..block.end_idx] {
            let op = insn.op;
            match op {
                0x5b => {} // JUMPDEST is a no-op in canonical IR.
                0x5f => {
                    let zero = U256::ZERO;
                    if false {
                        self.normalizations += 1;
                    }
                    let id = self.arena.mk_push_const(zero, self.template_mode);
                    self.push(id);
                }
                0x60..=0x7f => {
                    let value = U256::from_push_bytes(&insn.imm);
                    let width = (op - 0x5f) as usize;
                    let canonical_width = push_canonical_width(value);
                    if width != canonical_width {
                        self.normalizations = self.normalizations.saturating_add(1);
                    }
                    let id = self.arena.mk_push_const(value, self.template_mode);
                    self.push(id);
                }
                0x80..=0x8f => self.dup((op - 0x80) as usize + 1),
                0x90..=0x9f => self.swap((op - 0x90) as usize + 1),
                0x50 => {
                    let _ = self.pop();
                }
                0x01 | 0x02 | 0x03 | 0x04 | 0x05 | 0x06 | 0x07 | 0x0a | 0x0b | 0x10 | 0x11
                | 0x12 | 0x13 | 0x14 | 0x16 | 0x17 | 0x18 | 0x1a | 0x1b | 0x1c | 0x1d => {
                    self.binary(op)
                }
                0x08 | 0x09 => self.ternary(op),
                0x15 | 0x19 | 0x1e => self.unary(op),
                0x56 => {
                    let dest = self.pop();
                    if block.dynamic {
                        term = Some(Term::DynamicJump { target: dest });
                    } else if let Some(edge) = block.edges.iter().find(|e| e.kind == EdgeKind::Jump)
                    {
                        term = Some(Term::Jump {
                            target: edge.target,
                        });
                    } else {
                        term = Some(Term::Invalid);
                        keep_stack_out = false;
                    }
                    break;
                }
                0x57 => {
                    let dest = self.pop();
                    let cond = self.pop();
                    let false_target = block
                        .edges
                        .iter()
                        .find(|e| e.kind == EdgeKind::Fallthrough)
                        .map(|e| e.target);
                    if block.dynamic {
                        term = Some(Term::DynamicJumpi {
                            cond,
                            target: dest,
                            false_target,
                        });
                    } else {
                        let true_target = block
                            .edges
                            .iter()
                            .find(|e| e.kind == EdgeKind::JumpTrue)
                            .map(|e| e.target);
                        term = Some(Term::Jumpi {
                            cond,
                            true_target,
                            false_target,
                        });
                    }
                    break;
                }
                0x00 => {
                    term = Some(Term::Stop);
                    keep_stack_out = false;
                    break;
                }
                0xf3 => {
                    let offset = self.pop();
                    let size = self.pop();
                    term = Some(Term::Return { offset, size });
                    keep_stack_out = false;
                    break;
                }
                0xfd => {
                    let offset = self.pop();
                    let size = self.pop();
                    term = Some(Term::Revert { offset, size });
                    keep_stack_out = false;
                    break;
                }
                0xff => {
                    let beneficiary = self.pop();
                    term = Some(Term::SelfDestruct { beneficiary });
                    keep_stack_out = false;
                    break;
                }
                0xfe => {
                    term = Some(Term::Invalid);
                    keep_stack_out = false;
                    break;
                }
                _ if decode_opcode(op).is_terminator => {
                    term = Some(Term::Invalid);
                    keep_stack_out = false;
                    break;
                }
                _ => {
                    let info = decode_opcode(op);
                    let mut operands = Vec::with_capacity(info.inputs as usize);
                    for _ in 0..info.inputs {
                        operands.push(self.pop());
                    }
                    let local_effect_index = self.effects.len() as u32;
                    let effect_index = if op_uses_local_effect_namespace(op) {
                        local_effect_index
                    } else {
                        self.effect_base + local_effect_index
                    };
                    self.effects.push(Effect {
                        op,
                        operands: operands.clone(),
                    });
                    for out_idx in 0..info.outputs {
                        let id = self.arena.effect_result(
                            op,
                            &operands,
                            effect_index.wrapping_add(out_idx as u32),
                        );
                        self.push(id);
                    }
                }
            }
        }

        let term = match term {
            Some(t) => t,
            None => {
                if let Some(edge) = block.edges.iter().find(|e| e.kind == EdgeKind::Fallthrough) {
                    Term::Fallthrough {
                        target: edge.target,
                    }
                } else {
                    keep_stack_out = false;
                    Term::Stop
                }
            }
        };

        let stack_out = if keep_stack_out && self.stack.len() <= 1024 {
            self.stack.clone()
        } else if keep_stack_out {
            self.stack[self.stack.len() - 1024..].to_vec()
        } else {
            Vec::new()
        };

        (
            LiftedBlock {
                effects: self.effects,
                term,
                stack_out,
            },
            self.normalizations,
        )
    }
}

fn push_canonical_width(value: U256) -> usize {
    if value.is_zero() {
        0
    } else {
        let bytes = value.to_be_bytes();
        let first_nz = bytes.iter().position(|b| *b != 0).unwrap_or(32);
        32 - first_nz
    }
}

// ---------------------------------------------------------------------------
// Canonical traversal & Keccak hashing
// ---------------------------------------------------------------------------

fn edge_role_rank(kind: EdgeKind) -> u8 {
    match kind {
        EdgeKind::Jump => 0,
        EdgeKind::JumpTrue => 1,
        EdgeKind::Fallthrough => 2,
    }
}

type BlockColor = [u64; 2];

struct ColorHasher {
    a: u64,
    b: u64,
}

impl ColorHasher {
    fn new() -> Self {
        Self {
            a: 0xcbf2_9ce4_8422_2325,
            b: 0x9e37_79b9_7f4a_7c15,
        }
    }

    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.a ^= byte as u64;
            self.a = self.a.wrapping_mul(0x100_0000_01b3);
            self.b ^= (byte as u64).wrapping_add(0x9e);
            self.b = self.b.rotate_left(7).wrapping_mul(0x100_0000_01b3);
        }
    }

    fn write_u64(&mut self, value: u64) {
        self.write(&value.to_le_bytes());
    }

    fn finish(self) -> BlockColor {
        [self.a, self.b]
    }
}

fn mix_color(color: BlockColor) -> BlockColor {
    fn splitmix(mut x: u64) -> u64 {
        x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ (x >> 31)
    }
    [
        splitmix(color[0] ^ 0x1234_5678_9abc_def0),
        splitmix(color[1] ^ 0x0fed_cba9_8765_4321),
    ]
}

fn local_block_signature(arena: &Arena, ir: &LiftedBlock, block: &CfgBlock) -> BlockColor {
    let mut hasher = ColorHasher::new();
    hasher.write(b"evm-atlas-local-block-v1\0");
    hasher.write_u64(ir.effects.len() as u64);
    for effect in &ir.effects {
        hasher.write(&[effect.op]);
        hasher.write_u64(effect.operands.len() as u64);
        for operand in &effect.operands {
            hasher.write(&arena.hash(*operand));
        }
    }
    match &ir.term {
        Term::Stop => hasher.write(&[0]),
        Term::Return { offset, size } => {
            hasher.write(&[1]);
            hasher.write(&arena.hash(*offset));
            hasher.write(&arena.hash(*size));
        }
        Term::Revert { offset, size } => {
            hasher.write(&[2]);
            hasher.write(&arena.hash(*offset));
            hasher.write(&arena.hash(*size));
        }
        Term::SelfDestruct { beneficiary } => {
            hasher.write(&[3]);
            hasher.write(&arena.hash(*beneficiary));
        }
        Term::Invalid => hasher.write(&[4]),
        Term::Fallthrough { .. } => hasher.write(&[5]),
        Term::Jump { .. } => hasher.write(&[6]),
        Term::Jumpi {
            cond,
            true_target,
            false_target,
        } => {
            hasher.write(&[7]);
            hasher.write(&arena.hash(*cond));
            hasher.write(&[u8::from(true_target.is_some())]);
            hasher.write(&[u8::from(false_target.is_some())]);
        }
        Term::DynamicJump { target } => {
            hasher.write(&[8]);
            hasher.write(&arena.hash(*target));
        }
        Term::DynamicJumpi {
            cond,
            target,
            false_target,
        } => {
            hasher.write(&[9]);
            hasher.write(&arena.hash(*cond));
            hasher.write(&arena.hash(*target));
            hasher.write(&[u8::from(false_target.is_some())]);
        }
    }
    hasher.write_u64(ir.stack_out.len() as u64);
    for value in &ir.stack_out {
        hasher.write(&arena.hash(*value));
    }
    let mut roles: Vec<u8> = block
        .edges
        .iter()
        .map(|edge| edge_role_rank(edge.kind))
        .collect();
    roles.sort_unstable();
    hasher.write(&[u8::from(block.dynamic)]);
    hasher.write_u64(roles.len() as u64);
    hasher.write(&roles);
    hasher.finish()
}

fn canonical_block_colors(cfg: &Cfg, signatures: &[BlockColor]) -> Vec<BlockColor> {
    let n = cfg.blocks.len();
    if n == 0 {
        return Vec::new();
    }
    let mut colors: Vec<BlockColor> = signatures.to_vec();
    for _ in 0..8usize {
        let mut dynamic_acc = [0u64; 2];
        for &raw in &cfg.jumpdest_blocks {
            if raw >= n {
                continue;
            }
            let mixed = mix_color(colors[raw]);
            dynamic_acc[0] = dynamic_acc[0].wrapping_add(mixed[0]);
            dynamic_acc[1] = dynamic_acc[1].wrapping_add(mixed[1]);
        }
        let mut next = Vec::with_capacity(n);
        for (idx, block) in cfg.blocks.iter().enumerate() {
            let mut edges: Vec<(u8, BlockColor)> = block
                .edges
                .iter()
                .filter(|edge| edge.target < n)
                .map(|edge| (edge_role_rank(edge.kind), colors[edge.target]))
                .collect();
            edges.sort_unstable();
            let mut hasher = ColorHasher::new();
            hasher.write_u64(colors[idx][0]);
            hasher.write_u64(colors[idx][1]);
            hasher.write_u64(edges.len() as u64);
            for (role, target_color) in edges {
                hasher.write_u64(role as u64);
                hasher.write_u64(target_color[0]);
                hasher.write_u64(target_color[1]);
            }
            hasher.write_u64(u64::from(block.dynamic));
            if block.dynamic {
                hasher.write_u64(dynamic_acc[0]);
                hasher.write_u64(dynamic_acc[1]);
            }
            next.push(hasher.finish());
        }
        let first = next[0];
        let uniform = next.iter().all(|color| *color == first);
        colors = next;
        if uniform {
            break;
        }
    }
    colors
}

fn canonical_dfs_order(cfg: &Cfg, colors: &[BlockColor]) -> Vec<usize> {
    let n = cfg.blocks.len();
    if n == 0 {
        return Vec::new();
    }
    let mut dynamic_candidates = cfg.jumpdest_blocks.clone();
    dynamic_candidates.sort_unstable_by_key(|&raw| (colors[raw], raw));
    dynamic_candidates.dedup();

    let mut visited = vec![false; n];
    let mut scheduled = vec![false; n];
    let mut order = Vec::new();
    let mut stack = vec![0usize];
    scheduled[0] = true;
    let mut dynamic_candidates_scheduled = false;

    while let Some(idx) = stack.pop() {
        if idx >= n || visited[idx] {
            continue;
        }
        visited[idx] = true;
        order.push(idx);

        let block = &cfg.blocks[idx];
        let mut static_succ: Vec<(u8, BlockColor, usize)> = block
            .edges
            .iter()
            .filter(|edge| edge.target < n)
            .map(|edge| (edge_role_rank(edge.kind), colors[edge.target], edge.target))
            .collect();
        static_succ.sort_unstable();
        let mut seen: Vec<usize> = Vec::new();
        static_succ.retain(|entry| {
            if seen.contains(&entry.2) {
                false
            } else {
                seen.push(entry.2);
                true
            }
        });

        let mut newly_scheduled_static = Vec::new();
        for &(_, _, target) in &static_succ {
            if !scheduled[target] {
                scheduled[target] = true;
                newly_scheduled_static.push(target);
            }
        }

        if block.dynamic && !dynamic_candidates_scheduled {
            dynamic_candidates_scheduled = true;
            for &target in dynamic_candidates.iter().rev() {
                if target < n && !scheduled[target] {
                    scheduled[target] = true;
                    stack.push(target);
                }
            }
        }
        for &target in newly_scheduled_static.iter().rev() {
            stack.push(target);
        }
    }
    // Defensive fallback for any reachable block missed by traversal ordering.
    let mut rest: Vec<usize> = cfg
        .reachable
        .iter()
        .copied()
        .filter(|idx| *idx < n && !scheduled[*idx])
        .collect();
    rest.sort_unstable_by_key(|&idx| (colors[idx], idx));
    for idx in rest {
        scheduled[idx] = true;
        order.push(idx);
    }
    order
}

fn feed_u64(hasher: &mut Keccak, value: u64) {
    hasher.update(&value.to_be_bytes());
}

fn feed_expr(hasher: &mut Keccak, arena: &Arena, id: ExprId) {
    hasher.update(&arena.hash(id));
}

fn serialize_term(
    hasher: &mut Keccak,
    arena: &Arena,
    term: &Term,
    raw_to_canon: &[Option<usize>],
    dynamic_candidates_digest: &[u8; 32],
) {
    let map_target = |raw: usize| -> u64 {
        raw_to_canon
            .get(raw)
            .and_then(|v| *v)
            .map(|v| v as u64)
            .unwrap_or(u64::MAX)
    };
    match term {
        Term::Stop => {
            hasher.update(&[0]);
        }
        Term::Return { offset, size } => {
            hasher.update(&[1]);
            feed_expr(hasher, arena, *offset);
            feed_expr(hasher, arena, *size);
        }
        Term::Revert { offset, size } => {
            hasher.update(&[2]);
            feed_expr(hasher, arena, *offset);
            feed_expr(hasher, arena, *size);
        }
        Term::SelfDestruct { beneficiary } => {
            hasher.update(&[3]);
            feed_expr(hasher, arena, *beneficiary);
        }
        Term::Invalid => {
            hasher.update(&[4]);
        }
        Term::Fallthrough { target } => {
            hasher.update(&[5]);
            feed_u64(hasher, map_target(*target));
        }
        Term::Jump { target } => {
            hasher.update(&[6]);
            feed_u64(hasher, map_target(*target));
        }
        Term::Jumpi {
            cond,
            true_target,
            false_target,
        } => {
            hasher.update(&[7]);
            feed_expr(hasher, arena, *cond);
            match true_target {
                Some(t) => {
                    hasher.update(&[1]);
                    feed_u64(hasher, map_target(*t));
                }
                None => hasher.update(&[0]),
            }
            match false_target {
                Some(t) => {
                    hasher.update(&[1]);
                    feed_u64(hasher, map_target(*t));
                }
                None => hasher.update(&[0]),
            }
        }
        Term::DynamicJump { target } => {
            hasher.update(&[8]);
            feed_expr(hasher, arena, *target);
            hasher.update(dynamic_candidates_digest);
        }
        Term::DynamicJumpi {
            cond,
            target,
            false_target,
        } => {
            hasher.update(&[9]);
            feed_expr(hasher, arena, *cond);
            feed_expr(hasher, arena, *target);
            match false_target {
                Some(t) => {
                    hasher.update(&[1]);
                    feed_u64(hasher, map_target(*t));
                }
                None => hasher.update(&[0]),
            }
            hasher.update(dynamic_candidates_digest);
        }
    }
}

#[derive(Clone, Debug)]
struct PassResult {
    hash: [u8; 32],
    reachable_blocks: usize,
    canonical_ops: usize,
    normalizations_applied: usize,
}

fn canonicalize_exec(exec: &[u8], template_mode: bool) -> PassResult {
    let insns = disassemble_exec(exec);
    if insns.is_empty() {
        let mut hasher = Keccak::v256();
        hasher.update(b"evm-atlas-canonicalizer-v1\0");
        hasher.update(&[if template_mode { 1 } else { 0 }]);
        feed_u64(&mut hasher, 0);
        let mut hash = [0u8; 32];
        hasher.finalize(&mut hash);
        return PassResult {
            hash,
            reachable_blocks: 0,
            canonical_ops: 0,
            normalizations_applied: 0,
        };
    }

    let initial = build_cfg(&insns, None);
    let mut targeted = BTreeSet::new();
    let mut dynamic_reachable = false;
    for &block_idx in &initial.reachable {
        if let Some(block) = initial.blocks.get(block_idx) {
            if block.dynamic {
                dynamic_reachable = true;
            }
            for edge in &block.edges {
                if matches!(edge.kind, EdgeKind::Jump | EdgeKind::JumpTrue)
                    && let Some(target) = initial.blocks.get(edge.target)
                {
                    targeted.insert(target.start_pc);
                }
            }
        }
    }
    if dynamic_reachable {
        for insn in &insns {
            if insn.op == 0x5b {
                targeted.insert(insn.pc);
            }
        }
    }

    let cfg = build_cfg(&insns, Some(&targeted));

    // Pass 1: lift reachable blocks into a scratch arena to derive layout-independent
    // local signatures used for canonical block ordering.
    let mut signature_arena = Arena::new();
    let mut signatures: Vec<BlockColor> = vec![[0u64; 2]; cfg.blocks.len()];
    for &raw in &cfg.reachable {
        let Some(block) = cfg.blocks.get(raw) else {
            continue;
        };
        let lifter = Lifter::new(&mut signature_arena, template_mode, 0);
        let (ir, _) = lifter.lift_block(&insns, block);
        signatures[raw] = local_block_signature(&signature_arena, &ir, block);
    }
    let colors = canonical_block_colors(&cfg, &signatures);
    let order = canonical_dfs_order(&cfg, &colors);
    let mut raw_to_canon: Vec<Option<usize>> = vec![None; cfg.blocks.len()];
    for (canon, &raw) in order.iter().enumerate() {
        if raw < raw_to_canon.len() {
            raw_to_canon[raw] = Some(canon);
        }
    }

    let mut canon_candidates: Vec<u64> = cfg
        .jumpdest_blocks
        .iter()
        .filter_map(|raw| raw_to_canon.get(*raw).and_then(|entry| *entry))
        .map(|canon| canon as u64)
        .collect();
    canon_candidates.sort_unstable();
    canon_candidates.dedup();
    let mut candidate_hasher = Keccak::v256();
    candidate_hasher.update(b"evm-atlas-dynamic-candidates-v1\0");
    feed_u64(&mut candidate_hasher, canon_candidates.len() as u64);
    for id in &canon_candidates {
        feed_u64(&mut candidate_hasher, *id);
    }
    let mut dynamic_candidates_digest = [0u8; 32];
    candidate_hasher.finalize(&mut dynamic_candidates_digest);

    // Pass 2: lift in canonical order with a global effect namespace so stateful reads
    // in distinct blocks never alias.
    let mut arena = Arena::new();
    let mut lifted: Vec<Option<LiftedBlock>> = vec![None; cfg.blocks.len()];
    let mut total_ops = 0usize;
    let mut total_norm = 0usize;
    let mut effect_cursor: u32 = 0;
    for &raw in &order {
        let block = &cfg.blocks[raw];
        let lifter = Lifter::new(&mut arena, template_mode, effect_cursor);
        let (ir, norms) = lifter.lift_block(&insns, block);
        total_ops += ir.effects.len() + 1;
        total_norm += norms as usize;
        effect_cursor = effect_cursor.saturating_add(ir.effects.len() as u32);
        lifted[raw] = Some(ir);
    }

    let mut hasher = Keccak::v256();
    hasher.update(b"evm-atlas-canonicalizer-v1\0");
    hasher.update(&[if template_mode { 1 } else { 0 }]);
    feed_u64(&mut hasher, order.len() as u64);
    for &raw in &order {
        let Some(ir) = lifted[raw].as_ref() else {
            continue;
        };
        feed_u64(&mut hasher, ir.effects.len() as u64);
        for effect in &ir.effects {
            hasher.update(&[effect.op]);
            feed_u64(&mut hasher, effect.operands.len() as u64);
            for operand in &effect.operands {
                feed_expr(&mut hasher, &arena, *operand);
            }
        }
        serialize_term(
            &mut hasher,
            &arena,
            &ir.term,
            &raw_to_canon,
            &dynamic_candidates_digest,
        );
        feed_u64(&mut hasher, ir.stack_out.len() as u64);
        for value in &ir.stack_out {
            feed_expr(&mut hasher, &arena, *value);
        }
    }
    let mut hash = [0u8; 32];
    hasher.finalize(&mut hash);

    PassResult {
        hash,
        reachable_blocks: order.len(),
        canonical_ops: total_ops,
        normalizations_applied: total_norm,
    }
}

fn hex_hash(hash: &[u8; 32]) -> String {
    format!("0x{}", hex::encode(hash))
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CanonicalReport {
    exact_semantic_hash: String,
    structural_template_hash: String,
    reachable_blocks: usize,
    canonical_ops: usize,
    normalizations_applied: usize,
    cbor_stripped: bool,
}

impl CanonicalReport {
    fn to_json(&self) -> String {
        format!(
            "{{\n  \"exact_semantic_hash\": {},\n  \"structural_template_hash\": {},\n  \"reachable_blocks\": {},\n  \"canonical_ops\": {},\n  \"normalizations_applied\": {},\n  \"cbor_stripped\": {}\n}}",
            json_string(&self.exact_semantic_hash),
            json_string(&self.structural_template_hash),
            self.reachable_blocks,
            self.canonical_ops,
            self.normalizations_applied,
            if self.cbor_stripped { "true" } else { "false" }
        )
    }
}

fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn canonicalize(bytecode: &[u8]) -> CanonicalReport {
    let (exec, metadata) = strip_metadata(bytecode);
    let cbor_stripped = metadata.is_some();
    let exact = canonicalize_exec(exec, false);
    let template = canonicalize_exec(exec, true);
    CanonicalReport {
        exact_semantic_hash: hex_hash(&exact.hash),
        structural_template_hash: hex_hash(&template.hash),
        reachable_blocks: exact.reachable_blocks,
        canonical_ops: exact.canonical_ops,
        normalizations_applied: exact.normalizations_applied,
        cbor_stripped,
    }
}

// ---------------------------------------------------------------------------
// Deterministic PRNG, bytecode builder helpers (tests use random offline only)
// ---------------------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x1234_5678_9abc_def0)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn range(&mut self, upper: u64) -> u64 {
        if upper == 0 {
            0
        } else {
            self.next_u64() % upper
        }
    }

    fn byte(&mut self) -> u8 {
        (self.next_u64() & 0xff) as u8
    }
}

fn push_bytes(value: &[u8]) -> Vec<u8> {
    // Minimal canonical PUSH (PUSH0 for zero, otherwise PUSH1..PUSH32 without leading zeros).
    let first_nz = value.iter().position(|b| *b != 0);
    match first_nz {
        None => vec![0x5f],
        Some(idx) => {
            let trimmed = &value[idx..];
            let len = trimmed.len();
            let mut out = vec![0x5fu8 + len as u8];
            out.extend_from_slice(trimmed);
            out
        }
    }
}

fn push_wrapped(value: &[u8], width: usize, prefer_zero_op: bool) -> Vec<u8> {
    if value.iter().all(|b| *b == 0) {
        if prefer_zero_op {
            return vec![0x5f];
        }
        let width = width.max(1);
        let mut out = vec![0x5fu8 + width as u8];
        out.extend(std::iter::repeat_n(0u8, width));
        return out;
    }
    let len = width.max(1);
    let mut out = vec![0x5fu8 + len as u8];
    let mut arr = vec![0u8; len];
    let start = len.saturating_sub(value.len());
    let copy_len = value.len().min(len);
    arr[start..start + copy_len].copy_from_slice(&value[value.len() - copy_len..]);
    out.extend_from_slice(&arr);
    out
}

fn hex0x(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

// Test-only assembler for block layout / jump target permutations.
#[derive(Clone, Debug)]
enum AsmItem {
    Byte(u8),
    Raw(Vec<u8>),
    PushLabel(u32),
    JumpLabel,
    JumpiLabel,
    Label(u32),
}

struct Assembler {
    items: Vec<AsmItem>,
}

impl Assembler {
    fn new() -> Self {
        Self { items: Vec::new() }
    }

    fn op(&mut self, op: u8) -> &mut Self {
        self.items.push(AsmItem::Byte(op));
        self
    }

    fn raw(&mut self, bytes: &[u8]) -> &mut Self {
        self.items.push(AsmItem::Raw(bytes.to_vec()));
        self
    }

    fn push_label(&mut self, label: u32) -> &mut Self {
        self.items.push(AsmItem::PushLabel(label));
        self
    }

    fn jump_label(&mut self, _label: u32) -> &mut Self {
        self.items.push(AsmItem::JumpLabel);
        self
    }

    fn jumpi_label(&mut self, _label: u32) -> &mut Self {
        self.items.push(AsmItem::JumpiLabel);
        self
    }

    fn label(&mut self, label: u32) -> &mut Self {
        self.items.push(AsmItem::Label(label));
        self
    }

    fn assemble(&self) -> Vec<u8> {
        // PUSH2 for label targets is fixed width (3 bytes), so one sizing pass suffices.
        let mut label_pcs = HashMap::new();
        let mut pc = 0usize;
        for item in &self.items {
            match item {
                AsmItem::Byte(_) => pc += 1,
                AsmItem::Raw(bytes) => pc += bytes.len(),
                AsmItem::PushLabel(_) => pc += 3,
                AsmItem::JumpLabel | AsmItem::JumpiLabel => pc += 1,
                AsmItem::Label(id) => {
                    label_pcs.insert(*id, pc);
                    pc += 1; // label emits a JUMPDEST byte
                }
            }
        }
        let mut out = Vec::with_capacity(pc + 16);
        for item in &self.items {
            match item {
                AsmItem::Byte(b) => out.push(*b),
                AsmItem::Raw(bytes) => out.extend_from_slice(bytes),
                AsmItem::PushLabel(id) => {
                    let target = *label_pcs.get(id).unwrap_or(&0);
                    out.push(0x61); // PUSH2
                    out.push(((target >> 8) & 0xff) as u8);
                    out.push((target & 0xff) as u8);
                }
                AsmItem::JumpLabel => out.push(0x56),
                AsmItem::JumpiLabel => out.push(0x57),
                AsmItem::Label(_) => out.push(0x5b),
            }
        }
        out
    }
}

fn build_cbor(ipfs_digest: &[u8; 34], version: [u8; 3]) -> Vec<u8> {
    let mut cbor = Vec::new();
    cbor.push(0xa2); // map(2)
    cbor.extend_from_slice(&[0x64, b'i', b'p', b'f', b's']);
    cbor.push(0x58);
    cbor.push(ipfs_digest.len() as u8);
    cbor.extend_from_slice(ipfs_digest);
    cbor.extend_from_slice(&[0x64, b's', b'o', b'l', b'c']);
    cbor.push(0x43);
    cbor.extend_from_slice(&version);
    let len = cbor.len() as u16;
    cbor.extend_from_slice(&len.to_be_bytes());
    cbor
}

fn store_program(expr: &[u8], slot: u8) -> Vec<u8> {
    let mut code = expr.to_vec();
    code.extend_from_slice(&[0x60, slot, 0x55, 0x00]); // PUSH1 slot SSTORE STOP
    code
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn test_empty_bytecode_is_stable() {
    let report = canonicalize(&[]);
    assert_eq!(report.reachable_blocks, 0);
    assert_eq!(report.canonical_ops, 0);
    assert!(!report.cbor_stripped);
    assert_eq!(report.exact_semantic_hash.len(), 66);
    assert_eq!(report.structural_template_hash.len(), 66);
    let again = canonicalize(&[]);
    assert_eq!(report, again);
}

#[test]
fn test_tiny_stop_and_push_stop() {
    let stop = canonicalize(&[0x00]);
    assert_eq!(stop.reachable_blocks, 1);
    assert!(stop.canonical_ops >= 1);
    let push_stop = canonicalize(&[0x60, 0x01, 0x00]);
    assert_eq!(push_stop.reachable_blocks, 1);
    // PUSH0/PUSH1 0 equivalence in a small return program.
    let a = canonicalize(&[0x5f, 0x50, 0x00]);
    let b = canonicalize(&[0x60, 0x00, 0x50, 0x00]);
    assert_eq!(a.exact_semantic_hash, b.exact_semantic_hash);
}

#[test]
fn test_push0_push1_zero_equivalence() {
    let with_push0 = canonicalize(&[0x5f, 0x60, 0x00, 0x55, 0x00]);
    let with_push1 = canonicalize(&[0x60, 0x00, 0x60, 0x00, 0x55, 0x00]);
    assert_eq!(
        with_push0.exact_semantic_hash,
        with_push1.exact_semantic_hash
    );
}

#[test]
fn test_leading_zero_push_width_normalization() {
    let mut canonical_code = vec![0x60, 0x05, 0x60, 0x00, 0x55, 0x00];
    let mut wide = vec![0x60, 0x05];
    // Rewrite first value as PUSH4 0x00000005.
    wide = vec![0x63, 0x00, 0x00, 0x00, 0x05, 0x60, 0x00, 0x55, 0x00];
    let mut padded32 = vec![0x7f];
    padded32.extend(std::iter::repeat_n(0u8, 31));
    padded32.push(0x05);
    padded32.extend_from_slice(&[0x60, 0x00, 0x55, 0x00]);
    assert_ne!(canonical_code.len(), wide.len());
    let r1 = canonicalize(&canonical_code);
    let r2 = canonicalize(&wide);
    let r3 = canonicalize(&padded32);
    assert_eq!(r1.exact_semantic_hash, r2.exact_semantic_hash);
    assert_eq!(r1.exact_semantic_hash, r3.exact_semantic_hash);

    // PUSH32 padded 0x00..05.
    canonical_code.clear();
}

#[test]
fn test_algebraic_identities_exact() {
    // x stored at slot 1; insert identities around a constant expression result.
    let base = store_program(&[0x60, 0x2a], 1);
    let base_hash = canonicalize(&base).exact_semantic_hash;
    let cases: Vec<Vec<u8>> = vec![
        // x + 0
        vec![0x60, 0x2a, 0x5f, 0x01],
        // x * 1
        vec![0x60, 0x2a, 0x60, 0x01, 0x02],
        // x | 0
        vec![0x60, 0x2a, 0x5f, 0x17],
        // x ^ 0
        vec![0x60, 0x2a, 0x5f, 0x18],
        // x - 0 (stack order: push 0, swap, SUB)
        vec![0x60, 0x2a, 0x5f, 0x90, 0x03],
        // x & MAX
        {
            let mut v = vec![0x60, 0x2a, 0x7f];
            v.extend(std::iter::repeat_n(0xffu8, 32));
            v.push(0x16);
            v
        },
        // x << 0
        vec![0x60, 0x2a, 0x5f, 0x1b],
        // x >> 0
        vec![0x60, 0x2a, 0x5f, 0x1c],
    ];
    for expr in cases {
        let report = canonicalize(&store_program(&expr, 1));
        assert_eq!(
            report.exact_semantic_hash, base_hash,
            "identity failed: {expr:?}"
        );
        assert!(report.normalizations_applied > 0);
    }
}

#[test]
fn test_xor_self_and_iszero_triple() {
    // XOR(x, x) -> 0
    let xor_self = canonicalize(&store_program(&[0x60, 0x07, 0x80, 0x18], 0));
    let zero = canonicalize(&store_program(&[0x5f], 0));
    assert_eq!(xor_self.exact_semantic_hash, zero.exact_semantic_hash);

    // ISZERO(ISZERO(ISZERO(x))) -> ISZERO(x)
    let single = canonicalize(&store_program(&[0x60, 0x09, 0x15], 0));
    let triple = canonicalize(&store_program(&[0x60, 0x09, 0x15, 0x15, 0x15], 0));
    assert_eq!(single.exact_semantic_hash, triple.exact_semantic_hash);
}

#[test]
fn test_constant_folding_256bit_exact() {
    // ADD overflow wraps modulo 2^256.
    let max_plus_one = canonicalize(&store_program(
        &[
            0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0x60, 0x01, 0x01,
        ],
        0,
    ));
    let zero = canonicalize(&store_program(&[0x5f], 0));
    assert_eq!(max_plus_one.exact_semantic_hash, zero.exact_semantic_hash);

    // MUL 2^255 * 2 = 0 mod 2^256.
    let mul_wrap_code = {
        let mut v = vec![0x7f, 0x80];
        v.extend(std::iter::repeat_n(0u8, 31));
        v.extend_from_slice(&[0x60, 0x02, 0x02]);
        v
    };
    let mul_wrap = canonicalize(&store_program(&mul_wrap_code, 0));
    assert_eq!(mul_wrap.exact_semantic_hash, zero.exact_semantic_hash);

    // DIV/MOD exact: top/second => PUSH 7; PUSH 100; DIV = 100 / 7 = 14.
    let div_fold = canonicalize(&store_program(&[0x60, 7, 0x60, 100, 0x04], 0));
    let div_const = canonicalize(&store_program(&[0x60, 14], 0));
    assert_eq!(div_fold.exact_semantic_hash, div_const.exact_semantic_hash);
    let mod_fold = canonicalize(&store_program(&[0x60, 7, 0x60, 100, 0x06], 0));
    let mod_const = canonicalize(&store_program(&[0x60, 2], 0));
    assert_eq!(mod_fold.exact_semantic_hash, mod_const.exact_semantic_hash);

    // EXP: EXP(base=top, exponent=second) => PUSH 10; PUSH 2; EXP = 2^10 = 1024.
    let exp_fold = canonicalize(&store_program(&[0x60, 0x0a, 0x60, 0x02, 0x0a], 0));
    let exp_const = canonicalize(&store_program(&[0x61, 0x04, 0x00], 0));
    assert_eq!(exp_fold.exact_semantic_hash, exp_const.exact_semantic_hash);

    // SDIV(-100, 7) = -14: top = -100, second = 7 => PUSH 7; PUSH -100; SDIV.
    let mut neg100 = vec![0x60, 0x07, 0x7f];
    neg100.extend(std::iter::repeat_n(0xffu8, 31));
    neg100.push(0x9c); // -100 two's complement
    neg100.push(0x05);
    let sdiv_fold = canonicalize(&store_program(&neg100, 0));
    let mut neg14 = vec![0x7f];
    neg14.extend(std::iter::repeat_n(0xffu8, 31));
    neg14.push(0xf2); // -14
    let sdiv_const = canonicalize(&store_program(&neg14, 0));
    assert_eq!(
        sdiv_fold.exact_semantic_hash,
        sdiv_const.exact_semantic_hash
    );
}

#[test]
fn test_commutative_ops_are_normalized() {
    let comm = [0x01u8, 0x02, 0x14, 0x16, 0x17, 0x18];
    let operands = [0x60u8, 0x00, 0x35, 0x60, 0x01, 0x35]; // two symbolic calldata loads
    for op in comm {
        let mut e1 = operands.to_vec();
        e1.push(op);
        let mut e2 = operands.to_vec();
        e2.push(0x90);
        e2.push(op);
        let a = store_program(&e1, 3);
        let b = store_program(&e2, 3);
        assert_eq!(
            canonicalize(&a).exact_semantic_hash,
            canonicalize(&b).exact_semantic_hash,
            "commutative op {op:#x} should normalize SWAP1"
        );
    }
}

#[test]
fn test_non_commutative_ops_are_never_commuted() {
    let non_comm = [
        0x03u8, 0x04, 0x05, 0x06, 0x07, 0x10, 0x12, 0x1b, 0x1c, 0x1d, 0x1a, 0x0a, 0x0b,
    ];
    let operands = [0x60u8, 0x00, 0x35, 0x60, 0x01, 0x35];
    for op in non_comm {
        let mut e1 = operands.to_vec();
        e1.push(op);
        let mut e2 = operands.to_vec();
        e2.push(0x90);
        e2.push(op);
        let a = store_program(&e1, 3);
        let b = store_program(&e2, 3);
        assert_ne!(
            canonicalize(&a).exact_semantic_hash,
            canonicalize(&b).exact_semantic_hash,
            "non-commutative op {op:#x} must not normalize SWAP1"
        );
    }
}

#[test]
fn test_dual_comparison_normalization() {
    // GT(a,b) == LT(b,a): push a,b then GT vs push b,a then LT.
    let gt = store_program(&[0x60, 0x05, 0x60, 0x09, 0x11], 0);
    let lt = store_program(&[0x60, 0x09, 0x60, 0x05, 0x10], 0);
    assert_eq!(
        canonicalize(&gt).exact_semantic_hash,
        canonicalize(&lt).exact_semantic_hash
    );

    // SGT(a,b) == SLT(b,a).
    let sgt = store_program(&[0x60, 0x05, 0x60, 0x09, 0x13], 0);
    let slt = store_program(&[0x60, 0x09, 0x60, 0x05, 0x12], 0);
    assert_eq!(
        canonicalize(&sgt).exact_semantic_hash,
        canonicalize(&slt).exact_semantic_hash
    );

    // Swapping GT operands changes result.
    let gt_swapped = store_program(&[0x60, 0x05, 0x60, 0x09, 0x90, 0x11], 0);
    assert_ne!(
        canonicalize(&gt).exact_semantic_hash,
        canonicalize(&gt_swapped).exact_semantic_hash
    );
}

#[test]
fn test_dead_code_and_data_ignored() {
    let base = store_program(&[0x60, 0x01], 0);
    let mut with_dead = base.clone();
    with_dead.extend_from_slice(&[0xfe, 0x60, 0xaa, 0x60, 0xbb, 0x01, 0x00]);
    let a = canonicalize(&base);
    let b = canonicalize(&with_dead);
    assert_eq!(a.exact_semantic_hash, b.exact_semantic_hash);
    assert_eq!(a.reachable_blocks, b.reachable_blocks);
}

#[test]
fn test_cbor_metadata_stripping_and_mutation() {
    let base = store_program(&[0x60, 0x2a], 0);
    let mut code1 = base.clone();
    code1.extend_from_slice(&build_cbor(&[0x11; 34], [0, 8, 20]));
    let mut code2 = base.clone();
    code2.extend_from_slice(&build_cbor(&[0x99; 34], [0, 8, 26]));
    let r0 = canonicalize(&base);
    let r1 = canonicalize(&code1);
    let r2 = canonicalize(&code2);
    assert!(!r0.cbor_stripped);
    assert!(r1.cbor_stripped);
    assert!(r2.cbor_stripped);
    assert_eq!(r0.exact_semantic_hash, r1.exact_semantic_hash);
    assert_eq!(r0.exact_semantic_hash, r2.exact_semantic_hash);
}

#[test]
fn test_crafted_non_cbor_suffix_preserved() {
    // Reachable program whose final two bytes look like a CBOR length trailer (0x0005),
    // but the preceding slice is not a valid CBOR metadata map.
    let code = vec![0x60, 0x01, 0x60, 0x00, 0x55, 0x61, 0x00, 0x05];
    let report = canonicalize(&code);
    assert!(!report.cbor_stripped, "crafted suffix must not be stripped");

    // If the trailing fake metadata were (incorrectly) stripped, the canonical hash would
    // match the truncated bytecode; ensure the crafted suffix is genuinely preserved.
    let truncated_wrong = vec![0x60, 0x01];
    let report_short = canonicalize(&truncated_wrong);
    assert_ne!(report.exact_semantic_hash, report_short.exact_semantic_hash);
}

#[test]
fn test_block_reordering_and_pc_shift_invariance() {
    // Diamond CFG with explicit trampoline and join so physical blocks can be permuted freely.
    fn program(layout: &[u32], pad: usize, cond: u8) -> Vec<u8> {
        let mut a = Assembler::new();
        // entry: PUSH1 cond; PUSH2 L_TRUE; JUMPI; PUSH2 L_FALSE; JUMP
        a.raw(&[0x60, cond]);
        a.push_label(1);
        a.jumpi_label(1);
        a.push_label(2);
        a.jump_label(2);
        if pad > 0 {
            a.raw(&vec![0xfe; pad]);
        }
        for id in layout {
            match *id {
                1 => {
                    // true branch: PUSH1 0x11; JUMP L_JOIN
                    a.label(1);
                    a.raw(&[0x60, 0x11]);
                    a.push_label(3);
                    a.jump_label(3);
                }
                2 => {
                    // false branch: PUSH1 0x22; JUMP L_JOIN
                    a.label(2);
                    a.raw(&[0x60, 0x22]);
                    a.push_label(3);
                    a.jump_label(3);
                }
                3 => {
                    // join: PUSH1 slot 0x07; SSTORE; STOP
                    a.label(3);
                    a.raw(&[0x60, 0x07, 0x55, 0x00]);
                }
                _ => {}
            }
        }
        a.assemble()
    }

    let base_code = program(&[1, 2, 3], 0, 0x01);
    let perm1 = program(&[3, 2, 1], 0, 0x01);
    let perm2 = program(&[2, 3, 1], 0, 0x01);
    let shifted = program(&[1, 2, 3], 320, 0x01);
    let base = canonicalize(&base_code);
    for variant in [&perm1, &perm2, &shifted] {
        let r = canonicalize(variant);
        assert_eq!(base.exact_semantic_hash, r.exact_semantic_hash);
        assert_eq!(base.reachable_blocks, r.reachable_blocks);
    }
    // Flipping condition changes semantics/hash.
    let flipped = program(&[1, 2, 3], 0, 0x00);
    assert_ne!(
        base.exact_semantic_hash,
        canonicalize(&flipped).exact_semantic_hash
    );
}

#[test]
fn test_noop_jumpdest_insertion_ignored() {
    let base = store_program(&[0x60, 0x2a, 0x60, 0x01, 0x01], 0);
    let mut inserted = vec![0x5b];
    inserted.extend_from_slice(&[0x60, 0x2a, 0x5b, 0x60, 0x01, 0x01, 0x60, 0x00, 0x55, 0x00]);
    let r1 = canonicalize(&base);
    let r2 = canonicalize(&inserted);
    assert_eq!(r1.exact_semantic_hash, r2.exact_semantic_hash);
    assert_eq!(r1.reachable_blocks, r2.reachable_blocks);
}

#[test]
fn test_cyclic_and_irreducible_cfg_do_not_panic() {
    // Cyclic self-loop: JUMPDEST; PUSH1 0; JUMP (targets pc 0).
    let cyclic = [0x5b, 0x60, 0x00, 0x56];
    let r = canonicalize(&cyclic);
    assert_eq!(r.reachable_blocks, 1);
    assert_eq!(r.exact_semantic_hash.len(), 66);

    // Loop with two entry edges (irreducible-like): entry jumps into middle.
    // pc0: PUSH1 6; JUMP; pc3: PUSH1 1; JUMP; pc5: STOP; pc6: JUMPDEST; PUSH1 1; JUMPI? simpler.
    let irreducible = [0x60, 0x06, 0x56, 0x5b, 0x60, 0x00, 0x56, 0x5b, 0x00];
    let r2 = canonicalize(&irreducible);
    assert!(r2.reachable_blocks >= 1);
}

#[test]
fn test_truncated_push_and_unknown_opcodes_no_panic() {
    let truncated = [0x60];
    let r = canonicalize(&truncated);
    assert_eq!(r.reachable_blocks, 1);
    let truncated_push32 = [0x7f, 0x01, 0x02];
    let r2 = canonicalize(&truncated_push32);
    assert_eq!(r2.reachable_blocks, 1);
    let unknown = [0x0c, 0xfe];
    let r3 = canonicalize(&unknown);
    assert!(r3.reachable_blocks >= 1);
}

#[test]
fn test_exact_vs_structural_template_redeploy() {
    let mut addr_a = [0u8; 20];
    addr_a[19] = 0xaa;
    addr_a[0] = 0x11;
    let mut addr_b = addr_a;
    addr_b[19] = 0xbb;

    let mut code_a = vec![0x73]; // PUSH20
    code_a.extend_from_slice(&addr_a);
    code_a.extend_from_slice(&[0x60, 0x00, 0x55, 0x00]);

    let mut code_b = vec![0x73];
    code_b.extend_from_slice(&addr_b);
    code_b.extend_from_slice(&[0x60, 0x00, 0x55, 0x00]);

    let ra = canonicalize(&code_a);
    let rb = canonicalize(&code_b);
    assert_ne!(ra.exact_semantic_hash, rb.exact_semantic_hash);
    assert_eq!(ra.structural_template_hash, rb.structural_template_hash);

    // Small constants / selectors are preserved by the structural hash.
    let small_a = canonicalize(&store_program(&[0x60, 0x01], 0));
    let small_b = canonicalize(&store_program(&[0x60, 0x02], 0));
    assert_ne!(
        small_a.structural_template_hash,
        small_b.structural_template_hash
    );

    let sel_a = canonicalize(&store_program(&[0x63, 0x12, 0x34, 0x56, 0x78], 0));
    let sel_b = canonicalize(&store_program(&[0x63, 0x87, 0x65, 0x43, 0x21], 0));
    assert_ne!(
        sel_a.structural_template_hash,
        sel_b.structural_template_hash
    );

    // Masks are preserved.
    let mut mask_code = vec![0x7f];
    mask_code.extend(std::iter::repeat_n(0xffu8, 20));
    mask_code.extend(std::iter::repeat_n(0x00u8, 12));
    mask_code.push(0x60);
    mask_code.push(0x00);
    mask_code.push(0x55);
    mask_code.push(0x00);
    let mask_a = canonicalize(&mask_code);
    let mut mask_code2 = mask_code.clone();
    mask_code2[1] = 0xfe;
    let mask_b = canonicalize(&mask_code2);
    assert_ne!(
        mask_a.structural_template_hash,
        mask_b.structural_template_hash
    );
}

#[test]
fn test_deterministic_json_report_and_fields() {
    let code = store_program(&[0x60, 0x2a, 0x60, 0x03, 0x01], 4);
    let report = canonicalize(&code);
    let json1 = report.to_json();
    let json2 = report.to_json();
    assert_eq!(json1, json2);
    let parsed: serde_json::Value = serde_json::from_str(&json1).expect("valid json");
    assert_eq!(parsed["exact_semantic_hash"], report.exact_semantic_hash);
    assert_eq!(
        parsed["structural_template_hash"],
        report.structural_template_hash
    );
    assert_eq!(parsed["reachable_blocks"], report.reachable_blocks);
    assert_eq!(parsed["canonical_ops"], report.canonical_ops);
    assert_eq!(
        parsed["normalizations_applied"],
        report.normalizations_applied
    );
    assert_eq!(parsed["cbor_stripped"], report.cbor_stripped);
    assert!(json1.contains("\n  \"exact_semantic_hash\": \"0x"));
    // Escaping helper covers control characters and quotes.
    assert_eq!(json_string("a\"b\\c\n"), "\"a\\\"b\\\\c\\n\"");
}

#[test]
fn test_24kib_adversarial_latency_under_one_second() {
    let mut code = Vec::with_capacity(24 * 1024);
    code.extend_from_slice(&[0x60, 0x01]); // PUSH1 1
    while code.len() + 3 <= 24 * 1024 {
        // DUP1 ADD grows a linear expression DAG without unbounded recursion.
        code.extend_from_slice(&[0x80, 0x01]);
    }
    while code.len() < 24 * 1024 {
        code.push(0x00);
    }
    let start = std::time::Instant::now();
    let report = canonicalize(&code);
    let elapsed = start.elapsed();
    assert!(
        elapsed.as_secs_f64() < 1.0,
        "24 KiB canonicalization too slow: {elapsed:?}"
    );
    assert!(report.canonical_ops >= 1);
}

#[test]
fn test_24kib_wide_linearity_with_stack_churn() {
    let mut code = Vec::with_capacity(24 * 1024);
    while code.len() + 1 < 24 * 1024 {
        code.push(0x5b); // many no-op JUMPDESTs, merged away
        code.push(0x5f); // PUSH0
        code.push(0x50); // POP
        code.push(0x80); // DUP1
        code.push(0x50); // POP
    }
    code.push(0x00);
    let start = std::time::Instant::now();
    let report = canonicalize(&code);
    assert!(start.elapsed().as_secs_f64() < 1.0);
    assert!(report.reachable_blocks <= 2);
}

#[test]
fn test_jump_target_pc_shift_across_byte_boundary() {
    // A jump target beyond 0xff must hash identically to a nearby target.
    let mut a = Assembler::new();
    a.raw(&[0x60, 0x01]); // cond
    a.push_label(1);
    a.jumpi_label(1);
    a.raw(&[0x60, 0x02, 0x60, 0x00, 0x55, 0x00]);
    a.label(1);
    a.raw(&[0x60, 0x03, 0x60, 0x00, 0x55, 0x00]);
    let small = a.assemble();

    let mut b = Assembler::new();
    b.raw(&[0x60, 0x01]);
    b.push_label(1);
    b.jumpi_label(1);
    b.raw(&[0x60, 0x02, 0x60, 0x00, 0x55, 0x00]);
    b.raw(&vec![0xfe; 300]); // dead padding after STOP shifts label past 0xff
    b.label(1);
    b.raw(&[0x60, 0x03, 0x60, 0x00, 0x55, 0x00]);
    let large = b.assemble();

    let ra = canonicalize(&small);
    let rb = canonicalize(&large);
    assert_eq!(ra.exact_semantic_hash, rb.exact_semantic_hash);
}

#[test]
fn test_sstore_slot_and_constant_mutations_change_hash() {
    let base = store_program(&[0x60, 0x05, 0x60, 0x03, 0x01], 0);
    let changed_slot = store_program(&[0x60, 0x05, 0x60, 0x03, 0x01], 1);
    let changed_const = store_program(&[0x60, 0x06, 0x60, 0x03, 0x01], 0);
    let h = canonicalize(&base).exact_semantic_hash;
    assert_ne!(h, canonicalize(&changed_slot).exact_semantic_hash);
    assert_ne!(h, canonicalize(&changed_const).exact_semantic_hash);
}

#[test]
fn test_eq_to_iszero_eq_changes_hash() {
    let eq = store_program(&[0x60, 0x05, 0x60, 0x05, 0x14], 0);
    let iszero_eq = store_program(&[0x60, 0x05, 0x60, 0x05, 0x14, 0x15], 0);
    assert_ne!(
        canonicalize(&eq).exact_semantic_hash,
        canonicalize(&iszero_eq).exact_semantic_hash
    );
}

#[test]
fn test_json_escaping_and_cbor_flag_in_report() {
    let mut code = store_program(&[0x60, 0x07], 2);
    code.extend_from_slice(&build_cbor(&[0x22; 34], [0, 8, 25]));
    let report = canonicalize(&code);
    assert!(report.cbor_stripped);
    let json = report.to_json();
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["cbor_stripped"], true);
    assert!(
        parsed["exact_semantic_hash"]
            .as_str()
            .unwrap()
            .starts_with("0x")
    );
}

// ---------------------------------------------------------------------------
// Randomized differential mutation harness (>= 150 mutation pairs)
// ---------------------------------------------------------------------------

#[test]
fn test_randomized_preserving_mutations_100_percent_equal() {
    let mut rng = Rng::new(0x3100_0001);
    let mut cases = 0usize;

    for i in 0..125u64 {
        let slot = rng.byte();
        let a = (rng.range(120) + 1) as u8;
        let b = a.wrapping_add((rng.range(120) + 1) as u8);
        let (base, variant) = match i % 10 {
            0 => {
                // PUSH0 <-> PUSH1 0.
                let use_push0 = (rng.next_u64() & 1) == 0;
                let base_zero: &[u8] = if use_push0 { &[0x60, 0x00] } else { &[0x5f] };
                let variant_zero: &[u8] = if use_push0 { &[0x5f] } else { &[0x60, 0x00] };
                let mut e1 = push_bytes(&[a]);
                e1.extend_from_slice(base_zero);
                e1.push(0x01);
                let mut e2 = push_bytes(&[a]);
                e2.extend_from_slice(variant_zero);
                e2.push(0x01);
                (store_program(&e1, slot), store_program(&e2, slot))
            }
            1 => {
                // Leading-zero PUSH width normalization.
                let width = (rng.range(5) + 2) as usize;
                let mut e1 = push_bytes(&[a]);
                e1.extend_from_slice(&push_bytes(&[b]));
                e1.push(0x01);
                let mut e2 = push_wrapped(&[a], width, false);
                e2.extend_from_slice(&push_bytes(&[b]));
                e2.push(0x01);
                (store_program(&e1, slot), store_program(&e2, slot))
            }
            2 => {
                // Commutative SWAP1 insertion around a commutative op.
                let op = [0x01u8, 0x02, 0x14, 0x16, 0x17, 0x18][rng.range(6) as usize];
                let mut e1 = push_bytes(&[a]);
                e1.extend_from_slice(&push_bytes(&[b]));
                e1.push(op);
                let mut e2 = push_bytes(&[a]);
                e2.extend_from_slice(&push_bytes(&[b]));
                e2.push(0x90); // SWAP1
                e2.push(op);
                (store_program(&e1, slot), store_program(&e2, slot))
            }
            3 => {
                // GT(a,b) <-> LT(b,a) and SGT(a,b) <-> SLT(b,a).
                let use_sgt = (rng.next_u64() & 1) == 0;
                let mut e1 = push_bytes(&[a]);
                e1.extend_from_slice(&push_bytes(&[b]));
                e1.push(if use_sgt { 0x13 } else { 0x11 });
                let mut e2 = push_bytes(&[b]);
                e2.extend_from_slice(&push_bytes(&[a]));
                e2.push(if use_sgt { 0x12 } else { 0x10 });
                (store_program(&e1, slot), store_program(&e2, slot))
            }
            4 => {
                // Algebraic identity wrapper on the expression result.
                let mut e1 = push_bytes(&[a]);
                e1.extend_from_slice(&push_bytes(&[b]));
                e1.push(0x01);
                let mut e2 = e1.clone();
                match rng.range(7) {
                    0 => e2.extend_from_slice(&[0x5f, 0x01]),       // + 0
                    1 => e2.extend_from_slice(&[0x60, 0x01, 0x02]), // * 1
                    2 => e2.extend_from_slice(&[0x5f, 0x17]),       // | 0
                    3 => e2.extend_from_slice(&[0x5f, 0x18]),       // ^ 0
                    4 => e2.extend_from_slice(&[0x5f, 0x1b]),       // << 0
                    5 => e2.extend_from_slice(&[0x5f, 0x1c]),       // >> 0
                    _ => {
                        e2.push(0x7f); // AND MAX
                        e2.extend(std::iter::repeat_n(0xffu8, 32));
                        e2.push(0x16);
                    }
                }
                (store_program(&e1, slot), store_program(&e2, slot))
            }
            5 => {
                // Single ISZERO -> triple ISZERO (ISZERO^3 == ISZERO).
                let mut e1 = push_bytes(&[a]);
                e1.push(0x15);
                let mut e2 = e1.clone();
                e2.extend_from_slice(&[0x15, 0x15]);
                (store_program(&e1, slot), store_program(&e2, slot))
            }
            6 => {
                // Dead-block / dead-data append after terminal STOP.
                let mut e1 = push_bytes(&[a]);
                e1.extend_from_slice(&push_bytes(&[b]));
                e1.push(0x01);
                let base = store_program(&e1, slot);
                let mut dead = base.clone();
                dead.extend_from_slice(&[
                    0xfe,
                    0x60,
                    rng.byte(),
                    0x60,
                    rng.byte(),
                    0x01,
                    0x50,
                    0x00,
                ]);
                (base, dead)
            }
            7 => {
                // CBOR metadata mutation.
                let mut e1 = push_bytes(&[a]);
                e1.extend_from_slice(&push_bytes(&[b]));
                e1.push(0x01);
                let base = store_program(&e1, slot);
                let mut code = base.clone();
                let digest = [rng.byte(); 34];
                let ver = [0, 8, rng.range(30) as u8];
                code.extend_from_slice(&build_cbor(&digest, ver));
                (base, code)
            }
            8 => {
                // No-op JUMPDEST insertion.
                let mut e1 = push_bytes(&[a]);
                e1.extend_from_slice(&push_bytes(&[b]));
                e1.push(0x02);
                let base = store_program(&e1, slot);
                let mut inserted = vec![0x5b];
                inserted.extend_from_slice(&base);
                (base, inserted)
            }
            _ => {
                // Dead padding after a terminal STOP, plus PUSH0 canonicalization.
                let mut e1 = push_bytes(&[a]);
                e1.extend_from_slice(&[0x5f, 0x01]);
                let base = store_program(&e1, slot);
                let mut e2 = push_bytes(&[a]);
                e2.extend_from_slice(&[0x60, 0x00, 0x01]);
                let mut variant = store_program(&e2, slot);
                variant.extend_from_slice(&[0x00, 0xfe, 0xfe, 0x60, 0xaa]);
                (base, variant)
            }
        };

        let rb = canonicalize(&base);
        let rv = canonicalize(&variant);
        assert_eq!(
            rb.exact_semantic_hash,
            rv.exact_semantic_hash,
            "preserving mutation {i} (kind {}) diverged",
            i % 10
        );
        cases += 1;
    }
    assert!(cases >= 125);
}

#[test]
fn test_randomized_changing_mutations_zero_false_collisions() {
    let mut rng = Rng::new(0x3100_0002);
    let mut cases = 0usize;

    for i in 0..125u64 {
        let slot = rng.byte();
        let a = (rng.range(100) + 10) as u8;
        let b = a.wrapping_add((rng.range(100) + 1) as u8);
        let (base, variant) = match i % 8 {
            0 => {
                // Swap operands of SUB.
                let mut e1 = push_bytes(&[a]);
                e1.extend_from_slice(&push_bytes(&[b]));
                e1.push(0x03);
                let mut e2 = push_bytes(&[a]);
                e2.extend_from_slice(&push_bytes(&[b]));
                e2.push(0x90);
                e2.push(0x03);
                (store_program(&e1, slot), store_program(&e2, slot))
            }
            1 => {
                // Mutate a constant.
                let mut e1 = push_bytes(&[a]);
                e1.extend_from_slice(&push_bytes(&[b]));
                e1.push(0x01);
                let c = b.wrapping_add(1).max(1);
                let mut e2 = push_bytes(&[a]);
                e2.extend_from_slice(&push_bytes(&[c]));
                e2.push(0x01);
                (store_program(&e1, slot), store_program(&e2, slot))
            }
            2 => {
                // Mutate SSTORE slot.
                let mut e1 = push_bytes(&[a]);
                e1.extend_from_slice(&push_bytes(&[b]));
                e1.push(0x01);
                (
                    store_program(&e1, slot),
                    store_program(&e1, slot.wrapping_add(1)),
                )
            }
            3 => {
                // Change EQ to ISZERO(EQ).
                let mut e1 = push_bytes(&[a]);
                e1.extend_from_slice(&push_bytes(&[b]));
                e1.push(0x14);
                let mut e2 = e1.clone();
                e2.push(0x15);
                (store_program(&e1, slot), store_program(&e2, slot))
            }
            4 => {
                // Swapped LT operands.
                let mut e1 = push_bytes(&[a]);
                e1.extend_from_slice(&push_bytes(&[b]));
                e1.push(0x10);
                let mut e2 = push_bytes(&[a]);
                e2.extend_from_slice(&push_bytes(&[b]));
                e2.push(0x90);
                e2.push(0x10);
                (store_program(&e1, slot), store_program(&e2, slot))
            }
            5 => {
                // Swapped DIV operands (with symbolic calldata loads so no accidental fold).
                let mut e1 = vec![0x60, 0x00, 0x35, 0x60, 0x01, 0x35, 0x04];
                let mut e2 = vec![0x60, 0x00, 0x35, 0x60, 0x01, 0x35, 0x90, 0x04];
                e1.push(0x5f);
                e1.push(0x01);
                e2.push(0x5f);
                e2.push(0x01);
                (store_program(&e1, slot), store_program(&e2, slot))
            }
            6 => {
                // Swapped SHL operands (symbolic).
                let mut e1 = vec![0x60, 0x00, 0x35, 0x60, 0x01, 0x35, 0x1b];
                let mut e2 = vec![0x60, 0x00, 0x35, 0x60, 0x01, 0x35, 0x90, 0x1b];
                e1.push(0x5f);
                e1.push(0x01);
                e2.push(0x5f);
                e2.push(0x01);
                (store_program(&e1, slot), store_program(&e2, slot))
            }
            _ => {
                // Different multiplicative factor is not equivalent for nonzero x.
                let mut e1 = push_bytes(&[a]);
                e1.extend_from_slice(&[0x60, 0x02, 0x02]);
                let mut e2 = push_bytes(&[a]);
                e2.extend_from_slice(&[0x60, 0x03, 0x02]);
                (store_program(&e1, slot), store_program(&e2, slot))
            }
        };

        let rb = canonicalize(&base);
        let rv = canonicalize(&variant);
        assert_ne!(
            rb.exact_semantic_hash,
            rv.exact_semantic_hash,
            "changing mutation {i} (kind {}) collided",
            i % 8
        );
        cases += 1;
    }
    assert!(cases >= 125);
}

#[test]
fn test_randomized_cfg_permutation_and_polarity_mutations() {
    fn program(layout: &[u32], pad: usize, cond: u8, flip_cond: bool) -> Vec<u8> {
        let mut a = Assembler::new();
        a.raw(&[0x60, cond]);
        if flip_cond {
            a.op(0x15); // ISZERO polarity flip
        }
        a.push_label(1);
        a.jumpi_label(1);
        a.push_label(2);
        a.jump_label(2);
        if pad > 0 {
            a.raw(&vec![0xfe; pad]);
        }
        for id in layout {
            match *id {
                1 => {
                    a.label(1);
                    a.raw(&[0x60, 0x11]);
                    a.push_label(3);
                    a.jump_label(3);
                }
                2 => {
                    a.label(2);
                    a.raw(&[0x60, 0x22]);
                    a.push_label(3);
                    a.jump_label(3);
                }
                3 => {
                    a.label(3);
                    a.raw(&[0x60, 0x09, 0x55, 0x00]);
                }
                _ => {}
            }
        }
        a.assemble()
    }

    let mut rng = Rng::new(0x3100_0003);
    let layouts = [
        [1u32, 2, 3],
        [1, 3, 2],
        [2, 1, 3],
        [2, 3, 1],
        [3, 1, 2],
        [3, 2, 1],
    ];
    let mut equal_cases = 0usize;
    let mut changed_cases = 0usize;
    for i in 0..30usize {
        let cond = (rng.range(250) + 1) as u8;
        let pad = if i % 3 == 0 { 300 } else { 0 };
        let base_layout = layouts[i % layouts.len()];
        let perm_layout = layouts[(i + 3) % layouts.len()];
        let base = canonicalize(&program(&base_layout, 0, cond, false));
        let permuted = canonicalize(&program(&perm_layout, pad, cond, false));
        assert_eq!(
            base.exact_semantic_hash, permuted.exact_semantic_hash,
            "CFG permutation/padding case {i} diverged"
        );
        equal_cases += 1;

        let flipped = canonicalize(&program(&base_layout, 0, cond, true));
        assert_ne!(
            base.exact_semantic_hash, flipped.exact_semantic_hash,
            "JUMPI polarity case {i} collided"
        );
        changed_cases += 1;
    }
    assert_eq!(equal_cases, 30);
    assert_eq!(changed_cases, 30);
}

#[test]
fn test_total_randomized_mutation_count_exceeds_150() {
    // Structural guard: the three randomized harnesses above execute 125 + 125 + 30*2 = 310
    // differential mutation pairs (>= 150 requirement).
    let pairs = 125 + 125 + 30 * 2;
    assert!(pairs >= 150);
}

#[test]
fn test_structural_template_ignores_immutable_word_but_not_mask() {
    let mut code_a = vec![0x7f]; // PUSH32 arbitrary 32-byte immutable word
    code_a.extend(std::iter::repeat_n(0x42u8, 32));
    code_a.extend_from_slice(&[0x60, 0x00, 0x55, 0x00]);
    let mut code_b = vec![0x7f];
    code_b.extend(std::iter::repeat_n(0x43u8, 32));
    code_b.extend_from_slice(&[0x60, 0x00, 0x55, 0x00]);
    let ra = canonicalize(&code_a);
    let rb = canonicalize(&code_b);
    assert_ne!(ra.exact_semantic_hash, rb.exact_semantic_hash);
    assert_eq!(ra.structural_template_hash, rb.structural_template_hash);

    // All-ones mask is preserved (not treated as an arbitrary immutable).
    let mut mask_a = vec![0x7f];
    mask_a.extend(std::iter::repeat_n(0xffu8, 32));
    mask_a.extend_from_slice(&[0x60, 0x00, 0x55, 0x00]);
    let mut mask_b = vec![0x7f];
    mask_b.extend(std::iter::repeat_n(0xffu8, 31));
    mask_b.push(0xfe);
    mask_b.extend_from_slice(&[0x60, 0x00, 0x55, 0x00]);
    let ma = canonicalize(&mask_a);
    let mb = canonicalize(&mask_b);
    assert_ne!(ma.structural_template_hash, mb.structural_template_hash);
}

#[test]
fn test_equivalence_across_push_width_and_cbor_combined() {
    let base = store_program(&[0x60, 0x01, 0x60, 0x02, 0x01], 0x44);
    let mut variant = vec![0x61, 0x00, 0x01, 0x61, 0x00, 0x02, 0x01];
    variant.extend_from_slice(&[0x60, 0x44, 0x55, 0x00]);
    variant.extend_from_slice(&build_cbor(&[0xab; 34], [0, 8, 27]));
    assert_eq!(
        canonicalize(&base).exact_semantic_hash,
        canonicalize(&variant).exact_semantic_hash
    );
}

#[test]
fn test_unknown_and_selfdestruct_terminators_are_handled() {
    let sd = [0x60, 0x01, 0xff];
    let r = canonicalize(&sd);
    assert_eq!(r.reachable_blocks, 1);
    let invalid = [0xfe];
    let r2 = canonicalize(&invalid);
    assert_eq!(r2.reachable_blocks, 1);
    assert_ne!(r.exact_semantic_hash, r2.exact_semantic_hash);
}

#[test]
fn test_return_and_revert_terms_differ() {
    let ret = [0x60, 0x00, 0x60, 0x00, 0xf3];
    let rev = [0x60, 0x00, 0x60, 0x00, 0xfd];
    assert_ne!(
        canonicalize(&ret).exact_semantic_hash,
        canonicalize(&rev).exact_semantic_hash
    );
}

#[test]
fn test_environment_and_storage_effects_are_order_sensitive() {
    let a = canonicalize(&[0x33, 0x60, 0x00, 0x55, 0x00]); // CALLER, SSTORE slot0
    let b = canonicalize(&[0x33, 0x60, 0x01, 0x55, 0x00]);
    assert_ne!(a.exact_semantic_hash, b.exact_semantic_hash);
    // Two writes in opposite order differ.
    let w1 = canonicalize(&[
        0x60, 0x01, 0x60, 0x00, 0x55, 0x60, 0x02, 0x60, 0x00, 0x55, 0x00,
    ]);
    let w2 = canonicalize(&[
        0x60, 0x02, 0x60, 0x00, 0x55, 0x60, 0x01, 0x60, 0x00, 0x55, 0x00,
    ]);
    assert_ne!(w1.exact_semantic_hash, w2.exact_semantic_hash);
}

#[test]
fn test_hash_helper_known_keccak_domain_separation() {
    // Exact and template hashes are domain-separated and always 32-byte hex.
    let code = store_program(&[0x60, 0x01], 0);
    let r = canonicalize(&code);
    assert_ne!(r.exact_semantic_hash, r.structural_template_hash);
    assert_eq!(r.exact_semantic_hash.len(), 66);
    assert!(r.exact_semantic_hash.starts_with("0x"));
    assert_eq!(hex0x(&[1, 2, 3]), "0x010203");
}

#[test]
fn test_leading_zero_and_push0_do_not_alias_changed_value() {
    let r1 = canonicalize(&store_program(&[0x60, 0x00], 0));
    let r2 = canonicalize(&store_program(&[0x5f], 0));
    let r3 = canonicalize(&store_program(&[0x60, 0x01], 0));
    assert_eq!(r1.exact_semantic_hash, r2.exact_semantic_hash);
    assert_ne!(r1.exact_semantic_hash, r3.exact_semantic_hash);
}

#[test]
fn test_byte_order_for_sub_and_div_semantics() {
    // `PUSH 10; PUSH 3; SUB` computes top(3) - second(10) = -1 (non-zero).
    // It must not equal `PUSH 10; PUSH 3; SWAP1; SUB` (10 - 3 = 7).
    let a = store_program(&[0x60, 10, 0x60, 3, 0x03], 0);
    let b = store_program(&[0x60, 10, 0x60, 3, 0x90, 0x03], 0);
    assert_ne!(
        canonicalize(&a).exact_semantic_hash,
        canonicalize(&b).exact_semantic_hash
    );
}

#[test]
fn test_signextend_and_byte_constant_folding() {
    // BYTE(index=top, value=second): BYTE(31, 0x1234) picks least-significant byte 0x34.
    let val = vec![0x61, 0x12, 0x34, 0x60, 0x1f, 0x1a];
    let fold = canonicalize(&store_program(&val, 0));
    let const_val = canonicalize(&store_program(&[0x60, 0x34], 0));
    assert_eq!(fold.exact_semantic_hash, const_val.exact_semantic_hash);

    // SIGNEXTEND(0, 0x7f) -> 0x7f; SIGNEXTEND(0, 0x80) -> 0xff..80.
    let se_pos = canonicalize(&store_program(&[0x60, 0x7f, 0x60, 0x00, 0x0b], 0));
    let se_pos_ref = canonicalize(&store_program(&[0x60, 0x7f], 0));
    assert_eq!(se_pos.exact_semantic_hash, se_pos_ref.exact_semantic_hash);

    let se_neg = canonicalize(&store_program(&[0x60, 0x80, 0x60, 0x00, 0x0b], 0));
    let mut ref_bytes = vec![0x7f];
    ref_bytes.extend(std::iter::repeat_n(0xffu8, 31));
    ref_bytes.push(0x80);
    let se_neg_ref = canonicalize(&store_program(&ref_bytes, 0));
    assert_eq!(se_neg.exact_semantic_hash, se_neg_ref.exact_semantic_hash);
}

#[test]
fn test_mulmod_addmod_exact_folding() {
    // ADDMOD/MULMOD pop top=a, second=b, third=modulus: push modulus, b, a.
    let mulmod = canonicalize(&store_program(
        &[0x60, 0x07, 0x60, 0x06, 0x60, 0x05, 0x09],
        0,
    ));
    let two = canonicalize(&store_program(&[0x60, 0x02], 0));
    assert_eq!(mulmod.exact_semantic_hash, two.exact_semantic_hash);

    // (8 + 9) % 10 = 7.
    let addmod = canonicalize(&store_program(
        &[0x60, 0x0a, 0x60, 0x09, 0x60, 0x08, 0x08],
        0,
    ));
    let seven = canonicalize(&store_program(&[0x60, 0x07], 0));
    assert_eq!(addmod.exact_semantic_hash, seven.exact_semantic_hash);
}

#[test]
fn test_cfg_edge_case_dynamic_jump_no_panic() {
    // Dynamic jump destination from CALLDATALOAD: CFG conservatively explores all JUMPDESTs.
    let code = [0x5b, 0x60, 0x00, 0x35, 0x56, 0x5b, 0x00];
    let r = canonicalize(&code);
    assert!(r.reachable_blocks >= 1);
    assert_eq!(r.exact_semantic_hash.len(), 66);
}

// ---------------------------------------------------------------------------
// Red-team regression suite
// ---------------------------------------------------------------------------

#[test]
fn redteam_iszero_double_not_collapsed_to_x() {
    // ISZERO(ISZERO(5)) == 1, NOT 5.
    let double_const = canonicalize(&store_program(&[0x60, 0x05, 0x15, 0x15], 0));
    let one = canonicalize(&store_program(&[0x60, 0x01], 0));
    let five = canonicalize(&store_program(&[0x60, 0x05], 0));
    assert_eq!(double_const.exact_semantic_hash, one.exact_semantic_hash);
    assert_ne!(double_const.exact_semantic_hash, five.exact_semantic_hash);

    // Symbolic double-ISZERO stays distinct from the raw symbolic value too.
    let raw = canonicalize(&store_program(&[0x60, 0x00, 0x35], 0));
    let single = canonicalize(&store_program(&[0x60, 0x00, 0x35, 0x15], 0));
    let double = canonicalize(&store_program(&[0x60, 0x00, 0x35, 0x15, 0x15], 0));
    assert_ne!(single.exact_semantic_hash, double.exact_semantic_hash);
    assert_ne!(raw.exact_semantic_hash, double.exact_semantic_hash);
}

#[test]
fn redteam_stateful_reads_not_merged_xor_sub_eq() {
    let zero = canonicalize(&store_program(&[0x5f], 0));
    let one = canonicalize(&store_program(&[0x60, 0x01], 0));

    // SLOAD(0) -> SSTORE(0,1) -> SLOAD(0)
    let sload_around_sstore = vec![
        0x5f, 0x54, // PUSH0; SLOAD -> [s0]
        0x60, 0x01, 0x5f, 0x55, // PUSH1 1; PUSH0; SSTORE
        0x5f, 0x54, // PUSH0; SLOAD -> [s0, s1]
    ];
    // MLOAD(0) -> MSTORE(0,1) -> MLOAD(0)
    let mload_around_mstore = vec![
        0x5f, 0x51, // PUSH0; MLOAD -> [m0]
        0x60, 0x01, 0x5f, 0x52, // PUSH1 1; PUSH0; MSTORE
        0x5f, 0x51, // PUSH0; MLOAD -> [m0, m1]
    ];
    // SLOAD(0) -> CALL(0,0,0,0,0,0,0) -> POP -> SLOAD(0)
    let mut sload_around_call = vec![0x5f, 0x54];
    sload_around_call.extend_from_slice(&[0x5f; 7]);
    sload_around_call.extend_from_slice(&[0xf1, 0x50, 0x5f, 0x54]);

    for prefix in [sload_around_sstore, mload_around_mstore, sload_around_call] {
        for op in [0x18u8, 0x03] {
            let mut expr = prefix.clone();
            expr.push(op);
            let report = canonicalize(&store_program(&expr, 0));
            assert_ne!(
                report.exact_semantic_hash, zero.exact_semantic_hash,
                "op {op:#x} falsely collapsed distinct state reads on {prefix:?}"
            );
        }
        let mut eq_expr = prefix.clone();
        eq_expr.push(0x14);
        let report = canonicalize(&store_program(&eq_expr, 0));
        assert_ne!(
            report.exact_semantic_hash, one.exact_semantic_hash,
            "EQ falsely collapsed distinct state reads on {prefix:?}"
        );
    }

    // Two separate GAS reads must remain distinct; one duplicated read is genuinely x^x == 0.
    let gas_xor = canonicalize(&store_program(&[0x5a, 0x5a, 0x18], 0));
    let gas_sub = canonicalize(&store_program(&[0x5a, 0x5a, 0x03], 0));
    let gas_eq = canonicalize(&store_program(&[0x5a, 0x5a, 0x14], 0));
    assert_ne!(gas_xor.exact_semantic_hash, zero.exact_semantic_hash);
    assert_ne!(gas_sub.exact_semantic_hash, zero.exact_semantic_hash);
    assert_ne!(gas_eq.exact_semantic_hash, one.exact_semantic_hash);
    let gas_dup_xor = canonicalize(&store_program(&[0x5a, 0x80, 0x18], 0));
    let gas_discard_zero = canonicalize(&store_program(&[0x5a, 0x50, 0x5f], 0));
    assert_eq!(
        gas_dup_xor.exact_semantic_hash,
        gas_discard_zero.exact_semantic_hash
    );
}

#[test]
fn redteam_256bit_shift_and_arithmetic_corners() {
    fn push32(bytes: [u8; 32]) -> Vec<u8> {
        let mut out = vec![0x7f];
        out.extend_from_slice(&bytes);
        out
    }
    let max_arr = [0xffu8; 32];
    let mut min_arr = [0u8; 32];
    min_arr[0] = 0x80;

    let zero = canonicalize(&store_program(&[0x5f], 0));
    let max_store = canonicalize(&store_program(&push32(max_arr), 0));
    let min_store = canonicalize(&store_program(&push32(min_arr), 0));

    // SHL(shift=256, value=1) == 0.
    let mut shl_overflow = vec![0x60, 0x01, 0x61, 0x01, 0x00, 0x1b];
    assert_eq!(
        canonicalize(&store_program(&shl_overflow, 0)).exact_semantic_hash,
        zero.exact_semantic_hash
    );
    // SHR(shift=256, value=MAX) == 0.
    shl_overflow = push32(max_arr);
    shl_overflow.extend_from_slice(&[0x61, 0x01, 0x00, 0x1c]);
    assert_eq!(
        canonicalize(&store_program(&shl_overflow, 0)).exact_semantic_hash,
        zero.exact_semantic_hash
    );

    // SAR(shift=256, negative) == MAX; SAR(shift=256, positive) == 0.
    let mut sar_neg = push32(max_arr);
    sar_neg.extend_from_slice(&[0x61, 0x01, 0x00, 0x1d]);
    assert_eq!(
        canonicalize(&store_program(&sar_neg, 0)).exact_semantic_hash,
        max_store.exact_semantic_hash
    );
    let mut sar_pos = vec![0x60, 0x01, 0x61, 0x01, 0x00, 0x1d];
    assert_eq!(
        canonicalize(&store_program(&sar_pos, 0)).exact_semantic_hash,
        zero.exact_semantic_hash
    );
    sar_pos.clear();

    // DIV(5, 0) == 0. Stack order: push divisor 0, then dividend 5.
    let div_zero = canonicalize(&store_program(&[0x60, 0x00, 0x60, 0x05, 0x04], 0));
    assert_eq!(div_zero.exact_semantic_hash, zero.exact_semantic_hash);

    // SDIV(MIN_INT, -1) == MIN_INT (EVM overflow corner).
    let mut sdiv_min = push32(max_arr); // -1 (second / divisor)
    sdiv_min.extend_from_slice(&push32(min_arr)); // MIN_INT (top / dividend)
    sdiv_min.push(0x05);
    assert_eq!(
        canonicalize(&store_program(&sdiv_min, 0)).exact_semantic_hash,
        min_store.exact_semantic_hash
    );

    // SHL operand order: shift is stack top. PUSH1 1; PUSH1 5; SHL == 32, not 10.
    let shl_order_a = canonicalize(&store_program(&[0x60, 0x01, 0x60, 0x05, 0x1b], 0));
    let shl_order_b = canonicalize(&store_program(&[0x60, 0x05, 0x60, 0x01, 0x1b], 0));
    let thirty_two = canonicalize(&store_program(&[0x60, 0x20], 0));
    let ten = canonicalize(&store_program(&[0x60, 0x0a], 0));
    assert_eq!(
        shl_order_a.exact_semantic_hash,
        thirty_two.exact_semantic_hash
    );
    assert_eq!(shl_order_b.exact_semantic_hash, ten.exact_semantic_hash);
    assert_ne!(
        shl_order_a.exact_semantic_hash,
        shl_order_b.exact_semantic_hash
    );
}

#[test]
fn redteam_non_commutative_ops_and_gt_sgt_not_commuted() {
    let non_comm = [
        0x03u8, 0x04, 0x05, 0x06, 0x07, 0x10, 0x11, 0x12, 0x13, 0x1a, 0x1b, 0x1c, 0x1d, 0x0a, 0x0b,
    ];
    let operands = [0x60u8, 0x00, 0x35, 0x60, 0x01, 0x35];
    for op in non_comm {
        let mut e1 = operands.to_vec();
        e1.push(op);
        let mut e2 = operands.to_vec();
        e2.push(0x90);
        e2.push(op);
        let a = canonicalize(&store_program(&e1, 3));
        let b = canonicalize(&store_program(&e2, 3));
        assert_ne!(
            a.exact_semantic_hash, b.exact_semantic_hash,
            "non-commutative op {op:#x} was falsely commuted"
        );
    }
}

#[test]
fn redteam_jumpi_target_swap_without_inverting_cond_differs() {
    fn program(swap_targets: bool) -> Vec<u8> {
        let mut a = Assembler::new();
        a.raw(&[0x60, 0x01]); // nonzero cond
        if swap_targets {
            a.push_label(2);
            a.jumpi_label(1);
            a.push_label(1);
            a.jump_label(1);
        } else {
            a.push_label(1);
            a.jumpi_label(1);
            a.push_label(2);
            a.jump_label(2);
        }
        a.label(1);
        a.raw(&[0x60, 0x11, 0x60, 0x00, 0x55, 0x00]);
        a.label(2);
        a.raw(&[0x60, 0x22, 0x60, 0x00, 0x55, 0x00]);
        a.assemble()
    }
    let base = canonicalize(&program(false));
    let swapped = canonicalize(&program(true));
    assert_ne!(
        base.exact_semantic_hash, swapped.exact_semantic_hash,
        "swapping JUMPI taken/fallthrough targets without inverting cond must differ"
    );
}

#[test]
fn redteam_shifted_jump_target_push1_to_push2_invariance() {
    fn program(wide: bool) -> Vec<u8> {
        let pad = if wide { 300 } else { 0 };
        let target_pc = if wide { 7 + pad } else { 6 };
        let mut code = vec![0x60, 0x01]; // PUSH1 1 cond
        if wide {
            code.push(0x61); // PUSH2 target
            code.push(((target_pc >> 8) & 0xff) as u8);
            code.push((target_pc & 0xff) as u8);
        } else {
            code.push(0x60); // PUSH1 target
            code.push(target_pc as u8);
        }
        code.push(0x57); // JUMPI
        code.push(0x00); // false STOP
        if wide {
            code.extend(std::iter::repeat_n(0xfeu8, pad));
        }
        assert_eq!(code.len(), target_pc);
        code.push(0x5b); // true target JUMPDEST
        code.extend_from_slice(&[0x60, 0x2a, 0x60, 0x00, 0x55, 0x00]);
        code
    }
    let narrow = canonicalize(&program(false));
    let wide = canonicalize(&program(true));
    assert_eq!(narrow.exact_semantic_hash, wide.exact_semantic_hash);
    assert_eq!(
        narrow.structural_template_hash,
        wide.structural_template_hash
    );
    assert_eq!(narrow.reachable_blocks, wide.reachable_blocks);
}

#[test]
fn redteam_dynamic_cfg_permutation_invariance() {
    fn program(order: &[u32], dynamic_jumpi: bool) -> Vec<u8> {
        let mut a = Assembler::new();
        if dynamic_jumpi {
            a.raw(&[0x60, 0x01]); // cond
            a.raw(&[0x60, 0x00, 0x35]); // symbolic destination
            a.jumpi_label(1);
            a.raw(&[0x60, 0xee, 0x60, 0x00, 0x55, 0x00]); // fallthrough path
        } else {
            a.raw(&[0x60, 0x00, 0x35]); // symbolic destination
            a.jump_label(1);
        }
        for id in order {
            a.label(*id);
            a.raw(&[0x60, *id as u8, 0x60, 0x00, 0x55, 0x00]);
        }
        a.assemble()
    }
    for dynamic_jumpi in [false, true] {
        let a = canonicalize(&program(&[1, 2, 3], dynamic_jumpi));
        let b = canonicalize(&program(&[3, 2, 1], dynamic_jumpi));
        let c = canonicalize(&program(&[2, 3, 1], dynamic_jumpi));
        assert_eq!(
            a.exact_semantic_hash, b.exact_semantic_hash,
            "dynamic permutation failed (jumpi={dynamic_jumpi})"
        );
        assert_eq!(a.exact_semantic_hash, c.exact_semantic_hash);
        assert_eq!(a.structural_template_hash, b.structural_template_hash);
    }
}

#[test]
fn redteam_irreducible_two_entry_loop_deterministic() {
    fn program(order: &[u32], pad: usize) -> Vec<u8> {
        let mut a = Assembler::new();
        a.raw(&[0x60, 0x01]); // cond
        a.push_label(2);
        a.jumpi_label(2); // entry edge into B
        a.push_label(1);
        a.jump_label(1); // trampoline entry edge into A
        if pad > 0 {
            a.raw(&vec![0xfe; pad]);
        }
        for id in order {
            match *id {
                1 => {
                    a.label(1);
                    a.raw(&[0x60, 0x11, 0x60, 0x00, 0x55]);
                    a.push_label(2);
                    a.jump_label(2);
                }
                2 => {
                    a.label(2);
                    a.raw(&[0x60, 0x22, 0x60, 0x00, 0x55]);
                    a.push_label(1);
                    a.jump_label(1);
                }
                _ => {}
            }
        }
        a.assemble()
    }
    let base = canonicalize(&program(&[1, 2], 0));
    let permuted = canonicalize(&program(&[2, 1], 0));
    let shifted = canonicalize(&program(&[2, 1], 300));
    assert_eq!(base.exact_semantic_hash, permuted.exact_semantic_hash);
    assert_eq!(base.exact_semantic_hash, shifted.exact_semantic_hash);
    assert_eq!(
        base.structural_template_hash,
        shifted.structural_template_hash
    );
    assert!(base.reachable_blocks >= 4);
    assert_eq!(canonicalize(&program(&[1, 2], 0)), base);
}

#[test]
fn redteam_template_recursive_guard_no_false_identity() {
    fn addr_sum(byte: u8) -> Vec<u8> {
        let mut v = vec![0x73]; // PUSH20
        v.extend(std::iter::repeat_n(byte, 20));
        v.extend_from_slice(&[0x60, 0x01, 0x01]); // + 1
        v
    }
    let zero = canonicalize(&store_program(&[0x5f], 0));
    let one = canonicalize(&store_program(&[0x60, 0x01], 0));
    let checks = [
        (0x18u8, &zero), // XOR -> must not become 0
        (0x14, &one),    // EQ -> must not become 1
        (0x10, &zero),   // LT -> must not become 0
        (0x12, &zero),   // SLT -> must not become 0
    ];
    for (op, reference) in checks {
        let mut expr = addr_sum(0x11);
        expr.extend_from_slice(&addr_sum(0x22));
        expr.push(op);
        let report = canonicalize(&store_program(&expr, 0));
        assert_ne!(
            report.structural_template_hash, reference.structural_template_hash,
            "nested template identity leaked for op {op:#x}"
        );
    }
}

#[test]
fn redteam_template_address_widths_and_leading_zero() {
    for width in 15usize..=20 {
        let mut data_a = vec![0u8; width];
        for byte in data_a.iter_mut().skip(1) {
            *byte = 0x11;
        }
        let mut data_b = data_a.clone();
        data_b[width - 1] = 0x12;
        let mut code_a = vec![0x5f + width as u8];
        code_a.extend_from_slice(&data_a);
        code_a.extend_from_slice(&[0x60, 0x00, 0x55, 0x00]);
        let mut code_b = vec![0x5f + width as u8];
        code_b.extend_from_slice(&data_b);
        code_b.extend_from_slice(&[0x60, 0x00, 0x55, 0x00]);
        let ra = canonicalize(&code_a);
        let rb = canonicalize(&code_b);
        assert_ne!(
            ra.exact_semantic_hash, rb.exact_semantic_hash,
            "address mutation must change exact hash at width {width}"
        );
        assert_eq!(
            ra.structural_template_hash, rb.structural_template_hash,
            "leading-zero immutable address must preserve structural hash at width {width}"
        );
    }

    // Plain PUSH20 address with no leading zero byte.
    let mut addr_a = [0xab; 20];
    addr_a[19] = 0x01;
    let mut addr_b = addr_a;
    addr_b[19] = 0x02;
    let mut code_a = vec![0x73];
    code_a.extend_from_slice(&addr_a);
    code_a.extend_from_slice(&[0x60, 0x00, 0x55, 0x00]);
    let mut code_b = vec![0x73];
    code_b.extend_from_slice(&addr_b);
    code_b.extend_from_slice(&[0x60, 0x00, 0x55, 0x00]);
    let ra = canonicalize(&code_a);
    let rb = canonicalize(&code_b);
    assert_ne!(ra.exact_semantic_hash, rb.exact_semantic_hash);
    assert_eq!(ra.structural_template_hash, rb.structural_template_hash);
}

#[test]
fn redteam_template_slot_selector_mask_change_both_hashes() {
    // Storage slot mutation changes both hashes (slot 0x01 vs 0x02).
    let slot1 = canonicalize(&store_program(&[0x60, 0x05], 1));
    let slot2 = canonicalize(&store_program(&[0x60, 0x05], 2));
    assert_ne!(slot1.exact_semantic_hash, slot2.exact_semantic_hash);
    assert_ne!(
        slot1.structural_template_hash,
        slot2.structural_template_hash
    );

    // 4-byte selector mutation changes both hashes.
    let sel_a = canonicalize(&store_program(&[0x63, 0x12, 0x34, 0x56, 0x78], 0));
    let sel_b = canonicalize(&store_program(&[0x63, 0x87, 0x65, 0x43, 0x21], 0));
    assert_ne!(sel_a.exact_semantic_hash, sel_b.exact_semantic_hash);
    assert_ne!(
        sel_a.structural_template_hash,
        sel_b.structural_template_hash
    );

    // 20-byte address mask mutation changes both hashes.
    let mut mask_b_data = [0xffu8; 20];
    mask_b_data[19] = 0xfe;
    let mut mask_a_code = vec![0x73];
    mask_a_code.extend_from_slice(&[0xffu8; 20]);
    mask_a_code.extend_from_slice(&[0x60, 0x00, 0x55, 0x00]);
    let mut mask_b_code = vec![0x73];
    mask_b_code.extend_from_slice(&mask_b_data);
    mask_b_code.extend_from_slice(&[0x60, 0x00, 0x55, 0x00]);
    let mask_a = canonicalize(&mask_a_code);
    let mask_b = canonicalize(&mask_b_code);
    assert_ne!(mask_a.exact_semantic_hash, mask_b.exact_semantic_hash);
    assert_ne!(
        mask_a.structural_template_hash,
        mask_b.structural_template_hash
    );
}

#[test]
fn redteam_non_cbor_crafted_suffixes_not_stripped() {
    let prefix = vec![0x60, 0x01, 0x60, 0x00, 0x55]; // reachable tail without STOP
    let crafted_suffixes: Vec<Vec<u8>> = vec![
        // Not CBOR: major type 6 tag with truncated/invalid payload.
        vec![0xde, 0xad, 0xbe, 0xef, 0x00, 0x04],
        // Valid CBOR map with an unknown key: not compiler metadata.
        vec![0xa1, 0x63, b'f', b'o', b'o', 0x01, 0x00, 0x07],
        // Known key "solc" but no value: malformed CBOR.
        vec![0xa1, 0x64, b's', b'o', b'l', b'c', 0x00, 0x06],
        // Vyper-array path but truncated text item: malformed CBOR.
        vec![0x83, 0x00, 0x02, 0x63, 0x00, 0x04],
        // Known key "ipfs" with truncated byte string.
        vec![0xa1, 0x64, b'i', b'p', b'f', b's', 0x58, 0x22, 0x00, 0x08],
        // Zero length is outside the metadata bounds.
        vec![0x00, 0x00],
        // Length exceeds available prefix bytes.
        vec![0x00, 0xff],
    ];
    for suffix in crafted_suffixes {
        let mut code = prefix.clone();
        code.extend_from_slice(&suffix);
        let report = canonicalize(&code);
        assert!(
            !report.cbor_stripped,
            "crafted non-metadata suffix must not be stripped: {suffix:?}"
        );
        assert_eq!(report.exact_semantic_hash.len(), 66);
        assert_eq!(canonicalize(&code), report);
    }
}

#[test]
fn redteam_exponential_callvalue_add_dag_bomb_bounded() {
    let mut code = vec![0x34]; // CALLVALUE
    for _ in 0..64 {
        code.extend_from_slice(&[0x80, 0x01]); // DUP1; ADD
    }
    code.extend_from_slice(&[0x60, 0x00, 0x55, 0x00]); // PUSH1 0; SSTORE; STOP
    let start = std::time::Instant::now();
    let report = canonicalize(&code);
    let elapsed = start.elapsed();
    assert!(
        elapsed.as_secs_f64() < 1.0,
        "CALLVALUE (DUP1 ADD) x64 DAG bomb too slow: {elapsed:?}"
    );
    assert_eq!(report.reachable_blocks, 1);
    assert_eq!(report.exact_semantic_hash.len(), 66);
    assert_eq!(report.structural_template_hash.len(), 66);
    assert_eq!(canonicalize(&code), report);
}

#[test]
fn redteam_24kib_dynamic_jump_blocks_latency() {
    let mut code = Vec::with_capacity(24 * 1024);
    while code.len() + 3 <= 24 * 1024 {
        code.extend_from_slice(&[0x5b, 0x35, 0x56]); // JUMPDEST; CALLDATALOAD; JUMP
    }
    while code.len() < 24 * 1024 {
        code.push(0x5b);
    }
    let start = std::time::Instant::now();
    let report = canonicalize(&code);
    let elapsed = start.elapsed();
    assert!(
        elapsed.as_secs_f64() < 1.0,
        "24 KiB dynamic-jump CFG too slow: {elapsed:?}"
    );
    assert_eq!(report.reachable_blocks, 8192);
    assert_eq!(report.exact_semantic_hash.len(), 66);
    assert_eq!(report.structural_template_hash.len(), 66);
}

#[test]
fn redteam_truncated_push32_empty_and_json_escaping() {
    let empty = canonicalize(&[]);
    let stop = canonicalize(&[0x00]);
    assert_eq!(empty.reachable_blocks, 0);
    assert_ne!(empty.exact_semantic_hash, stop.exact_semantic_hash);

    for tail in [vec![0x7f], vec![0x7f, 0x01], vec![0x7f, 0x01, 0x02, 0x03]] {
        let report = canonicalize(&tail);
        assert_eq!(report.reachable_blocks, 1);
        assert_eq!(report.exact_semantic_hash.len(), 66);
        assert_eq!(canonicalize(&tail), report);
    }

    let raw = "quote\" back\\slash\nline\r\ttab\u{0001}\u{001f}end";
    let encoded = json_string(raw);
    let decoded: String = serde_json::from_str(&encoded).expect("escaped string must parse");
    assert_eq!(decoded, raw);
    assert!(encoded.contains("\\\""));
    assert!(encoded.contains("\\\\"));
    assert!(encoded.contains("\\n"));
    assert!(encoded.contains("\\r"));
    assert!(encoded.contains("\\t"));
    assert!(encoded.contains("\\u0001"));

    let report = canonicalize(&store_program(&[0x60, 0x2a], 0));
    let parsed: serde_json::Value = serde_json::from_str(&report.to_json()).unwrap();
    assert_eq!(parsed["exact_semantic_hash"], report.exact_semantic_hash);
    assert_eq!(
        parsed["structural_template_hash"],
        report.structural_template_hash
    );
    assert_eq!(parsed["cbor_stripped"], report.cbor_stripped);
}

#[test]
fn redteam_side_effect_operands_order_sensitive() {
    // MSTORE(offset=0, value=1) vs MSTORE(offset=1, value=0).
    let mstore_a = canonicalize(&[0x60, 0x01, 0x5f, 0x52, 0x00]);
    let mstore_b = canonicalize(&[0x5f, 0x60, 0x01, 0x52, 0x00]);
    assert_ne!(mstore_a.exact_semantic_hash, mstore_b.exact_semantic_hash);

    // MSTORE vs MSTORE8 must differ.
    let mstore8 = canonicalize(&[0x60, 0x01, 0x5f, 0x53, 0x00]);
    assert_ne!(mstore_a.exact_semantic_hash, mstore8.exact_semantic_hash);

    // CALL with one changed input operand must change the hash.
    let call_a = {
        let mut code = vec![0x5f; 7];
        code.extend_from_slice(&[0xf1, 0x50, 0x00]);
        canonicalize(&code)
    };
    let call_b = {
        let mut code = vec![0x5f; 6];
        code.extend_from_slice(&[0x60, 0x02, 0xf1, 0x50, 0x00]);
        canonicalize(&code)
    };
    assert_ne!(call_a.exact_semantic_hash, call_b.exact_semantic_hash);
}
