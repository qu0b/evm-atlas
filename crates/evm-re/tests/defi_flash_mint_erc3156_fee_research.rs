//! Standalone, deterministic, offline Stage-3 bytecode security analyzer for
//! ERC-3156 flash lenders, flash minters and flash borrowers.
//!
//! This test binary intentionally does not call `evm_re::analyze` on adversarial
//! bytecode. It contains its own decoder, CFG builder, bounded symbolic stack /
//! memory simulator, guard-dominance analysis, Keccak-256, and deterministic JSON
//! report serializer.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::time::Instant;

// ---------------------------------------------------------------------------
// Self-contained Keccak-256 and canonical ERC-3156 selectors
// ---------------------------------------------------------------------------

fn keccak_f1600(a: &mut [u64; 25]) {
    const RC: [u64; 24] = [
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
    const ROT: [[u32; 5]; 5] = [
        [0, 36, 3, 41, 18],
        [1, 44, 10, 45, 2],
        [62, 6, 43, 15, 61],
        [28, 55, 25, 21, 56],
        [27, 20, 39, 8, 14],
    ];
    for &rc in &RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for x in 0..5 {
            for y in 0..5 {
                a[x + 5 * y] ^= d[x];
            }
        }
        let mut b = [0u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                let n = ROT[x][y];
                let v = if n == 0 {
                    a[x + 5 * y]
                } else {
                    a[x + 5 * y].rotate_left(n)
                };
                b[y + 5 * ((2 * x + 3 * y) % 5)] = v;
            }
        }
        for x in 0..5 {
            for y in 0..5 {
                a[x + 5 * y] = b[x + 5 * y] ^ ((!b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);
            }
        }
        a[0] ^= rc;
    }
}

fn keccak256(data: &[u8]) -> [u8; 32] {
    const RATE: usize = 136;
    let mut state = [0u64; 25];
    let mut padded = Vec::with_capacity(data.len() + RATE);
    padded.extend_from_slice(data);
    padded.push(0x01);
    while padded.len() % RATE != 0 {
        padded.push(0x00);
    }
    if let Some(last) = padded.last_mut() {
        *last ^= 0x80;
    }
    for chunk in padded.chunks(RATE) {
        for i in 0..RATE / 8 {
            let mut lane = [0u8; 8];
            lane.copy_from_slice(&chunk[i * 8..i * 8 + 8]);
            state[i] ^= u64::from_le_bytes(lane);
        }
        keccak_f1600(&mut state);
    }
    let mut out = [0u8; 32];
    for (i, lane) in state.iter().take(4).enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&lane.to_le_bytes());
    }
    out
}

fn selector_of(signature: &str) -> [u8; 4] {
    let h = keccak256(signature.as_bytes());
    [h[0], h[1], h[2], h[3]]
}

fn hex_of(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn hex0x(bytes: &[u8]) -> String {
    format!("0x{}", hex_of(bytes))
}

const SEL_FLASH_LOAN: [u8; 4] = [0x5c, 0xff, 0xe9, 0xde];
const SEL_MAX_FLASH_LOAN: [u8; 4] = [0x61, 0x32, 0x55, 0xab];
const SEL_FLASH_FEE: [u8; 4] = [0xd9, 0xd9, 0x8c, 0xe4];
const SEL_ON_FLASH_LOAN: [u8; 4] = [0x23, 0xe3, 0x0c, 0x8b];
const SEL_TRANSFER: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];
const SEL_TRANSFER_FROM: [u8; 4] = [0x23, 0xb8, 0x72, 0xdd];
const SEL_BALANCE_OF: [u8; 4] = [0x70, 0xa0, 0x82, 0x31];
const CALLBACK_SUCCESS: [u8; 32] = [
    0x43, 0x91, 0x48, 0xf0, 0xbb, 0xc6, 0x82, 0xca, 0x07, 0x9e, 0x46, 0xd6, 0xe2, 0xc2, 0xf0, 0xc1,
    0xe3, 0xb8, 0x20, 0xf1, 0xa2, 0x91, 0xb0, 0x69, 0xd8, 0x88, 0x2a, 0xbf, 0x8c, 0xf1, 0x8d, 0xd9,
];

// ---------------------------------------------------------------------------
// Minimal 256-bit word and symbolic expression domain
// ---------------------------------------------------------------------------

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
            let c = self.0[i].cmp(&other.0[i]);
            if c != std::cmp::Ordering::Equal {
                return c;
            }
        }
        std::cmp::Ordering::Equal
    }
}

impl U256 {
    const ZERO: Self = Self([0, 0, 0, 0]);

    fn from_u64(v: u64) -> Self {
        Self([v, 0, 0, 0])
    }

    fn is_zero(&self) -> bool {
        self.0 == [0, 0, 0, 0]
    }

    fn to_u64(self) -> Option<u64> {
        if self.0[1] == 0 && self.0[2] == 0 && self.0[3] == 0 {
            Some(self.0[0])
        } else {
            None
        }
    }

    fn is_max(&self) -> bool {
        self.0 == [u64::MAX; 4]
    }

    fn from_be_bytes(bytes: &[u8]) -> Self {
        let mut buf = [0u8; 32];
        let take = bytes.len().min(32);
        let src = &bytes[bytes.len() - take..];
        buf[32 - take..].copy_from_slice(src);
        let mut limbs = [0u64; 4];
        for (chunk, slot) in buf.chunks_exact(8).rev().zip(limbs.iter_mut()) {
            let mut v = 0u64;
            for &b in chunk {
                v = (v << 8) | u64::from(b);
            }
            *slot = v;
        }
        Self(limbs)
    }

    fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (chunk, limb) in out.chunks_exact_mut(8).zip(self.0.iter().rev()) {
            chunk.copy_from_slice(&limb.to_be_bytes());
        }
        out
    }

    fn bit(&self, i: usize) -> bool {
        ((self.0[i / 64] >> (i % 64)) & 1) != 0
    }

    fn add(self, rhs: Self) -> Self {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for ((a, b), slot) in self.0.iter().zip(rhs.0.iter()).zip(out.iter_mut()) {
            let sum = u128::from(*a) + u128::from(*b) + carry;
            *slot = sum as u64;
            carry = sum >> 64;
        }
        Self(out)
    }

    fn sub(self, rhs: Self) -> Self {
        let mut out = [0u64; 4];
        let mut borrow = 0u64;
        for ((a, b), slot) in self.0.iter().zip(rhs.0.iter()).zip(out.iter_mut()) {
            let (d1, b1) = a.overflowing_sub(*b);
            let (d2, b2) = d1.overflowing_sub(borrow);
            *slot = d2;
            borrow = u64::from(b1) + u64::from(b2);
        }
        Self(out)
    }

    fn mul(self, rhs: Self) -> Self {
        let mut out = [0u64; 4];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..(4 - i) {
                let k = i + j;
                let prod =
                    u128::from(self.0[i]) * u128::from(rhs.0[j]) + u128::from(out[k]) + carry;
                out[k] = prod as u64;
                carry = prod >> 64;
            }
        }
        Self(out)
    }

    fn div_rem(self, rhs: Self) -> (Self, Self) {
        if rhs.is_zero() {
            return (Self::ZERO, Self::ZERO);
        }
        let mut q = Self::ZERO;
        let mut r = Self::ZERO;
        for i in (0..256).rev() {
            r = r.shl(1);
            if self.bit(i) {
                r.0[0] |= 1;
            }
            if r >= rhs {
                r = r.sub(rhs);
                q.0[i / 64] |= 1u64 << (i % 64);
            }
        }
        (q, r)
    }

    fn div(self, rhs: Self) -> Self {
        self.div_rem(rhs).0
    }

    fn rem(self, rhs: Self) -> Self {
        self.div_rem(rhs).1
    }

    fn shl(self, shift: u32) -> Self {
        if shift >= 256 {
            return Self::ZERO;
        }
        let words = (shift / 64) as usize;
        let bits = shift % 64;
        let mut out = [0u64; 4];
        for (i, slot) in out.iter_mut().enumerate() {
            if i < words {
                continue;
            }
            let src = i - words;
            let mut v = self.0[src] << bits;
            if bits != 0 && src > 0 {
                v |= self.0[src - 1] >> (64 - bits);
            }
            *slot = v;
        }
        Self(out)
    }

    fn shr(self, shift: u32) -> Self {
        if shift >= 256 {
            return Self::ZERO;
        }
        let words = (shift / 64) as usize;
        let bits = shift % 64;
        let mut out = [0u64; 4];
        for (i, slot) in out.iter_mut().enumerate() {
            let src = i + words;
            if src >= 4 {
                continue;
            }
            let mut v = self.0[src] >> bits;
            if bits != 0 && src + 1 < 4 {
                v |= self.0[src + 1] << (64 - bits);
            }
            *slot = v;
        }
        Self(out)
    }

    fn bit_and(self, rhs: Self) -> Self {
        Self([
            self.0[0] & rhs.0[0],
            self.0[1] & rhs.0[1],
            self.0[2] & rhs.0[2],
            self.0[3] & rhs.0[3],
        ])
    }

    fn bit_or(self, rhs: Self) -> Self {
        Self([
            self.0[0] | rhs.0[0],
            self.0[1] | rhs.0[1],
            self.0[2] | rhs.0[2],
            self.0[3] | rhs.0[3],
        ])
    }

    fn bit_xor(self, rhs: Self) -> Self {
        Self([
            self.0[0] ^ rhs.0[0],
            self.0[1] ^ rhs.0[1],
            self.0[2] ^ rhs.0[2],
            self.0[3] ^ rhs.0[3],
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Sym {
    Const(U256),
    Unknown,
    Caller,
    Origin,
    Address,
    CallValue,
    CalldataSize,
    CalldataSelector,
    CalldataWord(u64),
    CalldataLoad(Box<Sym>),
    Storage(Box<Sym>),
    CallSuccess(usize),
    ReturnWord(usize),
    RetSize(usize),
    Add(Box<Sym>, Box<Sym>),
    Sub(Box<Sym>, Box<Sym>),
    Mul(Box<Sym>, Box<Sym>),
    Div(Box<Sym>, Box<Sym>),
    Mod(Box<Sym>, Box<Sym>),
    Lt(Box<Sym>, Box<Sym>),
    Gt(Box<Sym>, Box<Sym>),
    Eq(Box<Sym>, Box<Sym>),
    And(Box<Sym>, Box<Sym>),
    Or(Box<Sym>, Box<Sym>),
    Xor(Box<Sym>, Box<Sym>),
    IsZero(Box<Sym>),
    Shl(Box<Sym>, Box<Sym>),
    Shr(Box<Sym>, Box<Sym>),
    Opaque(u8),
}

const MAX_SYM_NODES: usize = 128;

fn sym_size_capped(s: &Sym, cap: usize) -> usize {
    match s {
        Sym::Add(a, b)
        | Sym::Sub(a, b)
        | Sym::Mul(a, b)
        | Sym::Div(a, b)
        | Sym::Mod(a, b)
        | Sym::Lt(a, b)
        | Sym::Gt(a, b)
        | Sym::Eq(a, b)
        | Sym::And(a, b)
        | Sym::Or(a, b)
        | Sym::Xor(a, b)
        | Sym::Shl(a, b)
        | Sym::Shr(a, b) => {
            let sa = sym_size_capped(a, cap);
            if sa >= cap {
                return cap;
            }
            let sb = sym_size_capped(b, cap - sa);
            (1 + sa + sb).min(cap)
        }
        Sym::IsZero(a) | Sym::CalldataLoad(a) | Sym::Storage(a) => {
            (1 + sym_size_capped(a, cap)).min(cap)
        }
        _ => 1,
    }
}

fn sym_within_budget(a: &Sym, b: &Sym) -> bool {
    let sa = sym_size_capped(a, MAX_SYM_NODES);
    sa.saturating_add(sym_size_capped(b, MAX_SYM_NODES)) <= MAX_SYM_NODES
}

fn const_is_zero(s: &Sym) -> bool {
    matches!(s, Sym::Const(v) if v.is_zero())
}

fn const_is_one(s: &Sym) -> bool {
    matches!(s, Sym::Const(v) if v.to_u64() == Some(1))
}

fn const_val(s: &Sym) -> Option<U256> {
    if let Sym::Const(v) = s {
        Some(*v)
    } else {
        None
    }
}

fn is_const_u64(s: &Sym, expected: u64) -> bool {
    const_val(s).and_then(|v| v.to_u64()) == Some(expected)
}

fn sym_add(a: Sym, b: Sym) -> Sym {
    if let (Some(x), Some(y)) = (const_val(&a), const_val(&b)) {
        return Sym::Const(x.add(y));
    }
    if const_is_zero(&a) {
        return b;
    }
    if const_is_zero(&b) {
        return a;
    }
    let (a, b) = if a <= b { (a, b) } else { (b, a) };
    if !sym_within_budget(&a, &b) {
        return Sym::Opaque(0x01);
    }
    Sym::Add(Box::new(a), Box::new(b))
}

fn sym_sub(a: Sym, b: Sym) -> Sym {
    if let (Some(x), Some(y)) = (const_val(&a), const_val(&b)) {
        return Sym::Const(x.sub(y));
    }
    if const_is_zero(&b) {
        return a;
    }
    if a == b {
        return Sym::Const(U256::ZERO);
    }
    if !sym_within_budget(&a, &b) {
        return Sym::Opaque(0x03);
    }
    Sym::Sub(Box::new(a), Box::new(b))
}

fn sym_mul(a: Sym, b: Sym) -> Sym {
    if let (Some(x), Some(y)) = (const_val(&a), const_val(&b)) {
        return Sym::Const(x.mul(y));
    }
    if const_is_zero(&a) || const_is_zero(&b) {
        return Sym::Const(U256::ZERO);
    }
    if const_is_one(&a) {
        return b;
    }
    if const_is_one(&b) {
        return a;
    }
    let (a, b) = if a <= b { (a, b) } else { (b, a) };
    if !sym_within_budget(&a, &b) {
        return Sym::Opaque(0x02);
    }
    Sym::Mul(Box::new(a), Box::new(b))
}

fn sym_div(a: Sym, b: Sym) -> Sym {
    if let (Some(x), Some(y)) = (const_val(&a), const_val(&b)) {
        return Sym::Const(x.div(y));
    }
    if const_is_zero(&b) || const_is_zero(&a) {
        return Sym::Const(U256::ZERO);
    }
    if const_is_one(&b) {
        return a;
    }
    if !sym_within_budget(&a, &b) {
        return Sym::Opaque(0x04);
    }
    Sym::Div(Box::new(a), Box::new(b))
}

fn sym_mod(a: Sym, b: Sym) -> Sym {
    if let (Some(x), Some(y)) = (const_val(&a), const_val(&b)) {
        return Sym::Const(x.rem(y));
    }
    if const_is_zero(&b) || const_is_zero(&a) {
        return Sym::Const(U256::ZERO);
    }
    if !sym_within_budget(&a, &b) {
        return Sym::Opaque(0x06);
    }
    Sym::Mod(Box::new(a), Box::new(b))
}

fn sym_lt(a: Sym, b: Sym) -> Sym {
    if let (Some(x), Some(y)) = (const_val(&a), const_val(&b)) {
        return Sym::Const(U256::from_u64(u64::from(x < y)));
    }
    if a == b {
        return Sym::Const(U256::ZERO);
    }
    if !sym_within_budget(&a, &b) {
        return Sym::Opaque(0x10);
    }
    Sym::Lt(Box::new(a), Box::new(b))
}

fn sym_gt(a: Sym, b: Sym) -> Sym {
    if let (Some(x), Some(y)) = (const_val(&a), const_val(&b)) {
        return Sym::Const(U256::from_u64(u64::from(x > y)));
    }
    if a == b {
        return Sym::Const(U256::ZERO);
    }
    if !sym_within_budget(&a, &b) {
        return Sym::Opaque(0x11);
    }
    Sym::Gt(Box::new(a), Box::new(b))
}

fn sym_eq(a: Sym, b: Sym) -> Sym {
    if let (Some(x), Some(y)) = (const_val(&a), const_val(&b)) {
        return Sym::Const(U256::from_u64(u64::from(x == y)));
    }
    if a == b {
        return Sym::Const(U256::from_u64(1));
    }
    let (a, b) = if a <= b { (a, b) } else { (b, a) };
    if !sym_within_budget(&a, &b) {
        return Sym::Opaque(0x14);
    }
    Sym::Eq(Box::new(a), Box::new(b))
}

fn sym_iszero(a: Sym) -> Sym {
    if let Some(v) = const_val(&a) {
        return Sym::Const(U256::from_u64(u64::from(v.is_zero())));
    }
    Sym::IsZero(Box::new(a))
}

fn sym_and(a: Sym, b: Sym) -> Sym {
    if let (Some(x), Some(y)) = (const_val(&a), const_val(&b)) {
        return Sym::Const(x.bit_and(y));
    }
    if const_is_zero(&a) || const_is_zero(&b) {
        return Sym::Const(U256::ZERO);
    }
    let (a, b) = if a <= b { (a, b) } else { (b, a) };
    if !sym_within_budget(&a, &b) {
        return Sym::Opaque(0x16);
    }
    Sym::And(Box::new(a), Box::new(b))
}

fn sym_or(a: Sym, b: Sym) -> Sym {
    if let (Some(x), Some(y)) = (const_val(&a), const_val(&b)) {
        return Sym::Const(x.bit_or(y));
    }
    let (a, b) = if a <= b { (a, b) } else { (b, a) };
    if !sym_within_budget(&a, &b) {
        return Sym::Opaque(0x17);
    }
    Sym::Or(Box::new(a), Box::new(b))
}

fn sym_xor(a: Sym, b: Sym) -> Sym {
    if let (Some(x), Some(y)) = (const_val(&a), const_val(&b)) {
        return Sym::Const(x.bit_xor(y));
    }
    if a == b {
        return Sym::Const(U256::ZERO);
    }
    let (a, b) = if a <= b { (a, b) } else { (b, a) };
    if !sym_within_budget(&a, &b) {
        return Sym::Opaque(0x18);
    }
    Sym::Xor(Box::new(a), Box::new(b))
}

fn sym_shl(value: Sym, shift: Sym) -> Sym {
    if let (Some(v), Some(s)) = (const_val(&value), const_val(&shift)) {
        let sh = s.to_u64().unwrap_or(256).min(256) as u32;
        return Sym::Const(v.shl(sh));
    }
    if const_is_zero(&shift) || const_is_zero(&value) {
        return value;
    }
    if let Some(s) = const_val(&shift).and_then(|v| v.to_u64())
        && s >= 256
    {
        return Sym::Const(U256::ZERO);
    }
    if !sym_within_budget(&value, &shift) {
        return Sym::Opaque(0x1b);
    }
    Sym::Shl(Box::new(value), Box::new(shift))
}

fn sym_shr(value: Sym, shift: Sym) -> Sym {
    if let (Some(v), Some(s)) = (const_val(&value), const_val(&shift)) {
        let sh = s.to_u64().unwrap_or(256).min(256) as u32;
        return Sym::Const(v.shr(sh));
    }
    if const_is_zero(&shift) || const_is_zero(&value) {
        return value;
    }
    if let (Sym::CalldataWord(0), Some(s)) = (&value, const_val(&shift))
        && s.to_u64() == Some(224)
    {
        return Sym::CalldataSelector;
    }
    if let Some(s) = const_val(&shift).and_then(|v| v.to_u64())
        && s >= 256
    {
        return Sym::Const(U256::ZERO);
    }
    if !sym_within_budget(&value, &shift) {
        return Sym::Opaque(0x1c);
    }
    Sym::Shr(Box::new(value), Box::new(shift))
}

fn sym_calldataload(offset: Sym) -> Sym {
    if let Some(v) = const_val(&offset)
        && let Some(off) = v.to_u64()
    {
        return Sym::CalldataWord(off);
    }
    Sym::CalldataLoad(Box::new(offset))
}

fn contains_actor(expr: &Sym, actor: &Sym) -> bool {
    if expr == actor {
        return true;
    }
    match expr {
        Sym::Add(a, b)
        | Sym::Sub(a, b)
        | Sym::Mul(a, b)
        | Sym::Div(a, b)
        | Sym::Mod(a, b)
        | Sym::Lt(a, b)
        | Sym::Gt(a, b)
        | Sym::Eq(a, b)
        | Sym::And(a, b)
        | Sym::Or(a, b)
        | Sym::Xor(a, b)
        | Sym::Shl(a, b)
        | Sym::Shr(a, b) => contains_actor(a, actor) || contains_actor(b, actor),
        Sym::IsZero(a) | Sym::CalldataLoad(a) | Sym::Storage(a) => contains_actor(a, actor),
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Scratch memory and bounded symbolic execution state
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Memory {
    bytes: BTreeMap<u64, u8>,
    words: BTreeMap<u64, Sym>,
}

const MAX_MEM_BYTES: usize = 8192;
const MAX_MEM_WORDS: usize = 256;

impl Memory {
    fn clear_range(&mut self, off: u64, len: u64) {
        let Some(end) = off.checked_add(len) else {
            return;
        };
        self.bytes.retain(|k, _| *k < off || *k >= end);
        self.words
            .retain(|k, _| k.saturating_add(32) <= off || *k >= end);
    }

    fn write_word(&mut self, off: u64, sym: Sym) {
        if off.checked_add(32).is_none() {
            return;
        }
        self.clear_range(off, 32);
        if let Sym::Const(v) = &sym {
            let b = v.to_be_bytes();
            for (i, byte) in b.iter().enumerate() {
                if let Some(pos) = off.checked_add(i as u64) {
                    self.bytes.insert(pos, *byte);
                }
            }
        } else {
            self.words.insert(off, sym);
        }
        if self.bytes.len() > MAX_MEM_BYTES || self.words.len() > MAX_MEM_WORDS {
            self.bytes.clear();
            self.words.clear();
        }
    }

    fn write_byte(&mut self, off: u64, b: u8) {
        self.clear_range(off, 1);
        self.bytes.insert(off, b);
    }

    fn read_word(&self, off: u64) -> Sym {
        if let Some(v) = self.words.get(&off) {
            return v.clone();
        }
        if off.checked_add(32).is_none() {
            return Sym::Unknown;
        }
        let mut buf = [0u8; 32];
        let mut any = false;
        for (i, slot) in buf.iter_mut().enumerate() {
            if let Some(pos) = off.checked_add(i as u64)
                && let Some(b) = self.bytes.get(&pos)
            {
                *slot = *b;
                any = true;
            }
        }
        if any {
            Sym::Const(U256::from_be_bytes(&buf))
        } else {
            Sym::Unknown
        }
    }

    fn read_selector(&self, off: u64) -> Option<[u8; 4]> {
        let mut out = [0u8; 4];
        let mut any = false;
        for (i, slot) in out.iter_mut().enumerate() {
            if let Some(pos) = off.checked_add(i as u64)
                && let Some(b) = self.bytes.get(&pos)
            {
                *slot = *b;
                any = true;
            }
        }
        if any { Some(out) } else { None }
    }

    fn merge_with(&self, other: &Self) -> Self {
        let mut out = Memory::default();
        for (k, v) in &self.bytes {
            if other.bytes.get(k) == Some(v) {
                out.bytes.insert(*k, *v);
            }
        }
        for (k, v) in &self.words {
            if other.words.get(k) == Some(v) {
                out.words.insert(*k, v.clone());
            }
        }
        out
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct State {
    stack: Vec<Sym>,
    mem: Memory,
    last_call: Option<usize>,
}

impl State {
    fn pop(&mut self) -> Sym {
        self.stack.pop().unwrap_or(Sym::Unknown)
    }

    fn merge_with(&self, other: &Self) -> Self {
        let height = self.stack.len().max(other.stack.len());
        let mut stack = Vec::with_capacity(height);
        for i in 0..height {
            let a = self
                .stack
                .len()
                .checked_sub(height - i)
                .and_then(|idx| self.stack.get(idx));
            let b = other
                .stack
                .len()
                .checked_sub(height - i)
                .and_then(|idx| other.stack.get(idx));
            match (a, b) {
                (Some(x), Some(y)) if x == y => stack.push(x.clone()),
                _ => stack.push(Sym::Unknown),
            }
        }
        Self {
            stack,
            mem: self.mem.merge_with(&other.mem),
            last_call: if self.last_call == other.last_call {
                self.last_call
            } else {
                None
            },
        }
    }
}

// ---------------------------------------------------------------------------
// Decoder, metadata stripping, CFG construction and selector discovery
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Insn {
    pc: usize,
    op: u8,
    imm: Vec<u8>,
}

impl Insn {
    fn push_u256(&self) -> Option<U256> {
        if (0x60..=0x7f).contains(&self.op) {
            Some(U256::from_be_bytes(&self.imm))
        } else if self.op == 0x5f {
            Some(U256::ZERO)
        } else {
            None
        }
    }

    fn push_usize(&self) -> Option<usize> {
        self.push_u256()
            .and_then(|v| v.to_u64())
            .and_then(|v| usize::try_from(v).ok())
    }
}

fn strip_cbor_metadata(raw: &[u8]) -> Vec<u8> {
    if raw.len() < 2 {
        return raw.to_vec();
    }
    let len = ((raw[raw.len() - 2] as usize) << 8) | raw[raw.len() - 1] as usize;
    if len == 0 || len + 2 > raw.len() {
        return raw.to_vec();
    }
    let start = raw.len() - 2 - len;
    let meta = &raw[start..raw.len() - 2];
    if !meta.is_empty() && (meta[0] & 0xe0) == 0xa0 {
        raw[..start].to_vec()
    } else {
        raw.to_vec()
    }
}

fn decode_insns(code: &[u8]) -> Vec<Insn> {
    let mut out = Vec::new();
    let mut pc = 0usize;
    while pc < code.len() {
        let op = code[pc];
        let imm_len = if op == 0x5f {
            0
        } else if (0x60..=0x7f).contains(&op) {
            (op - 0x5f) as usize
        } else {
            0
        };
        let end = (pc + 1 + imm_len).min(code.len());
        let imm = if imm_len > 0 {
            code[pc + 1..end].to_vec()
        } else {
            Vec::new()
        };
        out.push(Insn { pc, op, imm });
        pc += 1 + imm_len;
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EdgeKind {
    Jump,
    True,
    False,
    Fallthrough,
}

#[derive(Clone, Debug)]
struct Block {
    insn_start: usize,
    insn_end: usize,
    term_op: u8,
    edges: Vec<(usize, EdgeKind)>,
}

impl Block {
    fn succ_true(&self) -> Option<usize> {
        self.edges
            .iter()
            .find(|(_, k)| *k == EdgeKind::True)
            .map(|(p, _)| *p)
    }

    fn succ_false(&self) -> Option<usize> {
        self.edges
            .iter()
            .find(|(_, k)| *k == EdgeKind::False || *k == EdgeKind::Fallthrough)
            .map(|(p, _)| *p)
    }
}

#[derive(Clone, Debug)]
struct Cfg {
    blocks: BTreeMap<usize, Block>,
    valid_jumpdests: BTreeSet<usize>,
}

impl Cfg {
    fn build(insns: &[Insn]) -> Self {
        let mut valid_jumpdests = BTreeSet::new();
        let mut leaders = BTreeSet::new();
        if !insns.is_empty() {
            leaders.insert(0usize);
        }
        for (idx, insn) in insns.iter().enumerate() {
            if insn.op == 0x5b {
                valid_jumpdests.insert(insn.pc);
                leaders.insert(idx);
            }
            if is_terminator(insn.op) && idx + 1 < insns.len() {
                leaders.insert(idx + 1);
            }
        }
        let leader_vec: Vec<usize> = leaders.into_iter().collect();
        let mut blocks = BTreeMap::new();
        for (i, &start_idx) in leader_vec.iter().enumerate() {
            let end_idx = leader_vec.get(i + 1).copied().unwrap_or(insns.len());
            if start_idx >= end_idx {
                continue;
            }
            let last = &insns[end_idx - 1];
            let term_op = last.op;
            let next_pc = insns.get(end_idx).map(|x| x.pc);
            let mut edges = Vec::new();
            match term_op {
                0x56 => {
                    if let Some(target) = resolve_jump_target(insns, start_idx, end_idx)
                        && valid_jumpdests.contains(&target)
                    {
                        edges.push((target, EdgeKind::Jump));
                    }
                }
                0x57 => {
                    if let Some(target) = resolve_jump_target(insns, start_idx, end_idx)
                        && valid_jumpdests.contains(&target)
                    {
                        edges.push((target, EdgeKind::True));
                    }
                    if let Some(fall) = next_pc {
                        edges.push((fall, EdgeKind::False));
                    }
                }
                0x00 | 0xf3 | 0xfd | 0xfe | 0xff => {}
                _ => {
                    if let Some(fall) = next_pc {
                        edges.push((fall, EdgeKind::Fallthrough));
                    }
                }
            }
            let start_pc = insns[start_idx].pc;
            blocks.insert(
                start_pc,
                Block {
                    insn_start: start_idx,
                    insn_end: end_idx,
                    term_op,
                    edges,
                },
            );
        }
        Self {
            blocks,
            valid_jumpdests,
        }
    }

    fn reachable_from(&self, start: usize) -> BTreeSet<usize> {
        let mut seen = BTreeSet::new();
        let mut queue = VecDeque::new();
        if self.blocks.contains_key(&start) {
            seen.insert(start);
            queue.push_back(start);
        }
        while let Some(pc) = queue.pop_front() {
            if let Some(block) = self.blocks.get(&pc) {
                for &(next, _) in &block.edges {
                    if self.blocks.contains_key(&next) && seen.insert(next) {
                        queue.push_back(next);
                    }
                }
            }
        }
        seen
    }
}

fn is_terminator(op: u8) -> bool {
    matches!(op, 0x00 | 0xf3 | 0xfd | 0xfe | 0xff | 0x56 | 0x57)
}

fn resolve_jump_target(insns: &[Insn], start_idx: usize, end_idx: usize) -> Option<usize> {
    if end_idx <= start_idx + 1 {
        return None;
    }
    let prev = &insns[end_idx - 2];
    prev.push_usize()
}

fn discover_selectors(insns: &[Insn], cfg: &Cfg) -> BTreeMap<[u8; 4], usize> {
    let mut out = BTreeMap::new();
    let reachable = cfg.reachable_from(0);
    for bpc in reachable {
        let Some(block) = cfg.blocks.get(&bpc) else {
            continue;
        };
        let mut i = block.insn_start;
        while i < block.insn_end {
            let insn = &insns[i];
            if !(0x60..=0x63).contains(&insn.op) {
                i += 1;
                continue;
            }
            let Some(v) = insn.push_u256() else {
                i += 1;
                continue;
            };
            let Some(v32) = v.to_u64().and_then(|x| u32::try_from(x).ok()) else {
                i += 1;
                continue;
            };
            let mut cursor = i + 1;
            let cmp_idx = cursor;
            if cursor >= block.insn_end {
                i += 1;
                continue;
            }
            let cmp_op = insns[cursor].op;
            if !matches!(cmp_op, 0x14 | 0x18 | 0x03) {
                i += 1;
                continue;
            }
            cursor += 1;
            let mut inverted = false;
            if cursor < block.insn_end && insns[cursor].op == 0x15 {
                inverted = true;
                cursor += 1;
            }
            if cursor + 1 >= block.insn_end {
                i += 1;
                continue;
            }
            let target_insn = &insns[cursor];
            if !(0x60..=0x7f).contains(&target_insn.op) || insns[cursor + 1].op != 0x57 {
                i += 1;
                continue;
            }
            let Some(target) = target_insn.push_usize() else {
                i += 1;
                continue;
            };
            if !cfg.valid_jumpdests.contains(&target) {
                i += 1;
                continue;
            }
            let is_eq = insns[cmp_idx].op == 0x14;
            let body = match (is_eq, inverted) {
                (true, false) => Some(target),
                (false, true) => Some(target),
                (true, true) => block.succ_false(),
                (false, false) => block.succ_false(),
            };
            if let Some(body_pc) = body {
                let sel = v32.to_be_bytes();
                out.entry(sel).or_insert(body_pc);
            }
            i += 1;
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Symbolic events, guards, dominance and function-level simulation
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct CallEvent {
    id: usize,
    pc: usize,
    block_pc: usize,
    op: u8,
    selector: Option<[u8; 4]>,
    target: Sym,
    args: Vec<Sym>,
    ret_offset: Sym,
    ret_size: Sym,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum EventData {
    SStore { slot: Sym, value: Sym },
    Call(CallEvent),
    Return { value: Sym },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Event {
    pc: usize,
    block_pc: usize,
    data: EventData,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct GuardRaw {
    pc: usize,
    block_pc: usize,
    cond: Sym,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Fact {
    Eq(Sym, Sym),
    Ne(Sym, Sym),
    Le(Sym, Sym),
    Lt(Sym, Sym),
    Ge(Sym, Sym),
    Gt(Sym, Sym),
    NonZero(Sym),
    Zero(Sym),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Guard {
    pc: usize,
    block_pc: usize,
    safe_truth: bool,
    safe_target: Option<usize>,
    unsafe_target: Option<usize>,
    facts: Vec<Fact>,
}

#[derive(Clone, Debug)]
struct DomTree {
    tin: BTreeMap<usize, u32>,
    tout: BTreeMap<usize, u32>,
}

impl DomTree {
    fn dominates(&self, a: usize, b: usize) -> bool {
        if a == b {
            return true;
        }
        match (self.tin.get(&a), self.tin.get(&b), self.tout.get(&a)) {
            (Some(&ta), Some(&tb), Some(&out)) => ta <= tb && tb <= out,
            _ => false,
        }
    }
}

#[derive(Clone, Debug)]
struct FunctionReport {
    selector: Option<[u8; 4]>,
    entry_pc: usize,
    events: Vec<Event>,
    guards: Vec<Guard>,
    reachable: BTreeSet<usize>,
    dom: DomTree,
    normal_exits: Vec<usize>,
    succs: BTreeMap<usize, Vec<usize>>,
}

fn facts_from_nonzero(expr: &Sym, out: &mut Vec<Fact>) {
    match expr {
        Sym::And(a, b) => {
            facts_from_nonzero(a, out);
            facts_from_nonzero(b, out);
        }
        Sym::IsZero(inner) => facts_from_zero(inner, out),
        Sym::Eq(a, b) => out.push(Fact::Eq((**a).clone(), (**b).clone())),
        Sym::Lt(a, b) => out.push(Fact::Lt((**a).clone(), (**b).clone())),
        Sym::Gt(a, b) => out.push(Fact::Gt((**a).clone(), (**b).clone())),
        Sym::Const(v) => {
            if v.is_zero() {
                out.push(Fact::Zero(Sym::Const(*v)));
            }
        }
        Sym::Opaque(_) => {}
        other => out.push(Fact::NonZero(other.clone())),
    }
}

fn facts_from_zero(expr: &Sym, out: &mut Vec<Fact>) {
    match expr {
        Sym::IsZero(inner) => facts_from_nonzero(inner, out),
        Sym::Eq(a, b) => out.push(Fact::Ne((**a).clone(), (**b).clone())),
        Sym::Lt(a, b) => out.push(Fact::Ge((**a).clone(), (**b).clone())),
        Sym::Gt(a, b) => out.push(Fact::Le((**a).clone(), (**b).clone())),
        Sym::Const(v) => {
            if !v.is_zero() {
                out.push(Fact::NonZero(Sym::Const(*v)));
            }
        }
        Sym::Opaque(_) => {}
        other => out.push(Fact::Zero(other.clone())),
    }
}

fn block_all_paths_revert(
    cfg: &Cfg,
    insns: &[Insn],
    start: usize,
    cache: &mut BTreeMap<usize, bool>,
) -> bool {
    if let Some(v) = cache.get(&start) {
        return *v;
    }
    let mut seen = BTreeSet::new();
    let mut queue = VecDeque::new();
    if cfg.blocks.contains_key(&start) {
        seen.insert(start);
        queue.push_back(start);
    }
    let mut all_revert = true;
    let mut has_revert_terminal = false;
    while let Some(pc) = queue.pop_front() {
        let Some(block) = cfg.blocks.get(&pc) else {
            all_revert = false;
            continue;
        };
        if matches!(block.term_op, 0xfd | 0xfe) {
            has_revert_terminal = true;
            continue;
        }
        if matches!(block.term_op, 0x00 | 0xf3 | 0xff) {
            all_revert = false;
            break;
        }
        if block.edges.is_empty() {
            all_revert = false;
            break;
        }
        for &(next, _) in &block.edges {
            if seen.insert(next) {
                queue.push_back(next);
            }
        }
    }
    // A cycle with no terminal does not count as a dominating revert guard.
    let _ = insns;
    let result = all_revert && has_revert_terminal;
    // Cache only the queried start: intermediate nodes may have different
    // reachability (for example a shared revert target reached from many branches).
    cache.insert(start, result);
    result
}

fn dom_intersect(
    mut b1: usize,
    mut b2: usize,
    idom: &BTreeMap<usize, usize>,
    rpo_num: &BTreeMap<usize, usize>,
) -> usize {
    while b1 != b2 {
        while rpo_num.get(&b1).copied().unwrap_or(0) > rpo_num.get(&b2).copied().unwrap_or(0)
            && b1 != *idom.get(&b1).unwrap_or(&b1)
        {
            b1 = *idom.get(&b1).unwrap_or(&b1);
        }
        while rpo_num.get(&b2).copied().unwrap_or(0) > rpo_num.get(&b1).copied().unwrap_or(0)
            && b2 != *idom.get(&b2).unwrap_or(&b2)
        {
            b2 = *idom.get(&b2).unwrap_or(&b2);
        }
        if b1 == *idom.get(&b1).unwrap_or(&b1) && b2 == *idom.get(&b2).unwrap_or(&b2) && b1 != b2 {
            break;
        }
    }
    b1
}

fn compute_dominators(cfg: &Cfg, entry: usize, reachable: &BTreeSet<usize>) -> DomTree {
    // Reverse postorder from entry.
    let mut visited = BTreeSet::new();
    let mut postorder = Vec::new();
    let mut stack = vec![(entry, false)];
    while let Some((node, expanded)) = stack.pop() {
        if expanded {
            postorder.push(node);
            continue;
        }
        if !visited.insert(node) {
            continue;
        }
        stack.push((node, true));
        if let Some(block) = cfg.blocks.get(&node) {
            for &(next, _) in block.edges.iter().rev() {
                if reachable.contains(&next) && !visited.contains(&next) {
                    stack.push((next, false));
                }
            }
        }
    }
    let rpo: Vec<usize> = postorder.into_iter().rev().collect();
    let rpo_num: BTreeMap<usize, usize> = rpo.iter().enumerate().map(|(i, &b)| (b, i)).collect();

    let mut preds: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for &b in reachable {
        if let Some(block) = cfg.blocks.get(&b) {
            for &(next, _) in &block.edges {
                if reachable.contains(&next) {
                    preds.entry(next).or_default().push(b);
                }
            }
        }
    }

    // Cooper-Harvey-Kennedy immediate dominators.
    let mut idom: BTreeMap<usize, usize> = BTreeMap::new();
    idom.insert(entry, entry);
    let mut changed = true;
    let mut rounds = 0usize;
    while changed && rounds <= reachable.len() + 1 {
        changed = false;
        rounds += 1;
        for &b in &rpo {
            if b == entry {
                continue;
            }
            let mut new_idom: Option<usize> = None;
            if let Some(incoming) = preds.get(&b) {
                for &p in incoming {
                    if !idom.contains_key(&p) {
                        continue;
                    }
                    new_idom = Some(match new_idom {
                        None => p,
                        Some(cur) => dom_intersect(p, cur, &idom, &rpo_num),
                    });
                }
            }
            if let Some(n) = new_idom
                && idom.get(&b) != Some(&n)
            {
                idom.insert(b, n);
                changed = true;
            }
        }
    }

    let mut children: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for &b in reachable {
        if b == entry {
            continue;
        }
        if let Some(&p) = idom.get(&b) {
            children.entry(p).or_default().push(b);
        }
    }
    let mut tin = BTreeMap::new();
    let mut tout = BTreeMap::new();
    let mut timer: u32 = 0;
    let mut dfs = vec![(entry, false)];
    while let Some((node, exiting)) = dfs.pop() {
        if exiting {
            tout.insert(node, timer.saturating_sub(1));
            continue;
        }
        tin.insert(node, timer);
        timer = timer.saturating_add(1);
        dfs.push((node, true));
        if let Some(ch) = children.get(&node) {
            for &c in ch.iter().rev() {
                dfs.push((c, false));
            }
        }
    }
    DomTree { tin, tout }
}

fn arity(op: u8) -> (usize, usize) {
    match op {
        0x01..=0x04 | 0x06 | 0x10 | 0x11 | 0x14 | 0x16..=0x18 | 0x1b | 0x1c => (2, 1),
        0x05 | 0x07 | 0x08 | 0x09 | 0x0a | 0x0b => (2, 1),
        0x15 | 0x19 | 0x1d => (1, 1),
        0x20 => (2, 1),
        0x30 | 0x32 | 0x33 | 0x34 | 0x36 | 0x38 | 0x3a | 0x3d | 0x40..=0x4a => (0, 1),
        0x31 | 0x35 | 0x3b | 0x3f => (1, 1),
        0x37 | 0x39 | 0x3e | 0x5e => (3, 0),
        0x3c => (4, 0),
        0x50 | 0x56 | 0xff => (1, 0),
        0x51 | 0x54 | 0x5c => (1, 1),
        0x52 | 0x53 | 0x55 | 0x57 | 0x5d => (2, 0),
        0x58..=0x5a => (0, 1),
        0x5b => (0, 0),
        0xa0 => (2, 0),
        0xa1 => (3, 0),
        0xa2 => (4, 0),
        0xa3 => (5, 0),
        0xa4 => (6, 0),
        0xf0 | 0xf5 => (3, 1),
        0xf1 | 0xf2 => (7, 1),
        0xf3 | 0xfd => (2, 0),
        0xf4 | 0xfa => (6, 1),
        0xfe => (0, 0),
        _ => (0, 0),
    }
}

fn is_push_op(op: u8) -> bool {
    op == 0x5f || (0x60..=0x7f).contains(&op)
}

struct SimCtx<'a> {
    insns: &'a [Insn],
    events: BTreeMap<usize, Event>,
    raw_guards: BTreeMap<usize, GuardRaw>,
    steps: usize,
    max_steps: usize,
}

impl<'a> SimCtx<'a> {
    fn new(insns: &'a [Insn], max_steps: usize) -> Self {
        Self {
            insns,
            events: BTreeMap::new(),
            raw_guards: BTreeMap::new(),
            steps: 0,
            max_steps,
        }
    }

    fn simulate_block(&mut self, block: &Block, bpc: usize, state: &mut State) -> bool {
        for idx in block.insn_start..block.insn_end {
            if self.steps >= self.max_steps {
                return false;
            }
            self.steps += 1;
            let insn = &self.insns[idx];
            self.step(insn, bpc, state);
        }
        true
    }

    fn step(&mut self, insn: &Insn, bpc: usize, state: &mut State) {
        let op = insn.op;
        if is_push_op(op) {
            if let Some(v) = insn.push_u256() {
                state.stack.push(Sym::Const(v));
            } else {
                state.stack.push(Sym::Unknown);
            }
            return;
        }
        match op {
            0x80..=0x8f => {
                let depth = (op - 0x80) as usize + 1;
                let v = if state.stack.len() >= depth {
                    state.stack[state.stack.len() - depth].clone()
                } else {
                    Sym::Unknown
                };
                state.stack.push(v);
            }
            0x90..=0x9f => {
                let depth = (op - 0x90) as usize + 1;
                let len = state.stack.len();
                if len > depth {
                    state.stack.swap(len - 1, len - 1 - depth);
                }
            }
            0x50 => {
                state.pop();
            }
            0x01 | 0x02 | 0x03 | 0x04 | 0x06 | 0x10 | 0x11 | 0x14 | 0x16 | 0x17 | 0x18 | 0x1b
            | 0x1c => {
                let a = state.pop();
                let b = state.pop();
                let res = match op {
                    0x01 => sym_add(b, a),
                    0x02 => sym_mul(b, a),
                    0x03 => sym_sub(b, a),
                    0x04 => sym_div(b, a),
                    0x06 => sym_mod(b, a),
                    0x10 => sym_lt(b, a),
                    0x11 => sym_gt(b, a),
                    0x14 => sym_eq(b, a),
                    0x16 => sym_and(b, a),
                    0x17 => sym_or(b, a),
                    0x18 => sym_xor(b, a),
                    0x1b => sym_shl(b, a),
                    0x1c => sym_shr(b, a),
                    _ => Sym::Unknown,
                };
                state.stack.push(res);
            }
            0x20 => {
                let off = state.pop();
                let size = state.pop();
                let mut summary = Sym::Unknown;
                if let (Some(o), Some(s)) = (
                    const_val(&off).and_then(|v| v.to_u64()),
                    const_val(&size).and_then(|v| v.to_u64()),
                ) {
                    let end = o.saturating_add(s);
                    let mut has_caller = false;
                    let mut has_origin = false;
                    for (k, v) in &state.mem.words {
                        if *k >= o && *k < end {
                            if contains_actor(v, &Sym::Caller) {
                                has_caller = true;
                            }
                            if contains_actor(v, &Sym::Origin) {
                                has_origin = true;
                            }
                        }
                    }
                    if has_caller {
                        summary = Sym::Caller;
                    } else if has_origin {
                        summary = Sym::Origin;
                    }
                }
                state.stack.push(summary);
            }
            0x15 => {
                let a = state.pop();
                state.stack.push(sym_iszero(a));
            }
            0x30 => state.stack.push(Sym::Address),
            0x32 => state.stack.push(Sym::Origin),
            0x33 => state.stack.push(Sym::Caller),
            0x34 => state.stack.push(Sym::CallValue),
            0x35 => {
                let off = state.pop();
                state.stack.push(sym_calldataload(off));
            }
            0x36 => state.stack.push(Sym::CalldataSize),
            0x3d => {
                let v = state
                    .last_call
                    .map(Sym::RetSize)
                    .unwrap_or(Sym::Const(U256::ZERO));
                state.stack.push(v);
            }
            0x51 => {
                let off = state.pop();
                if let Some(o) = const_val(&off).and_then(|v| v.to_u64()) {
                    state.stack.push(state.mem.read_word(o));
                } else {
                    state.stack.push(Sym::Unknown);
                }
            }
            0x52 => {
                let off = state.pop();
                let val = state.pop();
                if let Some(o) = const_val(&off).and_then(|v| v.to_u64()) {
                    state.mem.write_word(o, val);
                }
            }
            0x53 => {
                let off = state.pop();
                let val = state.pop();
                if let Some(o) = const_val(&off).and_then(|v| v.to_u64())
                    && let Some(v) = const_val(&val)
                {
                    state.mem.write_byte(o, v.to_be_bytes()[31]);
                }
            }
            0x54 => {
                let slot = state.pop();
                state.stack.push(Sym::Storage(Box::new(slot)));
            }
            0x55 => {
                let slot = state.pop();
                let value = state.pop();
                self.events.insert(
                    insn.pc,
                    Event {
                        pc: insn.pc,
                        block_pc: bpc,
                        data: EventData::SStore { slot, value },
                    },
                );
            }
            0x57 => {
                let _dest = state.pop();
                let cond = state.pop();
                self.raw_guards.insert(
                    insn.pc,
                    GuardRaw {
                        pc: insn.pc,
                        block_pc: bpc,
                        cond,
                    },
                );
            }
            0x3e => {
                let dest = state.pop();
                let off = state.pop();
                let size = state.pop();
                if let Some(d) = const_val(&dest).and_then(|v| v.to_u64())
                    && let Some(call_id) = state.last_call
                    && const_val(&off).and_then(|v| v.to_u64()) == Some(0)
                    && const_val(&size)
                        .and_then(|v| v.to_u64())
                        .is_some_and(|s| s >= 32)
                {
                    state.mem.write_word(d, Sym::ReturnWord(call_id));
                }
            }
            0xf1 | 0xf2 | 0xf4 | 0xfa => {
                self.step_call(insn, bpc, state);
            }
            0x5c => {
                let slot = state.pop();
                state.stack.push(Sym::Storage(Box::new(slot)));
            }
            0x5d => {
                let _slot = state.pop();
                let _val = state.pop();
            }
            0xf3 => {
                let offset = state.pop();
                let size = state.pop();
                let value = if let (Some(o), Some(s)) = (
                    const_val(&offset).and_then(|v| v.to_u64()),
                    const_val(&size).and_then(|v| v.to_u64()),
                ) {
                    if s == 32 {
                        state.mem.read_word(o)
                    } else {
                        Sym::Unknown
                    }
                } else {
                    Sym::Unknown
                };
                self.events.insert(
                    insn.pc,
                    Event {
                        pc: insn.pc,
                        block_pc: bpc,
                        data: EventData::Return { value },
                    },
                );
            }
            0x56 => {
                state.pop();
            }
            0x00 | 0xfd | 0xfe | 0xff => {}
            _ => {
                let (inputs, outputs) = arity(op);
                for _ in 0..inputs {
                    state.pop();
                }
                for _ in 0..outputs {
                    state.stack.push(Sym::Unknown);
                }
            }
        }
    }

    fn step_call(&mut self, insn: &Insn, bpc: usize, state: &mut State) {
        let op = insn.op;
        let gas = state.pop();
        let target = state.pop();
        if matches!(op, 0xf1 | 0xf2) {
            state.pop();
        }
        let args_offset = state.pop();
        let args_size = state.pop();
        let ret_offset = state.pop();
        let ret_size = state.pop();
        let _ = gas;
        let selector = const_val(&args_offset)
            .and_then(|v| v.to_u64())
            .and_then(|o| state.mem.read_selector(o));
        let mut args = Vec::new();
        if let Some(ao) = const_val(&args_offset).and_then(|v| v.to_u64()) {
            let max_args = const_val(&args_size)
                .and_then(|v| v.to_u64())
                .map(|s| s.saturating_sub(4).div_ceil(32).min(8) as usize)
                .unwrap_or(0);
            for i in 0..max_args {
                let off = ao
                    .checked_add(4)
                    .and_then(|o| o.checked_add(32u64.saturating_mul(i as u64)));
                args.push(match off {
                    Some(off) => state.mem.read_word(off),
                    None => Sym::Unknown,
                });
            }
        }
        let call = CallEvent {
            id: insn.pc,
            pc: insn.pc,
            block_pc: bpc,
            op,
            selector,
            target,
            args,
            ret_offset: ret_offset.clone(),
            ret_size: ret_size.clone(),
        };
        self.events.insert(
            insn.pc,
            Event {
                pc: insn.pc,
                block_pc: bpc,
                data: EventData::Call(call),
            },
        );
        if let (Some(ro), Some(rs)) = (
            const_val(&ret_offset).and_then(|v| v.to_u64()),
            const_val(&ret_size).and_then(|v| v.to_u64()),
        ) && rs >= 32
        {
            state.mem.write_word(ro, Sym::ReturnWord(insn.pc));
        }
        state.last_call = Some(insn.pc);
        state.stack.push(Sym::CallSuccess(insn.pc));
    }
}

fn simulate_function(
    insns: &[Insn],
    cfg: &Cfg,
    selector: Option<[u8; 4]>,
    entry: usize,
) -> FunctionReport {
    let reachable = cfg.reachable_from(entry);
    let mut succs: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for &bpc in &reachable {
        if let Some(block) = cfg.blocks.get(&bpc) {
            let mut v: Vec<usize> = block
                .edges
                .iter()
                .map(|(p, _)| *p)
                .filter(|p| reachable.contains(p))
                .collect();
            v.sort_unstable();
            v.dedup();
            succs.insert(bpc, v);
        }
    }
    let dom = compute_dominators(cfg, entry, &reachable);
    let normal_exits: Vec<usize> = reachable
        .iter()
        .copied()
        .filter(|bpc| {
            cfg.blocks
                .get(bpc)
                .is_some_and(|b| matches!(b.term_op, 0x00 | 0xf3))
        })
        .collect();

    let mut ctx = SimCtx::new(insns, 120_000);
    let mut in_states: BTreeMap<usize, State> = BTreeMap::new();
    in_states.insert(entry, State::default());
    let mut queue = VecDeque::new();
    let mut queued = BTreeSet::new();
    queue.push_back(entry);
    queued.insert(entry);
    let mut visits = 0usize;
    while let Some(bpc) = queue.pop_front() {
        queued.remove(&bpc);
        visits += 1;
        if visits > 4096 || ctx.steps >= ctx.max_steps {
            break;
        }
        let Some(block) = cfg.blocks.get(&bpc) else {
            continue;
        };
        let Some(entry_state) = in_states.get(&bpc).cloned() else {
            continue;
        };
        let mut state = entry_state;
        if !ctx.simulate_block(block, bpc, &mut state) {
            break;
        }
        for &(next, _) in &block.edges {
            if !reachable.contains(&next) || !cfg.blocks.contains_key(&next) {
                continue;
            }
            if let Some(existing) = in_states.get(&next).cloned() {
                let merged = existing.merge_with(&state);
                if merged != existing {
                    in_states.insert(next, merged);
                    if queued.insert(next) {
                        queue.push_back(next);
                    }
                }
            } else {
                in_states.insert(next, state.clone());
                if queued.insert(next) {
                    queue.push_back(next);
                }
            }
        }
    }

    let mut revert_cache = BTreeMap::new();
    let mut guards = Vec::new();
    for raw in ctx.raw_guards.values() {
        let true_reverts = cfg
            .blocks
            .get(&raw.block_pc)
            .and_then(|b| b.succ_true())
            .is_some_and(|t| block_all_paths_revert(cfg, insns, t, &mut revert_cache));
        let false_reverts = cfg
            .blocks
            .get(&raw.block_pc)
            .and_then(|b| b.succ_false())
            .is_some_and(|t| block_all_paths_revert(cfg, insns, t, &mut revert_cache));
        let (safe_truth, safe_target, unsafe_target) = match (true_reverts, false_reverts) {
            (true, false) => (
                false,
                cfg.blocks.get(&raw.block_pc).and_then(|b| b.succ_false()),
                cfg.blocks.get(&raw.block_pc).and_then(|b| b.succ_true()),
            ),
            (false, true) => (
                true,
                cfg.blocks.get(&raw.block_pc).and_then(|b| b.succ_true()),
                cfg.blocks.get(&raw.block_pc).and_then(|b| b.succ_false()),
            ),
            _ => continue,
        };
        let safe_expr = if safe_truth {
            raw.cond.clone()
        } else {
            sym_iszero(raw.cond.clone())
        };
        let mut facts = Vec::new();
        facts_from_nonzero(&safe_expr, &mut facts);
        guards.push(Guard {
            pc: raw.pc,
            block_pc: raw.block_pc,
            safe_truth,
            safe_target,
            unsafe_target,
            facts,
        });
    }
    guards.sort_by_key(|a| (a.block_pc, a.pc));

    FunctionReport {
        selector,
        entry_pc: entry,
        events: ctx.events.into_values().collect(),
        guards,
        reachable,
        dom,
        normal_exits,
        succs,
    }
}

impl FunctionReport {
    fn dominates(&self, a: usize, b: usize) -> bool {
        self.dom.dominates(a, b)
    }

    fn guard_after_pos(&self, guard: &Guard, block_pc: usize, pc: usize) -> bool {
        if guard.block_pc == block_pc {
            guard.pc > pc
        } else {
            self.dominates(block_pc, guard.block_pc)
        }
    }

    fn guard_before_pos(&self, guard: &Guard, block_pc: usize, pc: usize) -> bool {
        if guard.block_pc == block_pc {
            guard.pc < pc
        } else {
            self.dominates(guard.block_pc, block_pc)
        }
    }

    fn reachable_from(&self, start: usize) -> BTreeSet<usize> {
        let mut seen = BTreeSet::new();
        let mut queue = VecDeque::new();
        seen.insert(start);
        queue.push_back(start);
        while let Some(pc) = queue.pop_front() {
            if let Some(nexts) = self.succs.get(&pc) {
                for &n in nexts {
                    if seen.insert(n) {
                        queue.push_back(n);
                    }
                }
            }
        }
        seen
    }

    fn calls(&self) -> Vec<&CallEvent> {
        self.events
            .iter()
            .filter_map(|e| match &e.data {
                EventData::Call(c) => Some(c),
                _ => None,
            })
            .collect()
    }

    fn call_by_id(&self, id: usize) -> Option<&CallEvent> {
        self.calls().into_iter().find(|c| c.id == id)
    }

    fn sstores(&self) -> Vec<(usize, usize, &Sym, &Sym)> {
        self.events
            .iter()
            .filter_map(|e| match &e.data {
                EventData::SStore { slot, value } => Some((e.pc, e.block_pc, slot, value)),
                _ => None,
            })
            .collect()
    }

    fn exit_dominated_by_guards(
        &self,
        exits: &[usize],
        block_pc: usize,
        pc: usize,
        after: bool,
    ) -> Vec<&Guard> {
        self.guards
            .iter()
            .filter(|g| {
                if after {
                    self.guard_after_pos(g, block_pc, pc)
                } else {
                    self.guard_before_pos(g, block_pc, pc)
                }
            })
            .filter(|g| exits.iter().all(|e| self.dominates(g.block_pc, *e)))
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Detectors
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Finding {
    code: String,
    severity: String,
    function: String,
    selector: String,
    pc: usize,
    reason: String,
    evidence: Vec<String>,
}

impl Finding {
    fn new(
        code: &str,
        severity: &str,
        selector: Option<[u8; 4]>,
        pc: usize,
        reason: &str,
        evidence: Vec<String>,
    ) -> Self {
        let sel = selector.map(|s| hex0x(&s)).unwrap_or_default();
        let function = selector
            .map(selector_name)
            .unwrap_or("fallback")
            .to_string();
        Self {
            code: code.to_string(),
            severity: severity.to_string(),
            function,
            selector: sel,
            pc,
            reason: reason.to_string(),
            evidence,
        }
    }
}

fn selector_name(sel: [u8; 4]) -> &'static str {
    match sel {
        SEL_FLASH_LOAN => "flashLoan",
        SEL_MAX_FLASH_LOAN => "maxFlashLoan",
        SEL_FLASH_FEE => "flashFee",
        SEL_ON_FLASH_LOAN => "onFlashLoan",
        SEL_TRANSFER => "transfer",
        SEL_TRANSFER_FROM => "transferFrom",
        SEL_BALANCE_OF => "balanceOf",
        _ => "unknown",
    }
}

fn is_callback_call(call: &CallEvent) -> bool {
    call.selector == Some(SEL_ON_FLASH_LOAN)
}

fn pos_after(
    fr: &FunctionReport,
    block_pc: usize,
    pc: usize,
    other_block: usize,
    other_pc: usize,
) -> bool {
    if block_pc == other_block {
        pc > other_pc
    } else {
        fr.dominates(other_block, block_pc)
    }
}

fn pos_before(
    fr: &FunctionReport,
    block_pc: usize,
    pc: usize,
    other_block: usize,
    other_pc: usize,
) -> bool {
    if block_pc == other_block {
        pc < other_pc
    } else {
        fr.dominates(block_pc, other_block)
    }
}

fn event_after(
    fr: &FunctionReport,
    block_pc: usize,
    pc: usize,
    cb_block: usize,
    cb_pc: usize,
) -> bool {
    pos_after(fr, block_pc, pc, cb_block, cb_pc)
}

fn event_before(
    fr: &FunctionReport,
    block_pc: usize,
    pc: usize,
    cb_block: usize,
    cb_pc: usize,
) -> bool {
    pos_before(fr, block_pc, pc, cb_block, cb_pc)
}

fn is_magic_xor(expr: &Sym, id: usize, magic: &Sym) -> bool {
    let rw = Sym::ReturnWord(id);
    match expr {
        Sym::Xor(a, b) => {
            (a.as_ref() == &rw && b.as_ref() == magic) || (b.as_ref() == &rw && a.as_ref() == magic)
        }
        _ => false,
    }
}

fn detect_missing_magic_callback_check(fr: &FunctionReport) -> Option<Finding> {
    let cb = fr.calls().into_iter().find(|c| is_callback_call(c))?;
    let exits_after: Vec<usize> = fr
        .normal_exits
        .iter()
        .copied()
        .filter(|e| fr.reachable_from(cb.block_pc).contains(e))
        .collect();
    let valid_guards = fr.exit_dominated_by_guards(&exits_after, cb.block_pc, cb.pc, true);
    let mut success_ok = false;
    let mut magic_ok = false;
    let mut size_ok = false;
    let mut inverted_success = false;
    let mut inverted_magic = false;
    let mut wrong_magic = false;
    let cb_const = Sym::Const(U256::from_be_bytes(&CALLBACK_SUCCESS));
    for g in &valid_guards {
        for f in &g.facts {
            match f {
                Fact::NonZero(Sym::CallSuccess(id)) if *id == cb.id => success_ok = true,
                Fact::Eq(Sym::CallSuccess(id), v) | Fact::Eq(v, Sym::CallSuccess(id))
                    if *id == cb.id && const_is_one(v) =>
                {
                    success_ok = true;
                }
                Fact::Eq(Sym::CallSuccess(id), v) | Fact::Eq(v, Sym::CallSuccess(id))
                    if *id == cb.id && const_is_zero(v) =>
                {
                    inverted_success = true;
                }
                Fact::Gt(Sym::CallSuccess(id), v) | Fact::Lt(v, Sym::CallSuccess(id))
                    if *id == cb.id && const_is_zero(v) =>
                {
                    success_ok = true;
                }
                Fact::Ne(Sym::CallSuccess(id), v) | Fact::Ne(v, Sym::CallSuccess(id))
                    if *id == cb.id && const_is_zero(v) =>
                {
                    success_ok = true;
                }
                Fact::Ne(Sym::CallSuccess(id), v) | Fact::Ne(v, Sym::CallSuccess(id))
                    if *id == cb.id && const_is_one(v) =>
                {
                    inverted_success = true;
                }
                Fact::Zero(Sym::CallSuccess(id)) if *id == cb.id => inverted_success = true,
                Fact::Eq(Sym::ReturnWord(id), v) | Fact::Eq(v, Sym::ReturnWord(id))
                    if *id == cb.id && *v == cb_const =>
                {
                    magic_ok = true;
                }
                Fact::Eq(Sym::ReturnWord(id), v) | Fact::Eq(v, Sym::ReturnWord(id))
                    if *id == cb.id && *v != cb_const =>
                {
                    wrong_magic = true;
                }
                Fact::Ne(Sym::ReturnWord(id), v) | Fact::Ne(v, Sym::ReturnWord(id))
                    if *id == cb.id && *v == cb_const =>
                {
                    inverted_magic = true;
                }
                Fact::Zero(expr) if is_magic_xor(expr, cb.id, &cb_const) => {
                    magic_ok = true;
                }
                Fact::NonZero(expr) if is_magic_xor(expr, cb.id, &cb_const) => {
                    inverted_magic = true;
                }
                Fact::Eq(a, b) if is_magic_xor(a, cb.id, &cb_const) && const_is_zero(b) => {
                    magic_ok = true;
                }
                Fact::Eq(b, a) if is_magic_xor(a, cb.id, &cb_const) && const_is_zero(b) => {
                    magic_ok = true;
                }
                Fact::Eq(a, b) if is_magic_xor(a, cb.id, &cb_const) && !const_is_zero(b) => {
                    wrong_magic = true;
                }
                Fact::Eq(b, a) if is_magic_xor(a, cb.id, &cb_const) && !const_is_zero(b) => {
                    wrong_magic = true;
                }
                Fact::Ne(a, b) if is_magic_xor(a, cb.id, &cb_const) && const_is_zero(b) => {
                    inverted_magic = true;
                }
                Fact::Ne(b, a) if is_magic_xor(a, cb.id, &cb_const) && const_is_zero(b) => {
                    inverted_magic = true;
                }
                Fact::Ge(Sym::RetSize(id), v) | Fact::Le(v, Sym::RetSize(id))
                    if *id == cb.id
                        && const_val(v)
                            .and_then(|x| x.to_u64())
                            .is_some_and(|n| n >= 32) =>
                {
                    size_ok = true;
                }
                Fact::Gt(Sym::RetSize(id), v) | Fact::Lt(v, Sym::RetSize(id))
                    if *id == cb.id
                        && const_val(v)
                            .and_then(|x| x.to_u64())
                            .is_some_and(|n| n >= 31) =>
                {
                    size_ok = true;
                }
                Fact::Eq(Sym::RetSize(id), v) | Fact::Eq(v, Sym::RetSize(id))
                    if *id == cb.id
                        && const_val(v)
                            .and_then(|x| x.to_u64())
                            .is_some_and(|n| n >= 32) =>
                {
                    size_ok = true;
                }
                _ => {}
            }
        }
    }
    if success_ok && magic_ok && size_ok {
        return None;
    }
    let mut missing = Vec::new();
    if !success_ok {
        if inverted_success {
            missing.push("inverted call-success polarity");
        } else {
            missing.push("missing dominating call-success revert check");
        }
    }
    if !magic_ok {
        if inverted_magic {
            missing.push("inverted CALLBACK_SUCCESS equality polarity");
        } else if wrong_magic {
            missing.push("wrong magic return constant");
        } else {
            missing.push("missing dominating EQ(ret, CALLBACK_SUCCESS) revert check");
        }
    }
    if !size_ok {
        missing.push("missing dominating RETURNDATASIZE >= 32 check");
    }
    Some(Finding::new(
        "FlashLoanMissingMagicCallbackReturnCheck",
        "High",
        fr.selector,
        cb.pc,
        &format!(
            "lender flashLoan invokes onFlashLoan without complete return validation: {}",
            missing.join("; ")
        ),
        vec![
            format!("callback_call_pc=0x{:x}", cb.pc),
            format!("dominating_guards_considered={}", valid_guards.len()),
        ],
    ))
}

fn expr_adds_principal_to_storage(value: &Sym, principal: &Sym) -> bool {
    match value {
        Sym::Add(a, b) => {
            let has_storage =
                matches!(a.as_ref(), Sym::Storage(_)) || matches!(b.as_ref(), Sym::Storage(_));
            let has_principal = contains_return_word_generic(a, principal)
                || contains_return_word_generic(b, principal);
            has_storage && has_principal
        }
        _ => false,
    }
}

fn contains_return_word_generic(expr: &Sym, needle: &Sym) -> bool {
    if expr == needle {
        return true;
    }
    match expr {
        Sym::Add(a, b)
        | Sym::Sub(a, b)
        | Sym::Mul(a, b)
        | Sym::Div(a, b)
        | Sym::Mod(a, b)
        | Sym::Lt(a, b)
        | Sym::Gt(a, b)
        | Sym::Eq(a, b)
        | Sym::And(a, b)
        | Sym::Or(a, b)
        | Sym::Xor(a, b)
        | Sym::Shl(a, b)
        | Sym::Shr(a, b) => {
            contains_return_word_generic(a, needle) || contains_return_word_generic(b, needle)
        }
        Sym::IsZero(a) | Sym::CalldataLoad(a) | Sym::Storage(a) => {
            contains_return_word_generic(a, needle)
        }
        _ => false,
    }
}

fn call_has_dominating_return_check(
    fr: &FunctionReport,
    call: &CallEvent,
    exits_after: &[usize],
) -> bool {
    let valid_guards = fr.exit_dominated_by_guards(exits_after, call.block_pc, call.pc, true);
    let mut success_ok = false;
    let mut return_ok = false;
    for g in &valid_guards {
        for f in &g.facts {
            match f {
                Fact::NonZero(Sym::CallSuccess(id)) if *id == call.id => success_ok = true,
                Fact::Eq(Sym::CallSuccess(id), v) | Fact::Eq(v, Sym::CallSuccess(id))
                    if *id == call.id
                        && const_val(v)
                            .and_then(|x| x.to_u64())
                            .is_some_and(|n| n >= 1) =>
                {
                    success_ok = true;
                }
                Fact::Gt(Sym::CallSuccess(id), v) | Fact::Lt(v, Sym::CallSuccess(id))
                    if *id == call.id && const_is_zero(v) =>
                {
                    success_ok = true;
                }
                Fact::Ne(Sym::CallSuccess(id), v) | Fact::Ne(v, Sym::CallSuccess(id))
                    if *id == call.id && const_is_zero(v) =>
                {
                    success_ok = true;
                }
                Fact::NonZero(Sym::ReturnWord(id)) if *id == call.id => return_ok = true,
                Fact::Eq(Sym::ReturnWord(id), v) | Fact::Eq(v, Sym::ReturnWord(id))
                    if *id == call.id
                        && const_val(v)
                            .and_then(|x| x.to_u64())
                            .is_some_and(|n| n >= 1) =>
                {
                    return_ok = true;
                }
                Fact::Gt(Sym::ReturnWord(id), v) | Fact::Lt(v, Sym::ReturnWord(id))
                    if *id == call.id && const_is_zero(v) =>
                {
                    return_ok = true;
                }
                Fact::Ge(Sym::ReturnWord(id), v) | Fact::Le(v, Sym::ReturnWord(id))
                    if *id == call.id
                        && const_val(v)
                            .and_then(|x| x.to_u64())
                            .is_some_and(|n| n >= 1) =>
                {
                    return_ok = true;
                }
                Fact::Ne(Sym::ReturnWord(id), v) | Fact::Ne(v, Sym::ReturnWord(id))
                    if *id == call.id && const_is_zero(v) =>
                {
                    return_ok = true;
                }
                _ => {}
            }
        }
    }
    success_ok && return_ok
}

fn is_balance_of_this(call: &CallEvent) -> bool {
    call.selector == Some(SEL_BALANCE_OF)
        && call
            .args
            .first()
            .is_some_and(|a| matches!(a, Sym::Address | Sym::Unknown))
}

fn burn_matches(value: &Sym, expected: &Sym, principal: &Sym, fee: &Sym) -> bool {
    let Sym::Sub(a, b) = value else {
        return false;
    };
    if matches!(a.as_ref(), Sym::Storage(_)) && b.as_ref() == expected {
        return true;
    }
    if let Sym::Sub(inner_a, inner_b) = a.as_ref()
        && matches!(inner_a.as_ref(), Sym::Storage(_))
    {
        let x = inner_b.as_ref();
        let y = b.as_ref();
        return (x == principal && y == fee)
            || (x == fee && y == principal)
            || sym_add(x.clone(), y.clone()) == *expected;
    }
    false
}

fn detect_missing_repayment_or_burn(fr: &FunctionReport) -> Option<Finding> {
    let callback = fr.calls().into_iter().find(|c| is_callback_call(c))?;
    let principal = Sym::CalldataWord(0x44);
    let fee = callback
        .args
        .get(3)
        .cloned()
        .unwrap_or(Sym::Const(U256::ZERO));
    let expected_repay = sym_add(principal.clone(), fee.clone());
    let transfer_out = fr.calls().into_iter().any(|c| {
        c.selector == Some(SEL_TRANSFER)
            && event_before(fr, c.block_pc, c.pc, callback.block_pc, callback.pc)
    });
    let mint_store = fr.sstores().into_iter().any(|(pc, bpc, _, value)| {
        event_before(fr, bpc, pc, callback.block_pc, callback.pc)
            && expr_adds_principal_to_storage(value, &principal)
    });
    if !transfer_out && !mint_store {
        return None;
    }
    let exits_after: Vec<usize> = fr
        .normal_exits
        .iter()
        .copied()
        .filter(|e| fr.reachable_from(callback.block_pc).contains(e))
        .collect();

    // 1) transferFrom(receiver, this, amount + fee) with checked success + return.
    let mut unchecked_full_transfer_from = false;
    for call in fr.calls() {
        if call.selector != Some(SEL_TRANSFER_FROM) {
            continue;
        }
        if !event_after(fr, call.block_pc, call.pc, callback.block_pc, callback.pc) {
            continue;
        }
        let amount_ok = call.args.get(2).is_some_and(|a| *a == expected_repay);
        let recipient_ok = call
            .args
            .get(1)
            .is_some_and(|to| matches!(to, Sym::Address | Sym::Unknown));
        if !amount_ok || !recipient_ok {
            continue;
        }
        let call_dominates_exits = exits_after.iter().all(|e| fr.dominates(call.block_pc, *e));
        let checks_ok = call_has_dominating_return_check(fr, call, &exits_after);
        if call_dominates_exits && checks_ok {
            return None;
        }
        unchecked_full_transfer_from = true;
    }

    // 2) burn of amount + fee from a storage balance / totalSupply.
    for (pc, bpc, _, value) in fr.sstores() {
        if !event_after(fr, bpc, pc, callback.block_pc, callback.pc) {
            continue;
        }
        if burn_matches(value, &expected_repay, &principal, &fee)
            && exits_after.iter().all(|e| fr.dominates(bpc, *e))
        {
            return None;
        }
    }

    // 3) balanceOf(this) invariant: post >= pre + fee, dominance-checked.
    let mut balance_missing_fee = false;
    let mut balance_inverted = false;
    let mut balance_non_dominating = false;
    for g in &fr.guards {
        if !fr.guard_after_pos(g, callback.block_pc, callback.pc) {
            continue;
        }
        let dominates_exits = exits_after.iter().all(|e| fr.dominates(g.block_pc, *e));
        for f in &g.facts {
            // Normalize every inequality to `greater >= lesser`.
            let (greater, lesser) = match f {
                Fact::Ge(a, b) | Fact::Gt(a, b) => (a, b),
                Fact::Le(a, b) | Fact::Lt(a, b) => (b, a),
                _ => continue,
            };
            if post_balance_call(fr, greater, callback).is_some() {
                if pre_balance_plus_fee(fr, lesser, callback, &fee) {
                    if dominates_exits {
                        return None;
                    }
                    balance_non_dominating = true;
                } else if pre_balance_call(fr, lesser, callback).is_some() && !const_is_zero(&fee) {
                    balance_missing_fee = true;
                }
            } else if post_balance_call(fr, lesser, callback).is_some()
                && (pre_balance_plus_fee(fr, greater, callback, &fee)
                    || pre_balance_call(fr, greater, callback).is_some())
            {
                balance_inverted = true;
            }
        }
    }

    let reason = if unchecked_full_transfer_from {
        "repayment transferFrom lacks dominating call-success and returned-bool checks"
    } else if balance_missing_fee {
        "balanceOf(this) invariant compares against balBefore without adding the fee"
    } else if balance_inverted {
        "balanceOf(this) invariant has inverted comparison polarity"
    } else if balance_non_dominating {
        "balanceOf(this) repayment invariant is not dominating all normal exits"
    } else {
        "flashLoan transfers/mints tokens and calls onFlashLoan without dominating full principal+fee repayment or burn"
    };
    Some(Finding::new(
        "FlashMintMissingRepaymentOrBurnCheck",
        "Critical",
        fr.selector,
        callback.pc,
        reason,
        vec![
            format!("callback_call_pc=0x{:x}", callback.pc),
            format!("transfer_out_before_callback={transfer_out}"),
            format!("mint_sstore_before_callback={mint_store}"),
        ],
    ))
}

fn post_balance_call<'a>(
    fr: &'a FunctionReport,
    expr: &Sym,
    callback: &CallEvent,
) -> Option<&'a CallEvent> {
    let Sym::ReturnWord(id) = expr else {
        return None;
    };
    let call = fr.call_by_id(*id)?;
    if !is_balance_of_this(call) {
        return None;
    }
    if !event_after(fr, call.block_pc, call.pc, callback.block_pc, callback.pc) {
        return None;
    }
    Some(call)
}

fn pre_balance_call<'a>(
    fr: &'a FunctionReport,
    expr: &Sym,
    callback: &CallEvent,
) -> Option<&'a CallEvent> {
    let Sym::ReturnWord(id) = expr else {
        return None;
    };
    let call = fr.call_by_id(*id)?;
    if !is_balance_of_this(call) {
        return None;
    }
    if !event_before(fr, call.block_pc, call.pc, callback.block_pc, callback.pc) {
        return None;
    }
    Some(call)
}

fn pre_balance_plus_fee(fr: &FunctionReport, rhs: &Sym, callback: &CallEvent, fee: &Sym) -> bool {
    if pre_balance_call(fr, rhs, callback).is_some() {
        return const_is_zero(fee);
    }
    if let Sym::Add(a, b) = rhs {
        return (pre_balance_call(fr, a, callback).is_some()
            && pre_balance_call(fr, b, callback).is_none()
            && b.as_ref() == fee)
            || (pre_balance_call(fr, b, callback).is_some()
                && pre_balance_call(fr, a, callback).is_none()
                && a.as_ref() == fee);
    }
    false
}

fn find_floor_fee_div(expr: &Sym) -> Option<()> {
    match expr {
        Sym::Div(num, den) => {
            if let Some(d) = const_val(den).and_then(|v| v.to_u64())
                && d > 1
                && numerator_is_floor_prone(num, d)
            {
                return Some(());
            }
            find_floor_fee_div(num).or_else(|| find_floor_fee_div(den))
        }
        Sym::Add(a, b)
        | Sym::Sub(a, b)
        | Sym::Mul(a, b)
        | Sym::Mod(a, b)
        | Sym::Lt(a, b)
        | Sym::Gt(a, b)
        | Sym::Eq(a, b)
        | Sym::And(a, b)
        | Sym::Or(a, b)
        | Sym::Xor(a, b)
        | Sym::Shl(a, b)
        | Sym::Shr(a, b) => find_floor_fee_div(a).or_else(|| find_floor_fee_div(b)),
        Sym::IsZero(a) | Sym::CalldataLoad(a) | Sym::Storage(a) => find_floor_fee_div(a),
        _ => None,
    }
}

fn numerator_has_nonzero_mul(expr: &Sym) -> bool {
    match expr {
        Sym::Mul(a, b) => {
            let zero_factor = const_is_zero(a) || const_is_zero(b);
            if !zero_factor {
                return true;
            }
            numerator_has_nonzero_mul(a) || numerator_has_nonzero_mul(b)
        }
        Sym::Add(a, b)
        | Sym::Sub(a, b)
        | Sym::Div(a, b)
        | Sym::Mod(a, b)
        | Sym::Lt(a, b)
        | Sym::Gt(a, b)
        | Sym::Eq(a, b)
        | Sym::And(a, b)
        | Sym::Or(a, b)
        | Sym::Xor(a, b)
        | Sym::Shl(a, b)
        | Sym::Shr(a, b) => numerator_has_nonzero_mul(a) || numerator_has_nonzero_mul(b),
        Sym::IsZero(a) | Sym::CalldataLoad(a) | Sym::Storage(a) => numerator_has_nonzero_mul(a),
        _ => false,
    }
}

fn numerator_is_ceiling_adjusted(expr: &Sym, divisor: u64) -> bool {
    if let Sym::Add(a, b) = expr {
        (is_const_u64(b, divisor.saturating_sub(1)) && numerator_has_nonzero_mul(a))
            || (is_const_u64(a, divisor.saturating_sub(1)) && numerator_has_nonzero_mul(b))
    } else {
        false
    }
}

fn numerator_is_floor_prone(expr: &Sym, divisor: u64) -> bool {
    if numerator_is_ceiling_adjusted(expr, divisor) {
        return false;
    }
    numerator_has_nonzero_mul(expr)
}

fn detect_floor_fee_rounding(fr: &FunctionReport) -> Option<Finding> {
    for event in &fr.events {
        if let EventData::Return { value } = &event.data
            && find_floor_fee_div(value).is_some()
        {
            return Some(Finding::new(
                "FlashFeeZeroRoundingOrUncappedMax",
                "Medium",
                fr.selector,
                event.pc,
                "flashFee uses floor-division truncation on a non-zero fee rate without ceiling rounding",
                vec![format!("return_pc=0x{:x}", event.pc)],
            ));
        }
    }
    None
}

fn is_supported_token_expr(expr: &Sym) -> bool {
    match expr {
        Sym::Const(v) => !v.is_zero(),
        Sym::Storage(_) => true,
        Sym::ReturnWord(_) => true,
        _ => false,
    }
}

fn is_cap_expr(expr: &Sym, amount: &Sym) -> bool {
    if expr == amount {
        return false;
    }
    match expr {
        Sym::Const(v) => !v.is_zero() && !v.is_max(),
        Sym::Storage(_) | Sym::ReturnWord(_) | Sym::Address => true,
        _ => false,
    }
}

fn detect_uncapped_flash_loan(fr: &FunctionReport) -> Option<Finding> {
    let sensitive: Vec<(usize, usize)> = fr
        .events
        .iter()
        .filter_map(|e| match &e.data {
            EventData::Call(c)
                if is_callback_call(c)
                    || matches!(c.selector, Some(SEL_TRANSFER) | Some(SEL_TRANSFER_FROM)) =>
            {
                Some((e.block_pc, e.pc))
            }
            EventData::SStore { .. } => Some((e.block_pc, e.pc)),
            _ => None,
        })
        .collect();
    if sensitive.is_empty() {
        return None;
    }
    let valid_guards: Vec<&Guard> = fr
        .guards
        .iter()
        .filter(|g| {
            sensitive
                .iter()
                .all(|(bpc, pc)| fr.guard_before_pos(g, *bpc, *pc))
        })
        .collect();
    let token_arg = Sym::CalldataWord(0x24);
    let amount_arg = Sym::CalldataWord(0x44);
    let mut token_ok = false;
    let mut token_inverted = false;
    let mut cap_ok = false;
    let mut cap_inverted = false;
    for g in &valid_guards {
        for f in &g.facts {
            match f {
                Fact::Eq(a, b) => {
                    if (*a == token_arg && is_supported_token_expr(b))
                        || (*b == token_arg && is_supported_token_expr(a))
                    {
                        token_ok = true;
                    }
                }
                Fact::Ne(a, b) => {
                    if (*a == token_arg && is_supported_token_expr(b))
                        || (*b == token_arg && is_supported_token_expr(a))
                    {
                        token_inverted = true;
                    }
                }
                Fact::Le(a, b) if *a == amount_arg && is_cap_expr(b, &amount_arg) => {
                    cap_ok = true;
                }
                Fact::Ge(a, b) if *b == amount_arg && is_cap_expr(a, &amount_arg) => {
                    cap_ok = true;
                }
                Fact::Lt(a, b) if *a == amount_arg && is_cap_expr(b, &amount_arg) => {
                    cap_ok = true;
                }
                Fact::Gt(a, b) if *b == amount_arg && is_cap_expr(a, &amount_arg) => {
                    cap_ok = true;
                }
                Fact::Ge(a, b) if *a == amount_arg && is_cap_expr(b, &amount_arg) => {
                    cap_inverted = true;
                }
                Fact::Gt(a, b) if *a == amount_arg && is_cap_expr(b, &amount_arg) => {
                    cap_inverted = true;
                }
                _ => {}
            }
        }
    }
    if token_ok && cap_ok {
        return None;
    }
    let first = sensitive
        .iter()
        .map(|(_, pc)| *pc)
        .min()
        .unwrap_or(fr.entry_pc);
    let mut missing = Vec::new();
    if !token_ok {
        if token_inverted {
            missing.push("inverted supported-token equality guard");
        } else {
            missing.push("supported-token equality guard");
        }
    }
    if !cap_ok {
        if cap_inverted {
            missing.push("inverted amount <= maxFlashLoan cap guard");
        } else {
            missing.push("amount <= maxFlashLoan cap guard");
        }
    }
    Some(Finding::new(
        "FlashFeeZeroRoundingOrUncappedMax",
        "Medium",
        fr.selector,
        first,
        &format!(
            "flashLoan is missing a dominating {}",
            missing.join(" and ")
        ),
        vec![format!("sensitive_event_pc=0x{:x}", first)],
    ))
}

fn is_lender_expr(expr: &Sym) -> bool {
    match expr {
        Sym::Storage(_) => true,
        Sym::Const(v) => !v.is_zero(),
        _ => false,
    }
}

fn is_storage_keyed_by_actor(expr: &Sym, actor: &Sym) -> bool {
    matches!(expr, Sym::Storage(inner) if contains_actor(inner, actor))
}

fn is_xor_with_lender(expr: &Sym, actor: &Sym) -> bool {
    match expr {
        Sym::Xor(a, b) => {
            (a.as_ref() == actor && is_lender_expr(b)) || (b.as_ref() == actor && is_lender_expr(a))
        }
        _ => false,
    }
}

fn has_caller_lender_fact(facts: &[Fact]) -> bool {
    facts.iter().any(|f| match f {
        Fact::Eq(a, b) => {
            (*a == Sym::Caller && is_lender_expr(b))
                || (*b == Sym::Caller && is_lender_expr(a))
                || (const_is_zero(a) && is_xor_with_lender(b, &Sym::Caller))
                || (const_is_zero(b) && is_xor_with_lender(a, &Sym::Caller))
                || (is_storage_keyed_by_actor(a, &Sym::Caller)
                    && const_val(b).is_some_and(|v| !v.is_zero()))
                || (is_storage_keyed_by_actor(b, &Sym::Caller)
                    && const_val(a).is_some_and(|v| !v.is_zero()))
        }
        Fact::Zero(expr) => is_xor_with_lender(expr, &Sym::Caller),
        Fact::NonZero(expr) => is_storage_keyed_by_actor(expr, &Sym::Caller),
        _ => false,
    })
}

fn has_origin_lender_fact(facts: &[Fact]) -> bool {
    facts.iter().any(|f| match f {
        Fact::Eq(a, b) => {
            (*a == Sym::Origin && is_lender_expr(b)) || (*b == Sym::Origin && is_lender_expr(a))
        }
        Fact::Zero(expr) => is_xor_with_lender(expr, &Sym::Origin),
        _ => false,
    })
}

fn has_inverted_caller_fact(facts: &[Fact]) -> bool {
    facts.iter().any(|f| match f {
        Fact::Ne(a, b) => {
            (*a == Sym::Caller && is_lender_expr(b))
                || (*b == Sym::Caller && is_lender_expr(a))
                || (const_is_zero(a) && is_xor_with_lender(b, &Sym::Caller))
                || (const_is_zero(b) && is_xor_with_lender(a, &Sym::Caller))
        }
        Fact::NonZero(expr) => is_xor_with_lender(expr, &Sym::Caller),
        Fact::Zero(expr) => is_storage_keyed_by_actor(expr, &Sym::Caller),
        _ => false,
    })
}

fn has_initiator_this_fact(facts: &[Fact]) -> bool {
    facts.iter().any(|f| match f {
        Fact::Eq(a, b) => {
            (*a == Sym::CalldataWord(4) && *b == Sym::Address)
                || (*b == Sym::CalldataWord(4) && *a == Sym::Address)
        }
        _ => false,
    })
}

fn detect_unauthenticated_borrower_callback(fr: &FunctionReport) -> Option<Finding> {
    let mut sensitive: Vec<(usize, usize)> = Vec::new();
    for e in &fr.events {
        match &e.data {
            EventData::SStore { .. } => sensitive.push((e.block_pc, e.pc)),
            EventData::Call(_) => sensitive.push((e.block_pc, e.pc)),
            _ => {}
        }
    }
    sensitive.sort_unstable();
    if sensitive.is_empty() {
        return None;
    }
    let mut first_vuln: Option<(usize, String)> = None;
    for (bpc, pc) in &sensitive {
        let guards: Vec<&Guard> = fr
            .guards
            .iter()
            .filter(|g| fr.guard_before_pos(g, *bpc, *pc))
            .collect();
        let facts: Vec<Fact> = guards
            .iter()
            .flat_map(|g| g.facts.iter().cloned())
            .collect();
        let caller_ok = has_caller_lender_fact(&facts);
        let origin_used = has_origin_lender_fact(&facts);
        let inverted = has_inverted_caller_fact(&facts);
        let initiator_ok = has_initiator_this_fact(&facts);
        if caller_ok && initiator_ok {
            continue;
        }
        let reason = if origin_used && !caller_ok {
            "borrower onFlashLoan authenticates lender with tx.origin instead of msg.sender"
        } else if inverted && !caller_ok {
            "borrower onFlashLoan has inverted msg.sender==lender guard polarity"
        } else if !caller_ok {
            "borrower onFlashLoan mutates/calls out without dominating msg.sender==lender check"
        } else {
            "borrower onFlashLoan mutates/calls out without dominating initiator==address(this) check"
        };
        first_vuln = Some((*pc, reason.to_string()));
        break;
    }
    let (pc, reason) = first_vuln?;
    Some(Finding::new(
        "FlashBorrowerUnauthenticatedCallback",
        "Critical",
        fr.selector,
        pc,
        &reason,
        vec![format!("sensitive_event_pc=0x{:x}", pc)],
    ))
}

// ---------------------------------------------------------------------------
// Deterministic JSON report and whole-contract analysis
// ---------------------------------------------------------------------------

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

fn json_string(input: &str) -> String {
    format!("\"{}\"", json_escape(input))
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FunctionSummary {
    selector: String,
    name: String,
    entry_pc: usize,
    reachable_blocks: usize,
    guard_count: usize,
    call_count: usize,
}

#[derive(Clone, Debug)]
struct Analysis {
    codehash: String,
    findings: Vec<Finding>,
    functions: Vec<FunctionSummary>,
    report_json: String,
}

fn build_report_json(
    codehash: &str,
    findings: &[Finding],
    functions: &[FunctionSummary],
) -> String {
    let mut s = String::new();
    s.push('{');
    s.push_str("\"schema\":");
    s.push_str(&json_string("evm-atlas-stage3-defi-flash-v1"));
    s.push_str(",\"codehash\":");
    s.push_str(&json_string(codehash));
    s.push_str(",\"findings\":[");
    for (i, f) in findings.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push('{');
        s.push_str("\"code\":");
        s.push_str(&json_string(&f.code));
        s.push_str(",\"severity\":");
        s.push_str(&json_string(&f.severity));
        s.push_str(",\"function\":");
        s.push_str(&json_string(&f.function));
        s.push_str(",\"selector\":");
        s.push_str(&json_string(&f.selector));
        s.push_str(&format!(",\"pc\":{}", f.pc));
        s.push_str(",\"reason\":");
        s.push_str(&json_string(&f.reason));
        s.push_str(",\"evidence\":[");
        for (j, e) in f.evidence.iter().enumerate() {
            if j > 0 {
                s.push(',');
            }
            s.push_str(&json_string(e));
        }
        s.push_str("]}");
    }
    s.push_str("],\"functions\":[");
    for (i, f) in functions.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push('{');
        s.push_str("\"selector\":");
        s.push_str(&json_string(&f.selector));
        s.push_str(",\"name\":");
        s.push_str(&json_string(&f.name));
        s.push_str(&format!(",\"entry_pc\":{}", f.entry_pc));
        s.push_str(&format!(",\"reachable_blocks\":{}", f.reachable_blocks));
        s.push_str(&format!(",\"guard_count\":{}", f.guard_count));
        s.push_str(&format!(",\"call_count\":{}", f.call_count));
        s.push('}');
    }
    s.push_str("]}");
    s
}

fn analyze_contract(raw: &[u8]) -> Analysis {
    let codehash = hex0x(&keccak256(raw));
    let exec = strip_cbor_metadata(raw);
    let insns = decode_insns(&exec);
    let cfg = Cfg::build(&insns);
    let entries = discover_selectors(&insns, &cfg);
    let mut functions = Vec::new();
    let mut reports: BTreeMap<[u8; 4], FunctionReport> = BTreeMap::new();
    for (sel, entry) in entries {
        let relevant = matches!(
            sel,
            SEL_FLASH_LOAN
                | SEL_FLASH_FEE
                | SEL_ON_FLASH_LOAN
                | SEL_MAX_FLASH_LOAN
                | SEL_TRANSFER
                | SEL_TRANSFER_FROM
                | SEL_BALANCE_OF
        );
        if !relevant {
            continue;
        }
        let fr = simulate_function(&insns, &cfg, Some(sel), entry);
        functions.push(FunctionSummary {
            selector: hex0x(&sel),
            name: selector_name(sel).to_string(),
            entry_pc: entry,
            reachable_blocks: fr.reachable.len(),
            guard_count: fr.guards.len(),
            call_count: fr.calls().len(),
        });
        reports.insert(sel, fr);
    }
    functions
        .sort_by(|a, b| (a.selector.as_str(), a.entry_pc).cmp(&(b.selector.as_str(), b.entry_pc)));

    let mut findings = Vec::new();
    if let Some(fr) = reports.get(&SEL_FLASH_LOAN) {
        if let Some(f) = detect_missing_magic_callback_check(fr) {
            findings.push(f);
        }
        if let Some(f) = detect_missing_repayment_or_burn(fr) {
            findings.push(f);
        }
        if let Some(f) = detect_uncapped_flash_loan(fr) {
            findings.push(f);
        }
    }
    if let Some(fr) = reports.get(&SEL_FLASH_FEE)
        && let Some(f) = detect_floor_fee_rounding(fr)
    {
        findings.push(f);
    }
    if let Some(fr) = reports.get(&SEL_ON_FLASH_LOAN)
        && let Some(f) = detect_unauthenticated_borrower_callback(fr)
    {
        findings.push(f);
    }
    findings.sort();
    findings.dedup();
    let report_json = build_report_json(&codehash, &findings, &functions);
    Analysis {
        codehash,
        findings,
        functions,
        report_json,
    }
}

fn finding_codes(a: &Analysis) -> Vec<&str> {
    a.findings.iter().map(|f| f.code.as_str()).collect()
}

fn has_finding(a: &Analysis, code: &str) -> bool {
    a.findings.iter().any(|f| f.code == code)
}

// ---------------------------------------------------------------------------
// Test-side miniature EVM assembler and fixture builders
// ---------------------------------------------------------------------------

const TOKEN_ADDR: [u8; 20] = [0x11; 20];
const LENDER_ADDR: [u8; 20] = [0x22; 20];
const CAP_LIMIT: u64 = 1_000_000;
const FEE_BPS: u64 = 9;
const FEE_DIV: u64 = 10_000;
const FEE_MEM: u16 = 0x0100;
const PRE_BAL_MEM: u16 = 0x0120;

struct Asm {
    code: Vec<u8>,
    labels: HashMap<String, usize>,
    fixups: Vec<(usize, String)>,
}

impl Asm {
    fn new() -> Self {
        Self {
            code: Vec::new(),
            labels: HashMap::new(),
            fixups: Vec::new(),
        }
    }

    fn op(&mut self, op: u8) {
        self.code.push(op);
    }

    fn push_u8(&mut self, v: u8) {
        self.code.push(0x60);
        self.code.push(v);
    }

    fn push_u16(&mut self, v: u16) {
        self.code.push(0x61);
        self.code.extend_from_slice(&v.to_be_bytes());
    }

    fn push_u32(&mut self, v: u32) {
        self.code.push(0x63);
        self.code.extend_from_slice(&v.to_be_bytes());
    }

    fn push_u64_min(&mut self, v: u64) {
        if v <= 0xff {
            self.push_u8(v as u8);
        } else if v <= 0xffff {
            self.push_u16(v as u16);
        } else if let Ok(v32) = u32::try_from(v) {
            self.push_u32(v32);
        } else {
            self.code.push(0x67);
            self.code.extend_from_slice(&v.to_be_bytes());
        }
    }

    fn push_selector(&mut self, sel: [u8; 4]) {
        self.code.push(0x63);
        self.code.extend_from_slice(&sel);
    }

    fn push20(&mut self, addr: [u8; 20]) {
        self.code.push(0x73);
        self.code.extend_from_slice(&addr);
    }

    fn push15(&mut self, bytes: [u8; 15]) {
        self.code.push(0x6e);
        self.code.extend_from_slice(&bytes);
    }

    fn push32(&mut self, bytes: [u8; 32]) {
        self.code.push(0x7f);
        self.code.extend_from_slice(&bytes);
    }

    fn label(&mut self, name: &str) {
        self.labels.insert(name.to_string(), self.code.len());
    }

    fn jumpdest(&mut self, name: &str) {
        self.label(name);
        self.op(0x5b);
    }

    fn push_label(&mut self, label: &str) {
        self.code.push(0x61);
        let pos = self.code.len();
        self.code.extend_from_slice(&[0, 0]);
        self.fixups.push((pos, label.to_string()));
    }

    fn jumpi_to(&mut self, label: &str) {
        self.push_label(label);
        self.op(0x57);
    }

    fn jump_to(&mut self, label: &str) {
        self.push_label(label);
        self.op(0x56);
    }

    fn assemble(mut self) -> Vec<u8> {
        for (pos, label) in self.fixups.clone() {
            let target = *self
                .labels
                .get(&label)
                .unwrap_or_else(|| panic!("missing label {label}"));
            assert!(target <= 0xffff, "label target out of range");
            self.code[pos] = (target >> 8) as u8;
            self.code[pos + 1] = target as u8;
        }
        self.code
    }
}

fn emit_calldata_load(a: &mut Asm, off: u8) {
    a.push_u8(off);
    a.op(0x35);
}

fn emit_mstore_at(a: &mut Asm, off: u8) {
    a.push_u8(off);
    a.op(0x52);
}

fn emit_begin_call_data(a: &mut Asm, sel: [u8; 4]) {
    a.push_selector(sel);
    a.push_u8(0xe0);
    a.op(0x1b);
    a.push_u8(0);
    a.op(0x52);
}

#[allow(clippy::too_many_arguments)]
fn emit_call_const_target(
    a: &mut Asm,
    op: u8,
    target: [u8; 20],
    args_offset: u8,
    args_size: u16,
    ret_offset: u8,
    ret_size: u8,
) {
    a.push_u8(ret_size);
    a.push_u8(ret_offset);
    a.push_u16(args_size);
    a.push_u8(args_offset);
    if matches!(op, 0xf1 | 0xf2) {
        a.push_u8(0);
    }
    a.push20(target);
    a.push_u16(0xffff);
    a.op(op);
}

fn emit_call_receiver_target(a: &mut Asm, args_size: u16, ret_offset: u8, ret_size: u8) {
    a.push_u8(ret_size);
    a.push_u8(ret_offset);
    a.push_u16(args_size);
    a.push_u8(0);
    a.push_u8(0);
    emit_calldata_load(a, 0x04);
    a.push_u16(0xffff);
    a.op(0xf1);
}

fn emit_require_call_success(a: &mut Asm, revert_label: &str) {
    a.op(0x80); // DUP1
    a.op(0x15); // ISZERO
    a.jumpi_to(revert_label);
}

fn emit_fee_formula(a: &mut Asm, amount_off: u8, mode: FeeMode) {
    match mode {
        FeeMode::Ceiling(bps) => {
            emit_calldata_load(a, amount_off);
            a.push_u64_min(bps);
            a.op(0x02);
            a.push_u64_min(FEE_DIV - 1);
            a.op(0x01);
            a.push_u64_min(FEE_DIV);
            a.op(0x04);
        }
        FeeMode::Floor(bps) => {
            emit_calldata_load(a, amount_off);
            a.push_u64_min(bps);
            a.op(0x02);
            a.push_u64_min(FEE_DIV);
            a.op(0x04);
        }
        FeeMode::Zero => {
            a.push_u8(0);
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum FeeMode {
    Ceiling(u64),
    Floor(u64),
    Zero,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MagicGuardMode {
    Correct,
    WrongConst,
    WrongNear,
    Inverted,
    Xor,
    XorInverted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CallbackDecodeMode {
    InlineRet,
    ReturnDataCopy,
}

#[derive(Clone, Copy, Debug)]
struct LenderOpts {
    fee: FeeMode,
    token_guard: bool,
    token_guard_inverted: bool,
    cap_guard: bool,
    cap_guard_inverted: bool,
    success_guard: bool,
    success_inverted: bool,
    size_guard: bool,
    magic_guard: Option<MagicGuardMode>,
    repayment: RepayMode,
    callback_decode: CallbackDecodeMode,
    callback_split_non_dominating: bool,
    repayment_split_non_dominating: bool,
}

#[derive(Clone, Copy, Debug)]
enum RepayMode {
    FullTransferFrom,
    AmountOnlyTransferFrom,
    UncheckedReturnTransferFrom,
    SuccessOnlyTransferFrom,
    None,
}

impl Default for LenderOpts {
    fn default() -> Self {
        Self {
            fee: FeeMode::Ceiling(FEE_BPS),
            token_guard: true,
            token_guard_inverted: false,
            cap_guard: true,
            cap_guard_inverted: false,
            success_guard: true,
            success_inverted: false,
            size_guard: true,
            magic_guard: Some(MagicGuardMode::Correct),
            repayment: RepayMode::FullTransferFrom,
            callback_decode: CallbackDecodeMode::InlineRet,
            callback_split_non_dominating: false,
            repayment_split_non_dominating: false,
        }
    }
}

fn emit_callback_check_block(a: &mut Asm, opts: &LenderOpts) {
    if opts.success_guard {
        if opts.success_inverted {
            a.op(0x80); // DUP1: preserve success for the later POP
            a.jumpi_to("revert"); // jump (revert) when call succeeded
        } else {
            emit_require_call_success(a, "revert");
        }
    }
    if opts.size_guard {
        a.op(0x3d); // RETURNDATASIZE
        a.push_u8(0x20);
        a.op(0x10); // LT -> retSize < 32
        a.jumpi_to("revert");
    }
    if let Some(mode) = opts.magic_guard {
        emit_mload(a, 0x80);
        match mode {
            MagicGuardMode::Correct => {
                a.push32(CALLBACK_SUCCESS);
                a.op(0x14);
                a.op(0x15);
                a.jumpi_to("revert");
            }
            MagicGuardMode::WrongConst => {
                a.push32([0x11; 32]);
                a.op(0x14);
                a.op(0x15);
                a.jumpi_to("revert");
            }
            MagicGuardMode::WrongNear => {
                let mut near = CALLBACK_SUCCESS;
                near[31] ^= 0x01;
                a.push32(near);
                a.op(0x14);
                a.op(0x15);
                a.jumpi_to("revert");
            }
            MagicGuardMode::Inverted => {
                a.push32(CALLBACK_SUCCESS);
                a.op(0x14);
                a.jumpi_to("revert");
            }
            MagicGuardMode::Xor => {
                a.push32(CALLBACK_SUCCESS);
                a.op(0x18); // XOR
                a.op(0x15); // ISZERO
                a.op(0x15); // ISZERO -> revert when XOR != 0
                a.jumpi_to("revert");
            }
            MagicGuardMode::XorInverted => {
                a.push32(CALLBACK_SUCCESS);
                a.op(0x18); // XOR
                a.op(0x15); // ISZERO -> revert when XOR == 0
                a.jumpi_to("revert");
            }
        }
    }
}

fn emit_mload(a: &mut Asm, off: u8) {
    a.push_u8(off);
    a.op(0x51);
}

fn emit_store_mem_word_from_calldata(a: &mut Asm, calldata_off: u8, mem_off: u8) {
    emit_calldata_load(a, calldata_off);
    emit_mstore_at(a, mem_off);
}

fn emit_lender_body(a: &mut Asm, opts: &LenderOpts) {
    a.jumpdest("flash_loan");
    if opts.token_guard {
        emit_calldata_load(a, 0x24);
        a.push20(TOKEN_ADDR);
        a.op(0x14);
        if opts.token_guard_inverted {
            a.jumpi_to("revert");
        } else {
            a.op(0x15);
            a.jumpi_to("revert");
        }
    }
    if opts.cap_guard {
        emit_calldata_load(a, 0x44);
        a.push_u64_min(CAP_LIMIT);
        if opts.cap_guard_inverted {
            a.op(0x10); // LT: amount < cap (inverted guard)
        } else {
            a.op(0x11); // GT: amount > cap
        }
        a.jumpi_to("revert");
    }
    emit_fee_formula(a, 0x44, opts.fee);
    a.push_u16(FEE_MEM);
    a.op(0x52);

    // token.transfer(receiver, amount)
    emit_begin_call_data(a, SEL_TRANSFER);
    emit_store_mem_word_from_calldata(a, 0x04, 0x04);
    emit_store_mem_word_from_calldata(a, 0x44, 0x24);
    emit_call_const_target(a, 0xf1, TOKEN_ADDR, 0, 0x44, 0x80, 0x20);
    emit_require_call_success(a, "revert");
    a.op(0x50); // POP success

    // borrower.onFlashLoan(caller, token, amount, fee, data)
    emit_begin_call_data(a, SEL_ON_FLASH_LOAN);
    a.op(0x33);
    emit_mstore_at(a, 0x04);
    emit_store_mem_word_from_calldata(a, 0x24, 0x24);
    emit_store_mem_word_from_calldata(a, 0x44, 0x44);
    a.push_u16(FEE_MEM);
    a.op(0x51);
    emit_mstore_at(a, 0x64);
    a.push_u8(0xa0);
    emit_mstore_at(a, 0x84);
    match opts.callback_decode {
        CallbackDecodeMode::InlineRet => {
            emit_call_receiver_target(a, 0xa4, 0x80, 0x20);
        }
        CallbackDecodeMode::ReturnDataCopy => {
            emit_call_receiver_target(a, 0xa4, 0, 0);
            a.push_u8(0x20); // size
            a.push_u8(0x00); // offset
            a.push_u8(0x80); // dest
            a.op(0x3e); // RETURNDATACOPY
        }
    }

    if opts.callback_split_non_dominating {
        a.op(0x34); // CALLVALUE
        a.op(0x15); // ISZERO
        a.jumpi_to("cb_checks");
        a.op(0x50); // POP success on unprotected path
        a.op(0x00); // STOP
        a.jumpdest("cb_checks");
        emit_callback_check_block(a, opts);
        a.op(0x50);
        a.op(0x00);
    } else {
        emit_callback_check_block(a, opts);
        a.op(0x50); // POP callback call success
    }

    let emit_repayment = |a: &mut Asm| {
        emit_begin_call_data(a, SEL_TRANSFER_FROM);
        emit_store_mem_word_from_calldata(a, 0x04, 0x04);
        a.op(0x30); // ADDRESS
        emit_mstore_at(a, 0x24);
        match opts.repayment {
            RepayMode::FullTransferFrom
            | RepayMode::UncheckedReturnTransferFrom
            | RepayMode::SuccessOnlyTransferFrom => {
                emit_calldata_load(a, 0x44);
                a.push_u16(FEE_MEM);
                a.op(0x51);
                a.op(0x01);
                emit_mstore_at(a, 0x44);
            }
            RepayMode::AmountOnlyTransferFrom => {
                emit_calldata_load(a, 0x44);
                emit_mstore_at(a, 0x44);
            }
            RepayMode::None => {}
        }
        if !matches!(opts.repayment, RepayMode::None) {
            emit_call_const_target(a, 0xf1, TOKEN_ADDR, 0, 0x64, 0x80, 0x20);
            match opts.repayment {
                RepayMode::FullTransferFrom => {
                    emit_require_call_success(a, "revert");
                    emit_mload(a, 0x80);
                    a.op(0x15);
                    a.jumpi_to("revert");
                    a.op(0x50); // POP original success
                }
                RepayMode::UncheckedReturnTransferFrom => {
                    a.op(0x50); // POP unchecked success, no return-data check
                }
                RepayMode::SuccessOnlyTransferFrom => {
                    emit_require_call_success(a, "revert");
                    a.op(0x50); // POP success but ignore returned bool
                }
                RepayMode::AmountOnlyTransferFrom => {
                    emit_require_call_success(a, "revert");
                    emit_mload(a, 0x80);
                    a.op(0x15);
                    a.jumpi_to("revert");
                    a.op(0x50);
                }
                RepayMode::None => {}
            }
        }
    };

    if opts.callback_split_non_dominating {
        // callback check block already returned/stopped above.
    } else if opts.repayment_split_non_dominating {
        a.op(0x34);
        a.op(0x15);
        a.jumpi_to("do_repay");
        a.op(0x00); // STOP without repayment
        a.jumpdest("do_repay");
        emit_repayment(a);
        a.op(0x00);
    } else {
        emit_repayment(a);
        a.op(0x00);
    }
}

fn emit_max_flash_loan_body(a: &mut Asm) {
    a.jumpdest("max_flash_loan");
    a.push_u64_min(CAP_LIMIT);
    a.push_u8(0);
    a.op(0x52);
    a.push_u8(0x20);
    a.push_u8(0);
    a.op(0xf3);
}

fn emit_flash_fee_body(a: &mut Asm, mode: FeeMode) {
    a.jumpdest("flash_fee");
    emit_fee_formula(a, 0x24, mode);
    a.push_u8(0);
    a.op(0x52);
    a.push_u8(0x20);
    a.push_u8(0);
    a.op(0xf3);
}

fn build_lender_contract(opts: LenderOpts) -> Vec<u8> {
    let mut a = Asm::new();
    // Dispatcher
    a.op(0x36);
    a.push_u8(4);
    a.op(0x10);
    a.jumpi_to("revert");
    a.push_u8(0);
    a.op(0x35);
    a.push_u8(0xe0);
    a.op(0x1c);
    a.op(0x80);
    a.push_selector(SEL_FLASH_LOAN);
    a.op(0x14);
    a.jumpi_to("flash_loan");
    a.op(0x80);
    a.push_selector(SEL_MAX_FLASH_LOAN);
    a.op(0x14);
    a.jumpi_to("max_flash_loan");
    a.op(0x80);
    a.push_selector(SEL_FLASH_FEE);
    a.op(0x14);
    a.jumpi_to("flash_fee");
    a.jump_to("revert");
    emit_lender_body(&mut a, &opts);
    emit_max_flash_loan_body(&mut a);
    emit_flash_fee_body(&mut a, opts.fee);
    a.jumpdest("revert");
    a.push_u8(0);
    a.push_u8(0);
    a.op(0xfd);
    a.assemble()
}

fn build_flash_fee_only_contract(mode: FeeMode) -> Vec<u8> {
    let mut a = Asm::new();
    a.op(0x36);
    a.push_u8(4);
    a.op(0x10);
    a.jumpi_to("revert");
    a.push_u8(0);
    a.op(0x35);
    a.push_u8(0xe0);
    a.op(0x1c);
    a.op(0x80);
    a.push_selector(SEL_FLASH_FEE);
    a.op(0x14);
    a.jumpi_to("flash_fee");
    a.op(0x80);
    a.push_selector(SEL_MAX_FLASH_LOAN);
    a.op(0x14);
    a.jumpi_to("max_flash_loan");
    a.jump_to("revert");
    emit_max_flash_loan_body(&mut a);
    emit_flash_fee_body(&mut a, mode);
    a.jumpdest("revert");
    a.push_u8(0);
    a.push_u8(0);
    a.op(0xfd);
    a.assemble()
}

fn build_zero_fee_minter_contract() -> Vec<u8> {
    let mut a = Asm::new();
    a.op(0x36);
    a.push_u8(4);
    a.op(0x10);
    a.jumpi_to("revert");
    a.push_u8(0);
    a.op(0x35);
    a.push_u8(0xe0);
    a.op(0x1c);
    a.op(0x80);
    a.push_selector(SEL_FLASH_LOAN);
    a.op(0x14);
    a.jumpi_to("flash_loan");
    a.op(0x80);
    a.push_selector(SEL_MAX_FLASH_LOAN);
    a.op(0x14);
    a.jumpi_to("max_flash_loan");
    a.op(0x80);
    a.push_selector(SEL_FLASH_FEE);
    a.op(0x14);
    a.jumpi_to("flash_fee");
    a.jump_to("revert");

    a.jumpdest("flash_loan");
    emit_calldata_load(&mut a, 0x24);
    a.push20(TOKEN_ADDR);
    a.op(0x14);
    a.op(0x15);
    a.jumpi_to("revert");
    emit_calldata_load(&mut a, 0x44);
    a.push_u64_min(CAP_LIMIT);
    a.op(0x11);
    a.jumpi_to("revert");
    a.push_u8(0);
    a.push_u16(FEE_MEM);
    a.op(0x52);

    // totalSupply += amount (mint)
    a.push_u8(1);
    a.op(0x54);
    emit_calldata_load(&mut a, 0x44);
    a.op(0x01);
    a.push_u8(1);
    a.op(0x55);

    // callback
    emit_begin_call_data(&mut a, SEL_ON_FLASH_LOAN);
    a.op(0x33);
    emit_mstore_at(&mut a, 0x04);
    emit_store_mem_word_from_calldata(&mut a, 0x24, 0x24);
    emit_store_mem_word_from_calldata(&mut a, 0x44, 0x44);
    a.push_u16(FEE_MEM);
    a.op(0x51);
    emit_mstore_at(&mut a, 0x64);
    a.push_u8(0xa0);
    emit_mstore_at(&mut a, 0x84);
    emit_call_receiver_target(&mut a, 0xa4, 0x80, 0x20);
    let opts = LenderOpts::default();
    emit_callback_check_block(&mut a, &opts);
    a.op(0x50);

    // totalSupply -= amount (burn)
    a.push_u8(1);
    a.op(0x54);
    emit_calldata_load(&mut a, 0x44);
    a.op(0x03);
    a.push_u8(1);
    a.op(0x55);
    a.op(0x00);

    emit_max_flash_loan_body(&mut a);
    emit_flash_fee_body(&mut a, FeeMode::Zero);
    a.jumpdest("revert");
    a.push_u8(0);
    a.push_u8(0);
    a.op(0xfd);
    a.assemble()
}

fn build_fee_burn_minter_contract(sequential_burn: bool) -> Vec<u8> {
    let mut a = Asm::new();
    a.op(0x36);
    a.push_u8(4);
    a.op(0x10);
    a.jumpi_to("revert");
    a.push_u8(0);
    a.op(0x35);
    a.push_u8(0xe0);
    a.op(0x1c);
    a.op(0x80);
    a.push_selector(SEL_FLASH_LOAN);
    a.op(0x14);
    a.jumpi_to("flash_loan");
    a.op(0x80);
    a.push_selector(SEL_MAX_FLASH_LOAN);
    a.op(0x14);
    a.jumpi_to("max_flash_loan");
    a.op(0x80);
    a.push_selector(SEL_FLASH_FEE);
    a.op(0x14);
    a.jumpi_to("flash_fee");
    a.jump_to("revert");

    a.jumpdest("flash_loan");
    emit_calldata_load(&mut a, 0x24);
    a.push20(TOKEN_ADDR);
    a.op(0x14);
    a.op(0x15);
    a.jumpi_to("revert");
    emit_calldata_load(&mut a, 0x44);
    a.push_u64_min(CAP_LIMIT);
    a.op(0x11);
    a.jumpi_to("revert");
    emit_fee_formula(&mut a, 0x44, FeeMode::Ceiling(FEE_BPS));
    a.push_u16(FEE_MEM);
    a.op(0x52);

    // totalSupply += amount (mint)
    a.push_u8(1);
    a.op(0x54);
    emit_calldata_load(&mut a, 0x44);
    a.op(0x01);
    a.push_u8(1);
    a.op(0x55);

    // callback
    emit_begin_call_data(&mut a, SEL_ON_FLASH_LOAN);
    a.op(0x33);
    emit_mstore_at(&mut a, 0x04);
    emit_store_mem_word_from_calldata(&mut a, 0x24, 0x24);
    emit_store_mem_word_from_calldata(&mut a, 0x44, 0x44);
    a.push_u16(FEE_MEM);
    a.op(0x51);
    emit_mstore_at(&mut a, 0x64);
    a.push_u8(0xa0);
    emit_mstore_at(&mut a, 0x84);
    emit_call_receiver_target(&mut a, 0xa4, 0x80, 0x20);
    let opts = LenderOpts::default();
    emit_callback_check_block(&mut a, &opts);
    a.op(0x50);

    // totalSupply -= (amount + fee)
    a.push_u8(1);
    a.op(0x54);
    if sequential_burn {
        emit_calldata_load(&mut a, 0x44);
        a.op(0x03);
        a.push_u16(FEE_MEM);
        a.op(0x51);
        a.op(0x03);
    } else {
        emit_calldata_load(&mut a, 0x44);
        a.push_u16(FEE_MEM);
        a.op(0x51);
        a.op(0x01);
        a.op(0x03);
    }
    a.push_u8(1);
    a.op(0x55);
    a.op(0x00);

    emit_max_flash_loan_body(&mut a);
    emit_flash_fee_body(&mut a, FeeMode::Ceiling(FEE_BPS));
    a.jumpdest("revert");
    a.push_u8(0);
    a.push_u8(0);
    a.op(0xfd);
    a.assemble()
}

#[derive(Clone, Copy, Debug)]
enum BalanceMode {
    Full,
    FullReversed,
    MissingFee,
    Inverted,
    NonDominating,
}

fn build_balance_delta_lender(mode: BalanceMode) -> Vec<u8> {
    let mut a = Asm::new();
    a.op(0x36);
    a.push_u8(4);
    a.op(0x10);
    a.jumpi_to("revert");
    a.push_u8(0);
    a.op(0x35);
    a.push_u8(0xe0);
    a.op(0x1c);
    a.op(0x80);
    a.push_selector(SEL_FLASH_LOAN);
    a.op(0x14);
    a.jumpi_to("flash_loan");
    a.op(0x80);
    a.push_selector(SEL_FLASH_FEE);
    a.op(0x14);
    a.jumpi_to("flash_fee");
    a.jump_to("revert");

    a.jumpdest("flash_loan");
    emit_calldata_load(&mut a, 0x24);
    a.push20(TOKEN_ADDR);
    a.op(0x14);
    a.op(0x15);
    a.jumpi_to("revert");
    emit_calldata_load(&mut a, 0x44);
    a.push_u64_min(CAP_LIMIT);
    a.op(0x11);
    a.jumpi_to("revert");
    emit_fee_formula(&mut a, 0x44, FeeMode::Ceiling(FEE_BPS));
    a.push_u16(FEE_MEM);
    a.op(0x52);

    // balanceOf(this) before
    emit_begin_call_data(&mut a, SEL_BALANCE_OF);
    a.op(0x30);
    emit_mstore_at(&mut a, 0x04);
    emit_call_const_target(&mut a, 0xfa, TOKEN_ADDR, 0, 0x24, 0x80, 0x20);
    emit_require_call_success(&mut a, "revert");
    a.op(0x50);
    emit_mload(&mut a, 0x80);
    a.push_u16(PRE_BAL_MEM);
    a.op(0x52);

    // transfer out
    emit_begin_call_data(&mut a, SEL_TRANSFER);
    emit_store_mem_word_from_calldata(&mut a, 0x04, 0x04);
    emit_store_mem_word_from_calldata(&mut a, 0x44, 0x24);
    emit_call_const_target(&mut a, 0xf1, TOKEN_ADDR, 0, 0x44, 0x80, 0x20);
    emit_require_call_success(&mut a, "revert");
    a.op(0x50);

    // callback
    emit_begin_call_data(&mut a, SEL_ON_FLASH_LOAN);
    a.op(0x33);
    emit_mstore_at(&mut a, 0x04);
    emit_store_mem_word_from_calldata(&mut a, 0x24, 0x24);
    emit_store_mem_word_from_calldata(&mut a, 0x44, 0x44);
    a.push_u16(FEE_MEM);
    a.op(0x51);
    emit_mstore_at(&mut a, 0x64);
    a.push_u8(0xa0);
    emit_mstore_at(&mut a, 0x84);
    emit_call_receiver_target(&mut a, 0xa4, 0x80, 0x20);
    let opts = LenderOpts::default();
    emit_callback_check_block(&mut a, &opts);
    a.op(0x50);

    if matches!(mode, BalanceMode::NonDominating) {
        a.op(0x34); // CALLVALUE
        a.op(0x15); // ISZERO
        a.jumpi_to("bal_check");
        a.op(0x00); // early STOP with no invariant check
        a.jumpdest("bal_check");
    }

    // balanceOf(this) after
    emit_begin_call_data(&mut a, SEL_BALANCE_OF);
    a.op(0x30);
    emit_mstore_at(&mut a, 0x04);
    emit_call_const_target(&mut a, 0xfa, TOKEN_ADDR, 0, 0x24, 0x80, 0x20);
    emit_require_call_success(&mut a, "revert");
    a.op(0x50);

    // post >= pre + fee (or variant)
    match mode {
        BalanceMode::Full | BalanceMode::NonDominating => {
            emit_mload(&mut a, 0x80);
            a.push_u16(PRE_BAL_MEM);
            a.op(0x51);
            a.push_u16(FEE_MEM);
            a.op(0x51);
            a.op(0x01);
            a.op(0x10); // LT: post < pre + fee
            a.jumpi_to("revert");
        }
        BalanceMode::FullReversed => {
            // pre + fee <= post, implemented as revert if pre + fee > post.
            a.push_u16(PRE_BAL_MEM);
            a.op(0x51);
            a.push_u16(FEE_MEM);
            a.op(0x51);
            a.op(0x01);
            emit_mload(&mut a, 0x80);
            a.op(0x11); // GT: pre + fee > post
            a.jumpi_to("revert");
        }
        BalanceMode::MissingFee => {
            emit_mload(&mut a, 0x80);
            a.push_u16(PRE_BAL_MEM);
            a.op(0x51);
            a.op(0x10); // LT: post < pre
            a.jumpi_to("revert");
        }
        BalanceMode::Inverted => {
            emit_mload(&mut a, 0x80);
            a.push_u16(PRE_BAL_MEM);
            a.op(0x51);
            a.push_u16(FEE_MEM);
            a.op(0x51);
            a.op(0x01);
            a.op(0x11); // GT: post > pre + fee, inverted guard
            a.jumpi_to("revert");
        }
    }
    a.op(0x00);

    emit_flash_fee_body(&mut a, FeeMode::Ceiling(FEE_BPS));
    a.jumpdest("revert");
    a.push_u8(0);
    a.push_u8(0);
    a.op(0xfd);
    a.assemble()
}

#[derive(Clone, Copy, Debug)]
struct BorrowerOpts {
    caller_guard: bool,
    immutable_lender: bool,
    push15_lender: bool,
    mapping_lender: bool,
    bool_mapping_lender: bool,
    xor_caller_guard: bool,
    origin_guard: bool,
    inverted_caller: bool,
    initiator_guard: bool,
    initiator_offset: u8,
    initiator_after_mutation: bool,
    mutation_before_auth: bool,
    call_before_auth: bool,
    mutate: bool,
}

impl Default for BorrowerOpts {
    fn default() -> Self {
        Self {
            caller_guard: true,
            immutable_lender: false,
            push15_lender: false,
            mapping_lender: false,
            bool_mapping_lender: false,
            xor_caller_guard: false,
            origin_guard: false,
            inverted_caller: false,
            initiator_guard: true,
            initiator_offset: 4,
            initiator_after_mutation: false,
            mutation_before_auth: false,
            call_before_auth: false,
            mutate: true,
        }
    }
}

fn emit_borrower_mutation(a: &mut Asm) {
    a.push_u8(0);
    a.op(0x54);
    a.push_u8(1);
    a.op(0x01);
    a.push_u8(0);
    a.op(0x55);
}

fn emit_borrower_body(a: &mut Asm, opts: BorrowerOpts) {
    a.jumpdest("on_flash_loan");
    if opts.call_before_auth {
        // Pre-auth STATICCALL (a sensitive outbound call).
        for _ in 0..6 {
            a.push_u8(0);
        }
        a.op(0xfa);
        a.op(0x50);
    }
    if opts.mutation_before_auth {
        emit_borrower_mutation(a);
    }
    if opts.caller_guard {
        if opts.bool_mapping_lender {
            // require(isLender[msg.sender])
            a.op(0x33);
            a.push_u8(0);
            a.op(0x52);
            a.push_u8(2);
            a.push_u8(0x20);
            a.op(0x52);
            a.push_u16(0x40);
            a.push_u8(0);
            a.op(0x20);
            a.op(0x54);
            if opts.inverted_caller {
                a.jumpi_to("revert");
            } else {
                a.op(0x15);
                a.jumpi_to("revert");
            }
        } else {
            if opts.origin_guard {
                a.op(0x32);
            } else {
                a.op(0x33);
            }
            if opts.immutable_lender {
                a.push20(LENDER_ADDR);
            } else if opts.push15_lender {
                a.push15([0x33; 15]);
            } else if opts.mapping_lender {
                // SLOAD(keccak256(token || lenderSlot))
                emit_calldata_load(a, 0x24);
                a.push_u8(0);
                a.op(0x52);
                a.push_u8(2);
                a.push_u8(0x20);
                a.op(0x52);
                a.push_u16(0x40);
                a.push_u8(0);
                a.op(0x20);
                a.op(0x54);
            } else {
                a.push_u8(2);
                a.op(0x54);
            }
            if opts.xor_caller_guard {
                a.op(0x18); // XOR
                if opts.inverted_caller {
                    a.op(0x15); // ISZERO
                    a.jumpi_to("revert");
                } else {
                    a.jumpi_to("revert");
                }
            } else {
                a.op(0x14);
                if opts.inverted_caller {
                    a.jumpi_to("revert");
                } else {
                    a.op(0x15);
                    a.jumpi_to("revert");
                }
            }
        }
    }
    if opts.initiator_guard && !opts.initiator_after_mutation {
        a.push_u8(opts.initiator_offset);
        a.op(0x35);
        a.op(0x30);
        a.op(0x14);
        a.op(0x15);
        a.jumpi_to("revert");
    }
    if opts.mutate && !opts.mutation_before_auth {
        emit_borrower_mutation(a);
    }
    if opts.initiator_guard && opts.initiator_after_mutation {
        a.push_u8(opts.initiator_offset);
        a.op(0x35);
        a.op(0x30);
        a.op(0x14);
        a.op(0x15);
        a.jumpi_to("revert");
    }
    a.push32(CALLBACK_SUCCESS);
    a.push_u8(0);
    a.op(0x52);
    a.push_u8(0x20);
    a.push_u8(0);
    a.op(0xf3);
}

fn build_borrower_contract(opts: BorrowerOpts) -> Vec<u8> {
    let mut a = Asm::new();
    a.op(0x36);
    a.push_u8(4);
    a.op(0x10);
    a.jumpi_to("revert");
    a.push_u8(0);
    a.op(0x35);
    a.push_u8(0xe0);
    a.op(0x1c);
    a.op(0x80);
    a.push_selector(SEL_ON_FLASH_LOAN);
    a.op(0x14);
    a.jumpi_to("on_flash_loan");
    a.jump_to("revert");
    emit_borrower_body(&mut a, opts);
    a.jumpdest("revert");
    a.push_u8(0);
    a.push_u8(0);
    a.op(0xfd);
    a.assemble()
}

fn append_cbor_metadata(mut code: Vec<u8>, payload: &[u8]) -> Vec<u8> {
    assert!(payload.len() <= 0xffff);
    let start = code.len();
    let _ = start;
    code.extend_from_slice(payload);
    code.push((payload.len() >> 8) as u8);
    code.push(payload.len() as u8);
    code
}

fn clean_lender_bytecode() -> Vec<u8> {
    build_lender_contract(LenderOpts::default())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn keccak_empty_vector() {
    assert_eq!(
        hex_of(&keccak256(b"")),
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
}

#[test]
fn keccak_abc_vector() {
    assert_eq!(
        hex_of(&keccak256(b"abc")),
        "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    );
}

#[test]
fn callback_success_matches_keccak256_of_topic() {
    let h = keccak256(b"ERC3156FlashBorrower.onFlashLoan");
    assert_eq!(h, CALLBACK_SUCCESS);
    assert_eq!(
        hex_of(&h),
        "439148f0bbc682ca079e46d6e2c2f0c1e3b820f1a291b069d8882abf8cf18dd9"
    );
}

#[test]
fn selector_flash_loan_matches() {
    assert_eq!(
        selector_of("flashLoan(address,address,uint256,bytes)"),
        SEL_FLASH_LOAN
    );
}

#[test]
fn selector_max_flash_loan_matches() {
    assert_eq!(selector_of("maxFlashLoan(address)"), SEL_MAX_FLASH_LOAN);
}

#[test]
fn selector_flash_fee_matches() {
    assert_eq!(selector_of("flashFee(address,uint256)"), SEL_FLASH_FEE);
}

#[test]
fn selector_on_flash_loan_matches() {
    assert_eq!(
        selector_of("onFlashLoan(address,address,uint256,uint256,bytes)"),
        SEL_ON_FLASH_LOAN
    );
}

#[test]
fn selector_transfer_matches() {
    assert_eq!(selector_of("transfer(address,uint256)"), SEL_TRANSFER);
}

#[test]
fn selector_transfer_from_matches() {
    assert_eq!(
        selector_of("transferFrom(address,address,uint256)"),
        SEL_TRANSFER_FROM
    );
}

#[test]
fn selector_balance_of_matches() {
    assert_eq!(selector_of("balanceOf(address)"), SEL_BALANCE_OF);
}

#[test]
fn clean_lender_has_no_findings() {
    let raw = clean_lender_bytecode();
    let analysis = analyze_contract(&raw);
    assert!(
        analysis.findings.is_empty(),
        "unexpected findings: {:?}",
        analysis.findings
    );
    assert!(analysis.functions.iter().any(|f| f.name == "flashLoan"));
    assert!(analysis.functions.iter().any(|f| f.name == "flashFee"));
    assert!(analysis.functions.iter().any(|f| f.name == "maxFlashLoan"));
}

#[test]
fn detects_missing_callback_magic_and_success_checks() {
    let opts = LenderOpts {
        success_guard: false,
        size_guard: false,
        magic_guard: None,
        ..LenderOpts::default()
    };
    let analysis = analyze_contract(&build_lender_contract(opts));
    assert!(has_finding(
        &analysis,
        "FlashLoanMissingMagicCallbackReturnCheck"
    ));
    let f = analysis
        .findings
        .iter()
        .find(|f| f.code == "FlashLoanMissingMagicCallbackReturnCheck")
        .unwrap();
    assert_eq!(f.severity, "High");
}

#[test]
fn detects_callback_missing_success_guard_only() {
    let opts = LenderOpts {
        success_guard: false,
        ..LenderOpts::default()
    };
    let analysis = analyze_contract(&build_lender_contract(opts));
    assert!(has_finding(
        &analysis,
        "FlashLoanMissingMagicCallbackReturnCheck"
    ));
}

#[test]
fn detects_callback_missing_magic_guard_only() {
    let opts = LenderOpts {
        magic_guard: None,
        ..LenderOpts::default()
    };
    let analysis = analyze_contract(&build_lender_contract(opts));
    assert!(has_finding(
        &analysis,
        "FlashLoanMissingMagicCallbackReturnCheck"
    ));
}

#[test]
fn detects_callback_inverted_magic_polarity() {
    let opts = LenderOpts {
        magic_guard: Some(MagicGuardMode::Inverted),
        ..LenderOpts::default()
    };
    let analysis = analyze_contract(&build_lender_contract(opts));
    let f = analysis
        .findings
        .iter()
        .find(|f| f.code == "FlashLoanMissingMagicCallbackReturnCheck")
        .expect("expected callback finding");
    assert!(f.reason.contains("inverted") || f.reason.contains("CALLBACK_SUCCESS"));
}

#[test]
fn detects_callback_wrong_magic_constant() {
    let opts = LenderOpts {
        magic_guard: Some(MagicGuardMode::WrongConst),
        ..LenderOpts::default()
    };
    let analysis = analyze_contract(&build_lender_contract(opts));
    let f = analysis
        .findings
        .iter()
        .find(|f| f.code == "FlashLoanMissingMagicCallbackReturnCheck")
        .expect("expected callback finding");
    assert!(f.reason.contains("wrong magic") || f.reason.contains("CALLBACK_SUCCESS"));
}

#[test]
fn detects_callback_missing_return_size_check() {
    let opts = LenderOpts {
        size_guard: false,
        ..LenderOpts::default()
    };
    let analysis = analyze_contract(&build_lender_contract(opts));
    let f = analysis
        .findings
        .iter()
        .find(|f| f.code == "FlashLoanMissingMagicCallbackReturnCheck")
        .expect("expected callback finding");
    assert!(f.reason.contains("RETURNDATASIZE"));
}

#[test]
fn detects_callback_non_dominating_checks() {
    let opts = LenderOpts {
        callback_split_non_dominating: true,
        ..LenderOpts::default()
    };
    let analysis = analyze_contract(&build_lender_contract(opts));
    assert!(has_finding(
        &analysis,
        "FlashLoanMissingMagicCallbackReturnCheck"
    ));
}

#[test]
fn detects_missing_repayment_entirely() {
    let opts = LenderOpts {
        repayment: RepayMode::None,
        ..LenderOpts::default()
    };
    let analysis = analyze_contract(&build_lender_contract(opts));
    let f = analysis
        .findings
        .iter()
        .find(|f| f.code == "FlashMintMissingRepaymentOrBurnCheck")
        .expect("expected repayment finding");
    assert_eq!(f.severity, "Critical");
}

#[test]
fn detects_repayment_missing_fee() {
    let opts = LenderOpts {
        repayment: RepayMode::AmountOnlyTransferFrom,
        ..LenderOpts::default()
    };
    let analysis = analyze_contract(&build_lender_contract(opts));
    assert!(has_finding(
        &analysis,
        "FlashMintMissingRepaymentOrBurnCheck"
    ));
}

#[test]
fn detects_transfer_from_unchecked_return() {
    let opts = LenderOpts {
        repayment: RepayMode::UncheckedReturnTransferFrom,
        ..LenderOpts::default()
    };
    let analysis = analyze_contract(&build_lender_contract(opts));
    let f = analysis
        .findings
        .iter()
        .find(|f| f.code == "FlashMintMissingRepaymentOrBurnCheck")
        .expect("expected repayment finding");
    assert!(f.reason.contains("transferFrom") || f.reason.contains("return"));
}

#[test]
fn detects_repayment_non_dominating() {
    let opts = LenderOpts {
        repayment_split_non_dominating: true,
        ..LenderOpts::default()
    };
    let analysis = analyze_contract(&build_lender_contract(opts));
    assert!(has_finding(
        &analysis,
        "FlashMintMissingRepaymentOrBurnCheck"
    ));
}

#[test]
fn clean_balance_delta_lender_has_no_findings() {
    let raw = build_balance_delta_lender(BalanceMode::Full);
    let analysis = analyze_contract(&raw);
    assert!(
        analysis.findings.is_empty(),
        "unexpected findings: {:?}",
        analysis.findings
    );
}

#[test]
fn detects_balance_delta_missing_fee() {
    let raw = build_balance_delta_lender(BalanceMode::MissingFee);
    let analysis = analyze_contract(&raw);
    let f = analysis
        .findings
        .iter()
        .find(|f| f.code == "FlashMintMissingRepaymentOrBurnCheck")
        .expect("expected repayment finding");
    assert!(f.reason.contains("fee") || f.reason.contains("balBefore"));
}

#[test]
fn detects_balance_delta_inverted_polarity() {
    let raw = build_balance_delta_lender(BalanceMode::Inverted);
    let analysis = analyze_contract(&raw);
    assert!(has_finding(
        &analysis,
        "FlashMintMissingRepaymentOrBurnCheck"
    ));
}

#[test]
fn clean_zero_fee_flash_minter_has_no_findings() {
    let raw = build_zero_fee_minter_contract();
    let analysis = analyze_contract(&raw);
    assert!(
        analysis.findings.is_empty(),
        "unexpected findings: {:?}",
        analysis.findings
    );
}

#[test]
fn detects_flash_fee_floor_rounding() {
    let raw = build_flash_fee_only_contract(FeeMode::Floor(FEE_BPS));
    let analysis = analyze_contract(&raw);
    let f = analysis
        .findings
        .iter()
        .find(|f| f.code == "FlashFeeZeroRoundingOrUncappedMax")
        .expect("expected fee rounding finding");
    assert_eq!(f.severity, "Medium");
}

#[test]
fn clean_flash_fee_ceiling_rounding() {
    let raw = build_flash_fee_only_contract(FeeMode::Ceiling(FEE_BPS));
    let analysis = analyze_contract(&raw);
    assert!(
        !has_finding(&analysis, "FlashFeeZeroRoundingOrUncappedMax"),
        "unexpected findings: {:?}",
        analysis.findings
    );
}

#[test]
fn clean_flash_fee_explicit_zero() {
    let raw = build_flash_fee_only_contract(FeeMode::Zero);
    let analysis = analyze_contract(&raw);
    assert!(
        !has_finding(&analysis, "FlashFeeZeroRoundingOrUncappedMax"),
        "unexpected findings: {:?}",
        analysis.findings
    );
}

#[test]
fn detects_flash_loan_missing_supported_token_guard() {
    let opts = LenderOpts {
        token_guard: false,
        ..LenderOpts::default()
    };
    let analysis = analyze_contract(&build_lender_contract(opts));
    let f = analysis
        .findings
        .iter()
        .find(|f| f.code == "FlashFeeZeroRoundingOrUncappedMax")
        .expect("expected uncapped finding");
    assert!(f.reason.contains("supported-token"));
}

#[test]
fn detects_flash_loan_missing_max_cap_guard() {
    let opts = LenderOpts {
        cap_guard: false,
        ..LenderOpts::default()
    };
    let analysis = analyze_contract(&build_lender_contract(opts));
    let f = analysis
        .findings
        .iter()
        .find(|f| f.code == "FlashFeeZeroRoundingOrUncappedMax")
        .expect("expected uncapped finding");
    assert!(f.reason.contains("maxFlashLoan") || f.reason.contains("cap"));
}

#[test]
fn clean_read_only_view_contract_has_no_findings() {
    let raw = build_flash_fee_only_contract(FeeMode::Ceiling(FEE_BPS));
    let analysis = analyze_contract(&raw);
    assert!(analysis.findings.is_empty());
    assert!(analysis.functions.iter().any(|f| f.name == "flashFee"));
    assert!(analysis.functions.iter().any(|f| f.name == "maxFlashLoan"));
}

#[test]
fn detects_borrower_unauthenticated_callback() {
    let opts = BorrowerOpts {
        caller_guard: false,
        initiator_guard: false,
        ..BorrowerOpts::default()
    };
    let analysis = analyze_contract(&build_borrower_contract(opts));
    let f = analysis
        .findings
        .iter()
        .find(|f| f.code == "FlashBorrowerUnauthenticatedCallback")
        .expect("expected borrower finding");
    assert_eq!(f.severity, "Critical");
}

#[test]
fn detects_borrower_missing_initiator_check() {
    let opts = BorrowerOpts {
        initiator_guard: false,
        ..BorrowerOpts::default()
    };
    let analysis = analyze_contract(&build_borrower_contract(opts));
    let f = analysis
        .findings
        .iter()
        .find(|f| f.code == "FlashBorrowerUnauthenticatedCallback")
        .expect("expected borrower finding");
    assert!(f.reason.contains("initiator"));
}

#[test]
fn detects_borrower_origin_instead_of_caller() {
    let opts = BorrowerOpts {
        caller_guard: true,
        origin_guard: true,
        ..BorrowerOpts::default()
    };
    let analysis = analyze_contract(&build_borrower_contract(opts));
    let f = analysis
        .findings
        .iter()
        .find(|f| f.code == "FlashBorrowerUnauthenticatedCallback")
        .expect("expected borrower finding");
    assert!(f.reason.contains("origin"));
}

#[test]
fn detects_borrower_inverted_caller_polarity() {
    let opts = BorrowerOpts {
        inverted_caller: true,
        ..BorrowerOpts::default()
    };
    let analysis = analyze_contract(&build_borrower_contract(opts));
    let f = analysis
        .findings
        .iter()
        .find(|f| f.code == "FlashBorrowerUnauthenticatedCallback")
        .expect("expected borrower finding");
    assert!(f.reason.contains("inverted") || f.reason.contains("msg.sender"));
}

#[test]
fn detects_borrower_non_dominating_initiator_check() {
    let opts = BorrowerOpts {
        initiator_after_mutation: true,
        ..BorrowerOpts::default()
    };
    let analysis = analyze_contract(&build_borrower_contract(opts));
    assert!(has_finding(
        &analysis,
        "FlashBorrowerUnauthenticatedCallback"
    ));
}

#[test]
fn clean_authenticated_borrower_has_no_findings() {
    let raw = build_borrower_contract(BorrowerOpts::default());
    let analysis = analyze_contract(&raw);
    assert!(
        analysis.findings.is_empty(),
        "unexpected findings: {:?}",
        analysis.findings
    );
}

#[test]
fn clean_borrower_with_immutable_lender_address_has_no_findings() {
    let raw = build_borrower_contract(BorrowerOpts {
        immutable_lender: true,
        ..BorrowerOpts::default()
    });
    let analysis = analyze_contract(&raw);
    assert!(
        analysis.findings.is_empty(),
        "unexpected findings: {:?}",
        analysis.findings
    );
}

#[test]
fn clean_read_only_borrower_callback_has_no_findings() {
    let opts = BorrowerOpts {
        caller_guard: false,
        initiator_guard: false,
        mutate: false,
        ..BorrowerOpts::default()
    };
    let analysis = analyze_contract(&build_borrower_contract(opts));
    assert!(analysis.findings.is_empty());
}

#[test]
fn cbor_metadata_spoofing_is_ignored() {
    let mut raw = clean_lender_bytecode();
    // Fake CBOR map containing malicious bytes that would look like skipped checks.
    let mut payload = vec![0xa2, 0x64];
    payload.extend_from_slice(b"ipfs");
    payload.extend_from_slice(&[0x58, 0x20]);
    for i in 0..32u8 {
        payload.push(i.wrapping_mul(7));
    }
    payload.extend_from_slice(&[
        0x00,
        0x00,
        0xfd,
        SEL_ON_FLASH_LOAN[0],
        SEL_ON_FLASH_LOAN[1],
        SEL_ON_FLASH_LOAN[2],
        SEL_ON_FLASH_LOAN[3],
    ]);
    raw = append_cbor_metadata(raw, &payload);
    let analysis = analyze_contract(&raw);
    assert!(
        analysis.findings.is_empty(),
        "metadata spoof leaked findings: {:?}",
        analysis.findings
    );
}

#[test]
fn dead_block_clean_checks_cannot_mask_vulnerability() {
    let opts = LenderOpts {
        repayment: RepayMode::None,
        ..LenderOpts::default()
    };
    let mut a = Asm::new();
    a.op(0x36);
    a.push_u8(4);
    a.op(0x10);
    a.jumpi_to("revert");
    a.push_u8(0);
    a.op(0x35);
    a.push_u8(0xe0);
    a.op(0x1c);
    a.op(0x80);
    a.push_selector(SEL_FLASH_LOAN);
    a.op(0x14);
    a.jumpi_to("flash_loan");
    a.jump_to("revert");
    emit_lender_body(&mut a, &opts);
    add_flash_fee_tail(&mut a);
    // Unreachable dead block containing fake repayment code.
    a.jumpdest("dead_checks");
    emit_calldata_load(&mut a, 0x04);
    a.push_u8(0xff);
    a.op(0x01);
    a.op(0x50);
    a.op(0x00);
    a.jumpdest("revert");
    a.push_u8(0);
    a.push_u8(0);
    a.op(0xfd);
    let analysis = analyze_contract(&a.assemble());
    assert!(has_finding(
        &analysis,
        "FlashMintMissingRepaymentOrBurnCheck"
    ));
}

fn add_flash_fee_tail(a: &mut Asm) {
    emit_flash_fee_body(a, FeeMode::Ceiling(FEE_BPS));
}

#[test]
fn dead_block_fake_selector_is_not_analyzed() {
    let mut a = Asm::new();
    a.op(0x36);
    a.push_u8(4);
    a.op(0x10);
    a.jumpi_to("revert");
    a.push_u8(0);
    a.op(0x35);
    a.push_u8(0xe0);
    a.op(0x1c);
    a.op(0x80);
    a.push_selector(SEL_ON_FLASH_LOAN);
    a.op(0x14);
    a.jumpi_to("on_flash_loan");
    a.jump_to("revert");
    a.jumpdest("on_flash_loan");
    // clean no-op view style body returning magic
    a.push32(CALLBACK_SUCCESS);
    a.push_u8(0);
    a.op(0x52);
    a.push_u8(0x20);
    a.push_u8(0);
    a.op(0xf3);
    // unreachable fake vulnerable borrower code
    a.jumpdest("dead");
    a.push_u8(0);
    a.op(0x54);
    a.push_u8(1);
    a.op(0x01);
    a.push_u8(0);
    a.op(0x55);
    a.op(0x00);
    a.jumpdest("revert");
    a.push_u8(0);
    a.push_u8(0);
    a.op(0xfd);
    let analysis = analyze_contract(&a.assemble());
    assert!(analysis.findings.is_empty());
}

#[test]
fn deterministic_report_json_is_identical_across_runs() {
    let raw = build_lender_contract(LenderOpts {
        magic_guard: None,
        repayment: RepayMode::None,
        ..LenderOpts::default()
    });
    let a1 = analyze_contract(&raw);
    let a2 = analyze_contract(&raw);
    assert_eq!(a1.report_json, a2.report_json);
    assert_eq!(a1.codehash, a2.codehash);
    assert_eq!(a1.findings, a2.findings);
}

#[test]
fn json_escaping_is_proper_and_roundtrips() {
    let tricky = "quote=\" back=\\ nl=\n cr=\r tab=\t ctrl=\u{0001}";
    let escaped = json_string(tricky);
    let parsed: serde_json::Value = serde_json::from_str(&escaped).expect("valid json");
    assert_eq!(parsed.as_str(), Some(tricky));

    let raw = build_lender_contract(LenderOpts {
        token_guard: false,
        cap_guard: false,
        magic_guard: Some(MagicGuardMode::WrongConst),
        repayment: RepayMode::None,
        ..LenderOpts::default()
    });
    let analysis = analyze_contract(&raw);
    let parsed: serde_json::Value =
        serde_json::from_str(&analysis.report_json).expect("report must be valid JSON");
    assert_eq!(parsed["schema"], "evm-atlas-stage3-defi-flash-v1");
    assert_eq!(parsed["codehash"], analysis.codehash);
    let findings = parsed["findings"].as_array().unwrap();
    assert!(!findings.is_empty());
    for f in findings {
        assert!(f["code"].is_string());
        assert!(f["severity"].is_string());
        assert!(f["reason"].is_string());
    }
}

#[test]
fn report_findings_are_deterministically_sorted() {
    let raw = build_lender_contract(LenderOpts {
        token_guard: false,
        cap_guard: false,
        magic_guard: None,
        repayment: RepayMode::None,
        ..LenderOpts::default()
    });
    let analysis = analyze_contract(&raw);
    let mut sorted = analysis.findings.clone();
    sorted.sort();
    assert_eq!(analysis.findings, sorted);
    let codes = finding_codes(&analysis);
    assert!(codes.contains(&"FlashLoanMissingMagicCallbackReturnCheck"));
    assert!(codes.contains(&"FlashMintMissingRepaymentOrBurnCheck"));
    assert!(codes.contains(&"FlashFeeZeroRoundingOrUncappedMax"));
}

#[test]
fn malformed_truncated_push_does_not_panic() {
    let raw = vec![0x7f, 0xde, 0xad, 0xbe, 0xef, 0x63, 0x5c];
    let analysis = analyze_contract(&raw);
    assert!(analysis.report_json.starts_with('{'));
}

#[test]
fn adversarial_24k_dup_add_latency_under_one_second() {
    let mut code = Vec::with_capacity(30_000);
    // Dispatcher so the selector path is reachable.
    code.extend_from_slice(&[
        0x36, 0x60, 0x04, 0x10, 0x61, 0x00, 0xa0, 0x57, 0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c,
    ]);
    // Keep repeating bounded symbolic arithmetic; no cargo evm_re::analyze call.
    code.extend_from_slice(&[0x80, 0x63, 0x5c, 0xff, 0xe9, 0xde, 0x14]);
    let dispatch_jump_pos = code.len();
    code.extend_from_slice(&[0x61, 0x00, 0xa0, 0x57, 0x00]);
    while code.len() < 24 * 1024 {
        code.extend_from_slice(&[0x5f, 0x80, 0x01, 0x80, 0x02, 0x80, 0x03, 0x80, 0x04, 0x50]);
    }
    // Body at 0xa0.
    while code.len() < 0xa0 {
        code.push(0x00);
    }
    code[dispatch_jump_pos + 1] = 0x00;
    code[dispatch_jump_pos + 2] = 0xa0;
    code.extend_from_slice(&[0x5b, 0x5f, 0x80, 0x01, 0x50, 0x00]);
    let raw = code;
    assert!(raw.len() >= 24 * 1024);
    let start = Instant::now();
    let analysis = analyze_contract(&raw);
    let elapsed = start.elapsed();
    assert!(elapsed.as_millis() < 1000, "analysis took {:?}", elapsed);
    assert!(analysis.report_json.len() < 200_000);
}

#[test]
fn adversarial_24k_random_opcodes_does_not_panic_or_hang() {
    let mut raw = vec![0x60, 0x04, 0x36, 0x10];
    let mut x: u32 = 0x1234_5678;
    while raw.len() < 24 * 1024 {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let b = (x >> 24) as u8;
        raw.push(b);
    }
    let start = Instant::now();
    let analysis = analyze_contract(&raw);
    assert!(start.elapsed().as_millis() < 1000);
    assert!(analysis.report_json.starts_with('{'));
}

#[test]
fn clean_controls_all_yield_zero_findings() {
    let fixtures = [
        clean_lender_bytecode(),
        build_zero_fee_minter_contract(),
        build_balance_delta_lender(BalanceMode::Full),
        build_borrower_contract(BorrowerOpts::default()),
        build_flash_fee_only_contract(FeeMode::Ceiling(FEE_BPS)),
        build_flash_fee_only_contract(FeeMode::Zero),
    ];
    for raw in fixtures {
        let analysis = analyze_contract(&raw);
        assert!(
            analysis.findings.is_empty(),
            "clean fixture produced findings: {:?}",
            analysis.findings
        );
    }
}

#[test]
fn unique_constant_selectors_are_eight_hex_chars() {
    let selectors = [
        SEL_FLASH_LOAN,
        SEL_MAX_FLASH_LOAN,
        SEL_FLASH_FEE,
        SEL_ON_FLASH_LOAN,
        SEL_TRANSFER,
        SEL_TRANSFER_FROM,
        SEL_BALANCE_OF,
    ];
    let unique: BTreeSet<[u8; 4]> = selectors.into_iter().collect();
    assert_eq!(unique.len(), selectors.len());
    for sel in selectors {
        let hex = hex_of(&sel);
        assert_eq!(hex.len(), 8);
    }
}

// ---------------------------------------------------------------------------
// Red-team regression tests
// ---------------------------------------------------------------------------

#[test]
fn clean_callback_xor_iszero_magic_comparison() {
    let opts = LenderOpts {
        magic_guard: Some(MagicGuardMode::Xor),
        ..LenderOpts::default()
    };
    let analysis = analyze_contract(&build_lender_contract(opts));
    assert!(
        analysis.findings.is_empty(),
        "secure XOR magic check produced findings: {:?}",
        analysis.findings
    );
}

#[test]
fn detects_callback_inverted_xor_magic_comparison() {
    let opts = LenderOpts {
        magic_guard: Some(MagicGuardMode::XorInverted),
        ..LenderOpts::default()
    };
    let analysis = analyze_contract(&build_lender_contract(opts));
    let f = analysis
        .findings
        .iter()
        .find(|f| f.code == "FlashLoanMissingMagicCallbackReturnCheck")
        .expect("expected callback finding");
    assert!(f.reason.contains("inverted") || f.reason.contains("CALLBACK_SUCCESS"));
}

#[test]
fn clean_callback_returndatacopy_return_decode() {
    let opts = LenderOpts {
        callback_decode: CallbackDecodeMode::ReturnDataCopy,
        ..LenderOpts::default()
    };
    let analysis = analyze_contract(&build_lender_contract(opts));
    assert!(
        analysis.findings.is_empty(),
        "secure RETURNDATACOPY decoding produced findings: {:?}",
        analysis.findings
    );
}

#[test]
fn detects_callback_returndatacopy_missing_magic() {
    let opts = LenderOpts {
        callback_decode: CallbackDecodeMode::ReturnDataCopy,
        magic_guard: None,
        ..LenderOpts::default()
    };
    let analysis = analyze_contract(&build_lender_contract(opts));
    assert!(has_finding(
        &analysis,
        "FlashLoanMissingMagicCallbackReturnCheck"
    ));
}

#[test]
fn detects_callback_wrong_magic_near_hash() {
    let opts = LenderOpts {
        magic_guard: Some(MagicGuardMode::WrongNear),
        ..LenderOpts::default()
    };
    let analysis = analyze_contract(&build_lender_contract(opts));
    let f = analysis
        .findings
        .iter()
        .find(|f| f.code == "FlashLoanMissingMagicCallbackReturnCheck")
        .expect("expected callback finding");
    assert!(f.reason.contains("wrong magic") || f.reason.contains("CALLBACK_SUCCESS"));
}

#[test]
fn detects_callback_inverted_success_polarity() {
    let opts = LenderOpts {
        success_inverted: true,
        ..LenderOpts::default()
    };
    let analysis = analyze_contract(&build_lender_contract(opts));
    let f = analysis
        .findings
        .iter()
        .find(|f| f.code == "FlashLoanMissingMagicCallbackReturnCheck")
        .expect("expected callback finding");
    assert!(f.reason.contains("inverted call-success polarity"));
}

#[test]
fn dead_block_decoy_callback_success_cannot_mask_missing_magic() {
    let opts = LenderOpts {
        magic_guard: None,
        ..LenderOpts::default()
    };
    let mut a = Asm::new();
    a.op(0x36);
    a.push_u8(4);
    a.op(0x10);
    a.jumpi_to("revert");
    a.push_u8(0);
    a.op(0x35);
    a.push_u8(0xe0);
    a.op(0x1c);
    a.op(0x80);
    a.push_selector(SEL_FLASH_LOAN);
    a.op(0x14);
    a.jumpi_to("flash_loan");
    a.jump_to("revert");
    emit_lender_body(&mut a, &opts);
    add_flash_fee_tail(&mut a);
    // Unreachable decoy block containing the correct magic comparison.
    a.jumpdest("dead_magic_checks");
    emit_mload(&mut a, 0x80);
    a.push32(CALLBACK_SUCCESS);
    a.op(0x14);
    a.op(0x15);
    a.jumpi_to("revert");
    a.op(0x00);
    a.jumpdest("revert");
    a.push_u8(0);
    a.push_u8(0);
    a.op(0xfd);
    let analysis = analyze_contract(&a.assemble());
    assert!(has_finding(
        &analysis,
        "FlashLoanMissingMagicCallbackReturnCheck"
    ));
}

#[test]
fn clean_balance_delta_reversed_operand_order() {
    let raw = build_balance_delta_lender(BalanceMode::FullReversed);
    let analysis = analyze_contract(&raw);
    assert!(
        analysis.findings.is_empty(),
        "reversed full invariant produced findings: {:?}",
        analysis.findings
    );
}

#[test]
fn balance_delta_inverted_reason_mentions_polarity() {
    let raw = build_balance_delta_lender(BalanceMode::Inverted);
    let analysis = analyze_contract(&raw);
    let f = analysis
        .findings
        .iter()
        .find(|f| f.code == "FlashMintMissingRepaymentOrBurnCheck")
        .expect("expected repayment finding");
    assert!(
        f.reason.contains("inverted"),
        "unexpected reason: {}",
        f.reason
    );
}

#[test]
fn detects_balance_delta_non_dominating_invariant() {
    let raw = build_balance_delta_lender(BalanceMode::NonDominating);
    let analysis = analyze_contract(&raw);
    let f = analysis
        .findings
        .iter()
        .find(|f| f.code == "FlashMintMissingRepaymentOrBurnCheck")
        .expect("expected repayment finding");
    assert!(
        f.reason.contains("not dominating"),
        "unexpected reason: {}",
        f.reason
    );
}

#[test]
fn detects_transfer_from_success_only_ignored_return_bool() {
    let opts = LenderOpts {
        repayment: RepayMode::SuccessOnlyTransferFrom,
        ..LenderOpts::default()
    };
    let analysis = analyze_contract(&build_lender_contract(opts));
    let f = analysis
        .findings
        .iter()
        .find(|f| f.code == "FlashMintMissingRepaymentOrBurnCheck")
        .expect("expected repayment finding");
    assert!(f.reason.contains("transferFrom") || f.reason.contains("return"));
}

#[test]
fn clean_fee_charging_flash_mint_burn() {
    for sequential in [false, true] {
        let raw = build_fee_burn_minter_contract(sequential);
        let analysis = analyze_contract(&raw);
        assert!(
            analysis.findings.is_empty(),
            "clean fee flash-mint burn (sequential={sequential}) produced: {:?}",
            analysis.findings
        );
    }
}

#[test]
fn detects_flash_loan_inverted_supported_token_guard() {
    let opts = LenderOpts {
        token_guard_inverted: true,
        ..LenderOpts::default()
    };
    let analysis = analyze_contract(&build_lender_contract(opts));
    let f = analysis
        .findings
        .iter()
        .find(|f| f.code == "FlashFeeZeroRoundingOrUncappedMax")
        .expect("expected uncapped finding");
    assert!(f.reason.contains("supported-token"));
}

#[test]
fn detects_flash_loan_inverted_cap_guard() {
    let opts = LenderOpts {
        cap_guard_inverted: true,
        ..LenderOpts::default()
    };
    let analysis = analyze_contract(&build_lender_contract(opts));
    let f = analysis
        .findings
        .iter()
        .find(|f| f.code == "FlashFeeZeroRoundingOrUncappedMax")
        .expect("expected uncapped finding");
    assert!(f.reason.contains("maxFlashLoan") || f.reason.contains("cap"));
}

#[test]
fn clean_floor_fee_zero_bps_rate() {
    let raw = build_flash_fee_only_contract(FeeMode::Floor(0));
    let analysis = analyze_contract(&raw);
    assert!(
        !has_finding(&analysis, "FlashFeeZeroRoundingOrUncappedMax"),
        "zero-rate fee produced findings: {:?}",
        analysis.findings
    );
}

#[test]
fn clean_borrower_with_storage_mapping_lender() {
    let raw = build_borrower_contract(BorrowerOpts {
        mapping_lender: true,
        ..BorrowerOpts::default()
    });
    let analysis = analyze_contract(&raw);
    assert!(
        analysis.findings.is_empty(),
        "mapping lender produced findings: {:?}",
        analysis.findings
    );
}

#[test]
fn clean_borrower_with_push15_immutable_lender() {
    let raw = build_borrower_contract(BorrowerOpts {
        push15_lender: true,
        ..BorrowerOpts::default()
    });
    let analysis = analyze_contract(&raw);
    assert!(
        analysis.findings.is_empty(),
        "push15 immutable lender produced findings: {:?}",
        analysis.findings
    );
}

#[test]
fn clean_borrower_xor_caller_auth() {
    let raw = build_borrower_contract(BorrowerOpts {
        xor_caller_guard: true,
        ..BorrowerOpts::default()
    });
    let analysis = analyze_contract(&raw);
    assert!(
        analysis.findings.is_empty(),
        "XOR caller auth produced findings: {:?}",
        analysis.findings
    );
}

#[test]
fn detects_borrower_wrong_initiator_offset() {
    let raw = build_borrower_contract(BorrowerOpts {
        initiator_offset: 0x24,
        ..BorrowerOpts::default()
    });
    let analysis = analyze_contract(&raw);
    let f = analysis
        .findings
        .iter()
        .find(|f| f.code == "FlashBorrowerUnauthenticatedCallback")
        .expect("expected borrower finding");
    assert!(f.reason.contains("initiator"));
}

#[test]
fn detects_borrower_initiator_without_caller() {
    let raw = build_borrower_contract(BorrowerOpts {
        caller_guard: false,
        initiator_guard: true,
        ..BorrowerOpts::default()
    });
    let analysis = analyze_contract(&raw);
    let f = analysis
        .findings
        .iter()
        .find(|f| f.code == "FlashBorrowerUnauthenticatedCallback")
        .expect("expected borrower finding");
    assert!(f.reason.contains("msg.sender"));
}

#[test]
fn detects_borrower_auth_after_sstore() {
    let raw = build_borrower_contract(BorrowerOpts {
        mutation_before_auth: true,
        ..BorrowerOpts::default()
    });
    let analysis = analyze_contract(&raw);
    assert!(has_finding(
        &analysis,
        "FlashBorrowerUnauthenticatedCallback"
    ));
}

#[test]
fn detects_borrower_auth_after_call() {
    let raw = build_borrower_contract(BorrowerOpts {
        call_before_auth: true,
        ..BorrowerOpts::default()
    });
    let analysis = analyze_contract(&raw);
    assert!(has_finding(
        &analysis,
        "FlashBorrowerUnauthenticatedCallback"
    ));
}

#[test]
fn malformed_huge_memory_offsets_do_not_panic() {
    let mut a = Asm::new();
    a.op(0x36);
    a.push_u8(4);
    a.op(0x10);
    a.jumpi_to("revert");
    a.push_u8(0);
    a.op(0x35);
    a.push_u8(0xe0);
    a.op(0x1c);
    a.op(0x80);
    a.push_selector(SEL_FLASH_LOAN);
    a.op(0x14);
    a.jumpi_to("flash_loan");
    a.jump_to("revert");
    a.jumpdest("flash_loan");
    let push_u64_max = |a: &mut Asm| {
        a.code.push(0x67);
        a.code.extend_from_slice(&[0xff; 8]);
    };
    // MSTORE at u64::MAX.
    a.push_u8(0x42);
    push_u64_max(&mut a);
    a.op(0x52);
    // MLOAD at u64::MAX.
    push_u64_max(&mut a);
    a.op(0x51);
    a.op(0x50);
    // CALL with huge argsOffset and retOffset.
    a.push_u8(0);
    push_u64_max(&mut a);
    a.push_u16(0x44);
    push_u64_max(&mut a);
    a.push_u8(0);
    a.push20(TOKEN_ADDR);
    a.push_u16(0xffff);
    a.op(0xf1);
    a.op(0x50);
    a.op(0x00);
    a.jumpdest("revert");
    a.push_u8(0);
    a.push_u8(0);
    a.op(0xfd);
    let analysis = analyze_contract(&a.assemble());
    assert!(analysis.report_json.starts_with('{'));
}

#[test]
fn cbor_metadata_clean_checks_cannot_mask_vulnerable_lender() {
    let mut raw = build_lender_contract(LenderOpts {
        magic_guard: None,
        repayment: RepayMode::None,
        ..LenderOpts::default()
    });
    let mut payload = vec![0xa4, 0x64];
    payload.extend_from_slice(b"ipfs");
    payload.extend_from_slice(&[0x58, 0x20]);
    for i in 0..32u8 {
        payload.push(i.wrapping_mul(13));
    }
    // Decoy clean callback magic and repayment fragments inside metadata.
    payload.push(0x7f);
    payload.extend_from_slice(&CALLBACK_SUCCESS);
    payload.extend_from_slice(&[0x14, 0x15, 0x63, 0x23, 0xb8, 0x72, 0xdd, 0x00, 0xfd]);
    raw = append_cbor_metadata(raw, &payload);
    let analysis = analyze_contract(&raw);
    assert!(has_finding(
        &analysis,
        "FlashLoanMissingMagicCallbackReturnCheck"
    ));
    assert!(has_finding(
        &analysis,
        "FlashMintMissingRepaymentOrBurnCheck"
    ));
}

#[test]
fn json_escaping_all_control_chars_roundtrips() {
    let mut tricky = String::new();
    for c in 0u8..=0x1f {
        tricky.push(c as char);
    }
    tricky.push_str("quote=\" slash=\\ unicode=\u{00e9}\u{2603}");
    let escaped = json_string(&tricky);
    let parsed: serde_json::Value = serde_json::from_str(&escaped).expect("valid json");
    assert_eq!(parsed.as_str(), Some(tricky.as_str()));
}

#[test]
fn adversarial_24k_many_blocks_latency_under_one_second() {
    let mut a = Asm::new();
    a.op(0x36);
    a.push_u8(4);
    a.op(0x10);
    a.jumpi_to("revert");
    a.push_u8(0);
    a.op(0x35);
    a.push_u8(0xe0);
    a.op(0x1c);
    a.op(0x80);
    a.push_selector(SEL_FLASH_LOAN);
    a.op(0x14);
    a.jumpi_to("flash_loan");
    a.jump_to("revert");
    a.jumpdest("flash_loan");
    while a.code.len() < 24 * 1024 {
        a.op(0x5b); // JUMPDEST: split into a new block
        a.op(0x5f);
        a.op(0x80);
        a.op(0x01);
        a.op(0x50);
    }
    a.op(0x00);
    a.jumpdest("revert");
    a.push_u8(0);
    a.push_u8(0);
    a.op(0xfd);
    let raw = a.assemble();
    assert!(raw.len() >= 24 * 1024);
    let start = Instant::now();
    let analysis = analyze_contract(&raw);
    let elapsed = start.elapsed();
    assert!(elapsed.as_millis() < 1000, "analysis took {:?}", elapsed);
    assert!(analysis.report_json.len() < 200_000);
}

#[test]
fn clean_borrower_with_boolean_lender_mapping() {
    let raw = build_borrower_contract(BorrowerOpts {
        bool_mapping_lender: true,
        ..BorrowerOpts::default()
    });
    let analysis = analyze_contract(&raw);
    assert!(
        analysis.findings.is_empty(),
        "boolean lender mapping produced findings: {:?}",
        analysis.findings
    );
}

#[test]
fn detects_borrower_inverted_boolean_lender_mapping() {
    let raw = build_borrower_contract(BorrowerOpts {
        bool_mapping_lender: true,
        inverted_caller: true,
        ..BorrowerOpts::default()
    });
    let analysis = analyze_contract(&raw);
    let f = analysis
        .findings
        .iter()
        .find(|f| f.code == "FlashBorrowerUnauthenticatedCallback")
        .expect("expected borrower finding");
    assert!(f.reason.contains("inverted") || f.reason.contains("msg.sender"));
}
