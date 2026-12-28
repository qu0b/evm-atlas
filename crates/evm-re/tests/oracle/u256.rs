//! 256-bit integers for the reference interpreter. Plain schoolbook algorithms on 64-bit limbs,
//! written independently of `evm_re::cfa::word`, which this is used to check.

use std::cmp::Ordering;

/// Little-endian limbs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct U256(pub [u64; 4]);

impl Ord for U256 {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.iter().rev().cmp(other.0.iter().rev())
    }
}

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl From<u64> for U256 {
    fn from(v: u64) -> Self {
        Self([v, 0, 0, 0])
    }
}

impl From<bool> for U256 {
    fn from(v: bool) -> Self {
        Self::from(u64::from(v))
    }
}

impl U256 {
    pub const ZERO: Self = Self([0; 4]);
    pub const MAX: Self = Self([u64::MAX; 4]);

    /// Big-endian bytes, at most 32.
    pub fn from_be(bytes: &[u8]) -> Self {
        let mut word = [0; 32];
        word[32 - bytes.len()..].copy_from_slice(bytes);
        let mut out = Self::ZERO;
        for (limb, bytes) in out.0.iter_mut().rev().zip(word.as_chunks().0) {
            *limb = u64::from_be_bytes(*bytes);
        }
        out
    }

    pub fn to_be(self) -> [u8; 32] {
        let mut out = [0; 32];
        for (bytes, limb) in out.as_chunks_mut().0.iter_mut().zip(self.0.iter().rev()) {
            *bytes = limb.to_be_bytes();
        }
        out
    }

    pub fn is_zero(self) -> bool {
        self == Self::ZERO
    }

    pub fn as_usize(self) -> Option<usize> {
        let small = self.0[1..].iter().all(|&l| l == 0);
        small.then(|| usize::try_from(self.0[0]).ok()).flatten()
    }

    pub fn bit(self, i: usize) -> bool {
        self.0[i / 64] >> (i % 64) & 1 == 1
    }

    fn is_negative(self) -> bool {
        self.bit(255)
    }

    pub fn map2(self, other: Self, f: impl Fn(u64, u64) -> u64) -> Self {
        Self(std::array::from_fn(|i| f(self.0[i], other.0[i])))
    }

    pub fn not(self) -> Self {
        self.map2(self, |a, _| !a)
    }

    /// Sum and carry out of the top bit.
    fn carrying_add(self, other: Self) -> (Self, bool) {
        let mut carry = 0;
        let limbs = std::array::from_fn(|i| {
            let sum = u128::from(self.0[i]) + u128::from(other.0[i]) + carry;
            carry = sum >> 64;
            sum as u64
        });
        (Self(limbs), carry != 0)
    }

    pub fn add(self, other: Self) -> Self {
        self.carrying_add(other).0
    }

    pub fn neg(self) -> Self {
        self.not().add(Self::from(1))
    }

    pub fn sub(self, other: Self) -> Self {
        self.add(other.neg())
    }

    pub fn mul(self, other: Self) -> Self {
        let mut out = [0u64; 4];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 - i {
                let product = u128::from(self.0[i]) * u128::from(other.0[j]);
                let sum = product + u128::from(out[i + j]) + carry;
                out[i + j] = sum as u64;
                carry = sum >> 64;
            }
        }
        Self(out)
    }

    /// Quotient and remainder; both zero for a zero divisor, as in the EVM.
    pub fn div_rem(self, divisor: Self) -> (Self, Self) {
        if divisor.is_zero() {
            return (Self::ZERO, Self::ZERO);
        }
        let (mut quotient, mut rest) = (Self::ZERO, Self::ZERO);
        if divisor.0[1..] == [0; 3] {
            // Limb by limb, which are digits here.
            let divisor = u128::from(divisor.0[0]);
            for (digit, limb) in quotient.0.iter_mut().zip(self.0).rev() {
                let value = u128::from(rest.0[0]) << 64 | u128::from(limb);
                (*digit, rest.0[0]) = ((value / divisor) as u64, (value % divisor) as u64);
            }
            return (quotient, rest);
        }
        // Bit by bit. The rest is smaller than the divisor until it has as many bits.
        let bits = |v: Self| 256 - v.leading_zeros();
        let rounds = (bits(self) + 1).saturating_sub(bits(divisor));
        rest = self.shr(rounds);
        for i in (0..rounds).rev() {
            let overflow = rest.bit(255);
            rest = rest.add(rest);
            rest.0[0] |= u64::from(self.bit(i));
            if overflow || rest >= divisor {
                rest = rest.sub(divisor);
                quotient.0[i / 64] |= 1 << (i % 64);
            }
        }
        (quotient, rest)
    }

    fn abs(self) -> Self {
        if self.is_negative() { self.neg() } else { self }
    }

    /// Truncated signed division; the remainder takes the sign of the dividend.
    pub fn signed_div_rem(self, divisor: Self) -> (Self, Self) {
        let (quotient, rest) = self.abs().div_rem(divisor.abs());
        let sign = |v: Self, negative: bool| if negative { v.neg() } else { v };
        (
            sign(quotient, self.is_negative() != divisor.is_negative()),
            sign(rest, self.is_negative()),
        )
    }

    pub fn add_mod(self, other: Self, modulus: Self) -> Self {
        if modulus.is_zero() {
            return Self::ZERO;
        }
        let (a, b) = (self.div_rem(modulus).1, other.div_rem(modulus).1);
        let (sum, carry) = a.carrying_add(b);
        if carry || sum >= modulus {
            sum.sub(modulus)
        } else {
            sum
        }
    }

    pub fn mul_mod(self, other: Self, modulus: Self) -> Self {
        (0..256).rev().fold(Self::ZERO, |acc, i| {
            let doubled = acc.add_mod(acc, modulus);
            if other.bit(i) {
                doubled.add_mod(self, modulus)
            } else {
                doubled
            }
        })
    }

    pub fn pow(self, exponent: Self) -> Self {
        let bits = 256 - exponent.leading_zeros();
        (0..bits).rev().fold(Self::from(1), |acc, i| {
            let squared = acc.mul(acc);
            if exponent.bit(i) {
                squared.mul(self)
            } else {
                squared
            }
        })
    }

    pub fn signed_lt(self, other: Self) -> bool {
        match (self.is_negative(), other.is_negative()) {
            (true, false) => true,
            (false, true) => false,
            _ => self < other,
        }
    }

    pub fn shl(self, n: usize) -> Self {
        // Limb `i` takes its low bits from limb `i - n / 64` and the ones shifted out below it.
        let limb = |i: Option<usize>| i.and_then(|i| self.0.get(i)).copied().unwrap_or(0);
        let (limbs, bits) = (n / 64, n % 64);
        Self(std::array::from_fn(|i| {
            let from = i.checked_sub(limbs);
            let below = limb(from.and_then(|i| i.checked_sub(1)));
            limb(from) << bits | below.checked_shr(64 - bits as u32).unwrap_or(0)
        }))
    }

    pub fn shr(self, n: usize) -> Self {
        let limb = |i: usize| self.0.get(i).copied().unwrap_or(0);
        let (limbs, bits) = (n / 64, n % 64);
        Self(std::array::from_fn(|i| {
            let above = limb(i + limbs + 1);
            limb(i + limbs) >> bits | above.checked_shl(64 - bits as u32).unwrap_or(0)
        }))
    }

    pub fn sar(self, n: usize) -> Self {
        if self.is_negative() {
            self.not().shr(n).not()
        } else {
            self.shr(n)
        }
    }

    /// `SIGNEXTEND(byte, self)`.
    pub fn sign_extend(self, byte: usize) -> Self {
        let unused = 248 - 8 * byte.min(31);
        self.shl(unused).sar(unused)
    }

    pub fn leading_zeros(self) -> usize {
        let zeros = self
            .0
            .iter()
            .rev()
            .map(|limb| limb.leading_zeros() as usize);
        let mut total = 0;
        for limb in zeros {
            total += limb;
            if limb < 64 {
                break;
            }
        }
        total
    }
}
