//! 256-bit words with the EVM arithmetic that addresses, slots, and offsets are built from.

/// Big-endian halves, so the derived ordering is the unsigned EVM ordering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct Word {
    hi: u128,
    lo: u128,
}

impl Word {
    pub(super) const ZERO: Self = Self::new(0);
    pub(super) const ONE: Self = Self::new(1);
    pub(super) const MAX: Self = Self::from_halves(u128::MAX, u128::MAX);

    pub(super) const fn new(lo: u128) -> Self {
        Self { hi: 0, lo }
    }

    pub(super) const fn from_halves(hi: u128, lo: u128) -> Self {
        Self { hi, lo }
    }

    /// Sign bit of the two's complement reading.
    pub(super) const fn is_negative(self) -> bool {
        self.hi >> 127 == 1
    }

    pub(super) fn from_be_bytes(bytes: [u8; 32]) -> Self {
        let half = |range: std::ops::Range<usize>| {
            bytes[range]
                .iter()
                .fold(0u128, |acc, &b| (acc << 8) | u128::from(b))
        };
        Self {
            hi: half(0..16),
            lo: half(16..32),
        }
    }

    pub(super) fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[..16].copy_from_slice(&self.hi.to_be_bytes());
        out[16..].copy_from_slice(&self.lo.to_be_bytes());
        out
    }

    pub(super) fn as_u128(self) -> Option<u128> {
        (self.hi == 0).then_some(self.lo)
    }

    pub(super) fn as_usize(self) -> Option<usize> {
        self.as_u128().and_then(|v| usize::try_from(v).ok())
    }

    pub(super) fn from_bool(value: bool) -> Self {
        Self::new(u128::from(value))
    }

    pub(super) fn is_power_of_two(self) -> bool {
        self.hi.count_ones() + self.lo.count_ones() == 1
    }

    pub(super) fn trailing_zeros(self) -> u32 {
        if self.lo == 0 {
            128 + self.hi.trailing_zeros()
        } else {
            self.lo.trailing_zeros()
        }
    }

    fn not(self) -> Self {
        Self {
            hi: !self.hi,
            lo: !self.lo,
        }
    }

    fn flip_sign(self) -> Self {
        Self {
            hi: self.hi ^ (1 << 127),
            lo: self.lo,
        }
    }

    fn add(self, rhs: Self) -> Self {
        let (lo, carry) = self.lo.overflowing_add(rhs.lo);
        let hi = self.hi.wrapping_add(rhs.hi).wrapping_add(u128::from(carry));
        Self { hi, lo }
    }

    fn shl(self, by: Self) -> Self {
        match by.as_u128() {
            Some(0) => self,
            Some(n @ 1..=127) => Self {
                hi: (self.hi << n) | (self.lo >> (128 - n)),
                lo: self.lo << n,
            },
            Some(n @ 128..=255) => Self {
                hi: self.lo << (n - 128),
                lo: 0,
            },
            _ => Self::ZERO,
        }
    }

    fn shr(self, by: Self) -> Self {
        match by.as_u128() {
            Some(0) => self,
            Some(n @ 1..=127) => Self {
                hi: self.hi >> n,
                lo: (self.lo >> n) | (self.hi << (128 - n)),
            },
            Some(n @ 128..=255) => Self {
                hi: 0,
                lo: self.hi >> (n - 128),
            },
            _ => Self::ZERO,
        }
    }

    /// Evaluate the binary EVM opcode `op` with `a` on top of the stack and `b` below it.
    ///
    /// Returns `None` for other opcodes, for `EXP` of a base that is not a power of two, and for
    /// `MUL`/`DIV`/`MOD` on operands wider than 128 bits (except `DIV` by a power of two, the
    /// pre-Constantinople spelling of `SHR`).
    pub(super) fn apply(op: u8, a: Self, b: Self) -> Option<Self> {
        Some(match op {
            0x01 => a.add(b),
            0x02 => Self::new(a.as_u128()?.checked_mul(b.as_u128()?)?),
            0x03 => a.add(b.not()).add(Self::ONE),
            0x04 | 0x06 if b == Self::ZERO => Self::ZERO,
            0x04 if b.is_power_of_two() => a.shr(Self::new(b.trailing_zeros().into())),
            0x04 => Self::new(a.as_u128()? / b.as_u128()?),
            0x06 => Self::new(a.as_u128()? % b.as_u128()?),
            // solc 0.4 spells `2**224` as `EXP(2, 0xe0)`; `(2^k)**n` is `1 << (k * n)`.
            0x0a if a.is_power_of_two() => {
                let bits = b.as_u128()?.saturating_mul(a.trailing_zeros().into());
                Self::ONE.shl(Self::new(bits))
            }
            0x10 => Self::from_bool(a < b),
            0x11 => Self::from_bool(a > b),
            // With the sign bits flipped, the signed order is the unsigned one.
            0x12 => Self::from_bool(a.flip_sign() < b.flip_sign()),
            0x13 => Self::from_bool(a.flip_sign() > b.flip_sign()),
            0x14 => Self::from_bool(a == b),
            0x16 => Self {
                hi: a.hi & b.hi,
                lo: a.lo & b.lo,
            },
            0x17 => Self {
                hi: a.hi | b.hi,
                lo: a.lo | b.lo,
            },
            0x18 => Self {
                hi: a.hi ^ b.hi,
                lo: a.lo ^ b.lo,
            },
            0x1b => b.shl(a),
            0x1c => b.shr(a),
            _ => return None,
        })
    }

    /// Evaluate the unary EVM opcode `op`.
    pub(super) fn apply_unary(op: u8, a: Self) -> Option<Self> {
        match op {
            0x15 => Some(Self::from_bool(a == Self::ZERO)),
            0x19 => Some(a.not()),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Word;

    const MAX: Word = Word {
        hi: u128::MAX,
        lo: u128::MAX,
    };

    const MAX_LOW: Word = Word::new(u128::MAX);

    fn op(op: u8, a: Word, b: Word) -> Word {
        Word::apply(op, a, b).expect("supported operands")
    }

    #[test]
    fn shifts_cross_the_half_word_boundary_and_saturate() {
        let one = Word::ONE;
        for n in 0..256u32 {
            let shifted = op(0x1b, Word::new(n.into()), one);
            assert_eq!(shifted.trailing_zeros(), n);
            assert!(shifted.is_power_of_two());
            assert_eq!(op(0x1c, Word::new(n.into()), shifted), one);
            assert_eq!(op(0x04, shifted, shifted), one, "DIV by 2**{n}");
        }
        assert_eq!(op(0x1b, Word::new(256), one), Word::ZERO);
        assert_eq!(op(0x1c, MAX, MAX), Word::ZERO);
    }

    #[test]
    fn powers_of_two_match_the_equivalent_shift() {
        let shift = op(0x1b, Word::new(224), Word::ONE);
        assert_eq!(op(0x0a, Word::new(2), Word::new(224)), shift);
        assert_eq!(op(0x0a, Word::new(256), Word::new(28)), shift);
        assert_eq!(op(0x0a, Word::new(2), Word::new(256)), Word::ZERO);
        assert_eq!(op(0x0a, Word::ONE, MAX_LOW), Word::ONE);
        assert_eq!(op(0x0a, Word::new(2), Word::ZERO), Word::ONE);
    }

    #[test]
    fn arithmetic_wraps_and_division_by_zero_is_zero() {
        assert_eq!(op(0x01, MAX, Word::ONE), Word::ZERO);
        assert_eq!(op(0x03, Word::ZERO, Word::ONE), MAX);
        assert_eq!(op(0x04, MAX, Word::ZERO), Word::ZERO);
        assert_eq!(op(0x06, MAX, Word::ZERO), Word::ZERO);
        assert_eq!(op(0x10, Word::ONE, MAX), Word::ONE);
        assert_eq!(op(0x11, Word::ONE, MAX), Word::ZERO);
        assert_eq!(Word::from_be_bytes(MAX.to_be_bytes()), MAX);
    }

    #[test]
    fn signed_comparisons_order_negative_numbers_before_zero() {
        let least = Word::from_halves(1 << 127, 0);
        let ascending = [least, MAX, Word::ZERO, Word::ONE, MAX_LOW];
        for (i, &a) in ascending.iter().enumerate() {
            for (j, &b) in ascending.iter().enumerate() {
                assert_eq!(op(0x12, a, b), Word::from_bool(i < j));
                assert_eq!(op(0x13, a, b), Word::from_bool(i > j));
            }
        }
    }

    #[test]
    fn unsupported_widths_are_unknown_instead_of_wrong() {
        assert_eq!(Word::apply(0x02, MAX, Word::new(2)), None);
        assert_eq!(Word::apply(0x06, MAX, Word::new(3)), None);
        assert_eq!(Word::apply(0x04, MAX, Word::new(3)), None);
        assert_eq!(Word::apply(0x0a, Word::new(3), Word::ONE), None);
        assert_eq!(Word::apply(0x20, Word::ONE, Word::ONE), None);
    }
}
