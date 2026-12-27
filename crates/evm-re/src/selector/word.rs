//! 256-bit words with the exact EVM arithmetic a selector dispatcher uses.

/// Big-endian halves, so the derived ordering is the unsigned EVM ordering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Word {
    hi: u128,
    lo: u128,
}

/// The lower digit of 64 bits in a half.
const LOW: u128 = u64::MAX as u128;

impl Word {
    pub(crate) const ZERO: Self = Self::new(0);
    pub(crate) const ONE: Self = Self::new(1);

    pub(crate) const fn new(lo: u128) -> Self {
        Self { hi: 0, lo }
    }

    pub(crate) fn from_be_bytes(bytes: [u8; 32]) -> Self {
        let (halves, _) = bytes.as_chunks::<16>();
        Self {
            hi: u128::from_be_bytes(halves[0]),
            lo: u128::from_be_bytes(halves[1]),
        }
    }

    pub(crate) fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[..16].copy_from_slice(&self.hi.to_be_bytes());
        out[16..].copy_from_slice(&self.lo.to_be_bytes());
        out
    }

    pub(crate) fn as_u128(self) -> Option<u128> {
        (self.hi == 0).then_some(self.lo)
    }

    pub(crate) fn low_u32(self) -> u32 {
        self.lo as u32
    }

    pub(crate) fn as_usize(self) -> Option<usize> {
        self.as_u128().and_then(|v| usize::try_from(v).ok())
    }

    pub(crate) fn from_bool(value: bool) -> Self {
        Self::new(u128::from(value))
    }

    fn is_power_of_two(self) -> bool {
        self.hi.count_ones() + self.lo.count_ones() == 1
    }

    fn trailing_zeros(self) -> u32 {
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

    fn add(self, rhs: Self) -> Self {
        let (lo, carry) = self.lo.overflowing_add(rhs.lo);
        let hi = self.hi.wrapping_add(rhs.hi).wrapping_add(u128::from(carry));
        Self { hi, lo }
    }

    fn sub(self, rhs: Self) -> Self {
        self.add(rhs.not()).add(Self::ONE)
    }

    fn mul(self, rhs: Self) -> Self {
        let (a1, a0) = (self.lo >> 64, self.lo & LOW);
        let (b1, b0) = (rhs.lo >> 64, rhs.lo & LOW);
        let cross = a1 * b0 + ((a0 * b0) >> 64);
        let mid = a0 * b1 + (cross & LOW);
        let carry = a1 * b1 + (cross >> 64) + (mid >> 64);
        let hi = carry
            .wrapping_add(self.hi.wrapping_mul(rhs.lo))
            .wrapping_add(self.lo.wrapping_mul(rhs.hi));
        Self {
            hi,
            lo: self.lo.wrapping_mul(rhs.lo),
        }
    }

    /// Quotient and remainder, if both numbers have at most 128 bits or `by` at most 64. It must not be zero.
    fn div_rem(self, by: Self) -> Option<(Self, Self)> {
        let by = by.as_u128()?;
        if let Some(number) = self.as_u128() {
            return Some((Self::new(number / by), Self::new(number % by)));
        }
        let mut rest = 0;
        // What is left is smaller than `by`, so there is room for it above the next digit.
        let mut divide = |digit: u128| {
            let number = rest << 64 | digit;
            rest = number % by;
            number / by
        };
        let digits = [self.hi >> 64, self.hi & LOW, self.lo >> 64, self.lo & LOW];
        let [a, b, c, d] = (by <= LOW).then(|| digits.map(&mut divide))?;
        let (hi, lo) = (a << 64 | b, c << 64 | d);
        Some((Self { hi, lo }, Self::new(rest)))
    }

    /// A factor that `x` was multiplied by to give `self`, taken back: some `x` with `x * factor == self`, if there
    /// is one.
    pub(crate) fn unmultiply(self, factor: Self) -> Self {
        let twos = Self::new(factor.trailing_zeros().into());
        let odd = factor.shr(twos);
        // An odd number is its own inverse for the lowest three bits. Each round doubles that.
        let inverse = (0..7).fold(odd, |x, _| x.mul(Self::new(2).sub(odd.mul(x))));
        self.shr(twos).mul(inverse)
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
    /// `DIV`/`MOD` of a number wider than 128 bits by one wider than 64 (except `DIV` by a power of two, the
    /// pre-Constantinople spelling of `SHR`).
    pub(crate) fn apply(op: u8, a: Self, b: Self) -> Option<Self> {
        Some(match op {
            0x01 => a.add(b),
            0x02 => a.mul(b),
            0x03 => a.sub(b),
            0x04 | 0x06 if b == Self::ZERO => Self::ZERO,
            0x04 if b.is_power_of_two() => a.shr(Self::new(b.trailing_zeros().into())),
            0x04 => a.div_rem(b)?.0,
            0x06 => a.div_rem(b)?.1,
            // solc 0.4 spells `2**224` as `EXP(2, 0xe0)`; `(2^k)**n` is `1 << (k * n)`.
            0x0a if a.is_power_of_two() => {
                let bits = b.as_u128()?.saturating_mul(a.trailing_zeros().into());
                Self::ONE.shl(Self::new(bits))
            }
            0x10 => Self::from_bool(a < b),
            0x11 => Self::from_bool(a > b),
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
            // `a` counts bytes from the most significant one.
            0x1a => {
                let byte = a.as_usize().and_then(|i| b.to_be_bytes().get(i).copied());
                Self::new(byte.unwrap_or(0).into())
            }
            0x1b => b.shl(a),
            0x1c => b.shr(a),
            _ => return None,
        })
    }

    /// Evaluate the unary EVM opcode `op`.
    pub(crate) fn apply_unary(op: u8, a: Self) -> Option<Self> {
        match op {
            0x15 => Some(Self::from_bool(a == Self::ZERO)),
            0x19 => Some(a.not()),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{LOW, Word};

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
            let wide = Word { hi: 5, lo: 9 };
            let expected = op(0x1b, Word::new(n.into()), wide);
            assert_eq!(op(0x02, shifted, wide), expected, "MUL by 2**{n}");
            assert_eq!(op(0x02, wide, shifted), expected, "MUL by 2**{n}");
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

    /// Digits of 32 bits, multiplied as in school.
    #[test]
    fn products_and_quotients_are_exact() {
        let digits = |w: Word| -> [u64; 8] {
            let bytes = w.to_be_bytes();
            std::array::from_fn(|i| {
                let at = 28 - 4 * i;
                u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap()).into()
            })
        };
        let mut seed = 0x9e37_79b9_7f4a_7c15u128;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for round in 0..2_000u32 {
            let mut word = || Word {
                hi: next() >> (round % 4 * 40),
                lo: next() >> (round % 5 * 30),
            };
            let (a, b) = (word(), word());
            let (x, y) = (digits(a), digits(b));
            let mut sums = [0u64; 9];
            for i in 0..8 {
                let mut carry = 0;
                for j in 0..8 - i {
                    let sum = sums[i + j] + x[i] * y[j] + carry;
                    (sums[i + j], carry) = (sum & 0xffff_ffff, sum >> 32);
                }
            }
            let product = op(0x02, a, b);
            assert_eq!(digits(product), sums[..8], "{a:?} * {b:?}");
            // Which number it was is lost above the zeros at the end of the factor.
            for factor in [b, op(0x1b, Word::new((round % 256).into()), b)] {
                let product = op(0x02, a, factor);
                let back = product.unmultiply(factor);
                assert_eq!(op(0x02, back, factor), product, "{a:?} * {factor:?}");
            }
            let by = Word::new((b.lo >> (round % 64 + 64)).max(1));
            let (quotient, rest) = (op(0x04, a, by), op(0x06, a, by));
            assert!(rest < by, "{a:?} / {by:?}");
            assert_eq!(op(0x01, op(0x02, quotient, by), rest), a, "{a:?} / {by:?}");
            assert!(quotient <= a, "{a:?} / {by:?}");
        }
        assert_eq!(
            op(0x02, MAX, Word::new(3)),
            op(0x03, Word::ZERO, Word::new(3))
        );
        assert_eq!(Word::ZERO.unmultiply(Word::ZERO), Word::ZERO);
    }

    #[test]
    fn byte_counts_from_the_most_significant_end() {
        let word = Word::from_be_bytes(std::array::from_fn(|i| i as u8 + 1));
        for i in 0..32 {
            assert_eq!(op(0x1a, Word::new(i), word), Word::new(i + 1));
        }
        for past_the_end in [Word::new(32), MAX_LOW, MAX] {
            assert_eq!(op(0x1a, past_the_end, word), Word::ZERO);
        }
    }

    #[test]
    fn unsupported_widths_are_unknown_instead_of_wrong() {
        assert_eq!(Word::apply(0x06, MAX, Word::new(LOW + 1)), None);
        assert_eq!(Word::apply(0x04, MAX, Word::new(LOW + 2)), None);
        assert_eq!(Word::apply(0x06, MAX, MAX), None);
        assert_eq!(Word::apply(0x0a, Word::new(3), Word::ONE), None);
        assert_eq!(Word::apply(0x20, Word::ONE, Word::ONE), None);
    }
}
