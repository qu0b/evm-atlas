//! 256-bit constant folding with exact EVM semantics (RFC section 3.2).

use std::collections::BTreeSet;
use tiny_keccak::{Hasher, Keccak};

pub(crate) type Word = [u8; 32];

/// `(high, low)` 128-bit halves; tuple ordering is unsigned 256-bit ordering.
type Halves = (u128, u128);

const SIGN: u128 = 1 << 127;

fn split(w: &Word) -> Halves {
    let (halves, _) = w.as_chunks::<16>();
    (
        u128::from_be_bytes(halves[0]),
        u128::from_be_bytes(halves[1]),
    )
}

fn join((hi, lo): Halves) -> Word {
    let mut w = [0u8; 32];
    w[..16].copy_from_slice(&hi.to_be_bytes());
    w[16..].copy_from_slice(&lo.to_be_bytes());
    w
}

fn add(a: Halves, b: Halves) -> Halves {
    let (lo, carry) = a.1.overflowing_add(b.1);
    (a.0.wrapping_add(b.0).wrapping_add(u128::from(carry)), lo)
}

fn not(a: Halves) -> Halves {
    (!a.0, !a.1)
}

fn sub(a: Halves, b: Halves) -> Halves {
    add(a, add(not(b), (0, 1)))
}

fn mul(a: Halves, b: Halves) -> Halves {
    const LOW: u128 = u64::MAX as u128;
    let (a1, a0, b1, b0) = (a.1 >> 64, a.1 & LOW, b.1 >> 64, b.1 & LOW);
    let cross = a1 * b0 + ((a0 * b0) >> 64);
    let mid = a0 * b1 + (cross & LOW);
    let carry = a1 * b1 + (cross >> 64) + (mid >> 64);
    let hi = carry
        .wrapping_add(a.0.wrapping_mul(b.1))
        .wrapping_add(a.1.wrapping_mul(b.0));
    (hi, a.1.wrapping_mul(b.1))
}

fn pow(mut base: Halves, mut exponent: Halves) -> Halves {
    if exponent == (0, 0) || base == (0, 1) {
        return (0, 1);
    }
    if base == (0, 0) {
        return (0, 0);
    }
    if base == (u128::MAX, u128::MAX) {
        return if exponent.1 & 1 == 1 { base } else { (0, 1) };
    }
    if base.1 & 1 == 0 {
        // Any even base has 2^k | base with k >= 1, so base^e == 0 (mod 2^256) whenever e >= 256.
        let tz = if base.1 != 0 {
            base.1.trailing_zeros()
        } else {
            128 + base.0.trailing_zeros()
        };
        if exponent >= (0, 256) {
            return (0, 0);
        }
        let is_pow2 =
            (base.0 == 0 && base.1.is_power_of_two()) || (base.1 == 0 && base.0.is_power_of_two());
        if is_pow2 {
            let shift = (exponent.1 as u32).saturating_mul(tz).min(256);
            return shl(shift, (0, 1));
        }
    }
    let mut out = (0, 1);
    while exponent != (0, 0) {
        if exponent.1 & 1 == 1 {
            out = mul(out, base);
        }
        exponent = shr(1, exponent);
        if exponent != (0, 0) {
            base = mul(base, base);
        }
    }
    out
}

/// Quotient and remainder. `b` must not be zero.
///
/// One bit at a time, this would take up to 256 rounds, and limits on instructions count it as one. A round
/// here finds about 60 bits: it divides the highest 128 bits of what is left by the highest 64 of `b`.
fn div_rem(a: Halves, b: Halves) -> (Halves, Halves) {
    let bits = |v: Halves| match v {
        (0, low) => 128 - low.leading_zeros(),
        (high, _) => 256 - high.leading_zeros(),
    };
    let (mut quotient, mut rest) = ((0, 0), a);
    while rest >= b {
        if rest.0 == 0 {
            return (add(quotient, (0, rest.1 / b.1)), (0, rest.1 % b.1));
        }
        let shift = bits(rest) - 128;
        let cut = bits(b).saturating_sub(64);
        // Rounded up, so that the estimate is not too large.
        let divisor = shr(cut, b).1 + u128::from(cut > 0);
        let estimate = (0, shr(shift, rest).1 / divisor);
        let part = if shift >= cut {
            shl(shift - cut, estimate)
        } else {
            shr(cut - shift, estimate)
        };
        // At least once, because `rest` is not smaller than `b`.
        let part = part.max((0, 1));
        quotient = add(quotient, part);
        rest = sub(rest, mul(part, b));
    }
    (quotient, rest)
}

fn shl(n: u32, v: Halves) -> Halves {
    match n {
        0 => v,
        1..=127 => ((v.0 << n) | (v.1 >> (128 - n)), v.1 << n),
        128..=255 => (v.1 << (n - 128), 0),
        _ => (0, 0),
    }
}

fn shr(n: u32, v: Halves) -> Halves {
    match n {
        0 => v,
        1..=127 => (v.0 >> n, (v.1 >> n) | (v.0 << (128 - n))),
        128..=255 => (0, v.0 >> (n - 128)),
        _ => (0, 0),
    }
}

/// Arithmetic shift: for negative `v`, `SAR(n, v) == NOT(SHR(n, NOT(v)))`.
fn sar(n: u32, v: Halves) -> Halves {
    if v.0 & SIGN == 0 {
        shr(n, v)
    } else {
        not(shr(n, not(v)))
    }
}

/// Shift amounts of 256 or more all behave identically.
fn shift_amount(n: Halves) -> u32 {
    if n < (0, 256) { n.1 as u32 } else { 256 }
}

pub(crate) fn keccak(parts: &[&[u8]]) -> Word {
    let mut keccak = Keccak::v256();
    parts.iter().for_each(|part| keccak.update(part));
    let mut out = [0; 32];
    keccak.finalize(&mut out);
    out
}

/// Fold a one-operand opcode, or `None` when it is not modeled.
pub(crate) fn fold_unary(op: u8, a: &Word) -> Option<Word> {
    let a = split(a);
    Some(join(match op {
        0x15 => (0, u128::from(a == (0, 0))),
        0x19 => not(a),
        _ => return None,
    }))
}

/// Fold a two-operand opcode, or `None` when it is not modeled (callers widen to unknown).
/// `a` is the top of the stack and `b` the second item.
pub(crate) fn fold_binary(op: u8, a: &Word, b: &Word) -> Option<Word> {
    let (a, b) = (split(a), split(b));
    let flag = |c: bool| (0, u128::from(c));
    // Flipping the sign bit maps two's-complement order onto unsigned order.
    let signed = |v: Halves| (v.0 ^ SIGN, v.1);
    Some(join(match op {
        0x01 => add(a, b),
        0x02 => mul(a, b),
        0x03 => sub(a, b),
        // EVM defines division and modulo by zero as zero.
        0x04 | 0x06 if b == (0, 0) => (0, 0),
        0x04 => div_rem(a, b).0,
        // `numbers[OWNER % 5]` with an immutable `OWNER` picks a slot.
        0x06 => div_rem(a, b).1,
        // This would take hundreds of multiplications, and limits on instructions count it as one.
        0x0a if b >= (0, 256) => return None,
        0x0a => pow(a, b),
        0x10 => flag(a < b),
        0x11 => flag(a > b),
        0x12 => flag(signed(a) < signed(b)),
        0x13 => flag(signed(a) > signed(b)),
        0x14 => flag(a == b),
        0x16 => (a.0 & b.0, a.1 & b.1),
        0x17 => (a.0 | b.0, a.1 | b.1),
        0x18 => (a.0 ^ b.0, a.1 ^ b.1),
        0x1b => shl(shift_amount(a), b),
        0x1c => shr(shift_amount(a), b),
        0x1d => sar(shift_amount(a), b),
        _ => return None,
    }))
}

/// Whether `word` looks like an ERC-7201 namespace slot.
///
/// ERC-7201 storage slots are computed as
/// `keccak256(abi.encode(uint256(keccak256(id)) - 1)) & ~bytes32(uint256(0xff))`,
/// so genuine namespace bases are full 256-bit, high-entropy words whose low byte is
/// cleared. Requiring those properties keeps ordinary 32-byte constants (padded
/// addresses, masks, sentinels, and non-ERC-7201 proxy slots) out of the list. So does leaving out
/// short strings, which are padded with zeros: 31 bytes of a hash are not all printable.
pub(crate) fn is_namespace(word: &Word) -> bool {
    // Every position in the code is tried, so what is cheap comes first.
    word[0] != 0
        && word[31] == 0
        && !is_padded_text(word)
        && word.iter().collect::<BTreeSet<_>>().len() >= 8
}

fn is_padded_text(word: &Word) -> bool {
    let is_printable = |b: &&u8| matches!(b, 0x20..=0x7e);
    let len = word.iter().take_while(is_printable).count();
    word[len..].iter().all(|&b| b == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_padded_string_is_no_namespace() {
        let mut word = [0; 32];
        word[..31].copy_from_slice(b"evm-atlas.vault.fee.collector.1");
        assert!(!is_namespace(&word));
        word[19..].fill(0);
        assert!(!is_namespace(&word));
        // One byte that is not printable, or one behind a zero, and it is no string.
        for (at, byte) in [(7, 0x80), (7, 0), (25, 0x41)] {
            let mut word = word;
            word[at] = byte;
            assert!(is_namespace(&word), "{at}");
        }
    }

    const ZERO: Word = [0; 32];
    const MAX: Word = [0xff; 32];

    fn w(v: u128) -> Word {
        join((0, v))
    }

    /// `2^n`.
    fn bit(n: usize) -> Word {
        let mut out = ZERO;
        out[31 - n / 8] = 1 << (n % 8);
        out
    }

    fn bin(op: u8, a: Word, b: Word) -> Word {
        fold_binary(op, &a, &b).expect("modeled opcode")
    }

    /// Deterministic words mixing dense, sparse, and boundary limbs.
    fn samples() -> Vec<Word> {
        let mut out = vec![ZERO, MAX, w(1), w(u128::MAX), bit(64), bit(128), bit(255)];
        let mut x = 0x9e37_79b9_7f4a_7c15_u64;
        for i in 0..40 {
            let mut word = ZERO;
            for byte in word.iter_mut().skip(i % 32) {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *byte = x as u8;
            }
            out.push(word);
        }
        out
    }

    /// Schoolbook byte-wise reference, independent of the 128-bit implementation.
    fn reference_mul(a: &Word, b: &Word) -> Word {
        let mut acc = [0u32; 32];
        for i in 0..32 {
            let mut carry = 0u32;
            for j in 0..32 - i {
                let v = acc[i + j] + u32::from(a[31 - i]) * u32::from(b[31 - j]) + carry;
                acc[i + j] = v & 0xff;
                carry = v >> 8;
            }
        }
        std::array::from_fn(|i| acc[31 - i] as u8)
    }

    fn reference_add(a: &Word, b: &Word) -> Word {
        let mut out = ZERO;
        let mut carry = 0u16;
        for i in (0..32).rev() {
            let v = u16::from(a[i]) + u16::from(b[i]) + carry;
            out[i] = v as u8;
            carry = v >> 8;
        }
        out
    }

    #[test]
    fn arithmetic_matches_bytewise_reference() {
        let words = samples();
        for a in &words {
            for b in &words {
                let sum = reference_add(a, b);
                assert_eq!(bin(0x01, *a, *b), sum);
                assert_eq!(bin(0x03, sum, *b), *a, "SUB must invert ADD");
                assert_eq!(bin(0x02, *a, *b), reference_mul(a, b));
                assert_eq!(bin(0x10, *a, *b), w(u128::from(a < b)));
                assert_eq!(bin(0x11, *a, *b), w(u128::from(a > b)));
                assert_eq!(bin(0x14, *a, *b), w(u128::from(a == b)));
            }
        }
    }

    #[test]
    fn division_inverts_multiplication() {
        let mut words = samples();
        words.extend([
            w(2),
            w(3),
            w(5),
            bit(127),
            bit(254),
            bin(0x03, bit(128), w(1)),
        ]);
        // Neighbours of powers of two, where an estimate of the quotient is off most easily.
        words.extend(
            [63, 64, 65, 127, 129, 191, 192, 193, 255]
                .into_iter()
                .flat_map(|n| [bin(0x03, bit(n), w(1)), bit(n), bin(0x01, bit(n), w(1))]),
        );
        for a in &words {
            for b in words.iter().filter(|b| **b != ZERO) {
                let (quotient, rest) = (bin(0x04, *a, *b), bin(0x06, *a, *b));
                assert!(rest < *b);
                // Without an overflow, only one quotient has a remainder below the divisor.
                assert_eq!(reference_add(&reference_mul(&quotient, b), &rest), *a);
                let too_large = quotient != ZERO && bin(0x04, MAX, *b) < quotient;
                assert!(!too_large, "the product overflows");
            }
        }
    }

    #[test]
    fn shifts_match_power_of_two_multiplication_and_bit_reference() {
        for v in samples() {
            for n in 0..256usize {
                let amount = w(n as u128);
                assert_eq!(bin(0x1b, amount, v), reference_mul(&v, &bit(n)));
                let get = |i: usize| v[31 - i / 8] >> (i % 8) & 1;
                let shifted = |fill: u8| -> Word {
                    let mut out = ZERO;
                    for i in 0..256 {
                        let b = if i + n < 256 { get(i + n) } else { fill };
                        out[31 - i / 8] |= b << (i % 8);
                    }
                    out
                };
                assert_eq!(bin(0x1c, amount, v), shifted(0));
                assert_eq!(bin(0x1d, amount, v), shifted(get(255)));
            }
        }
        for huge in [w(256), bit(32), bit(128), MAX] {
            assert_eq!(bin(0x1b, huge, MAX), ZERO);
            assert_eq!(bin(0x1c, huge, MAX), ZERO);
            assert_eq!(bin(0x1d, huge, MAX), MAX);
            assert_eq!(bin(0x1d, huge, w(5)), ZERO);
        }
    }

    #[test]
    fn signed_comparison_division_and_bitwise_edges() {
        assert_eq!(bin(0x12, MAX, ZERO), w(1), "-1 < 0");
        assert_eq!(bin(0x13, MAX, ZERO), ZERO);
        assert_eq!(bin(0x12, bit(255), MAX), w(1), "INT_MIN < -1");
        assert_eq!(bin(0x13, w(1), bit(255)), w(1));
        // Operand order: top / second, top % second.
        assert_eq!(bin(0x04, w(7), w(2)), w(3));
        assert_eq!(bin(0x06, w(7), w(4)), w(3));
        assert_eq!(bin(0x04, MAX, ZERO), ZERO);
        assert_eq!(bin(0x06, MAX, ZERO), ZERO);
        assert_eq!(bin(0x04, MAX, w(3)), [0x55; 32]);
        for a in samples() {
            assert_eq!(bin(0x12, a, a), ZERO);
            assert_eq!(bin(0x13, a, a), ZERO);
            assert_eq!(bin(0x16, a, MAX), a);
            assert_eq!(bin(0x17, a, ZERO), a);
            assert_eq!(bin(0x18, a, a), ZERO);
            assert_eq!(fold_unary(0x19, &a), Some(bin(0x18, a, MAX)));
            assert_eq!(fold_unary(0x15, &a), Some(w(u128::from(a == ZERO))));
        }
    }

    #[test]
    fn exponentiation_matches_repeated_multiplication() {
        for base in samples() {
            let mut expected = w(1);
            for n in 0..40 {
                assert_eq!(bin(0x0a, base, w(n)), expected);
                expected = reference_mul(&expected, &base);
            }
        }
        // `2 ** n` is how solc before 0.5 writes masks and selectors.
        for n in 0..256 {
            assert_eq!(bin(0x0a, w(2), w(n as u128)), bit(n));
        }
        let power = |base, exponent| join(pow(split(&base), split(&exponent)));
        assert_eq!(power(w(2), w(256)), ZERO);
        // (-1) ** n, with exponents that need all 256 bits.
        assert_eq!(power(MAX, MAX), MAX);
        assert_eq!(power(MAX, bit(255)), w(1));
        // They are exact, but too slow for constants in hostile code.
        for exponent in [w(256), bit(255), MAX] {
            assert_eq!(fold_binary(0x0a, &MAX, &exponent), None);
        }
    }

    #[test]
    fn unmodeled_opcodes_do_not_fold() {
        for op in [0x05, 0x07, 0x08, 0x09, 0x0b, 0x1a, 0x20, 0x54] {
            assert_eq!(fold_binary(op, &w(3), &w(2)), None, "{op:#x}");
        }
        assert_eq!(fold_unary(0x35, &w(3)), None);
    }
}
