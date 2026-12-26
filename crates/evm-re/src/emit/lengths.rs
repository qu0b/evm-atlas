//! Calldata for arguments of any type, and which lengths of them have to be tried.
//!
//! An argument like `bytes` can have any length, and a body may only be written if it is right for all of
//! them. Trying some lengths does not show that: a check such as `data.length == 65` is only noticed with 65.
//! So a call [writes down](super::follow::Log) every decision that may depend on a length. Between lengths
//! that leave the same rest divided by 32, all numbers that compilers compute from them grow evenly. Three
//! such lengths tell at which one a decision turns, and [`turning_points`] returns those around it. If they
//! lead to the same end, no length leads to another one. If the code computes something from the rest, all
//! rests are tried.

use super::follow::{Byte, Decision, Sources, ZERO, literal};
use super::types::{AbiType, TypeBase};
use crate::selector::word::Word;

/// Bytes of calldata that are tried.
const MAX_CALLDATA: usize = 1 << 13;
/// No block has the gas for an argument that is longer.
const MAX_LENGTH: i128 = 1 << 25;
/// Numbers from here on have nothing to do with lengths.
const HUGE: u128 = 1 << 100;
/// solc uses the memory in front of this for itself.
const FREE_MEMORY: i128 = 0x80;

/// The number of bytes of a value of an elementary type, and whether it is filled with its sign. `bytes4`
/// and its like are filled with zeros at the other end.
pub(super) fn width_of(ty: &str) -> Option<(usize, bool)> {
    let bits = |prefix: &str| ty.strip_prefix(prefix)?.parse::<usize>().ok();
    let is_width = |bits: &usize| bits.is_multiple_of(8) && (8..=256).contains(bits);
    match ty {
        "bool" => Some((1, false)),
        "address" => Some((20, false)),
        _ => (bits("uint").filter(is_width).map(|bits| (bits / 8, false)))
            .or_else(|| bits("int").filter(is_width).map(|bits| (bits / 8, true))),
    }
}

/// The parts of `types` that have a length, in the order in which [`encode`] needs one. `true` stands for a
/// length in bytes, and `false` for a number of elements.
pub(super) fn parts(types: &[AbiType]) -> Vec<bool> {
    let mut found = Vec::new();
    for ty in types {
        let has_bytes = ty.dims.is_empty() && ty.is_calldata_slice();
        if has_bytes || ty.dims.contains(&None) {
            found.push(has_bytes);
        }
        if let TypeBase::Tuple(members) = &ty.base {
            found.extend(parts(members));
        }
    }
    found
}

/// What the ABI makes of some values of `types`. Those for which `named` gives a word have that one.
///
/// Elements that have a length themselves are not supported.
pub(super) fn encode(
    types: &[AbiType],
    lengths: &mut impl Iterator<Item = usize>,
    sources: &mut Sources,
    named: &mut dyn FnMut(&mut Sources, usize) -> Option<[Byte; 32]>,
) -> Option<Vec<Byte>> {
    let mut values = Vec::new();
    for (number, ty) in types.iter().enumerate() {
        let value = match named(sources, number) {
            Some(word) => (false, high_first(&word)),
            None => encoded(ty, lengths, sources)?,
        };
        values.push(value);
    }
    let size = |(has_length, value): &(bool, Vec<Byte>)| if *has_length { 32 } else { value.len() };
    let mut start: usize = values.iter().map(size).sum();
    let (mut head, mut tail) = (Vec::new(), Vec::new());
    for (has_length, value) in values {
        if has_length {
            head.extend(number(start));
            start += value.len();
            tail.extend(value);
        } else {
            head.extend(value);
        }
    }
    head.extend(tail);
    (head.len() <= MAX_CALLDATA).then_some(head)
}

/// Some value of type `ty`, and whether it is encoded behind the others.
fn encoded(
    ty: &AbiType,
    lengths: &mut impl Iterator<Item = usize>,
    sources: &mut Sources,
) -> Option<(bool, Vec<Byte>)> {
    if let Some((outer, inner)) = ty.dims.split_last() {
        let element = AbiType {
            base: ty.base.clone(),
            dims: inner.to_vec(),
        };
        if !parts(std::slice::from_ref(&element)).is_empty() {
            return None;
        }
        let count = match outer {
            Some(count) => usize::try_from(*count).ok()?,
            None => lengths.next()?,
        };
        let mut value = Vec::new();
        if outer.is_none() {
            value.extend(number(count));
        }
        for _ in 0..count {
            let (_, element) = encoded(&element, lengths, sources)?;
            // Elements without a size would never end this.
            if element.is_empty() || value.len() + element.len() > MAX_CALLDATA {
                return None;
            }
            value.extend(element);
        }
        return Some((outer.is_none(), value));
    }
    match &ty.base {
        TypeBase::Tuple(members) => {
            let has_length = !parts(members).is_empty();
            let value = encode(members, lengths, sources, &mut |_, _| None)?;
            Some((has_length, value))
        }
        TypeBase::Elementary(name) if name == "bytes" || name == "string" => {
            let len = lengths.next().filter(|&len| len <= MAX_CALLDATA)?;
            let mut value = number(len);
            for _ in 0..len.div_ceil(32) {
                value.extend(high_first(&sources.unknown()));
            }
            value.truncate(32 + len);
            value.resize(32 + len.next_multiple_of(32), ZERO);
            Some((true, value))
        }
        TypeBase::Elementary(name) => {
            let word = match width_of(name) {
                Some((len, has_sign)) => sources.some_value(len, has_sign),
                None => {
                    let len = name.strip_prefix("bytes")?.parse::<usize>().ok()?;
                    let mut word = sources.unknown();
                    word[..32usize.checked_sub(len)?].fill(ZERO);
                    word
                }
            };
            Some((false, high_first(&word)))
        }
    }
}

fn high_first(word: &[Byte; 32]) -> Vec<Byte> {
    word.iter().rev().copied().collect()
}

fn number(n: usize) -> Vec<Byte> {
    high_first(&literal(Word::new(n as u128)))
}

/// Lengths to try, for one that three calls had with these decisions. `None` if some other length may lead to
/// another end that cannot be found.
pub(super) fn turning_points(
    lengths: [usize; 3],
    are_bytes: bool,
    logs: [&[(usize, Decision)]; 3],
) -> Option<Vec<usize>> {
    let [first, second, third] = logs;
    if first.len() != second.len() || first.len() != third.len() {
        return None;
    }
    let mut found = Vec::new();
    for ((a, b), c) in first.iter().zip(second).zip(third) {
        if a.0 != b.0 || a.0 != c.0 {
            return None;
        }
        match (a.1, b.1, c.1) {
            (a, b, c) if a == b && b == c => {}
            (Decision::Between(a, x), Decision::Between(b, y), Decision::Between(c, z)) => {
                let (left, right) = (
                    Line::new(lengths, [a, b, c])?,
                    Line::new(lengths, [x, y, z])?,
                );
                let difference = left.minus(right);
                let Some(at) = difference.zero() else {
                    continue;
                };
                if (0..=MAX_LENGTH).contains(&at) {
                    let at = usize::try_from(at).ok()?;
                    let words = at / 32 * 32;
                    // What is filled up to words turns with the word, which may be the one before or behind.
                    let turns = [at, words, words + 32];
                    for around in &turns[..if are_bytes { 3 } else { 1 }] {
                        found.extend([around.saturating_sub(1), *around, around + 1]);
                    }
                }
            }
            (Decision::Uneven(op, a, x), Decision::Uneven(p, b, y), Decision::Uneven(q, c, z)) => {
                if op != p || op != q || !is_even(op, [a, b, c], [x, y, z]) {
                    return None;
                }
            }
            (Decision::Memory(a, x), Decision::Memory(b, y), Decision::Memory(c, z)) => {
                let from = Line::new(lengths, [a, b, c])?;
                Line::new(lengths, [x, y, z])?;
                if from.start < FREE_MEMORY * from.over {
                    return None;
                }
            }
            _ => return None,
        }
    }
    found.sort_unstable();
    found.dedup();
    Some(found)
}

/// Whether something may be computed from the rest that a length leaves divided by 32, which differs between
/// these calls.
pub(super) fn depends_on_rest(some: &[(usize, Decision)], other: &[(usize, Decision)]) -> bool {
    let is_uneven = |decision: &Decision| matches!(decision, Decision::Uneven(..));
    (some.iter().zip(other)).any(|(a, b)| a != b && is_uneven(&a.1))
}

/// A number that grows evenly with a length: `(start + length * slope) / over`.
#[derive(Clone, Copy)]
struct Line {
    start: i128,
    slope: i128,
    over: i128,
}

impl Line {
    /// The line through `values` at `lengths`, if there is one.
    fn new(lengths: [usize; 3], values: [Word; 3]) -> Option<Self> {
        let is_constant = values[0] == values[1] && values[1] == values[2];
        let value = |word: Word| match word.as_u128().filter(|&value| value < HUGE) {
            Some(value) => Some(value as i128),
            None => is_constant.then_some(HUGE as i128),
        };
        let [a, b, c] = [value(values[0])?, value(values[1])?, value(values[2])?];
        let [x, y, z] = lengths.map(|length| length as i128);
        let (over, slope) = (y - x, b - a);
        ((c - b) * over == slope * (z - y)).then_some(Self {
            start: a * over - x * slope,
            slope,
            over,
        })
    }

    /// Both have to be lines for the same lengths.
    fn minus(self, other: Self) -> Self {
        Self {
            start: self.start - other.start,
            slope: self.slope - other.slope,
            over: self.over,
        }
    }

    /// The last length at which this is not beyond zero.
    fn zero(self) -> Option<i128> {
        (self.slope != 0).then(|| (-self.start * self.slope.signum()).div_euclid(self.slope.abs()))
    }
}

/// Whether the result of `op` grows evenly with its operands, for lengths with the same rest.
fn is_even(op: u8, a: [Word; 3], b: [Word; 3]) -> bool {
    let is_constant = |x: [Word; 3]| x[0] == x[1] && x[1] == x[2];
    let grows_by_words = |x: [Word; 3]| {
        let rest = |word: Word| word.to_be_bytes()[31] % 32;
        rest(x[0]) == rest(x[1]) && rest(x[1]) == rest(x[2])
    };
    let is_mask = |mask: Word, grown: [Word; 3]| {
        let rest = Word::new(31);
        let cuts_nothing = is_low_mask(mask) && mask >= Word::new(u32::MAX.into());
        cuts_nothing || grows_by_words(grown) && (mask == rest || inverted(mask) == rest)
    };
    match op {
        0x04 | 0x06 => {
            let divisor = b[0].as_u128().unwrap_or(0);
            is_constant(b) && divisor.is_power_of_two() && divisor <= 32 && grows_by_words(a)
        }
        0x16 if is_constant(b) => is_mask(b[0], a),
        0x16 if is_constant(a) => is_mask(a[0], b),
        0x1b => is_constant(a) && a[0] <= Word::new(16),
        0x1c => is_constant(a) && a[0] <= Word::new(5) && grows_by_words(b),
        _ => false,
    }
}

fn inverted(word: Word) -> Word {
    Word::from_be_bytes(word.to_be_bytes().map(|byte| !byte))
}

/// Whether all bits of `mask` up to its highest one are set.
fn is_low_mask(mask: Word) -> bool {
    let bytes = mask.to_be_bytes();
    let mut bytes = bytes.iter().skip_while(|&&byte| byte == 0);
    let highest = bytes
        .next()
        .is_none_or(|&byte| byte & byte.wrapping_add(1) == 0);
    highest && bytes.all(|&byte| byte == 0xff)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LENGTHS: [usize; 3] = [32, 96, 160];

    fn word(n: usize) -> Word {
        Word::new(n as u128)
    }

    /// The lengths to try if a call decides this about each of `LENGTHS`.
    fn turns(decision: impl Fn(usize) -> Decision) -> Option<Vec<usize>> {
        let [a, b, c] = LENGTHS.map(|length| [(0, decision(length))]);
        turning_points(LENGTHS, false, [&a, &b, &c])
    }

    #[test]
    fn a_comparison_turns_where_both_sides_are_equal() {
        let between = |f: fn(usize) -> usize, to: usize| {
            turns(move |length| Decision::Between(word(f(length)), word(to)))
        };
        assert_eq!(between(|length| length, 65), Some(vec![64, 65, 66]));
        assert_eq!(
            between(|length| 4 * length + 2, 100),
            Some(vec![23, 24, 25])
        );
        assert_eq!(
            between(|length| 1000 - length, 100),
            Some(vec![899, 900, 901])
        );
        // Always larger, the same for each length, and only for lengths that no call has.
        assert_eq!(between(|length| length + 70, 65), Some(vec![]));
        assert_eq!(between(|_| 7, 65), Some(vec![]));
        assert_eq!(between(|length| length, 1 << 40), Some(vec![]));
        // This does not grow evenly.
        assert_eq!(between(|length| length * length, 65), None);
        assert_eq!(between(|length| length % 100, 65), None);
    }

    #[test]
    fn bytes_that_are_filled_up_turn_with_a_word() {
        let log = LENGTHS.map(|length| [(0, Decision::Between(word(length), word(65)))]);
        let found = turning_points(LENGTHS, true, [&log[0], &log[1], &log[2]]).unwrap();
        assert_eq!(found, [63, 64, 65, 66, 95, 96, 97]);
    }

    #[test]
    fn only_some_results_grow_evenly() {
        let uneven = |op: u8, first: Option<usize>, second: Option<usize>| {
            let of = |operand: Option<usize>, length| word(operand.unwrap_or(length));
            turns(move |length| Decision::Uneven(op, of(first, length), of(second, length)))
                .is_some()
        };
        for (op, first, second, is_even) in [
            (0x04, None, Some(32), true),
            (0x04, None, Some(20), false),
            (0x04, None, Some(64), false),
            (0x04, Some(1000), None, false),
            (0x06, None, Some(32), true),
            (0x06, None, Some(1000), false),
            (0x16, None, Some(31), true),
            (0x16, Some(31), None, true),
            (0x16, None, Some(0xff), false),
            (0x16, None, Some(u64::MAX as usize), true),
            (0x16, None, None, false),
            (0x1b, Some(5), None, true),
            (0x1b, None, Some(5), false),
            (0x1c, Some(5), None, true),
            (0x1c, Some(6), None, false),
            (0x0b, Some(1), None, false),
            (0x1a, Some(31), None, false),
            // A jump to a place that depends on a length.
            (0x56, None, Some(0), false),
            // The same for each length.
            (0x1a, Some(31), Some(5), true),
        ] {
            let found = uneven(op, first, second);
            assert_eq!(found, is_even, "{op:#x} {first:?} {second:?}");
        }
    }

    #[test]
    fn memory_that_solc_uses_itself_is_out_of_reach() {
        let memory = |start: usize| {
            turns(move |length| Decision::Memory(word(start + length), word(32))).is_some()
        };
        assert!(memory(0x80));
        assert!(!memory(0x7f));
        assert!(!memory(0));
        // More of it is written at the same place.
        assert!(turns(|length| Decision::Memory(word(0x80), word(length))).is_some());
        assert!(turns(|length| Decision::Memory(word(0), word(length))).is_none());
    }

    #[test]
    fn calls_that_go_different_ways_are_not_compared() {
        let step = |pc| (pc, Decision::Between(word(1), word(2)));
        let (one, other, longer) = ([step(5)], [step(6)], [step(5), step(6)]);
        assert!(turning_points(LENGTHS, true, [&one, &one, &one]).is_some());
        assert!(turning_points(LENGTHS, true, [&one, &one, &other]).is_none());
        assert!(turning_points(LENGTHS, true, [&one, &longer, &one]).is_none());
    }

    #[test]
    fn arguments_are_encoded_as_the_abi_says() {
        let encoded = |signature: &str, lengths: &[usize]| {
            let kind = super::super::SigKind::Function;
            let params = super::super::parse_signature(signature, kind)?.params;
            let mut sources = Sources::default();
            let mut lengths = lengths.iter().copied();
            let data = encode(&params, &mut lengths, &mut sources, &mut |_, _| None)?;
            // What is not known counts as 0xff.
            let byte = |byte: Byte| match byte {
                Byte::Literal(byte) => byte,
                Byte::Of(..) => 0xff,
            };
            let words: Vec<Vec<u8>> = (data.chunks(32))
                .map(|word| word.iter().map(|&b| byte(b)).collect())
                .collect();
            Some(words.iter().map(hex::encode).collect::<Vec<_>>())
        };
        let number = |n: usize| format!("{n:064x}");
        let some = |len: usize| "00".repeat(32 - len) + &"ff".repeat(len);
        let start = |len: usize| "ff".repeat(len) + &"00".repeat(32 - len);
        assert_eq!(
            encoded("f(bool,bytes,uint16[2],address[],bytes4)", &[33, 2]).unwrap(),
            [
                some(1),
                number(192),
                some(2),
                some(2),
                number(288),
                start(4),
                number(33),
                start(32),
                start(1),
                number(2),
                some(20),
                some(20),
            ]
        );
        assert_eq!(
            encoded("f((uint8,string,int24),(address,bool))", &[0]).unwrap(),
            [
                number(96),
                some(20),
                some(1),
                some(1),
                number(96),
                start(32),
                number(0),
            ]
        );
        // Elements that have a length themselves, too many of them, and types that no compiler has.
        assert!(encoded("f(bytes[])", &[1, 1]).is_none());
        assert!(encoded("f(string[2])", &[1]).is_none());
        assert!(encoded("f(uint256[4294967295])", &[]).is_none());
        assert!(encoded("f(uint256[1000][1000])", &[]).is_none());
        assert!(encoded("f(bytes)", &[usize::MAX]).is_none());
        assert!(encoded("f(uint256[])", &[usize::MAX]).is_none());
        assert!(encoded("f(bytes)", &[]).is_none());
    }
}
