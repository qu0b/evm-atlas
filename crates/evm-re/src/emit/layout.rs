//! What a word says about how a call is encoded.
//!
//! The caller chooses where the data of an argument like `bytes` lies, how long it is, and how long the call is. Another
//! contract chooses how many bytes it returns behind those that it has to return.
//! [`follow`](super::follow) runs a call in which each of these is some number. No list of numbers to try covers all
//! calls: two arguments may share their data, or a condition may only hold for one sum of two lengths. So a word that
//! follows from one of these choices has a [`Mark`], which goes along with it through the stack and the memory. The
//! mark is the [sum](Sum) that the word is, for any call.
//!
//! A comparison of two sums that has the same result for every call that the ABI allows is a check that decoders
//! make, and its result has no mark. Nothing else may depend on a mark: no jump, no effect, and no result. So a loop
//! over the elements of an argument cannot be followed.

use super::follow::{Bytes, known};
use super::lengths::parts;
use super::types::{AbiType, TypeBase};
use crate::selector::word::Word;
use std::collections::BTreeMap;

/// No block has the gas for a call with more bytes.
const MAX_SIZE: i128 = 1 << 25;
/// Numbers from here on have nothing to do with sizes, and factors that are larger are not followed. No sum in a
/// [`Mark`] gets here for any call, see [`Layout::mark`].
const HUGE: u128 = 1 << 100;
const MAX_FACTOR: i128 = 1 << 40;
/// Choices in one sum, and sums that are divided. Compilers need about two for each argument.
const MAX_PARTS: usize = 32;
const MAX_DIVIDED: usize = 64;
/// Parts of memory that are kept apart.
const MAX_REGIONS: usize = 512;
/// Bytes of the selector, and of a word.
const SELECTOR: i128 = 4;
const WORD: i128 = 32;
/// Bytes behind the first one of an answer that is shorter than a word.
const MAX_SHORT: i128 = WORD - 2;

/// Something that the caller chooses, or that follows from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Choice {
    /// Where the data of the argument with this number starts, counted from the first argument.
    Offset(usize),
    /// How many bytes or elements it has.
    Length(usize),
    /// How many bytes the call has.
    Size,
    /// How many bytes the call of another contract with this number returns behind the least, see [`Layout::ask`].
    Answer(u32),
    /// The same if it returns something that is shorter than a word.
    Short(u32),
    /// The rest and the quotient of this one of [`Layout::divided`].
    Rest(usize),
    Quotient(usize),
}

/// A number, and choices with a factor for each. The word is their sum, and wraps if that is negative.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct Sum {
    constant: i128,
    /// In the order of the choices. No factor is zero.
    parts: Vec<(Choice, i128)>,
}

impl Sum {
    fn number(constant: i128) -> Self {
        let parts = Vec::new();
        Self { constant, parts }
    }

    fn of(choice: Choice) -> Self {
        let parts = vec![(choice, 1)];
        Self { constant: 0, parts }
    }

    /// `self + other * factor`, unless that is no size any more.
    fn plus(&self, other: &Self, factor: i128) -> Option<Self> {
        let limit = |n: i128| (n.unsigned_abs() < HUGE).then_some(n);
        let constant = other.constant.checked_mul(factor)?;
        let constant = limit(self.constant.checked_add(constant)?)?;
        let mut parts: BTreeMap<Choice, i128> = self.parts.iter().copied().collect();
        for (choice, by) in &other.parts {
            *parts.entry(*choice).or_default() += by.checked_mul(factor)?;
        }
        parts.retain(|_, factor| *factor != 0);
        let is_small =
            parts.len() <= MAX_PARTS && parts.values().all(|factor| factor.abs() <= MAX_FACTOR);
        let parts = parts.into_iter().collect();
        is_small.then_some(Self { constant, parts })
    }

    fn times(&self, factor: i128) -> Option<Self> {
        Self::default().plus(self, factor)
    }

    fn plus_number(&self, number: i128) -> Option<Self> {
        self.plus(&Self::number(number), 1)
    }

    fn minus(&self, other: &Self) -> Option<Self> {
        self.plus(other, -1)
    }

    fn as_number(&self) -> Option<i128> {
        self.parts.is_empty().then_some(self.constant)
    }

    fn factor(&self, choice: Choice) -> i128 {
        let part = self.parts.iter().find(|(of, _)| *of == choice);
        part.map_or(0, |(_, factor)| *factor)
    }

    /// An exact part of it.
    fn divided_by(&self, by: i128) -> Option<Self> {
        let mut factors = self.parts.iter().map(|(_, factor)| factor);
        let is_exact = self.constant % by == 0 && factors.all(|factor| factor % by == 0);
        let parts = self.parts.iter().map(|(choice, n)| (*choice, n / by));
        is_exact.then(|| Self {
            constant: self.constant / by,
            parts: parts.collect(),
        })
    }
}

/// What a word that follows from a choice of the caller is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Mark {
    Sum(Sum),
    /// The first word of the call: the selector, and whatever comes behind it.
    Start,
    /// Nothing that could be told.
    Unclear,
}

/// An argument whose data lies somewhere else.
#[derive(Debug, Clone, Copy)]
struct Argument {
    number: usize,
    /// Where the call says where.
    at: i128,
    /// Bytes of each element, unless it is something else than a length and so many elements.
    unit: Option<i128>,
    /// Bytes that it has at least: a length, or all members of a struct or the places where they are.
    least: i128,
}

/// A sum that was divided by `2**bits`.
#[derive(Debug, Clone)]
struct Division {
    sum: Sum,
    bits: u32,
    /// What the quotient is at least, and at most.
    bounds: (i128, i128),
}

/// What the ABI says about calls of one function.
#[derive(Debug, Default)]
pub(super) struct Layout {
    /// Bytes behind the selector that every call has.
    head: i128,
    arguments: Vec<Argument>,
    divided: Vec<Division>,
    /// How many bytes the last call of another contract has returned, if it chooses that.
    answer: Option<Sum>,
    /// Whether the next call does not have to return the word that it asks for. What it writes is noted with the answer.
    pub(super) is_optional: bool,
}

/// Bytes that a type without a length takes, if a call can have that many.
fn size_of(ty: &AbiType) -> Option<i128> {
    let base = match &ty.base {
        TypeBase::Elementary(_) => WORD,
        TypeBase::Tuple(members) => size_of_all(members)?,
    };
    ty.dims.iter().try_fold(base, |size, count| {
        size.checked_mul((*count)?.into())
            .filter(|&size| size <= MAX_SIZE)
    })
}

/// Bytes that values of these types take next to each other, with a word for each that lies somewhere else.
fn size_of_all(types: &[AbiType]) -> Option<i128> {
    types.iter().try_fold(0, |sum: i128, ty| {
        let size = if has_length(ty) { WORD } else { size_of(ty)? };
        Some(sum + size).filter(|&sum| sum <= MAX_SIZE)
    })
}

fn has_length(ty: &AbiType) -> bool {
    !parts(std::slice::from_ref(ty)).is_empty()
}

impl Layout {
    pub(super) fn of(params: &[AbiType]) -> Option<Self> {
        let mut layout = Self {
            head: size_of_all(params)?,
            ..Self::default()
        };
        for (number, ty) in (params.iter().enumerate()).filter(|(_, ty)| has_length(ty)) {
            let unit = match (ty.dims.split_last(), &ty.base) {
                (None, TypeBase::Elementary(_)) => Some(1),
                (Some((None, dims)), base) => {
                    let (base, dims) = (base.clone(), dims.to_vec());
                    let element = AbiType { base, dims };
                    let size = size_of(&element).filter(|_| !has_length(&element));
                    size.filter(|&size| size > 0)
                }
                _ => None,
            };
            let least = match (ty.dims.last(), &ty.base) {
                (Some(Some(count)), _) => {
                    let size = WORD.checked_mul((*count).into());
                    size.filter(|&size| size <= MAX_SIZE)?
                }
                (None, TypeBase::Tuple(members)) => size_of_all(members)?,
                _ => WORD,
            };
            layout.arguments.push(Argument {
                number,
                at: SELECTOR + size_of_all(&params[..number])?,
                unit,
                least,
            });
        }
        Some(layout)
    }

    /// The last call of another contract was the one with this number and returned at least so many bytes, and less than
    /// a word if the flag is set. `None` if the size is one that is not chosen, or not known.
    pub(super) fn ask(&mut self, answer: Option<(u32, usize, bool)>) {
        self.answer = answer.and_then(|(call, least, is_short)| {
            let choice = match is_short {
                true => Choice::Short(call),
                false => Choice::Answer(call),
            };
            Sum::of(choice).plus_number(i128::try_from(least).ok()?)
        });
    }

    /// A number that `sum` is never above.
    fn most(&self, sum: &Sum) -> Option<i128> {
        if let Some(number) = sum.as_number() {
            return Some(number);
        }
        let mut most = sum.constant;
        for (choice, factor) in &sum.parts {
            let (low, high) = match *choice {
                Choice::Rest(number) => (0, (1 << self.divided[number].bits) - 1),
                Choice::Quotient(number) => self.divided[number].bounds,
                Choice::Answer(_) => (0, MAX_SIZE),
                Choice::Short(_) => (0, MAX_SHORT),
                Choice::Offset(_) | Choice::Length(_) | Choice::Size => continue,
            };
            let bound = if *factor > 0 { high } else { low };
            most = most.checked_add(bound.checked_mul(*factor)?)?;
        }
        // The data of an argument ends before the call does.
        let mut left = -sum.factor(Choice::Size);
        for argument in &self.arguments {
            let offset = sum.factor(Choice::Offset(argument.number)).max(0);
            let length = sum.factor(Choice::Length(argument.number)).max(0);
            let times = match argument.unit {
                Some(unit) => offset.max(length.div_ceil_by(unit)),
                None => offset,
            };
            if times <= left {
                left -= times;
                most = most.checked_sub(times * (SELECTOR + argument.least))?;
            } else {
                most = most.checked_add((offset + length).checked_mul(MAX_SIZE)?)?;
            }
        }
        // It has at least the head, and at most what a block has the gas for.
        let bound = if left > 0 {
            SELECTOR + self.head
        } else {
            MAX_SIZE
        };
        most.checked_sub(left.checked_mul(bound)?)
    }

    /// A number that `sum` is never below.
    fn least(&self, sum: &Sum) -> Option<i128> {
        Some(-self.most(&sum.times(-1)?)?)
    }

    /// What `sum` leaves if it is divided by `2**bits`.
    fn rest(&mut self, sum: &Sum, bits: u32) -> Option<Sum> {
        let by = 1i128 << bits;
        let mut rest = Sum::number(sum.constant.rem_euclid(by));
        for (choice, factor) in &sum.parts {
            rest = rest.plus(&Sum::of(*choice), factor.rem_euclid(by))?;
        }
        if rest.parts.is_empty() {
            return Some(rest);
        }
        let is_below = self.least(&rest)? >= 0 && self.most(&rest)? < by;
        Some(match is_below {
            true => rest,
            false => Sum::of(Choice::Rest(self.division(rest, bits)?)),
        })
    }

    /// The number of a sum in [`Self::divided`], which may not become long.
    fn division(&mut self, sum: Sum, bits: u32) -> Option<usize> {
        let is_known = |known: &Division| known.bits == bits && known.sum == sum;
        if let Some(number) = self.divided.iter().position(is_known) {
            return Some(number);
        }
        if self.divided.len() == MAX_DIVIDED {
            return None;
        }
        let bounds = (self.least(&sum)? >> bits, self.most(&sum)? >> bits);
        self.divided.push(Division { sum, bits, bounds });
        Some(self.divided.len() - 1)
    }

    /// `sum / 2**bits`, rounded down.
    fn quotient(&mut self, sum: &Sum, bits: u32) -> Option<Sum> {
        if self.least(sum)? < 0 {
            return None;
        }
        if let Some(exact) = sum.divided_by(1 << bits) {
            return Some(exact);
        }
        let number = self.division(sum.clone(), bits)?;
        Some(Sum::of(Choice::Quotient(number)))
    }

    /// `sum * factor`. A quotient that is multiplied again is what was divided, without the rest.
    fn product(&mut self, sum: &Sum, factor: i128) -> Option<Sum> {
        let mut product = sum.times(factor)?;
        for (choice, factor) in product.parts.clone() {
            let Choice::Quotient(number) = choice else {
                continue;
            };
            let Division { sum, bits, .. } = self.divided[number].clone();
            if factor % (1 << bits) == 0 {
                let rest = self.rest(&sum, bits)?;
                let whole = sum.minus(&rest)?.times(factor >> bits)?;
                product = product.plus(&Sum::of(choice), -factor)?.plus(&whole, 1)?;
            }
        }
        Some(product)
    }

    /// The mark of a word that is `sum`, if that is known. All that is said about a mark holds because its word is this
    /// number for every call. One that may reach [`HUGE`] could be equal to a constant from there on, or wrap.
    fn mark(&self, sum: Option<Sum>) -> Option<Mark> {
        let most = |choice: Choice| match choice {
            Choice::Rest(number) => 1 << self.divided[number].bits,
            Choice::Quotient(number) => self.divided[number].bounds.1,
            Choice::Short(_) => MAX_SHORT,
            Choice::Offset(_) | Choice::Length(_) | Choice::Size | Choice::Answer(_) => MAX_SIZE,
        };
        let add = |size: i128, (choice, factor): &(Choice, i128)| {
            size.checked_add(most(*choice).checked_mul(factor.abs())?)
        };
        let is_small = |sum: &Sum| {
            let size = sum.parts.iter().try_fold(sum.constant.abs(), add);
            size.is_some_and(|size| size < HUGE as i128)
        };
        match sum.filter(is_small) {
            Some(sum) => (sum.as_number().is_none()).then_some(Mark::Sum(sum)),
            None => Some(Mark::Unclear),
        }
    }

    /// Whether a word with this mark is zero for every call, or for none.
    pub(super) fn has_one_truth(&self, mark: &Mark) -> bool {
        matches!(mark, Mark::Sum(sum) if self.is_settled(0x14, [Some(sum), Some(&Sum::default())]))
    }

    /// Whether `a op b` is the same for every call. The numbers are `None` if they are no sizes.
    fn is_settled(&self, op: u8, [a, b]: [Option<&Sum>; 2]) -> bool {
        let is_unsigned = matches!(op, 0x10 | 0x11);
        // As a number without a sign, a sum below zero is above all others, which one side may be for all calls.
        let is_number = |sum: &Sum| !is_unsigned || self.least(sum).is_some_and(|least| least >= 0);
        let is_wrapped = |sum: Option<&Sum>| {
            sum.is_none_or(|sum| is_unsigned && sum.as_number().is_some_and(|number| number < 0))
        };
        match (a, b) {
            (Some(a), b) if is_wrapped(b) => return is_number(a),
            (a, Some(b)) if is_wrapped(a) => return is_number(b),
            _ => {}
        }
        let (Some(a), Some(b)) = (a, b) else {
            return false;
        };
        let (a, b) = if matches!(op, 0x11 | 0x13) {
            (b, a)
        } else {
            (a, b)
        };
        let Some(distance) = a.minus(b).filter(|_| is_number(a) && is_number(b)) else {
            return false;
        };
        let (Some(least), Some(most)) = (self.least(&distance), self.most(&distance)) else {
            return false;
        };
        match op {
            0x14 => least > 0 || most < 0 || least == most,
            _ => most < 0 || least >= 0,
        }
    }

    /// The mark of `len` bytes of calldata from `start` on.
    fn calldata(&self, start: &Sum, len: &Sum) -> Option<Mark> {
        if len.as_number() == Some(0) || *start == Sum::of(Choice::Size) {
            // What is behind the calldata reads as zero.
            return None;
        }
        if let (Some(start), Some(len)) = (start.as_number(), len.as_number()) {
            if (start, len) == (0, WORD) {
                return Some(Mark::Start);
            }
            if start < 0 || start + len > SELECTOR + self.head {
                return Some(Mark::Unclear);
            }
            // No offset is so large that its first 28 bytes are not zero.
            let mut places = self.arguments.iter().filter(|argument| {
                argument.at + WORD > start && argument.at + WORD - 4 < start + len
            });
            return match places.next() {
                None => None,
                Some(argument) if (start, len) == (argument.at, WORD) => {
                    Some(Mark::Sum(Sum::of(Choice::Offset(argument.number))))
                }
                Some(_) => Some(Mark::Unclear),
            };
        }
        let found = self.arguments.iter().find_map(|argument| {
            let place = Sum::of(Choice::Offset(argument.number)).plus_number(SELECTOR)?;
            let from = start.minus(&place)?;
            let length = Sum::of(Choice::Length(argument.number));
            if (from.as_number(), len.as_number()) == (Some(0), Some(WORD)) {
                return argument.unit.map(|_| Some(Mark::Sum(length)));
            }
            let end = length.times(argument.unit?)?.plus_number(WORD)?;
            let is_behind = self.least(&from)? >= WORD;
            let is_before = self.most(&from.plus(len, 1)?.minus(&end)?)? <= 0;
            (is_behind && is_before).then_some(None)
        });
        found.unwrap_or(Some(Mark::Unclear))
    }
}

/// `i128::div_ceil` is not stable for numbers with a sign.
trait DivCeil {
    fn div_ceil_by(self, by: i128) -> i128;
}

impl DivCeil for i128 {
    fn div_ceil_by(self, by: i128) -> i128 {
        (self + by - 1).div_euclid(by)
    }
}

/// A part of the memory that something was written to.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Region {
    start: Sum,
    len: Sum,
    mark: Option<Mark>,
}

impl Region {
    /// Whether it has the same bytes at the same place for every call.
    fn is_plain(&self) -> bool {
        let is_number = |sum: &Sum| sum.as_number().is_some();
        self.mark.is_none() && is_number(&self.start) && is_number(&self.len)
    }
}

/// The marks of the words on the stack, by their place from the bottom, and of what is in memory, the latest last.
#[derive(Debug, Clone, Default)]
pub(super) struct Marks {
    stack: BTreeMap<usize, Mark>,
    memory: Vec<Region>,
    /// Where the memory has a copy of all that the last call has returned, and its size, if nothing was written since.
    copied: Option<(Sum, Sum)>,
}

/// A word as a sum, if it is a number that sizes are computed with.
fn number_of(word: &Bytes) -> Option<Sum> {
    let below = |word: Word| word.as_u128().filter(|&n| n < HUGE).map(|n| n as i128);
    let word = known(word)?;
    let number = below(word).or_else(|| Some(-below(Word::apply(0x03, Word::ZERO, word)?)?))?;
    Some(Sum::number(number))
}

/// `2**n` as `n`.
fn logarithm(number: i128) -> Option<u32> {
    (number > 0 && number.count_ones() == 1).then(|| number.trailing_zeros())
}

impl Marks {
    /// The mark at `from` is at `to` as well.
    pub(super) fn copy(&mut self, from: usize, to: usize) {
        if let Some(mark) = self.stack.get(&from) {
            self.stack.insert(to, mark.clone());
        }
    }

    pub(super) fn swap(&mut self, a: usize, b: usize) {
        let marks = [a, b].map(|at| self.stack.remove(&at));
        let [first, second] = marks;
        self.stack.extend(first.map(|mark| (b, mark)));
        self.stack.extend(second.map(|mark| (a, mark)));
    }

    pub(super) fn push(&mut self, at: usize, mark: Option<Mark>) {
        self.stack.extend(mark.map(|mark| (at, mark)));
    }

    /// The mark of the word at this place on the stack.
    pub(super) fn at(&self, at: usize) -> Option<&Mark> {
        self.stack.get(&at)
    }

    /// Another word is at this place on the stack now, which has none.
    pub(super) fn forget(&mut self, at: usize) {
        self.stack.remove(&at);
    }

    pub(super) fn forget_copy(&mut self) {
        self.copied = None;
    }

    /// Other bytes are at this place in memory now, which have none.
    pub(super) fn overwrite(&mut self, from: usize, len: usize) {
        let [start, len] = [from, len].map(|number| Sum::number(number as i128));
        self.memory
            .retain(|region| region.start != start || region.len != len);
        let mark = None;
        self.memory.push(Region { start, len, mark });
    }

    /// Whether these bytes of memory are the same for all sizes that a caller may choose.
    pub(super) fn is_plain(&self, from: usize, len: usize) -> bool {
        let (from, to) = (from as i128, (from + len) as i128);
        (self.memory.iter()).all(|region| {
            let start = region.start.as_number();
            let end = start
                .zip(region.len.as_number())
                .map(|(start, len)| start + len);
            let is_apart =
                start.is_some_and(|start| start >= to) || end.is_some_and(|end| end <= from);
            is_apart || region.is_plain()
        })
    }

    /// Whether what was written since `start` is the same and at the same place for all sizes that a caller may choose,
    /// and is not mixed with what is not.
    pub(super) fn are_plain_since(&self, start: &Self) -> bool {
        let mut new = (self.memory.iter()).filter(|region| !start.memory.contains(region));
        let is_anything = new.next().is_some();
        !is_anything
            || self
                .memory
                .iter()
                .chain(&start.memory)
                .all(Region::is_plain)
    }

    /// What it costs to go on with this instruction, next to following it: a load looks at all that was written.
    pub(super) fn work(&self, op: u8) -> usize {
        match op {
            0x20
            | 0x37
            | 0x39
            | 0x3e
            | 0x51..=0x53
            | 0x5e
            | 0xa0..=0xa4
            | 0xf1
            | 0xf3
            | 0xfa
            | 0xfd => self.memory.len() / 4,
            _ => 0,
        }
    }

    /// Takes the marks of the `inputs` from the stack, which has `height` words without them, and gives the mark of the
    /// result. `None` if what the instruction does depends on one.
    pub(super) fn step(
        &mut self,
        layout: &mut Layout,
        op: u8,
        height: usize,
        inputs: &[Bytes],
    ) -> Option<Option<Mark>> {
        // These may have a mark, or depend on one, although their inputs have none.
        let is_about_places = matches!(
            op,
            0x20 | 0x35..=0x37 | 0x39 | 0x3d | 0x3e | 0x51..=0x53 | 0x5e | 0xa0..=0xa4 | 0xf1 | 0xf3 | 0xfa | 0xfd
        );
        if !is_about_places && self.stack.range(height..).next().is_none() {
            return Some(None);
        }
        let mut taken = self.stack.split_off(&height);
        let mut marks: [Option<Mark>; 7] = Default::default();
        for (i, mark) in marks.iter_mut().enumerate().take(inputs.len()) {
            *mark = taken.remove(&(height + inputs.len() - 1 - i));
        }
        // An input as a sum, with or without a mark.
        let sum = |i: usize| match &marks[i] {
            Some(Mark::Sum(sum)) => Some(sum.clone()),
            Some(_) => None,
            None => number_of(inputs.get(i)?),
        };
        let is_free = |range: std::ops::Range<usize>| marks[range].iter().all(Option::is_none);
        // Whether an instruction reads the same memory for every call, and the mark of that.
        let read = |marks: &Self, layout: &Layout, start: usize, len: usize| {
            let size = is_free(len..len + 1).then(|| known(&inputs[len]))?;
            match size.and_then(Word::as_usize) {
                Some(0) => Some(None),
                Some(len) => Some(marks.loaded(layout, &sum(start)?, len)),
                // The size of the data that a call has failed with.
                None => is_free(start..start + 1).then_some(None),
            }
        };
        match op {
            0x01..=0x0b | 0x10..=0x1d => {
                if marks.iter().all(Option::is_none) {
                    return Some(None);
                }
                let words = [0, 1].map(|i| inputs.get(i).and_then(known));
                Some(computed(
                    layout,
                    op,
                    words,
                    [&marks[0], &marks[1]],
                    [sum(0), sum(1)],
                ))
            }
            0x20 => Some(read(self, layout, 0, 1)?.map(|_| Mark::Unclear)),
            0x35 => match sum(0) {
                Some(start) => Some(layout.calldata(&start, &Sum::number(WORD))),
                None => is_free(0..1).then_some(None),
            },
            0x36 => Some(Some(Mark::Sum(Sum::of(Choice::Size)))),
            0x37 | 0x39 | 0x5e => {
                let len = sum(2)?;
                if len.as_number() == Some(0) {
                    return Some(None);
                }
                let (to, from) = (sum(0)?, sum(1)?);
                let mark = match op {
                    0x37 => layout.calldata(&from, &len),
                    0x39 => (from.as_number().is_none()).then_some(Mark::Unclear),
                    _ => match len.as_number().and_then(|len| usize::try_from(len).ok()) {
                        Some(len) => self.loaded(layout, &from, len),
                        None => Some(Mark::Unclear),
                    },
                };
                let is_word = len.as_number() == Some(WORD);
                let mark = mark.map(|mark| if is_word { mark } else { Mark::Unclear });
                self.write(to, len, mark)?;
                Some(None)
            }
            0x3d => Some(layout.answer.clone().map(Mark::Sum)),
            0x3e => {
                let (true, Some(to)) = (is_free(1..2), sum(0)) else {
                    return None;
                };
                match sum(2) {
                    Some(len) if len.as_number() == Some(0) => {}
                    Some(len) => {
                        let from = sum(1)?;
                        // Reading more than there is fails.
                        if let Some(size) = &layout.answer
                            && layout.least(&size.minus(&len)?.minus(&from)?)? < 0
                        {
                            return None;
                        }
                        self.write(to.clone(), len.clone(), None)?;
                        let is_all =
                            from.as_number() == Some(0) && layout.answer.as_ref() == Some(&len);
                        self.copied = is_all.then_some((to, len));
                    }
                    // All of the data that a call has failed with, which nothing but a `REVERT` comes behind.
                    None if marks[2].is_none() => {}
                    None => return None,
                }
                Some(None)
            }
            0x50 => Some(None),
            0x51 => Some(self.loaded(layout, &sum(0)?, WORD as usize)),
            0x52 => {
                self.write(sum(0)?, Sum::number(WORD), marks[1].clone())?;
                Some(None)
            }
            0x53 => {
                let mark = marks[1].as_ref().map(|_| Mark::Unclear);
                self.write(sum(0)?, Sum::number(1), mark)?;
                Some(None)
            }
            // A failure is passed on with all that the call has returned, whatever that is.
            0xfd if self.copied.is_some() && self.copied == sum(0).zip(sum(1)) => Some(None),
            0xa0..=0xa4 | 0xf3 | 0xfd => {
                (is_free(2..7) && read(self, layout, 0, 1)?.is_none()).then_some(None)
            }
            0xf1 | 0xfa => {
                let at = usize::from(op == 0xf1);
                let is_same = is_free(0..2 + at) && read(self, layout, 2 + at, 3 + at)?.is_none();
                if !is_same || !is_free(5 + at..6 + at) {
                    return None;
                }
                match number_of(&inputs[5 + at])?.as_number()? {
                    0 => {}
                    _ if layout.is_optional => return is_free(4 + at..5 + at).then_some(None),
                    len => self.write(sum(4 + at)?, Sum::number(len), None)?,
                }
                Some(None)
            }
            // The condition of a jump is looked at by itself.
            0x57 => {
                let condition = marks[1].clone();
                is_free(0..1).then_some(condition)
            }
            _ => is_free(0..7).then_some(None),
        }
    }

    fn write(&mut self, start: Sum, len: Sum, mark: Option<Mark>) -> Option<()> {
        self.copied = None;
        // The same bytes for every call.
        (self.memory).retain(|region| region.start != start || region.len != len);
        self.memory.push(Region { start, len, mark });
        (self.memory.len() <= MAX_REGIONS).then_some(())
    }

    /// The mark of `len` bytes of memory from `start` on.
    fn loaded(&self, layout: &Layout, start: &Sum, len: usize) -> Option<Mark> {
        self.find(layout, start, len).unwrap_or(Some(Mark::Unclear))
    }

    /// Like [`Self::loaded`], or `None` if it cannot be told what is there.
    fn find(&self, layout: &Layout, start: &Sum, len: usize) -> Option<Option<Mark>> {
        let size = len as i128;
        let mut covered = Ranges::default();
        for region in self.memory.iter().rev() {
            let from = region.start.minus(start)?;
            let to = from.plus(&region.len, 1)?;
            if let (Some(from), Some(to)) = (from.as_number(), to.as_number()) {
                // Vyper puts the first word of the call where only the selector is in the word that it loads.
                let is_selector = region.mark == Some(Mark::Start) && size - from <= SELECTOR;
                let from = usize::try_from(from.clamp(0, size)).ok()?;
                let to = usize::try_from(to.clamp(0, size)).ok()?;
                if from >= to || covered.has(from, to) {
                    continue;
                }
                if region.mark.is_some() && !is_selector {
                    let is_all = region.start == *start && region.len.as_number() == Some(size);
                    let is_first = covered.0.is_empty();
                    return (is_all && is_first).then(|| region.mark.clone());
                }
                covered.add(from, to);
                if covered.has(0, len) {
                    return Some(None);
                }
                continue;
            }
            // The bytes that it can reach in some call, which may all have been written again since.
            let reached = [layout.least(&from)?, layout.most(&to)?].map(|at| at.clamp(0, size));
            let [first, last] = reached.map(|at| at as usize);
            if first >= last || covered.has(first, last) {
                continue;
            }
            // All of it is there for every call.
            let is_inside = layout.most(&from)? <= 0 && layout.least(&to)? >= size;
            return (is_inside && region.mark.is_none()).then_some(None);
        }
        Some(None)
    }
}

/// Bytes, as the start and end of ranges that do not touch each other. The code chooses how many bytes there are.
#[derive(Default)]
struct Ranges(BTreeMap<usize, usize>);

impl Ranges {
    /// Whether all bytes from `start` to `end` are in here.
    fn has(&self, start: usize, end: usize) -> bool {
        let before = self.0.range(..=start).next_back();
        before.is_some_and(|(_, &to)| to >= end)
    }

    fn add(&mut self, mut start: usize, mut end: usize) {
        while let Some((&from, &to)) = self.0.range(..=end).next_back()
            && to >= start
        {
            self.0.remove(&from);
            (start, end) = (start.min(from), end.max(to));
        }
        self.0.insert(start, end);
    }
}

/// The mark of `a op b`, of which at least one has a mark.
fn computed(
    layout: &mut Layout,
    op: u8,
    words: [Option<Word>; 2],
    marks: [&Option<Mark>; 2],
    sums: [Option<Sum>; 2],
) -> Option<Mark> {
    let [x, y] = words;
    let [a, b] = &sums;
    // The number on the side that has no mark.
    let constant = |i: usize| {
        (sums[i].as_ref())
            .filter(|_| marks[i].is_none())?
            .as_number()
    };
    let is_zero = |i: usize| marks[i].is_none() && words[i] == Some(Word::ZERO);
    if marks.contains(&&Some(Mark::Start)) {
        let high = Word::apply(0x1b, Word::new(224), Word::ONE);
        let is_selector = match op {
            0x1c => marks[0].is_none() && x >= Some(Word::new(224)),
            0x04 => marks[1].is_none() && y >= high,
            0x16 => {
                let mask = if marks[0].is_none() { x } else { y };
                mask.is_some_and(|mask| mask.to_be_bytes()[4..].iter().all(|&byte| byte == 0))
            }
            _ => false,
        };
        return (!is_selector).then_some(Mark::Unclear);
    }
    match op {
        0x02 | 0x16 if is_zero(0) || is_zero(1) => return None,
        0x17 | 0x18 if is_zero(0) => return marks[1].clone(),
        0x17 | 0x18 if is_zero(1) => return marks[0].clone(),
        0x15 => {
            let is_settled = (marks[0].as_ref()).is_some_and(|mark| layout.has_one_truth(mark));
            return (!is_settled).then_some(Mark::Unclear);
        }
        0x10..=0x14 => {
            // A number that is no size, or nothing that is known.
            let is_number = |i: usize| match marks[i] {
                Some(mark) => matches!(mark, Mark::Sum(_)),
                None => words[i].is_some(),
            };
            let is_settled =
                is_number(0) && is_number(1) && layout.is_settled(op, [a.as_ref(), b.as_ref()]);
            return (!is_settled).then_some(Mark::Unclear);
        }
        _ => {}
    }
    let sum = (|| match op {
        0x01 => a.as_ref()?.plus(b.as_ref()?, 1),
        0x03 => a.as_ref()?.minus(b.as_ref()?),
        0x02 => match (constant(0), constant(1)) {
            (Some(factor), _) => layout.product(b.as_ref()?, factor),
            (_, Some(factor)) => layout.product(a.as_ref()?, factor),
            _ => None,
        },
        0x1b => {
            let by = constant(0).filter(|by| (0..40).contains(by))?;
            layout.product(b.as_ref()?, 1 << by)
        }
        0x04 => {
            let bits = logarithm(constant(1)?).filter(|&bits| bits < 40)?;
            layout.quotient(a.as_ref()?, bits)
        }
        0x1c => {
            let bits = constant(0).filter(|bits| (0..40).contains(bits))? as u32;
            layout.quotient(b.as_ref()?, bits)
        }
        0x06 => {
            let bits = logarithm(constant(1)?).filter(|&bits| bits < 40)?;
            layout.rest(a.as_ref()?, bits)
        }
        0x16 => match (marks[0], marks[1]) {
            (None, _) => masked(layout, x?, b.as_ref()?),
            (_, None) => masked(layout, y?, a.as_ref()?),
            _ => None,
        },
        0x19 => a.as_ref()?.times(-1)?.plus_number(-1),
        _ => None,
    })();
    layout.mark(sum)
}

/// `sum & mask` for a mask whose ones are all next to each other.
fn masked(layout: &mut Layout, mask: Word, sum: &Sum) -> Option<Sum> {
    let bits: Vec<bool> = (mask.to_be_bytes().iter().rev())
        .flat_map(|byte| (0..8).map(move |bit| byte >> bit & 1 == 1))
        .collect();
    let from = bits.iter().position(|&bit| bit)?;
    let to = bits.iter().rposition(|&bit| bit)? + 1;
    if !bits[from..to].iter().all(|&bit| bit) || from >= 40 {
        return None;
    }
    let sum = match to {
        256 => sum.clone(),
        _ => {
            let is_below = layout.least(sum)? >= 0 && (to >= 100 || layout.most(sum)? < 1 << to);
            match is_below {
                true => sum.clone(),
                false if to < 40 => layout.rest(sum, to as u32)?,
                false => return None,
            }
        }
    };
    let rest = layout.rest(&sum, from as u32)?;
    sum.minus(&rest)
}

#[cfg(test)]
mod tests {
    use super::super::follow::literal;
    use super::*;
    use crate::emit::{SigKind, parse_signature};

    /// Numbers that look random, and are the same in each run.
    struct Dice(u64);

    impl Dice {
        fn below(&mut self, n: usize) -> usize {
            self.0 = (self.0.wrapping_mul(6_364_136_223_846_793_005))
                .wrapping_add(1_442_695_040_888_963_407);
            (self.0 >> 33) as usize % n
        }

        fn one_of<T: Copy>(&mut self, from: &[T]) -> T {
            from[self.below(from.len())]
        }
    }

    type Choices = BTreeMap<Choice, i128>;

    fn params(signature: &str) -> Vec<AbiType> {
        parse_signature(signature, SigKind::Function)
            .unwrap()
            .params
    }

    fn layout(signature: &str) -> Layout {
        Layout::of(&params(signature)).unwrap()
    }

    /// Makes `n` of each size 7. No signature with such a type is accepted if `n` is zero or far too large.
    fn resize(types: &mut [AbiType], n: u64) {
        for ty in types {
            for size in ty.dims.iter_mut().filter(|size| **size == Some(7)) {
                *size = Some(n);
            }
            if let TypeBase::Tuple(members) = &mut ty.base {
                resize(members, n);
            }
        }
    }

    /// A call that the ABI allows: the data of each argument lies anywhere, also in the head or in other data.
    fn call(layout: &Layout, dice: &mut Dice) -> Choices {
        let mut choices = BTreeMap::new();
        let mut size = SELECTOR + layout.head;
        for argument in &layout.arguments {
            let limit = dice.one_of(&[1, 40, 200, 5000]);
            let offset = dice.below(limit) as i128;
            let limit = dice.one_of(&[1, 3, 70, 900]);
            let length = dice.below(limit) as i128;
            choices.insert(Choice::Offset(argument.number), offset);
            choices.insert(Choice::Length(argument.number), length);
            size = size.max(SELECTOR + offset + argument.least + length * argument.unit.unwrap());
        }
        let limit = dice.one_of(&[1, 40]);
        choices.insert(Choice::Size, size + dice.below(limit) as i128);
        choices
    }

    fn value(layout: &Layout, sum: &Sum, call: &Choices) -> i128 {
        let parts = sum.parts.iter().map(|(choice, factor)| {
            let divided = |number: usize| {
                let Division { sum, bits, .. } = &layout.divided[number];
                (value(layout, sum, call), 1 << bits)
            };
            factor
                * match *choice {
                    Choice::Rest(number) => divided(number).0.rem_euclid(divided(number).1),
                    Choice::Quotient(number) => divided(number).0.div_euclid(divided(number).1),
                    choice => call[&choice],
                }
        });
        sum.constant + parts.sum::<i128>()
    }

    fn word(value: i128) -> Word {
        let word = Word::new(value.unsigned_abs());
        match value < 0 {
            true => Word::apply(0x03, Word::ZERO, word).unwrap(),
            false => word,
        }
    }

    /// Sums that compilers compute, and others.
    fn some_sum(layout: &Layout, dice: &mut Dice) -> Sum {
        let argument = dice.one_of(&layout.arguments);
        let (offset, length) = (
            Sum::of(Choice::Offset(argument.number)),
            Sum::of(Choice::Length(argument.number)),
        );
        let data = length.times(argument.unit.unwrap()).unwrap();
        let end = offset.plus(&data, 1).unwrap();
        let size = Sum::of(Choice::Size);
        let left = size.minus(&end).unwrap();
        let sums = [&offset, &length, &data, &end, &size, &left];
        let sum = dice.one_of(&sums).clone();
        let numbers = [
            0,
            1,
            4,
            5,
            31,
            32,
            35,
            36,
            37,
            68,
            100,
            101,
            layout.head,
            layout.head + 4,
        ];
        let number = dice.one_of(&numbers) * dice.one_of(&[1, 1, -1]);
        sum.plus_number(number).unwrap()
    }

    /// Whatever a mark says about the result of an instruction holds for random calls, and a result without a mark is
    /// the same for all of them.
    #[test]
    fn ranges_are_the_bytes_that_were_added() {
        let mut dice = Dice(7);
        for _ in 0..200 {
            let (mut ranges, mut bytes) = (Ranges::default(), [false; 40]);
            for _ in 0..12 {
                let mut two = || {
                    let (a, b) = (dice.below(41), dice.below(41));
                    (a.min(b), a.max(b))
                };
                let ((start, end), (from, to)) = (two(), two());
                if start < end {
                    ranges.add(start, end);
                    bytes[start..end].fill(true);
                }
                if from < to {
                    let is_there = bytes[from..to].iter().all(|&byte| byte);
                    assert_eq!(ranges.has(from, to), is_there, "{from} {to} {bytes:?}");
                }
                assert_eq!(ranges.0.is_empty(), !bytes.contains(&true));
            }
        }
    }

    #[test]
    fn marks_say_what_a_word_is_for_every_call() {
        let mut dice = Dice(7);
        let (mut settled, mut open, mut sums) = (0, 0, 0);
        for signature in [
            "f(bytes)",
            "f(uint256[])",
            "f(bytes,address,uint256[])",
            "f(uint8[2][],string)",
        ] {
            for _ in 0..4000 {
                let mut layout = layout(signature);
                let op = dice.one_of(&[
                    0x01, 0x02, 0x03, 0x04, 0x06, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x19,
                    0x1b, 0x1c,
                ]);
                let mut operands = [some_sum(&layout, &mut dice), some_sum(&layout, &mut dice)];
                let constant = match op {
                    0x02 => dice.one_of(&[0, 1, 32, 3]),
                    0x04 | 0x06 => dice.one_of(&[1, 32, 64, 256]),
                    0x16 => dice.one_of(&[-32, 31, 0xffff_ffff, -1, 0xe0]),
                    0x1b | 0x1c => dice.one_of(&[0, 5, 8]),
                    _ => dice.one_of(&[0, 1, 31, 32, 36, 1 << 32, layout.head, layout.head + 4]),
                };
                // The number of bits comes first, and the divisor last.
                let at = match op {
                    0x1b | 0x1c => 0,
                    // Not used, but it must not be the only one with a mark.
                    0x04 | 0x06 | 0x15 | 0x19 => 1,
                    _ => dice.below(2),
                };
                if dice.below(3) > 0
                    || matches!(op, 0x02 | 0x04 | 0x06 | 0x15 | 0x16 | 0x19 | 0x1b | 0x1c)
                {
                    operands[at] = Sum::number(constant);
                }
                let of = |sum: &Sum| layout.mark(Some(sum.clone()));
                let marks = [of(&operands[0]), of(&operands[1])];
                if marks == [None, None] {
                    continue;
                }
                let calls: Vec<Choices> = (0..40).map(|_| call(&layout, &mut dice)).collect();
                let results: Vec<i128> = (calls.iter())
                    .map(|call| [0, 1].map(|i| value(&layout, &operands[i], call)))
                    .map(|[a, b]| match op {
                        0x12 => i128::from(a < b),
                        0x13 => i128::from(a > b),
                        // Numbers near zero, so that sums can be compared.
                        _ => {
                            let result = (Word::apply(op, word(a), word(b)))
                                .or_else(|| Word::apply_unary(op, word(a)))
                                .unwrap();
                            let negative = Word::apply(0x03, Word::ZERO, result).unwrap();
                            let below = |word: Word| word.as_u128().map(|n| n as i128);
                            below(result).unwrap_or_else(|| -below(negative).unwrap_or(i128::MAX))
                        }
                    })
                    .collect();
                let words = [0, 1].map(|i| operands[i].as_number().map(word));
                let sides = [0, 1].map(|i| Some(operands[i].clone()));
                let mark = computed(&mut layout, op, words, [&marks[0], &marks[1]], sides);
                let context = format!("{signature}: {:x} {:?} -> {mark:?}", op, operands);
                match mark {
                    None => {
                        settled += 1;
                        assert!(
                            results.iter().all(|result| *result == results[0]),
                            "{context}"
                        );
                    }
                    Some(Mark::Sum(sum)) => {
                        sums += 1;
                        for (call, result) in calls.iter().zip(&results) {
                            assert_eq!(value(&layout, &sum, call), *result, "{context} {call:?}");
                        }
                    }
                    _ => open += 1,
                }
            }
        }
        assert!(
            settled > 1000 && sums > 4000 && open > 500,
            "{settled} {sums} {open}"
        );
    }

    /// The same for what a program makes of its own results, with constants around the places where sums end or words
    /// wrap. Its author can choose them so that a sum gets there for some calls only.
    #[test]
    fn marks_hold_through_long_computations() {
        let mut dice = Dice(11);
        let huge = HUGE as i128;
        let far = [Word::new(HUGE << 27), word(-(1 << 126))];
        let (mut settled, mut sums) = (0, 0);
        for round in 0..6000 {
            let mut layout = layout(["f(bytes)", "f(bytes,uint256[])"][round % 2]);
            let calls: Vec<Choices> = (0..24).map(|_| call(&layout, &mut dice)).collect();
            let choices = [Choice::Offset(0), Choice::Length(0), Choice::Size];
            let mut words: Vec<(Option<Mark>, Vec<Word>)> = (choices.iter())
                .map(|choice| {
                    let word_of = |call: &Choices| word(call[choice]);
                    let mark = Mark::Sum(Sum::of(*choice));
                    (Some(mark), calls.iter().map(word_of).collect())
                })
                .collect();
            for _ in 0..10 {
                let op = dice.one_of(&[
                    0x01, 0x01, 0x01, 0x02, 0x03, 0x04, 0x06, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
                    0x16, 0x19, 0x1b, 0x1c,
                ]);
                let near = dice.one_of(&[0, 1, 31, 32, 36, 200, 1000]);
                let constant = match op {
                    0x04 | 0x06 => word(dice.one_of(&[1, 2, 32, 1 << 32])),
                    0x1b | 0x1c => word(dice.one_of(&[1, 5, 32, 39])),
                    0x02 => word(dice.one_of(&[3, 32, (1 << 40) - 1])),
                    0x16 => word(dice.one_of(&[-32, 31, huge - 1, 2 * huge - 1, (1 << 64) - 1])),
                    _ => match dice.below(4) {
                        0 => dice.one_of(&far),
                        1 => word(near),
                        _ => word(dice.one_of(&[1, -1]) * (huge + dice.one_of(&[1, -1]) * near)),
                    },
                };
                let marked = words[dice.below(words.len())].clone();
                let other = match dice.below(4) {
                    0 if !matches!(op, 0x02 | 0x04 | 0x06 | 0x16 | 0x1b | 0x1c) => {
                        words[dice.below(words.len())].clone()
                    }
                    _ => (None, vec![constant; calls.len()]),
                };
                // The number of bits comes first, and the divisor last.
                let is_first = matches!(op, 0x04 | 0x06 | 0x15 | 0x19)
                    || !matches!(op, 0x1b | 0x1c) && dice.below(2) == 0;
                let [a, b] = if is_first {
                    [marked, other]
                } else {
                    [other, marked]
                };
                if a.0.is_none() && b.0.is_none() {
                    continue;
                }
                let sign = Word::apply(0x1b, Word::new(255), Word::ONE).unwrap();
                let compute = |a: Word, b: Word| match op {
                    // Numbers with a sign are in the same order as those without one if that bit is the other way.
                    0x12 | 0x13 => {
                        let [a, b] = [a, b].map(|word| Word::apply(0x18, word, sign).unwrap());
                        Word::apply(op - 2, a, b)
                    }
                    0x15 | 0x19 => Word::apply_unary(op, a),
                    _ => Word::apply(op, a, b),
                };
                let results: Vec<Word> = (a.1.iter().zip(&b.1))
                    .map(|(a, b)| compute(*a, *b).unwrap())
                    .collect();
                // Only a word without a mark is known.
                let known = [&a, &b].map(|(mark, words)| mark.is_none().then_some(words[0]));
                let sides = [&a, &b].map(|(mark, words)| match mark {
                    Some(Mark::Sum(sum)) => Some(sum.clone()),
                    Some(_) => None,
                    None => number_of(&literal(words[0])),
                });
                let context = format!("{op:x} {:?} {:?} {known:?}", a.0, b.0);
                let mark = computed(&mut layout, op, known, [&a.0, &b.0], sides);
                match &mark {
                    None => {
                        settled += 1;
                        let is_same = results.iter().all(|result| *result == results[0]);
                        assert!(is_same, "{context} has no mark");
                    }
                    Some(Mark::Sum(sum)) => {
                        sums += 1;
                        for (call, result) in calls.iter().zip(&results) {
                            let value = value(&layout, sum, call);
                            assert!(value.unsigned_abs() < HUGE, "{context} -> {sum:?} {call:?}");
                            assert_eq!(word(value), *result, "{context} -> {sum:?} {call:?}");
                        }
                    }
                    Some(_) => {}
                }
                words.push((mark, results));
            }
        }
        assert!(settled > 5_000 && sums > 10_000, "{settled} {sums}");
    }

    /// The bounds of a quotient are looked up in the next one that is computed from it, not computed again. Each round
    /// here uses the last quotients twice.
    #[test]
    fn quotients_of_quotients_take_no_time() {
        let mut layout = layout("f(bytes)");
        let mut sum = Sum::of(Choice::Offset(0)).plus_number(3).unwrap();
        for round in 0.. {
            let next = (|| {
                let half = layout.quotient(&sum, 1)?;
                let quarter = layout.quotient(&sum, 2)?;
                half.plus(&quarter, 1)?.plus_number(5)
            })();
            match next {
                Some(next) => sum = next,
                None => {
                    assert_eq!(round, MAX_DIVIDED / 2);
                    break;
                }
            }
        }
        // Those that are known can still be used, and no other one is added.
        assert!(layout.quotient(&Sum::of(Choice::Size), 1).is_none());
        assert_eq!(layout.divided.len(), MAX_DIVIDED);
        let first = layout.divided[0].sum.clone();
        assert!(layout.quotient(&first, 1).is_some());
    }

    #[test]
    fn a_sum_has_a_limited_number_of_choices() {
        let sum = |parts: std::ops::Range<usize>| {
            let one = |sum: Sum, number| sum.plus(&Sum::of(Choice::Length(number)), 1);
            parts.into_iter().try_fold(Sum::default(), one)
        };
        assert!(sum(0..MAX_PARTS).is_some());
        assert!(sum(0..MAX_PARTS + 1).is_none());
    }

    /// What solc checks holds for every call, and one byte more does not.
    #[test]
    fn a_check_of_a_decoder_is_told_from_one_that_some_calls_fail() {
        let layout = layout("f(bytes,uint256)");
        let offset = Sum::of(Choice::Offset(0));
        let end = offset.plus(&Sum::of(Choice::Length(0)), 1).unwrap();
        let size = Sum::of(Choice::Size);
        let is_settled = |op: u8, a: &Sum, b: &Sum| layout.is_settled(op, [Some(a), Some(b)]);
        let number = Sum::number;
        let behind = |sum: &Sum, by: i128| sum.plus_number(by).unwrap();
        // The head, with and without the selector.
        assert!(is_settled(0x10, &size, &number(68)));
        assert!(!is_settled(0x10, &size, &number(69)));
        assert!(is_settled(0x12, &behind(&size, -4), &number(64)));
        assert!(!is_settled(0x12, &behind(&size, -4), &number(65)));
        // The length and the data end before the call does.
        assert!(is_settled(0x12, &behind(&offset, 4 + 31), &size));
        assert!(!is_settled(0x12, &behind(&offset, 4 + 32), &size));
        assert!(is_settled(0x11, &behind(&end, 36), &size));
        assert!(!is_settled(0x11, &behind(&end, 37), &size));
        // No offset is that large, but each other one is possible.
        assert!(is_settled(0x11, &offset, &number(0xffff_ffff_ffff_ffff)));
        for place in [0, 1, 64, 96, 5000] {
            assert!(!is_settled(0x14, &offset, &number(place)));
            assert!(!is_settled(0x10, &offset, &number(place + 1)));
        }
    }

    /// What is the same for one answer that is shorter than a word is the same for all of them, and so it is for others.
    #[test]
    fn the_size_of_an_answer_has_bounds() {
        let mut layout = layout("f(uint256)");
        let mut size = |least: usize, is_short: bool| {
            layout.ask(Some((0, least, is_short)));
            layout.answer.clone().unwrap()
        };
        let (short, long) = (size(1, true), size(32, false));
        let is_settled = |op: u8, size: &Sum, number: i128| {
            layout.is_settled(op, [Some(size), Some(&Sum::number(number))])
        };
        // 1 to 31 bytes: `size < 32`, `size < 1`, `size == 0`, `size == 32`.
        for (op, number) in [(0x10, 32), (0x10, 1), (0x14, 0), (0x14, 32), (0x12, 32)] {
            assert!(is_settled(op, &short, number), "{op:#x} {number}");
        }
        for (op, number) in [(0x10, 31), (0x10, 2), (0x14, 1), (0x14, 20), (0x14, 31)] {
            assert!(!is_settled(op, &short, number), "{op:#x} {number}");
        }
        // 32 bytes and more.
        for (op, number) in [(0x10, 32), (0x14, 31), (0x14, 0), (0x12, 32)] {
            assert!(is_settled(op, &long, number), "{op:#x} {number}");
        }
        for (op, number) in [(0x10, 33), (0x14, 32), (0x14, 64), (0x14, 4096)] {
            assert!(!is_settled(op, &long, number), "{op:#x} {number}");
        }
    }

    /// solc checks the size of a struct before it reads a member.
    #[test]
    fn a_struct_has_all_its_members() {
        for (signature, least) in [
            ("f((uint256,bytes))", 64),
            ("f((uint256[3],bytes,uint8)[])", 32),
            ("f(bytes[2])", 64),
            ("f(bytes[])", 32),
            ("f((bytes,(uint8,uint256[2]),string))", 160),
        ] {
            let layout = layout(signature);
            let end = Sum::of(Choice::Offset(0)).plus_number(4 + least).unwrap();
            let size = Sum::of(Choice::Size);
            let fits = |end: &Sum| layout.is_settled(0x10, [Some(&size), Some(end)]);
            assert!(fits(&end), "{signature}");
            assert!(!fits(&end.plus_number(1).unwrap()), "{signature}");
        }
    }

    /// No call has room for these.
    #[test]
    fn types_that_are_too_large_have_no_layout() {
        for ty in ["uint8[7]", "(uint8[7][7][9])", "bytes[7]"] {
            let mut params = params(&format!("f({ty},{ty})"));
            assert!(Layout::of(&params).is_some(), "{ty}");
            resize(&mut params, u64::MAX);
            assert!(Layout::of(&params).is_none(), "{ty}");
        }
    }

    /// An element that takes no bytes says nothing about how long the data is.
    #[test]
    fn strange_types_are_no_problem() {
        for signature in [
            "f(uint256[7][])",
            "f(bytes[])",
            "f((bytes,uint8)[2])",
            "f((uint8,bytes))",
            "f()",
        ] {
            let mut params = params(signature);
            resize(&mut params, 0);
            let layout = Layout::of(&params).unwrap();
            assert!(
                layout
                    .arguments
                    .iter()
                    .all(|argument| argument.unit.is_none()),
                "{signature}"
            );
        }
    }
}
