//! What a word says about how a call is encoded.
//!
//! The caller chooses where the data of an argument like `bytes` lies, how long it is, and how long the call is.
//! [`follow`](super::follow) runs a call in which each of these is some number. No list of numbers to try covers all
//! calls: two arguments may share their data, or a condition may only hold for one sum of two lengths. So a word that
//! follows from one of these choices has a [`Mark`], which goes along with it through the stack and the memory. The
//! mark is the [sum](Sum) that the word is, for any call.
//!
//! A comparison of two sums that has the same result for every call that the ABI allows is a check that decoders
//! make, and its result has no mark. Nothing else may depend on a mark: no jump, no effect, and no result.
//!
//! A loop over the elements of an argument is the exception. It may run once for each if every round does the same,
//! which two rounds in a row show: what the first of them leaves behind, with the number of the round as another
//! choice, is what the second one starts with.

use super::follow::{Bytes, known};
use super::lengths::parts;
use super::types::{AbiType, TypeBase};
use crate::selector::word::Word;
use std::collections::BTreeMap;

/// No block has the gas for a call with more bytes.
const MAX_SIZE: i128 = 1 << 25;
/// Numbers from here on have nothing to do with sizes, and factors that are larger are not followed.
const HUGE: u128 = 1 << 100;
const MAX_FACTOR: i128 = 1 << 40;
/// Parts of memory that are kept apart.
const MAX_REGIONS: usize = 512;
/// Bytes of the selector, and of a word.
const SELECTOR: i128 = 4;
const WORD: i128 = 32;

/// Something that the caller chooses, or that follows from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Choice {
    /// Where the data of the argument with this number starts, counted from the first argument.
    Offset(usize),
    /// How many bytes or elements it has.
    Length(usize),
    /// How many bytes the call has.
    Size,
    /// The rest and the quotient of this one of [`Layout::divided`].
    Rest(usize),
    Quotient(usize),
    /// How many rounds this one of [`Layout::loops`] has run.
    Round(usize),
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
        let is_small = parts.values().all(|factor| factor.abs() <= MAX_FACTOR);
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

    /// The sum with another one instead of `choice`.
    fn with(&self, choice: Choice, instead: &Self) -> Option<Self> {
        let factor = self.factor(choice);
        self.plus(&Self::of(choice), -factor)?.plus(instead, factor)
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
    /// Whether this sum is below zero if this is `true`, and whether it is not otherwise.
    IsBelow(Sum, bool),
    /// The first word of the call: the selector, and whatever comes behind it.
    Start,
    /// Nothing that could be told.
    Unclear,
}

impl Mark {
    fn sum(sum: Sum) -> Option<Self> {
        (sum.as_number().is_none()).then_some(Self::Sum(sum))
    }

    /// The mark of a sum that may not have been found.
    fn found(sum: Option<Sum>) -> Option<Self> {
        sum.map_or(Some(Self::Unclear), Self::sum)
    }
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

/// A loop over something whose size the caller chose.
#[derive(Debug, Clone)]
struct Loop {
    pc: usize,
    /// The next one of [`Layout::loops`], if the second round has begun.
    number: Option<usize>,
    has_repeated: bool,
    /// What the loop found: the words on the stack, and how far it is from its end, which is zero.
    stack: Vec<(Bytes, Option<Mark>)>,
    distance: Sum,
    /// What each round adds to it, and the marks on the stack at the start of any round but the first.
    step: i128,
    marks: BTreeMap<usize, Mark>,
    /// The first of [`Marks::written`] in it.
    since: u32,
    effects: Effects,
}

/// Whatever else a round may change: effects, the state of the storage, and answers to questions.
pub(super) type Effects = [usize; 3];

/// What the ABI says about calls of one function.
#[derive(Debug, Default)]
pub(super) struct Layout {
    /// Bytes behind the selector that every call has.
    head: i128,
    arguments: Vec<Argument>,
    /// Sums that were divided by a power of two, with the logarithm of that.
    divided: Vec<(Sum, u32)>,
    /// How many rounds each loop runs.
    loops: Vec<Sum>,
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

    /// A number that `sum` is never above.
    fn most(&self, sum: &Sum) -> Option<i128> {
        if let Some(number) = sum.as_number() {
            return Some(number);
        }
        let mut sum = sum.clone();
        // What follows from the choices first, the latest first.
        while let Some(&(choice, factor)) = (sum.parts.iter()).rfind(|(choice, _)| {
            matches!(
                choice,
                Choice::Rest(_) | Choice::Quotient(_) | Choice::Round(_)
            )
        }) {
            let instead = match choice {
                Choice::Rest(number) if factor > 0 => {
                    Sum::number((1 << self.divided[number].1) - 1)
                }
                Choice::Round(number) if factor > 0 => self.loops[number].plus_number(-1)?,
                Choice::Quotient(number) => {
                    let (divided, bits) = &self.divided[number];
                    let bound = match factor > 0 {
                        true => self.most(divided)?,
                        false => self.least(divided)?,
                    };
                    Sum::number(bound >> bits)
                }
                _ => Sum::default(),
            };
            sum = sum.with(choice, &instead)?;
        }
        // The data of an argument ends before the call does.
        let mut left = -sum.factor(Choice::Size);
        let mut most = sum.constant;
        for argument in &self.arguments {
            let offset = sum.factor(Choice::Offset(argument.number)).max(0);
            let length = sum.factor(Choice::Length(argument.number)).max(0);
            let times = match argument.unit {
                Some(unit) => offset.max(length.div_ceil_by(unit)),
                None => offset,
            };
            if times <= left {
                left -= times;
                most -= times * (SELECTOR + argument.least);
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
            false => Sum::of(Choice::Rest(self.division(rest, bits))),
        })
    }

    /// The number of a sum in [`Self::divided`].
    fn division(&mut self, sum: Sum, bits: u32) -> usize {
        let division = (sum, bits);
        let known = self.divided.iter().position(|known| *known == division);
        known.unwrap_or_else(|| {
            self.divided.push(division);
            self.divided.len() - 1
        })
    }

    /// `sum / 2**bits`, rounded down.
    fn quotient(&mut self, sum: &Sum, bits: u32) -> Option<Sum> {
        if self.least(sum)? < 0 {
            return None;
        }
        (sum.divided_by(1 << bits))
            .or_else(|| Some(Sum::of(Choice::Quotient(self.division(sum.clone(), bits)))))
    }

    /// `sum * factor`. A quotient that is multiplied again is what was divided, without the rest.
    fn product(&mut self, sum: &Sum, factor: i128) -> Option<Sum> {
        let mut product = sum.times(factor)?;
        for (choice, factor) in product.parts.clone() {
            let Choice::Quotient(number) = choice else {
                continue;
            };
            let (divided, bits) = self.divided[number].clone();
            if factor % (1 << bits) == 0 {
                let rest = self.rest(&divided, bits)?;
                let whole = divided.minus(&rest)?.times(factor >> bits)?;
                product = product.plus(&Sum::of(choice), -factor)?.plus(&whole, 1)?;
            }
        }
        Some(product)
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
#[derive(Debug, Clone)]
struct Region {
    start: Sum,
    len: Sum,
    mark: Option<Mark>,
    /// The number of [`Marks::written`] when that was.
    written: u32,
}

/// The marks of the words on the stack, by their place from the bottom, and of what is in memory, the latest last.
#[derive(Debug, Clone, Default)]
pub(super) struct Marks {
    stack: BTreeMap<usize, Mark>,
    memory: Vec<Region>,
    /// The loop that runs, and the number of rounds that all have run.
    running: Option<Box<Loop>>,
    written: u32,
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

    /// What it costs to go on with this instruction, next to following it: a load looks at all that was written, and
    /// each round of a loop at the whole stack.
    pub(super) fn work(&self, op: u8, height: usize) -> usize {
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
            0x57 if self.stack.contains_key(&height) => (self.memory.len() + height) / 2,
            _ => 0,
        }
    }

    /// Whether the call may end here.
    pub(super) fn is_done(&self) -> bool {
        self.running.is_none()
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
            0x3e => {
                let (true, Some(to)) = (is_free(1..3), sum(0)) else {
                    return None;
                };
                match number_of(&inputs[2]) {
                    Some(len) if len.as_number() == Some(0) => {}
                    Some(len) => self.write(to, len, None)?,
                    // All of the data that a call has failed with, which nothing but a `REVERT` comes behind.
                    None => {}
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
        let is_round = |(choice, _): &(Choice, i128)| matches!(choice, Choice::Round(_));
        if len.parts.iter().any(is_round) {
            return None;
        }
        // The same bytes for every call.
        (self.memory).retain(|region| region.start != start || region.len != len);
        let written = self.written;
        self.memory.push(Region {
            start,
            len,
            mark,
            written,
        });
        (self.memory.len() <= MAX_REGIONS).then_some(())
    }

    /// The mark of `len` bytes of memory from `start` on.
    fn loaded(&self, layout: &Layout, start: &Sum, len: usize) -> Option<Mark> {
        self.find(layout, start, len).unwrap_or(Some(Mark::Unclear))
    }

    /// Like [`Self::loaded`], or `None` if it cannot be told what is there.
    fn find(&self, layout: &Layout, start: &Sum, len: usize) -> Option<Option<Mark>> {
        let size = len as i128;
        let mut covered = vec![false; len];
        for region in self.memory.iter().rev() {
            let all_rounds;
            let region = match round_of(&region.start) {
                Some(number) => {
                    all_rounds = region.of_all_rounds(number, &layout.loops[number])?;
                    &all_rounds
                }
                None => region,
            };
            let from = region.start.minus(start)?;
            let to = from.plus(&region.len, 1)?;
            if let (Some(from), Some(to)) = (from.as_number(), to.as_number()) {
                // Vyper puts the first word of the call where only the selector is in the word that it loads.
                let is_selector = region.mark == Some(Mark::Start) && size - from <= SELECTOR;
                let from = usize::try_from(from.clamp(0, size)).ok()?;
                let to = usize::try_from(to.clamp(0, size)).ok()?;
                if from >= to || covered[from..to].iter().all(|&is_covered| is_covered) {
                    continue;
                }
                if region.mark.is_some() && !is_selector {
                    let is_all = region.start == *start && region.len.as_number() == Some(size);
                    let is_first = !covered.contains(&true);
                    return (is_all && is_first).then(|| region.mark.clone());
                }
                covered[from..to].fill(true);
                if !covered.contains(&false) {
                    return Some(None);
                }
                continue;
            }
            // The bytes that it can reach in some call, which may all have been written again since.
            let reached = [layout.least(&from)?, layout.most(&to)?].map(|at| at.clamp(0, size));
            let [first, last] = reached.map(|at| at as usize);
            if first >= last || covered[first..last].iter().all(|&is_covered| is_covered) {
                continue;
            }
            // All of it is there for every call.
            let is_inside = layout.most(&from)? <= 0 && layout.least(&to)? >= size;
            return (is_inside && region.mark.is_none()).then_some(None);
        }
        Some(None)
    }

    /// Decides whether a jump on a condition with a mark may be followed, which the code at `pc` makes with this stack.
    /// `is_met` is what the condition is in this call.
    pub(super) fn jump(
        &mut self,
        layout: &mut Layout,
        (pc, is_met): (usize, bool),
        condition: &Mark,
        stack: &[Bytes],
        effects: Effects,
    ) -> Option<()> {
        let (distance, goes_on) = match condition {
            Mark::Sum(sum) => {
                let is_settled = layout.is_settled(0x14, [Some(sum), Some(&Sum::default())]);
                return is_settled.then_some(());
            }
            Mark::IsBelow(sum, sense) => (sum, is_met == *sense),
            Mark::Start | Mark::Unclear => return None,
        };
        self.written += 1;
        let Some(mut running) = self.running.take() else {
            let stack = stack.iter().enumerate();
            self.running = Some(Box::new(Loop {
                pc,
                number: None,
                has_repeated: false,
                stack: (stack.map(|(at, word)| (*word, self.stack.get(&at).cloned()))).collect(),
                distance: distance.clone(),
                step: 0,
                marks: BTreeMap::new(),
                since: self.written,
                effects,
            }));
            return goes_on.then_some(());
        };
        let is_same =
            (running.pc, running.stack.len(), running.effects) == (pc, stack.len(), effects);
        if !is_same {
            return None;
        }
        let number = match running.number {
            None => {
                self.begin_second_round(layout, &mut running, distance, stack)?;
                layout.loops.len() - 1
            }
            Some(number) => {
                self.compare_round(&running, number, distance, stack)?;
                running.has_repeated = true;
                number
            }
        };
        for region in &mut self.memory {
            // What every round writes to one place may be something else each time.
            if region.written >= running.since && round_of(&region.start).is_none() {
                region.mark = Some(Mark::Unclear);
            }
        }
        self.stack.clone_from(&running.marks);
        if goes_on {
            self.running = Some(running);
            return Some(());
        }
        if !running.has_repeated {
            return None;
        }
        // Behind the loop, all rounds have run.
        let rounds = layout.loops[number].clone();
        let marks = std::mem::take(&mut self.stack).into_iter();
        self.stack.extend(marks.filter_map(|(at, mark)| {
            let mark = match mark {
                Mark::Sum(sum) => Mark::found(sum.with(Choice::Round(number), &rounds)),
                Mark::Start => Some(Mark::Start),
                _ => Some(Mark::Unclear),
            };
            Some((at, mark?))
        }));
        for region in &mut self.memory {
            if round_of(&region.start) == Some(number) {
                *region = region.of_all_rounds(number, &rounds)?;
            }
        }
        Some(())
    }

    /// Finds out what the first round has changed, and by how much.
    fn begin_second_round(
        &self,
        layout: &mut Layout,
        running: &mut Loop,
        distance: &Sum,
        stack: &[Bytes],
    ) -> Option<()> {
        let number = layout.loops.len();
        let round = Sum::of(Choice::Round(number));
        let step = distance.minus(&running.distance)?.as_number()?;
        if step <= 0 {
            return None;
        }
        // It ends exactly at zero, after so many rounds.
        let rounds = running.distance.times(-1)?.divided_by(step)?;
        if layout.least(&rounds)? < 0 {
            return None;
        }
        layout.loops.push(rounds);
        let as_sum = |word: &Bytes, mark: Option<&Mark>| match mark {
            Some(Mark::Sum(sum)) => Some(sum.clone()),
            Some(_) => None,
            None => number_of(word),
        };
        for (at, (word, (before, mark))) in stack.iter().zip(&running.stack).enumerate() {
            let now = self.stack.get(&at);
            if word == before && now == mark.as_ref() {
                running.marks.extend(mark.clone().map(|mark| (at, mark)));
                continue;
            }
            let sums = as_sum(before, mark.as_ref()).zip(as_sum(word, now));
            let moves = sums.and_then(|(before, now)| {
                let by = now.minus(&before)?.as_number()?;
                before.plus(&round, by)
            });
            let mark = moves.map_or(Mark::Unclear, Mark::Sum);
            running.marks.insert(at, mark);
        }
        running.step = step;
        running.number = Some(number);
        Some(())
    }

    /// `Some` if a round has left behind what the next one starts with.
    fn compare_round(
        &self,
        running: &Loop,
        number: usize,
        distance: &Sum,
        stack: &[Bytes],
    ) -> Option<()> {
        let round = Choice::Round(number);
        let next = Sum::of(round).plus_number(1)?;
        let expected = running.distance.plus(&next, running.step)?;
        let is_next = |(at, (word, (before, _))): (usize, (&Bytes, &(Bytes, Option<Mark>)))| match (
            running.marks.get(&at),
            self.stack.get(&at),
        ) {
            (None, None) => word == before,
            (Some(Mark::Unclear), _) => true,
            (Some(Mark::Sum(sum)), now) => {
                let now = match now {
                    Some(Mark::Sum(now)) => Some(now.clone()),
                    Some(_) => None,
                    None => number_of(word),
                };
                now.is_some() && now == sum.with(round, &next)
            }
            (before, now) => before == now,
        };
        let is_same =
            *distance == expected && stack.iter().zip(&running.stack).enumerate().all(is_next);
        is_same.then_some(())
    }
}

/// The loop in each round of which something else starts at `start`.
fn round_of(start: &Sum) -> Option<usize> {
    start.parts.iter().find_map(|(choice, _)| match choice {
        Choice::Round(number) => Some(*number),
        _ => None,
    })
}

impl Region {
    /// What all rounds of a loop write, if one of them writes this.
    fn of_all_rounds(&self, number: usize, rounds: &Sum) -> Option<Self> {
        let round = Choice::Round(number);
        let step = self.start.factor(round);
        let len = self.len.as_number()?;
        if step <= 0 {
            return None;
        }
        let is_whole = step == len && self.mark.is_none();
        Some(Self {
            start: self.start.with(round, &Sum::default())?,
            len: rounds.times(step)?.plus_number((len - step).max(0))?,
            mark: (!is_whole).then_some(Mark::Unclear),
            written: self.written,
        })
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
        0x01 => Mark::found((|| a.as_ref()?.plus(b.as_ref()?, 1))()),
        0x03 => Mark::found((|| a.as_ref()?.minus(b.as_ref()?))()),
        0x02 | 0x16 if is_zero(0) || is_zero(1) => None,
        0x02 => Mark::found(match (constant(0), constant(1)) {
            (Some(factor), _) => (b.as_ref()).and_then(|sum| layout.product(sum, factor)),
            (_, Some(factor)) => (a.as_ref()).and_then(|sum| layout.product(sum, factor)),
            _ => None,
        }),
        0x1b => Mark::found((|| {
            let by = constant(0).filter(|by| (0..40).contains(by))?;
            layout.product(b.as_ref()?, 1 << by)
        })()),
        0x04 => Mark::found((|| {
            let bits = logarithm(constant(1)?).filter(|&bits| bits < 40)?;
            layout.quotient(a.as_ref()?, bits)
        })()),
        0x1c => Mark::found((|| {
            let bits = constant(0).filter(|bits| (0..40).contains(bits))? as u32;
            layout.quotient(b.as_ref()?, bits)
        })()),
        0x06 => Mark::found((|| {
            let bits = logarithm(constant(1)?).filter(|&bits| bits < 40)?;
            layout.rest(a.as_ref()?, bits)
        })()),
        0x16 => Mark::found((|| {
            let (mask, sum) = match (marks[0], marks[1]) {
                (None, _) => (x?, b.as_ref()?),
                (_, None) => (y?, a.as_ref()?),
                _ => return None,
            };
            masked(layout, mask, sum)
        })()),
        0x17 | 0x18 if is_zero(0) => marks[1].clone(),
        0x17 | 0x18 if is_zero(1) => marks[0].clone(),
        0x19 => Mark::found((|| a.as_ref()?.times(-1)?.plus_number(-1))()),
        0x15 => match marks[0] {
            Some(Mark::IsBelow(sum, sense)) => Some(Mark::IsBelow(sum.clone(), !sense)),
            Some(Mark::Sum(sum)) => {
                let is_settled = layout.is_settled(0x14, [Some(sum), Some(&Sum::default())]);
                (!is_settled).then_some(Mark::Unclear)
            }
            _ => Some(Mark::Unclear),
        },
        0x10..=0x14 => {
            // A number that is no size, or nothing that is known.
            let is_number = |i: usize| match marks[i] {
                Some(mark) => matches!(mark, Mark::Sum(_)),
                None => words[i].is_some(),
            };
            if !is_number(0) || !is_number(1) {
                return Some(Mark::Unclear);
            }
            if layout.is_settled(op, [a.as_ref(), b.as_ref()]) {
                return None;
            }
            let distance = match op {
                0x10 | 0x12 => a.as_ref().zip(b.as_ref()),
                0x11 | 0x13 => b.as_ref().zip(a.as_ref()),
                _ => None,
            };
            let is_size = |sum: &Sum| layout.least(sum).is_some_and(|least| least >= 0);
            let distance = distance
                .filter(|(a, b)| is_size(a) && is_size(b))
                .and_then(|(a, b)| a.minus(b));
            Some(distance.map_or(Mark::Unclear, |sum| Mark::IsBelow(sum, true)))
        }
        _ => Some(Mark::Unclear),
    }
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
                let (sum, bits) = &layout.divided[number];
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
                let of = |sum: &Sum| Mark::sum(sum.clone());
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
                    Some(Mark::IsBelow(sum, sense)) => {
                        for (call, result) in calls.iter().zip(&results) {
                            let is_below = value(&layout, &sum, call) < 0;
                            assert_eq!(is_below == sense, *result == 1, "{context} {call:?}");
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
