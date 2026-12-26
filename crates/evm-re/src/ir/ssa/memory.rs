//! What is known about memory while a function is lifted.
//!
//! Memory is a set of pieces that do not overlap, each with bytes of one value. An address is a value plus
//! a constant, because most code writes behind a free memory pointer that only a run would tell. Two
//! addresses with the same value are a known distance apart. Nothing else is known about them, so a write
//! behind another value ends whatever it might reach.
//!
//! The last copy with an unknown length or unknown bytes is kept as a whole, until something may write to it.

use super::copy_loops::{Copy, Store};
use super::free_pointer::POINTER;
use super::summary::{Behind, MAX_PLACES};
use super::{Copied, Data, Lifter, Piece, Rest, State, Value, ValueId, Values, number, word};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

/// Pieces that are tracked.
const MAX_PIECES: usize = 256;
/// Bytes that are listed for one instruction.
const MAX_READ: usize = 8_192;
/// Additions in one address.
const MAX_TERMS: usize = 32;
/// Values that are looked at to tell whether a sum may be small.
const MAX_PARTS: usize = 64;
/// No memory reaches this far: its gas would exceed every block limit.
pub(super) const MAX_ADDRESS: i64 = 1 << 40;

/// A value plus a constant, or only a constant.
pub(super) type Address = (Option<ValueId>, i64);

/// Everything that was written is at the first address or behind it, and before the second one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Written(usize, usize);

impl Written {
    const NOTHING: Self = Self(usize::MAX, 0);
    pub(super) const ANYWHERE: Self = Self(0, usize::MAX);

    pub(super) fn join(self, other: Self) -> Self {
        Self(self.0.min(other.0), self.1.max(other.1))
    }

    /// Whether nothing was written in this range.
    fn spares(self, first: usize, end: usize) -> bool {
        end <= self.0 || first >= self.1
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct Entry {
    /// The address is at least this. 0 for one that is not known.
    lowest: usize,
    piece: Piece,
}

/// What was copied to memory, if its length or its bytes are not known.
#[derive(Debug, Clone, PartialEq)]
struct Region {
    at: Address,
    /// The value that is `at`.
    start: ValueId,
    /// The address is at least this. 0 for one that is not known.
    lowest: usize,
    len: ValueId,
    /// These bytes.
    data: Rc<Data>,
    /// Where they were when the function was called, if they were copied from there.
    source: Option<ValueId>,
}

#[derive(Debug, Clone, PartialEq)]
pub(super) struct Memory {
    entries: BTreeMap<Address, Entry>,
    /// The last one of these.
    region: Option<Region>,
    /// By this function and those that it called, except for `behind`.
    written: Written,
    /// What this function wrote behind its arguments.
    behind: BTreeSet<Behind>,
}

/// A range that is written.
#[derive(Clone, Copy)]
pub(super) struct Target {
    pub(super) at: Address,
    /// `None` if it is not known.
    len: Option<usize>,
    /// The same as it was before it was taken for something behind a pointer. What was written at a known distance
    /// from here stays if this does not reach it.
    own: (Address, Option<usize>),
    /// The smallest and the largest address where it can start.
    pub(super) range: (usize, usize),
    /// The argument that `at` is relative to, if it is one.
    argument: Option<usize>,
}

/// An address that a write is behind, if this can be shown.
struct Sum {
    at: Address,
    /// The smallest number that it can be then.
    first: usize,
    /// This has to be a pointer, if it is not only a constant that the write is behind.
    pointer: Option<ValueId>,
    /// This has to be a small number.
    more: ValueId,
}

impl Entry {
    /// Where it ends, seen from the value that its address is given by.
    fn end(&self, at: Address) -> i64 {
        at.1 + i64::from(self.piece.len)
    }

    /// The address behind it, if it starts at `lowest`.
    fn lowest_end(&self) -> usize {
        self.lowest.saturating_add(self.piece.len.into())
    }

    /// Without the first bytes, for the address behind them.
    fn without(self, first: u8, base: Option<ValueId>) -> Self {
        let is_known = base.is_none() || self.lowest > 0;
        let lowest = self.lowest.saturating_add(first.into());
        Self {
            lowest: if is_known { lowest } else { 0 },
            piece: Piece {
                value: self.piece.value,
                skip: self.piece.skip + first,
                len: self.piece.len - first,
            },
        }
    }
}

impl Memory {
    pub(super) fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            region: None,
            written: Written::NOTHING,
            behind: BTreeSet::new(),
        }
    }

    pub(super) fn behind(&self) -> &BTreeSet<Behind> {
        &self.behind
    }

    pub(super) fn pieces(&self) -> impl Iterator<Item = (Address, Piece)> {
        self.entries.iter().map(|(&at, entry)| (at, entry.piece))
    }

    fn note(&mut self, behind: impl IntoIterator<Item = Behind>) {
        self.behind.extend(behind);
        if self.behind.len() > MAX_PLACES {
            self.behind.clear();
            self.written = Written::ANYWHERE;
        }
    }

    pub(super) fn written(&self) -> Written {
        self.written
    }

    pub(super) fn size(&self) -> usize {
        self.entries.len() + self.behind.len()
    }

    /// Whole words at constant addresses.
    pub(super) fn words(&self) -> impl Iterator<Item = (usize, ValueId)> {
        let entries = self.entries.iter();
        let constant = entries.take_while(|((base, _), _)| base.is_none());
        let words = constant.filter(|(_, entry)| entry.piece.len == 32);
        words.map(|(_, entry)| (entry.lowest, entry.piece.value))
    }

    /// Forget the words with this value.
    pub(super) fn forget(&mut self, value: ValueId) {
        self.entries.retain(|_, entry| entry.piece.value != value);
    }

    /// Forget what does not hold in `other` as well.
    pub(super) fn restrict(&mut self, other: &Self) {
        self.entries.retain(|at, entry| {
            let Some(other) = other.entries.get(at) else {
                return false;
            };
            entry.lowest = entry.lowest.min(other.lowest);
            entry.piece == other.piece
        });
        self.region = self
            .region
            .take()
            .zip(other.region.as_ref())
            .and_then(|(own, other)| {
                let lowest = own.lowest.min(other.lowest);
                let is_same = Region {
                    lowest,
                    ..other.clone()
                } == Region {
                    lowest,
                    ..own.clone()
                };
                is_same.then_some(Region { lowest, ..own })
            });
        self.written = self.written.join(other.written);
        self.note(other.behind.iter().copied());
    }

    /// Forget what another function may have written over.
    pub(super) fn overwrite(&mut self, by: Written) {
        self.written = self.written.join(by);
        self.entries.retain(|&(base, _), entry| {
            by.1 <= entry.lowest || (base.is_none() && entry.lowest_end() <= by.0)
        });
        self.region = self.region.take().filter(|region| by.1 <= region.lowest);
    }

    /// Forget what is written over, except for the bytes around it.
    pub(super) fn erase(&mut self, target: Target) {
        self.forget_at(target);
        let (first, last) = target.range;
        let end = last.saturating_add(target.len.unwrap_or(usize::MAX));
        match target.argument {
            Some(argument) => self.note([(argument, target.at.1, target.len)]),
            None => self.written = self.written.join(Written(first, end)),
        }
    }

    /// The same if this function did not write there.
    pub(super) fn forget_at(&mut self, target: Target) {
        let (first, last) = target.range;
        let last_end = last.saturating_add(target.len.unwrap_or(usize::MAX));
        // Where it starts and ends, seen from the value that an address is given by, if that is known.
        let seen_from = |base: Option<ValueId>| {
            let mut ways = [target.own, (target.at, target.len)].into_iter();
            let ((_, start), len) = ways.find(|((from, _), _)| *from == base)?;
            let len = len.and_then(|len| i64::try_from(len).ok());
            Some((start, len.map_or(i64::MAX, |len| start.saturating_add(len))))
        };
        let mut cut = Vec::new();
        self.entries.retain(|&at, entry| {
            let Some((start, stop)) = seen_from(at.0) else {
                return last_end <= entry.lowest || (at.0.is_none() && entry.lowest_end() <= first);
            };
            let is_kept = entry.end(at) <= start || at.1 >= stop;
            if !is_kept {
                cut.push((at, *entry, start, stop));
            }
            is_kept
        });
        self.region = self
            .region
            .take()
            .filter(|region| match seen_from(region.at.0) {
                Some((_, stop)) => stop <= region.at.1,
                None => last_end <= region.lowest,
            });
        for (at, mut entry, start, stop) in cut {
            if entry.end(at) > stop {
                // Less than 32, because the entry starts before `stop`.
                let rest = entry.without((stop - at.1) as u8, at.0);
                self.entries.insert((at.0, stop), rest);
            }
            if at.1 < start {
                entry.piece.len = (start - at.1) as u8;
                self.entries.insert(at, entry);
            }
        }
    }

    pub(super) fn insert(&mut self, at: Address, lowest: usize, piece: Piece) {
        if self.entries.len() < MAX_PIECES {
            self.entries.insert(at, Entry { lowest, piece });
        }
    }

    /// This is the last copy, and it is at `at`.
    pub(super) fn keep(&mut self, at: Address, start: ValueId, lowest: usize, copy: Copy) {
        self.region = Some(Region {
            at,
            start,
            lowest,
            len: copy.len,
            data: copy.data,
            source: copy.source,
        });
    }

    /// Where the last copy is, where its bytes were when the function was called, and how many there are.
    pub(super) fn copied(&self) -> Option<(ValueId, ValueId, ValueId)> {
        let region = self.region.as_ref()?;
        Some((region.start, region.source?, region.len))
    }

    /// Whether something is known about the last copy.
    pub(super) fn has_copy(&self) -> bool {
        self.region.is_some()
    }

    /// Whether nothing was written yet.
    pub(super) fn is_untouched(&self) -> bool {
        self.written == Written::NOTHING && self.behind.is_empty()
    }

    /// Insert pieces that follow each other.
    pub(super) fn insert_all(&mut self, (base, start): Address, lowest: usize, pieces: &[Piece]) {
        let is_known = base.is_none() || lowest > 0;
        let mut done = 0;
        for &piece in pieces {
            let lowest = if is_known {
                lowest.saturating_add(done)
            } else {
                0
            };
            self.insert((base, start + done as i64), lowest, piece);
            done += usize::from(piece.len);
        }
    }

    /// How many of the bytes between constant addresses were never written, from the first one on.
    fn untouched(&self, at: i64, stop: i64) -> i64 {
        let limit = |n: usize| i64::try_from(n).unwrap_or(i64::MAX);
        let Written(first, end) = self.written;
        let end = if at >= limit(end) {
            stop
        } else {
            stop.min(limit(first))
        };
        (end - at).max(0)
    }

    /// The bytes in this range, if all of them are known. `zero` stands for what was never written.
    fn read(&self, from: Address, len: usize, zero: Option<ValueId>) -> Option<Vec<Piece>> {
        let is_short = len <= MAX_READ;
        let (pieces, is_all) = self.read_start(from, len, zero);
        (is_all && is_short).then_some(pieces)
    }

    /// The bytes in this range up to the first one that is not known, and whether that is all of them.
    fn read_start(
        &self,
        (base, start): Address,
        len: usize,
        zero: Option<ValueId>,
    ) -> (Vec<Piece>, bool) {
        let stop = start + len.min(MAX_READ) as i64;
        let zero = zero.filter(|_| base.is_none());
        let mut found: Vec<Piece> = Vec::new();
        let mut at = start;
        while at < stop {
            let before = self.entries.range((base, i64::MIN)..=(base, at));
            let here = before.last().filter(|(from, entry)| entry.end(**from) > at);
            let next = if let Some((from, entry)) = here {
                // Less than 32, because `at` lies in the entry.
                let mut piece = entry.without((at - from.1) as u8, base).piece;
                piece.len = (stop - at).min(piece.len.into()) as u8;
                piece
            } else {
                let len = self.untouched(at, stop).min(32) as u8;
                let Some(value) = zero.filter(|_| len > 0) else {
                    return (found, false);
                };
                Piece {
                    value,
                    skip: 0,
                    len,
                }
            };
            at += i64::from(next.len);
            match found.last_mut() {
                Some(last) if last.value == next.value && last.skip + last.len == next.skip => {
                    last.len += next.len;
                }
                _ => found.push(next),
            }
        }
        (found, len <= MAX_READ)
    }
}

impl Values {
    /// The address in a form that shows its distance to others.
    pub(super) fn address(&self, id: ValueId) -> Address {
        let (rest, offset) = self.strip(id, |_| false);
        match self.as_const(rest) {
            Some(word) => match number(word).and_then(|n| i64::try_from(n).ok()) {
                Some(n) if (0..MAX_ADDRESS).contains(&(n + offset)) => (None, n + offset),
                _ => (Some(rest), offset),
            },
            None => (Some(rest), offset),
        }
    }

    /// A value and a constant whose sum is `id`. Constants are taken away until none is left or `is_end` holds.
    fn strip(&self, id: ValueId, is_end: impl Fn(ValueId) -> bool) -> (ValueId, i64) {
        let (mut rest, mut offset) = (id, 0i64);
        for _ in 0..MAX_TERMS {
            if is_end(rest) {
                break;
            }
            let (next, by) = match self.get(rest) {
                Value::Op { op: 0x01, args } => {
                    match (self.offset(args[0]), self.offset(args[1])) {
                        (_, Some(by)) => (args[0], by),
                        (Some(by), _) => (args[1], by),
                        _ => break,
                    }
                }
                Value::Op { op: 0x03, args } => match self.offset(args[1]) {
                    Some(by) => (args[0], -by),
                    None => break,
                },
                Value::Returned { .. } => match self.same.get(&rest) {
                    Some(&same) => (same, 0),
                    None => break,
                },
                _ => break,
            };
            if (offset + by).abs() >= MAX_ADDRESS {
                break;
            }
            (rest, offset) = (next, offset + by);
        }
        (rest, offset)
    }

    /// How many bytes there are from `from` to `region`, if `size` bytes from there on end where `region` ends,
    /// or where the word is full in which it ends.
    fn up_to_end(&self, from: Address, size: ValueId, region: &Region) -> Option<(usize, Data)> {
        let before = region.at.1 - from.1;
        let (len, more) = self.address(region.len);
        let (rest, by) = self.address(size);
        let is_exact = (rest, by) == (len, more + before);
        // `n + (len + 31 & ~31)`, where the compiler may have joined constants on both sides of the mask.
        let mask = |id: ValueId| self.offset(id) == Some(-32);
        let sum = rest.and_then(|id| match self.get(id) {
            Value::Op { op: 0x16, args } if mask(args[1]) => Some(self.address(args[0])),
            Value::Op { op: 0x16, args } if mask(args[0]) => Some(self.address(args[1])),
            _ => None,
        });
        let is_padded = sum.is_some_and(|(base, n)| {
            let words = n - more - 31;
            base == len && words >= 0 && words % 32 == 0 && by + words == before
        });
        let mut data = Data::clone(&region.data);
        match data.rest {
            _ if region.at.0 != from.0 => return None,
            _ if is_exact => {}
            Rest::Copied(by) if is_padded && data.pieces.is_empty() => data.rest = Rest::Padded(by),
            _ => return None,
        };
        Some((usize::try_from(before).ok()?, data))
    }

    /// Whether `at` is behind all that `region` covers. Its copy did not run out of gas, so the sum is no
    /// larger than any other address.
    fn is_behind(&self, at: ValueId, region: &Region) -> bool {
        let (len, more) = self.address(region.len);
        let (base, to) = self.address(at);
        let (rest, by) = match region.at {
            (None, from) => (base, to - from),
            _ => match self.difference(at, region.start) {
                Some((rest, by)) => {
                    let (rest, more) = self.address(rest);
                    (rest, by + more)
                }
                None => return false,
            },
        };
        // `n + 31 & ~31` is at least `n`.
        let rounded = rest.and_then(|rest| {
            self.either(0x16, rest, |sum, mask| {
                (self.offset(mask) == Some(-32)).then(|| self.address(sum))
            })
        });
        let is_rounded = rounded.is_some_and(|(rest, up)| rest == len && by + up - 31 >= more);
        len.is_some() && ((rest == len && by >= more) || is_rounded)
    }

    /// Where a pointer plus a constant is, if this is that and something else, which may be a small number: the
    /// counter of a loop, for instance. An internal function cannot tell which one of two arguments is the pointer,
    /// so this gives all that may be meant.
    fn behind_pointer(&self, (base, offset): Address) -> Vec<Sum> {
        let mut found = Vec::new();
        let Some(base) = base else {
            return found;
        };
        let is_argument = |id: ValueId| matches!(self.get(id), Value::Argument(_));
        let is_base = |id: ValueId| self.pointers.contains_key(&id) || is_argument(id);
        // What is a pointer itself needs nothing else.
        if let Value::Op { op: 0x01, args } = self.get(base)
            && !is_base(base)
        {
            for (start, more) in [(args[0], args[1]), (args[1], args[0])] {
                // It may be known what the pointer is made of, so look for it before its own constants are gone.
                let (pointer, by) = self.strip(start, is_base);
                if is_base(pointer) && offset + by >= 0 && self.may_be_small(more) {
                    let (start, by_all) = self.address(start);
                    found.push(Sum {
                        at: (start, offset + by_all),
                        first: self.heap + (offset + by) as usize,
                        pointer: Some(pointer),
                        more,
                    });
                }
            }
        }
        let is_constant = found.is_empty() && offset >= self.heap as i64 && !is_base(base);
        if is_constant && self.may_be_small(base) {
            found.push(Sum {
                at: (None, offset),
                first: offset as usize,
                pointer: None,
                more: base,
            });
        }
        found
    }

    /// Whether this may be shown to be small when the function is known.
    fn may_be_small(&self, id: ValueId) -> bool {
        self.seems_small(id, &mut { MAX_PARTS })
    }

    /// The same if `left` values are enough to tell.
    fn seems_small(&self, id: ValueId, left: &mut usize) -> bool {
        if *left == 0 {
            return false;
        }
        *left -= 1;
        match self.get(id) {
            _ if self.pointers.contains_key(&id) => false,
            Value::Const(word) => number(word).is_some(),
            // What was loaded may be the length of a string.
            Value::Param { .. }
            | Value::Deployed { .. }
            | Value::Argument(_)
            | Value::Returned { .. }
            | Value::Result { .. } => true,
            Value::Op { op, args } => match op {
                0x01 | 0x02 => args.iter().all(|&id| self.seems_small(id, left)),
                0x04 => self.seems_small(args[0], left),
                0x16 => args.iter().any(|&id| self.seems_small(id, left)),
                0x1b | 0x1c => self.seems_small(args[1], left),
                0x35 | 0x36 => true,
                _ => false,
            },
            _ => false,
        }
    }

    /// The word that these bytes make up, if all of them are constant.
    fn join_constants(&mut self, pieces: &[Piece]) -> Option<ValueId> {
        let mut bytes = Vec::with_capacity(32);
        for piece in pieces {
            let first = usize::from(piece.skip);
            let word = self.as_const(piece.value)?;
            bytes.extend(&word[first..first + usize::from(piece.len)]);
        }
        Some(self.constant(bytes.try_into().ok()?))
    }

    /// The word at this address, if it is one value.
    pub(super) fn word_at(
        &mut self,
        at: Address,
        zero: Option<ValueId>,
        memory: &Memory,
    ) -> Option<ValueId> {
        match memory.read(at, 32, zero)?[..] {
            [Piece { value, len: 32, .. }] => Some(value),
            ref pieces => self.join_constants(pieces),
        }
    }

    /// A constant that is small as a signed number.
    fn offset(&self, id: ValueId) -> Option<i64> {
        let word = self.as_const(id)?;
        let (high, low) = word.split_last_chunk::<8>()?;
        let low = i64::from_be_bytes(*low);
        let sign = if low < 0 { 0xff } else { 0 };
        let is_small = high.iter().all(|&b| b == sign) && low.unsigned_abs() < MAX_ADDRESS as u64;
        is_small.then_some(low)
    }
}

impl Lifter<'_> {
    /// What the instruction reads from memory, if it reads any. Has to run before `write_memory`.
    pub(super) fn read_memory(
        &mut self,
        op: u8,
        args: &[ValueId],
        memory: &Memory,
    ) -> Option<Data> {
        let (at, len) = match op {
            0x20 | 0xa0..=0xa4 | 0xf3 | 0xfd => (0, 1),
            0x5e | 0xf0 | 0xf5 => (1, 2),
            0xf1 | 0xf2 => (3, 4),
            0xf4 | 0xfa => (2, 3),
            _ => return None,
        };
        Some(self.data(args[at], args[len], memory))
    }

    /// What is known about `size` bytes at `at`.
    pub(super) fn data(&mut self, at: ValueId, size_id: ValueId, memory: &Memory) -> Data {
        let size = match self.values.address(size_id) {
            (None, size) => usize::try_from(size).ok(),
            _ => None,
        };
        if size == Some(0) {
            return Data::default();
        }
        // An internal function does not know what its callers wrote.
        let zero = self.entry.is_none().then(|| self.values.constant([0; 32]));
        let from = self.values.address(at);
        let copied = memory.region.as_ref().and_then(|region| {
            let (before, data) = self.values.up_to_end(from, size_id, region)?;
            let mut pieces = memory.read(from, before, zero)?;
            pieces.extend(data.pieces);
            Some((pieces, data.rest))
        });
        // Of zeros that were never written it may read fewer if the size is not known.
        let (start, is_all) = match size {
            Some(size) => memory.read_start(from, size, zero),
            None => (memory.read_start(from, MAX_READ, None).0, false),
        };
        let (pieces, rest) = match copied {
            _ if is_all => (start, Rest::Nothing),
            Some(copied) => copied,
            None => (start, Rest::Unknown),
        };
        self.work += pieces.len();
        Data { pieces, rest }
    }

    /// The smallest and the largest address where an access at `at` can succeed.
    pub(super) fn range(
        &mut self,
        at: ValueId,
        is_zero: &BTreeMap<ValueId, bool>,
    ) -> (usize, usize) {
        if let Some(at) = self.values.as_const(at).and_then(number) {
            return (at, at);
        }
        self.work += is_zero.len();
        let limits = self.values.limits(is_zero);
        self.values.range(at, &limits, 0, &mut self.work)
    }

    /// Take for granted that the write here is behind `pointer`, because that is one and `more` is small.
    fn assume(&mut self, pointer: Option<ValueId>, more: ValueId) {
        let (block, pc) = self.here;
        let sums = self.values.sums.entry(block).or_default();
        sums.push((pc, pointer, more));
    }

    /// Forget what a write of `len` bytes at `at` hits, but not the last copy if this is behind it.
    pub(super) fn erase_at(
        &mut self,
        at: ValueId,
        len: Option<usize>,
        is_zero: &BTreeMap<ValueId, bool>,
        memory: &mut Memory,
    ) {
        let before = memory.region.clone();
        let before = before.filter(|region| self.values.is_behind(at, region));
        let target = self.target(at, len, is_zero);
        memory.erase(target);
        memory.region = before.or(memory.region.take());
    }

    /// What a write of `len` bytes at `at` hits. That can be more if it is only known what is in front of it.
    pub(super) fn target(
        &mut self,
        at: ValueId,
        len: Option<usize>,
        is_zero: &BTreeMap<ValueId, bool>,
    ) -> Target {
        let mut range = self.range(at, is_zero);
        let mut len = len;
        let mut at = self.values.address(at);
        let own = (at, len);
        if let Some(doubted) = self.doubted {
            // Each doubt rules out one of them.
            let doubts = doubted.get(&self.here.1).copied().unwrap_or(0);
            let sum = self.values.behind_pointer(at).into_iter().nth(doubts);
            if let Some(behind) = sum.filter(|behind| range.0 == 0 || behind.pointer.is_some()) {
                self.assume(behind.pointer, behind.more);
                range = (range.0.max(behind.first), usize::MAX);
                (at, len) = (behind.at, None);
            } else if let (Some(base), 0, 0) = (at.0, doubts, range.0)
                && at.1 >= 0
                && matches!(self.values.get(base), Value::Argument(_))
            {
                // An internal function gets a pointer of its caller.
                let zero = self.values.constant([0; 32]);
                self.assume(at.0, zero);
                range.0 = self.values.heap + at.1 as usize;
            }
        }
        let argument = at.0.and_then(|base| match self.values.get(base) {
            Value::Argument(n) => Some(*n),
            _ => None,
        });
        Target {
            at,
            len,
            own,
            range,
            argument,
        }
    }

    /// The word that the `MLOAD` at `pc` certainly reads. If that is not known, it is `result` from now on.
    pub(super) fn load(
        &mut self,
        pc: usize,
        at: ValueId,
        result: ValueId,
        is_zero: &BTreeMap<ValueId, bool>,
        memory: &mut Memory,
    ) -> Option<ValueId> {
        let (lowest, _) = self.range(at, is_zero);
        let at = self.values.address(at);
        let zero = self.entry.is_none().then(|| self.values.constant([0; 32]));
        let known = self.values.word_at(at, zero, memory);
        let parts = memory.read(at, 32, zero).filter(|_| known.is_none());
        match parts {
            Some(parts) => self.values.parts.insert(result, parts),
            None => self.values.parts.remove(&result),
        };
        let value = known.unwrap_or(result);
        if self
            .doubted
            .is_some_and(|doubted| !doubted.contains_key(&pc))
            && at == (None, POINTER as i64)
            && self.values.as_const(value).is_none()
        {
            self.values
                .pointers
                .entry(value)
                .or_default()
                .insert(self.here);
        }
        // What is known about a part of it says more than `result`.
        let around = (at.0, at.1.saturating_sub(31))..(at.0, at.1.saturating_add(32));
        let mut around = memory.entries.range(around);
        if known.is_none() && !around.any(|(&from, entry)| entry.end(from) > at.1) {
            let (skip, len) = (0, 32);
            memory.insert(at, lowest, Piece { value, skip, len });
        }
        known
    }

    /// What these bytes are made of, if their value was loaded in this run of the block.
    fn parts(&self, piece: Piece) -> Vec<Piece> {
        let is_here = matches!(self.values.get(piece.value), Value::Result { block, .. } if *block == self.here.0);
        let parts = self.values.parts.get(&piece.value).filter(|_| is_here);
        let Some(parts) = parts else {
            return vec![piece];
        };
        let (first, end) = (piece.skip, piece.skip + piece.len);
        let mut at = 0;
        let mut found = Vec::new();
        for part in parts {
            let (from, to) = (first.max(at), end.min(at + part.len));
            if from < to {
                found.push(Piece {
                    value: part.value,
                    skip: part.skip + from - at,
                    len: to - from,
                });
            }
            at += part.len;
        }
        found
    }

    /// Keep track of what the instruction writes. `read` is what it reads, and `by` where it is.
    pub(super) fn write_memory(
        &mut self,
        op: u8,
        args: &[ValueId],
        read: Option<&Data>,
        by: Copied,
        state: &mut State,
    ) {
        let State {
            is_zero,
            memory,
            copying,
            ..
        } = state;
        let constant = |id: ValueId| self.values.as_const(id).and_then(number);
        let (at, len) = match op {
            0x52 => (args[0], Some(32)),
            0x53 => (args[0], Some(1)),
            0x37 | 0x39 | 0x3e | 0x5e => (args[0], constant(args[2])),
            0x3c => (args[1], constant(args[3])),
            0xf1 | 0xf2 => (args[5], constant(args[6])),
            0xf4 | 0xfa => (args[4], constant(args[5])),
            _ => return,
        };
        if len == Some(0) {
            return;
        }
        // Whatever else is written ends what is known about a loop that copies.
        let copying_here = copying.take().filter(|_| op == 0x52);
        let step = copying_here.and_then(|copying| {
            let store = self.loop_store(&copying, at, args[1])?;
            Some((copying, store))
        });
        // Each turn writes somewhere behind where the first one did.
        let first = step.as_ref().map(|(_, store)| match store {
            Store::Word(to) | Store::Last(to, ..) => *to,
        });
        // Writing beyond the largest address runs out of gas.
        let written = memory.written;
        // Code clears the word behind a string that it copied. What comes before is not affected.
        let before = memory.region.clone();
        let before = before.filter(|region| self.values.is_behind(first.unwrap_or(at), region));
        let mut target = match (&before, first) {
            (Some(region), _) => self.target(region.start, None, is_zero),
            (None, Some(first)) => self.target(first, None, is_zero),
            (None, None) => self.target(at, len, is_zero),
        };
        let own = self.values.address(at);
        if first.is_some() {
            target.own = (own, len);
        }
        memory.erase(target);
        memory.region = before.clone().or(memory.region.take());
        match step {
            Some((copying_here, Store::Word(to))) => {
                *copying = Some(self.next_word(&copying_here, to, args[1]));
            }
            Some((_, Store::Last(to, copy))) => {
                self.place(to, copy, memory);
                return;
            }
            None => {}
        }
        let (base, start) = own;
        let lowest = target
            .range
            .0
            .max(before.as_ref().map_or(0, |region| region.lowest));
        let region = Region {
            at: own,
            start: at,
            lowest,
            // The last operand of every copy.
            len: args[args.len() - 1],
            data: Rc::new(Data {
                pieces: Vec::new(),
                rest: Rest::Copied(by),
            }),
            source: None,
        };
        match op {
            0x52 => {
                let (value, skip, len) = (args[1], 0, 32);
                let whole = Piece { value, skip, len };
                let pieces = match self.values.joined_bytes(value) {
                    Some((new, old, skip)) => {
                        let (first, rest) = (
                            Piece {
                                value: new,
                                ..whole
                            },
                            32 - skip,
                        );
                        let first = Piece { len: skip, ..first };
                        let last = Piece {
                            value: old,
                            skip,
                            len: rest,
                        };
                        vec![first, last]
                    }
                    None => vec![whole],
                };
                let pieces: Vec<Piece> =
                    pieces.iter().flat_map(|&piece| self.parts(piece)).collect();
                memory.insert_all(own, lowest, &pieces);
                // Vyper before 0.3.4 moves the selector to the end of a word: `mstore(28, calldataload(0))`.
                if base.is_none()
                    && let Some(at) = lowest.checked_sub(28)
                    && written.spares(at, lowest)
                    && self.entry.is_none()
                    && self.values.is_first_word(value)
                {
                    let mut selector = [0; 32];
                    selector[28..].copy_from_slice(&self.values.selector);
                    let value = self.values.constant(selector);
                    let target = Target {
                        at: (None, start - 28),
                        len: Some(32),
                        own: ((None, start - 28), Some(32)),
                        range: (at, at),
                        argument: None,
                    };
                    memory.erase(target);
                    memory.insert(target.at, at, Piece { value, skip, len });
                }
            }
            0x53 => {
                let (value, skip, len) = (args[1], 31, 1);
                memory.insert(own, lowest, Piece { value, skip, len });
            }
            // Vyper since 0.3.10 looks up functions in a table behind the code, with less than 32 bytes for each. Its
            // immutables are there as well, and those are whole words.
            0x39 => {
                let from = self.values.as_const(args[1]).and_then(number);
                let len = len.filter(|&len| len <= MAX_READ);
                let (Some(from), Some(len)) = (from, len) else {
                    memory.region = Some(region);
                    return;
                };
                for done in (0..len).step_by(32) {
                    let mut word = [0; 32];
                    let bytes = self.code.get(from.saturating_add(done)..);
                    let count = (len - done).min(32);
                    for (to, &byte) in word[..count].iter_mut().zip(bytes.unwrap_or_default()) {
                        *to = byte;
                    }
                    let at = from.saturating_add(done);
                    let may_be_immutable =
                        len % 32 == 0 && at.saturating_add(32) <= self.code.len();
                    let piece = Piece {
                        value: self.values.id(match may_be_immutable {
                            true => Value::Deployed { at, word },
                            false => Value::Const(word),
                        }),
                        skip: 0,
                        len: count as u8,
                    };
                    let is_known = base.is_none() || lowest > 0;
                    let lowest = if is_known {
                        lowest.saturating_add(done)
                    } else {
                        0
                    };
                    memory.insert((base, start + done as i64), lowest, piece);
                }
                self.work += len / 32;
            }
            0x5e => {
                let Some(pieces) = read.and_then(Data::whole) else {
                    memory.region = Some(region);
                    return;
                };
                memory.insert_all(own, lowest, pieces);
            }
            0x37 => match len.and_then(|len| self.calldata(args[1], len)) {
                Some(pieces) => memory.insert_all(own, lowest, &pieces),
                None => memory.region = Some(region),
            },
            0x3c | 0x3e => memory.region = Some(region),
            _ => {}
        }
    }

    /// What a `CALLDATACOPY` of `len` bytes writes. Behind the calldata there are zeros for it as for a `CALLDATALOAD`.
    fn calldata(&mut self, from: ValueId, len: usize) -> Option<Vec<Piece>> {
        let is_end = matches!(self.values.get(from), Value::Op { op: 0x36, .. });
        let first = self.values.as_const(from).and_then(number);
        // The sum for a second word could be too large, and then it would be 0 again. A copy never starts again.
        if len > MAX_READ || (len > 32 && first.is_none() && !is_end) {
            return None;
        }
        let mut pieces = Vec::with_capacity(len / 32 + 2);
        for done in (0..len).step_by(32) {
            let len = (len - done).min(32) as u8;
            let value = match first {
                _ if is_end => self.values.constant([0; 32]),
                Some(first) => {
                    let at = self.values.constant(word(first.checked_add(done)?));
                    self.values.op(0x35, vec![at])
                }
                None => self.values.op(0x35, vec![from]),
            };
            // Vyper 0.3.0 and 0.3.1 get the selector like this: `calldatacopy(28, 0, 4)`.
            let known = match self.entry {
                None if self.values.is_first_word(value) => len.min(4),
                _ => 0,
            };
            if known > 0 {
                let mut selector = [0; 32];
                selector[..4].copy_from_slice(&self.values.selector);
                let value = self.values.constant(selector);
                pieces.push(Piece {
                    value,
                    skip: 0,
                    len: known,
                });
            }
            if len > known {
                pieces.push(Piece {
                    value,
                    skip: known,
                    len: len - known,
                });
            }
        }
        self.work += pieces.len();
        Some(pieces)
    }
}
