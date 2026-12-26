//! What is known about memory while a function is lifted.
//!
//! Memory is a set of pieces that do not overlap, each with bytes of one value. An address is a value plus
//! a constant, because most code writes behind a free memory pointer that only a run would tell. Two
//! addresses with the same value are a known distance apart. Nothing else is known about them, so a write
//! behind another value ends whatever it might reach.
//!
//! The last copy with an unknown length or unknown bytes is kept as a whole, until something may write to it.

use super::free_pointer::POINTER;
use super::summary::{Behind, MAX_PLACES};
use super::{Copied, Data, Lifter, Piece, Rest, Value, ValueId, Values, number};
use std::collections::{BTreeMap, BTreeSet};

/// Pieces that are tracked.
const MAX_PIECES: usize = 256;
/// Bytes that are listed for one instruction.
const MAX_READ: usize = 8_192;
/// Additions in one address.
const MAX_TERMS: usize = 32;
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
#[derive(Debug, Clone, Copy, PartialEq)]
struct Region {
    at: Address,
    /// The value that is `at`.
    start: ValueId,
    /// The address is at least this. 0 for one that is not known.
    lowest: usize,
    len: ValueId,
    by: Copied,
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
        self.region = self.region.zip(other.region).and_then(|(own, other)| {
            let lowest = own.lowest.min(other.lowest);
            let is_same = (own.at, own.len, own.by) == (other.at, other.len, other.by);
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
        self.region = self.region.filter(|region| by.1 <= region.lowest);
    }

    /// Forget what is written over, except for the bytes around it.
    pub(super) fn erase(&mut self, target: Target) {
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
        self.region = self.region.filter(|region| match seen_from(region.at.0) {
            Some((_, stop)) => stop <= region.at.1,
            None => last_end <= region.lowest,
        });
        match target.argument {
            Some(argument) => self.note([(argument, target.at.1, target.len)]),
            None => self.written = self.written.join(Written(first, last_end)),
        }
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
        let (mut rest, mut offset) = (id, 0);
        for _ in 0..MAX_TERMS {
            let (next, by) = match self.get(rest) {
                Value::Const(word) => {
                    let known = number(word).and_then(|n| i64::try_from(n).ok());
                    match known
                        .map(|n| n + offset)
                        .filter(|n| (0..MAX_ADDRESS).contains(n))
                    {
                        Some(at) => return (None, at),
                        None => break,
                    }
                }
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
        (Some(rest), offset)
    }

    /// How many bytes there are from `from` to `region`, if `size` bytes from there on end where `region` ends,
    /// or where the word is full in which it ends.
    fn up_to_end(&self, from: Address, size: ValueId, region: &Region) -> Option<(usize, Rest)> {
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
        let rest = match () {
            _ if region.at.0 != from.0 => return None,
            _ if is_exact => Rest::Copied(region.by),
            _ if is_padded => Rest::Padded(region.by),
            _ => return None,
        };
        Some((usize::try_from(before).ok()?, rest))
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
        len.is_some() && rest == len && by >= more
    }

    /// Where a pointer plus a constant is, if this is that and something else, which may be a small number: the
    /// counter of a loop, for instance. An internal function cannot tell which one of two arguments is the pointer,
    /// so this gives all that may be meant.
    fn behind_pointer(&self, (base, offset): Address) -> Vec<(Address, ValueId)> {
        let mut found = Vec::new();
        let Some(base) = base else {
            return found;
        };
        let is_argument = |id: ValueId| matches!(self.get(id), Value::Argument(_));
        let is_base = |id: ValueId| self.pointers.contains_key(&id) || is_argument(id);
        if let Value::Op { op: 0x01, args } = self.get(base) {
            for (pointer, more) in [(args[0], args[1]), (args[1], args[0])] {
                let (Some(pointer), by) = self.address(pointer) else {
                    continue;
                };
                if is_base(pointer) && offset + by >= 0 && self.may_be_small(more, 0) {
                    found.push(((Some(pointer), offset + by), more));
                }
            }
        }
        let is_constant = found.is_empty() && offset >= self.heap as i64 && !is_base(base);
        if is_constant && self.may_be_small(base, 0) {
            found.push(((None, offset), base));
        }
        found
    }

    /// Whether this may be shown to be small when the function is known.
    fn may_be_small(&self, id: ValueId, depth: usize) -> bool {
        let of = |id: ValueId| depth < 8 && self.may_be_small(id, depth + 1);
        match self.get(id) {
            _ if self.pointers.contains_key(&id) => false,
            Value::Const(word) => number(word).is_some(),
            // What was loaded may be the length of a string.
            Value::Param { .. }
            | Value::Argument(_)
            | Value::Returned { .. }
            | Value::Result { .. } => true,
            Value::Op { op, args } => match op {
                0x01 | 0x02 => args.iter().all(|&id| of(id)),
                0x04 => of(args[0]),
                0x16 => args.iter().any(|&id| of(id)),
                0x1c => of(args[1]),
                0x35 | 0x36 | 0x38 => true,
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
        let size = match self.values.address(args[len]) {
            (None, size) => usize::try_from(size).ok(),
            _ => None,
        };
        if size == Some(0) {
            return Some(Data::default());
        }
        // An internal function does not know what its callers wrote.
        let zero = self.entry.is_none().then(|| self.values.constant([0; 32]));
        let from = self.values.address(args[at]);
        let copied = memory.region.and_then(|region| {
            let (before, rest) = self.values.up_to_end(from, args[len], &region)?;
            Some((memory.read(from, before, zero)?, rest))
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
        Some(Data { pieces, rest })
    }

    /// The smallest and the largest address where an access at `at` can succeed.
    fn range(&mut self, at: ValueId, is_zero: &BTreeMap<ValueId, bool>) -> (usize, usize) {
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
            if let Some((behind, more)) = sum.filter(|(to, _)| range.0 == 0 || to.0.is_some()) {
                self.assume(behind.0, more);
                let base = behind.0.map_or(0, |_| self.values.heap);
                range = (base + behind.1 as usize, usize::MAX);
                (at, len) = (behind, None);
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
        let known = match memory.read(at, 32, zero).as_deref() {
            Some([Piece { value, len: 32, .. }]) => Some(*value),
            Some(pieces) => self.values.join_constants(pieces),
            None => None,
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

    /// Keep track of what the instruction writes. `read` is what it reads, and `by` where it is.
    pub(super) fn write_memory(
        &mut self,
        op: u8,
        args: &[ValueId],
        read: Option<&Data>,
        by: Copied,
        is_zero: &BTreeMap<ValueId, bool>,
        memory: &mut Memory,
    ) {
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
        // Writing beyond the largest address runs out of gas.
        let written = memory.written;
        // Code clears the word behind a string that it copied. What comes before is not affected.
        let before = memory.region;
        let before = before.filter(|region| self.values.is_behind(at, region));
        let target = match before {
            Some(region) => self.target(region.start, None, is_zero),
            None => self.target(at, len, is_zero),
        };
        memory.erase(target);
        memory.region = before.or(memory.region);
        let own = self.values.address(at);
        let (base, start) = own;
        let lowest = target.range.0.max(before.map_or(0, |region| region.lowest));
        let region = Region {
            at: own,
            start: at,
            lowest,
            // The last operand of every copy.
            len: args[args.len() - 1],
            by,
        };
        match op {
            0x52 => {
                let (value, skip, len) = (args[1], 0, 32);
                memory.insert(own, lowest, Piece { value, skip, len });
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
            // Vyper since 0.3.10 looks up functions in a table behind the code.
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
                    let piece = Piece {
                        value: self.values.constant(word),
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
                let mut done = 0;
                for &piece in pieces {
                    let is_known = base.is_none() || lowest > 0;
                    let lowest = if is_known {
                        lowest.saturating_add(done)
                    } else {
                        0
                    };
                    memory.insert((base, start + done as i64), lowest, piece);
                    done += usize::from(piece.len);
                }
            }
            0x37 | 0x3c | 0x3e => memory.region = Some(region),
            _ => {}
        }
    }
}
