//! What is known about memory while a function is lifted.
//!
//! Memory is a set of pieces that do not overlap, each with bytes of one value. An address is a value plus
//! a constant, because most code writes behind a free memory pointer that only a run would tell. Two
//! addresses with the same value are a known distance apart. Nothing else is known about them, so a write
//! behind another value ends whatever it might reach.
//!
//! The last copy with an unknown length or unknown bytes is kept as a whole, until something may write to it.

use super::{Copied, Data, Lifter, Piece, Rest, State, Value, ValueId, Values, number, word};
use std::collections::{BTreeMap, BTreeSet};

/// Pieces that are tracked.
const MAX_PIECES: usize = 256;
/// Places behind arguments that are kept apart.
const MAX_BEHIND: usize = 64;
/// Bytes that are listed for one instruction.
const MAX_READ: usize = 8_192;
/// Finding or storing a piece takes as long as eight other steps. An instruction of a few bytes can list hundreds of
/// them, so this also limits the memory that they need.
const PIECE_WORK: usize = 8;
/// Additions in one address.
const MAX_TERMS: usize = 32;
/// No memory reaches this far: its gas would exceed every block limit.
const MAX_ADDRESS: i64 = 1 << 40;

/// A value plus a constant, or only a constant.
pub(super) type Address = (Option<ValueId>, i64);

/// A write behind this argument of the function: how far behind it, and how many bytes if that is known.
pub(super) type Behind = (usize, i64, Option<usize>);

/// Everything that was written is at the first address or behind it, and before the second one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Written(usize, usize);

impl Written {
    const NOTHING: Self = Self(usize::MAX, 0);
    const ANYWHERE: Self = Self(0, usize::MAX);

    fn join(self, other: Self) -> Self {
        Self(self.0.min(other.0), self.1.max(other.1))
    }

    /// Whether nothing was written in this range.
    fn spares(self, first: usize, end: usize) -> bool {
        end <= self.0 || first >= self.1
    }
}

/// All that a function may have written, with the functions that it called.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Writes {
    /// Everything that is not in `behind`.
    range: Written,
    /// What only a caller can tell more about. Nothing is listed here if the range is all of memory, so that joining
    /// more and more of them comes to an end.
    behind: BTreeSet<Behind>,
}

impl Writes {
    fn new() -> Self {
        Self {
            range: Written::NOTHING,
            behind: BTreeSet::new(),
        }
    }

    fn is_nothing(&self) -> bool {
        self.range == Written::NOTHING && self.behind.is_empty()
    }

    fn add(&mut self, range: Written, behind: impl IntoIterator<Item = Behind>) {
        self.range = self.range.join(range);
        self.behind.extend(behind);
        if self.behind.len() > MAX_BEHIND {
            self.range = Written::ANYWHERE;
        }
        if self.range == Written::ANYWHERE {
            self.behind.clear();
        }
    }

    pub(super) fn join(&mut self, other: &Self) {
        self.add(other.range, other.behind.iter().copied());
    }

    pub(super) fn behind(&self) -> impl Iterator<Item = &Behind> {
        self.behind.iter()
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct Entry {
    /// The address is at least this. 0 for one that is not known.
    lowest: usize,
    piece: Piece,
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
    fn without(self, first: u8) -> Self {
        Self {
            lowest: self.lowest.saturating_add(first.into()),
            piece: Piece {
                value: self.piece.value,
                skip: self.piece.skip + first,
                len: self.piece.len - first,
            },
        }
    }
}

/// What was copied to memory, if its length or its bytes are not known.
#[derive(Debug, Clone, PartialEq)]
struct Region {
    at: Address,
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
    /// By this function and those that it called.
    written: Writes,
}

/// A range that is written.
struct Target {
    at: Address,
    /// `None` if it is not known.
    len: Option<usize>,
    /// The smallest and the largest address where it can start.
    range: (usize, usize),
    /// It does not start in front of this address.
    behind: Option<Address>,
    /// The same for a caller, if `at` or `behind` is an argument and a constant.
    argument: Option<Behind>,
}

impl Memory {
    pub(super) fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            region: None,
            written: Writes::new(),
        }
    }

    pub(super) fn written(&self) -> &Writes {
        &self.written
    }

    pub(super) fn size(&self) -> usize {
        self.entries.len() + self.written.behind.len()
    }

    /// Whether everything is still as it was when this function was called.
    pub(super) fn is_untouched(&self) -> bool {
        self.written.is_nothing()
    }

    pub(super) fn pieces(&self) -> impl Iterator<Item = (Address, Piece)> {
        self.entries.iter().map(|(&at, entry)| (at, entry.piece))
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
        let regions = self.region.take().zip(other.region.as_ref());
        self.region = regions.and_then(|(own, other)| {
            let lowest = own.lowest.min(other.lowest);
            let own = Region { lowest, ..own };
            let is_same = own
                == Region {
                    lowest,
                    ..other.clone()
                };
            is_same.then_some(own)
        });
        self.written.join(&other.written);
    }

    /// Forget what another function may have written over, except behind its arguments.
    pub(super) fn overwrite(&mut self, by: &Writes) {
        let by = by.range;
        self.written.add(by, []);
        self.entries.retain(|&(base, _), entry| {
            by.1 <= entry.lowest || (base.is_none() && entry.lowest_end() <= by.0)
        });
        self.region = self.region.take().filter(|region| by.1 <= region.lowest);
    }

    /// Forget what is written over, except for the bytes around it. Returns how many pieces were looked at.
    fn erase(&mut self, target: &Target) -> usize {
        let (first, last) = target.range;
        let last_end = last.saturating_add(target.len.unwrap_or(usize::MAX));
        match target.argument {
            Some(behind) => self.written.add(Written::NOTHING, [behind]),
            None => self.written.add(Written(first, last_end), []),
        }
        // Where it starts and ends, seen from the value that an address is given by, if that is known.
        let seen_from = |base: Option<ValueId>| {
            if base == target.at.0 {
                let len = target.len.and_then(|len| i64::try_from(len).ok());
                let start = target.at.1;
                return Some((start, len.map_or(i64::MAX, |len| start.saturating_add(len))));
            }
            let start = target.behind.filter(|behind| behind.0 == base)?;
            Some((start.1, i64::MAX))
        };
        self.region = (self.region.take()).filter(|region| match seen_from(region.at.0) {
            Some((_, stop)) => stop <= region.at.1,
            None => last_end <= region.lowest,
        });
        // Of the pieces with the same base, only those around the target can be hit. The others can be anywhere.
        let mut looked_at = 0;
        let mut hit = Vec::new();
        let near = seen_from(None).map_or((i64::MIN, i64::MAX), |(start, stop)| (start - 31, stop));
        let constant = self.entries.range((None, near.0)..(None, near.1));
        let others = self.entries.range((Some(ValueId(0)), i64::MIN)..);
        for (&at, entry) in constant.chain(others) {
            looked_at += 1;
            let is_kept = match seen_from(at.0) {
                Some((start, stop)) => entry.end(at) <= start || at.1 >= stop,
                None => last_end <= entry.lowest || (at.0.is_none() && entry.lowest_end() <= first),
            };
            if !is_kept {
                hit.push((at, *entry));
            }
        }
        for (at, mut entry) in hit {
            self.entries.remove(&at);
            let Some((start, stop)) = seen_from(at.0) else {
                continue;
            };
            if entry.end(at) > stop {
                // Less than 32, because the entry starts before `stop`.
                let rest = entry.without((stop - at.1) as u8);
                self.entries.insert((at.0, stop), rest);
            }
            if at.1 < start {
                entry.piece.len = (start - at.1) as u8;
                self.entries.insert(at, entry);
            }
        }
        looked_at
    }

    /// Nothing may be known about these bytes.
    fn insert(&mut self, at: Address, lowest: usize, piece: Piece) {
        if self.entries.len() < MAX_PIECES {
            self.entries.insert(at, Entry { lowest, piece });
        }
    }

    /// Whether something is known about one of these bytes.
    fn is_known(&self, at: Address, len: u8) -> bool {
        let end = at.1 + i64::from(len);
        let mut around = self.entries.range((at.0, at.1 - 31)..(at.0, end));
        around.any(|(&from, entry)| entry.end(from) > at.1)
    }

    /// Insert pieces that follow each other. All of them were written, so no address is too large for 256 bits.
    fn insert_all(&mut self, (base, start): Address, lowest: usize, pieces: &[Piece]) {
        let mut done = 0;
        for &piece in pieces {
            let at = (base, start + done as i64);
            self.insert(at, lowest.saturating_add(done), piece);
            done += usize::from(piece.len);
        }
    }

    /// How many of the bytes between constant addresses were never written, from the first one on.
    fn untouched(&self, at: i64, stop: i64) -> i64 {
        let limit = |n: usize| i64::try_from(n).unwrap_or(i64::MAX);
        let Written(first, end) = self.written.range;
        let end = if at >= limit(end) {
            stop
        } else {
            stop.min(limit(first))
        };
        (end - at).max(0)
    }

    /// The bytes in this range up to the first one that is not known, and whether that is all of them. `zero` stands
    /// for what was never written. Adds what was looked at to `work`.
    fn read(
        &self,
        (base, start): Address,
        len: usize,
        zero: Option<ValueId>,
        work: &mut usize,
    ) -> (Vec<Piece>, bool) {
        let stop = start + len.min(MAX_READ) as i64;
        let zero = zero.filter(|_| base.is_none());
        let mut found: Vec<Piece> = Vec::new();
        let mut at = start;
        while at < stop {
            *work += PIECE_WORK;
            let before = self.entries.range((base, i64::MIN)..=(base, at));
            let here = before.last().filter(|(from, entry)| entry.end(**from) > at);
            let next = if let Some((from, entry)) = here {
                // Less than 32, because `at` lies in the entry.
                let mut piece = entry.without((at - from.1) as u8).piece;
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
        let (mut rest, mut offset) = (id, 0i64);
        for _ in 0..MAX_TERMS {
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
        let constant = self.as_const(rest).and_then(number);
        let constant = constant.and_then(|n| i64::try_from(n).ok()?.checked_add(offset));
        match constant.filter(|at| (0..MAX_ADDRESS).contains(at)) {
            Some(at) => (None, at),
            None => (Some(rest), offset),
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

    /// The operand of `id & ~31`.
    fn rounded(&self, id: ValueId) -> Option<Address> {
        let is_mask = |id: ValueId| self.offset(id) == Some(-32);
        match self.get(id) {
            Value::Op { op: 0x16, args } if is_mask(args[1]) => Some(self.address(args[0])),
            Value::Op { op: 0x16, args } if is_mask(args[0]) => Some(self.address(args[1])),
            _ => None,
        }
    }

    /// A value and a constant whose sum is `a - b`, if `a` is a sum with `b` in it.
    pub(super) fn difference(&self, a: Address, b: Address) -> Option<Address> {
        let (Some(sum), to) = a else {
            return None;
        };
        let Value::Op { op: 0x01, args } = self.get(sum) else {
            return None;
        };
        let mut ways = [(args[0], args[1]), (args[1], args[0])].into_iter();
        ways.find_map(|(same, rest)| {
            let (same, by) = self.address(same);
            let (rest, more) = self.address(rest);
            (same == b.0).then_some((rest, to + by - b.1 + more))
        })
    }

    /// How many bytes there are from `from` to `region`, if `size` bytes from there on end where `region` ends,
    /// or where the word is full in which it ends. The second value says which.
    fn up_to_end(&self, from: Address, size: ValueId, region: &Region) -> Option<(usize, Rest)> {
        if region.at.0 != from.0 {
            return None;
        }
        let before = region.at.1 - from.1;
        let (len, more) = self.address(region.len);
        let (rest, by) = self.address(size);
        let is_exact = (rest, by) == (len, more + before);
        // `n + (len + 31 & ~31)`, where the compiler may have joined constants on both sides of the mask.
        let sum = rest.and_then(|id| self.rounded(id));
        let is_padded = sum.is_some_and(|(base, n)| {
            let words = n - more - 31;
            base == len && words >= 0 && words % 32 == 0 && by + words == before
        });
        let rest = match (is_exact, is_padded) {
            (true, _) => Rest::Copied(region.by),
            (_, true) => Rest::Padded(region.by),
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
            _ => match self.difference((base, to), region.at) {
                Some(distance) => distance,
                None => return false,
            },
        };
        // `n + 31 & ~31` is at least `n`.
        let rounded = rest.and_then(|rest| self.rounded(rest));
        let is_rounded = rounded.is_some_and(|(rest, up)| rest == len && by + up - 31 >= more);
        len.is_some() && ((rest == len && by >= more) || is_rounded)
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
}

impl Lifter<'_> {
    /// Stands for what was never written. An internal function does not know what its callers wrote.
    fn zero(&mut self) -> Option<ValueId> {
        self.entry.is_none().then(|| self.values.constant([0; 32]))
    }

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

    /// What is known about `len` bytes at `at`.
    fn data(&mut self, at: ValueId, len: ValueId, memory: &Memory) -> Data {
        let size = match self.values.address(len) {
            (None, size) => usize::try_from(size).ok(),
            _ => None,
        };
        if size == Some(0) {
            return Data::default();
        }
        let zero = self.zero();
        let from = self.values.address(at);
        let (values, work) = (&self.values, &mut self.work);
        let copied = memory.region.as_ref().and_then(|region| {
            let (before, rest) = values.up_to_end(from, len, region)?;
            let (pieces, is_all) = memory.read(from, before, zero, work);
            is_all.then_some((pieces, rest))
        });
        // Of zeros that were never written it may read fewer if the size is not known.
        let (start, is_all) = match size {
            Some(size) => memory.read(from, size, zero, work),
            None => (memory.read(from, MAX_READ, None, work).0, false),
        };
        let (pieces, rest) = match copied {
            _ if is_all => (start, Rest::Nothing),
            Some(copied) => copied,
            None => (start, Rest::Unknown),
        };
        Data { pieces, rest }
    }

    /// The word that an `MLOAD` certainly reads. If that is not known, it is `result` from now on.
    pub(super) fn load(
        &mut self,
        at: ValueId,
        result: ValueId,
        is_zero: &BTreeMap<ValueId, bool>,
        memory: &mut Memory,
    ) -> Option<ValueId> {
        let known = self.word_at(at, memory);
        let (lowest, _) = self.range(at, is_zero);
        let at = self.values.address(at);
        // What is known about a part of it says more than `result`.
        if known.is_none() && !memory.is_known(at, 32) {
            let (value, skip, len) = (result, 0, 32);
            memory.insert(at, lowest, Piece { value, skip, len });
        }
        known
    }

    /// The word in memory at `at`, if it is one value.
    pub(super) fn word_at(&mut self, at: ValueId, memory: &Memory) -> Option<ValueId> {
        let zero = self.zero();
        let at = self.values.address(at);
        let (pieces, is_all) = memory.read(at, 32, zero, &mut self.work);
        match pieces[..] {
            _ if !is_all => None,
            [Piece { value, len: 32, .. }] => Some(value),
            _ => self.values.join_constants(&pieces),
        }
    }

    /// Take into account what a function has written behind an argument, where that is `at` here.
    pub(super) fn write_behind(
        &mut self,
        at: ValueId,
        len: Option<usize>,
        is_zero: &BTreeMap<ValueId, bool>,
        memory: &mut Memory,
    ) {
        let target = self.target(at, len, is_zero, memory);
        self.erase(&target, memory);
    }

    /// `piece` is at `at`, which nobody has to have written now. What is known already says as much.
    pub(super) fn learn_piece(
        &mut self,
        at: ValueId,
        piece: Piece,
        is_zero: &BTreeMap<ValueId, bool>,
        memory: &mut Memory,
    ) {
        let (lowest, _) = self.range(at, is_zero);
        let at = self.values.address(at);
        if !memory.is_known(at, piece.len) {
            memory.insert(at, lowest, piece);
        }
    }

    /// What a write of `len` bytes at `start` can hit. Code clears the word behind a string that it copied, and what comes
    /// before that is not affected.
    fn target(
        &mut self,
        start: ValueId,
        len: Option<usize>,
        is_zero: &BTreeMap<ValueId, bool>,
        memory: &Memory,
    ) -> Target {
        let before = memory.region.as_ref();
        let before = before.filter(|region| self.values.is_behind(start, region));
        let (lowest, behind) = before.map_or((0, None), |region| (region.lowest, Some(region.at)));
        let (first, last) = self.range(start, is_zero);
        let at = self.values.address(start);
        let ((base, offset), all) = behind.map_or((at, len), |behind| (behind, None));
        let argument = base.and_then(|base| match self.values.get(base) {
            Value::Argument(n) => Some((*n, offset, all)),
            _ => None,
        });
        Target {
            at,
            len,
            range: (first.max(lowest), last),
            behind,
            argument,
        }
    }

    /// Forget what is written over. The last copy stays if it is in front of that.
    fn erase(&mut self, target: &Target, memory: &mut Memory) {
        let before = memory.region.clone().filter(|_| target.behind.is_some());
        let looked_at = memory.erase(target);
        self.work += 1 + looked_at / 4;
        if before.is_some() {
            memory.region = before;
        }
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
            is_zero, memory, ..
        } = state;
        let constant = |id: ValueId| self.values.as_const(id).and_then(number);
        let (start, len) = match op {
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
        let written = memory.written.range;
        let target = self.target(start, len, is_zero, memory);
        self.erase(&target, memory);
        let (at, lowest) = (target.at, target.range.0);
        let pieces = match op {
            0x52 => vec![Piece {
                value: args[1],
                skip: 0,
                len: 32,
            }],
            0x53 => vec![Piece {
                value: args[1],
                skip: 31,
                len: 1,
            }],
            0x37 | 0x39 | 0x3c | 0x3e | 0x5e => {
                let known = match (op, len) {
                    (0x37, Some(len)) => self.calldata(args[1], len),
                    (0x39, Some(len)) => self.code_at(args[1], len),
                    (0x5e, _) => read.and_then(Data::whole).map(<[Piece]>::to_vec),
                    _ => None,
                };
                let Some(pieces) = known else {
                    memory.region = Some(Region {
                        at,
                        lowest,
                        // The last operand of every copy.
                        len: args[args.len() - 1],
                        by,
                    });
                    return;
                };
                pieces
            }
            // What a call returned.
            _ => return,
        };
        self.work += PIECE_WORK * pieces.len();
        memory.insert_all(at, lowest, &pieces);
        // Vyper before 0.3.4 moves the selector to the end of a word: `mstore(28, calldataload(0))`.
        if op == 0x52
            && at.0.is_none()
            && let Some(first) = lowest.checked_sub(28)
            && written.spares(first, lowest)
            && self.entry.is_none()
            && self.values.is_first_word(args[1])
        {
            let mut selector = [0; 32];
            selector[28..].copy_from_slice(&self.values.selector);
            let at = (None, first as i64);
            memory.erase(&Target {
                at,
                len: Some(32),
                range: (first, first),
                behind: None,
                argument: None,
            });
            let value = self.values.constant(selector);
            let (skip, len) = (0, 32);
            memory.insert(at, first, Piece { value, skip, len });
        }
    }

    /// What a `CODECOPY` of `len` bytes writes. Behind the code there are zeros. Vyper since 0.3.10 looks up functions in
    /// a table that it copies like this.
    fn code_at(&mut self, from: ValueId, len: usize) -> Option<Vec<Piece>> {
        let from = self.values.as_const(from).and_then(number)?;
        if len > MAX_READ {
            return None;
        }
        let mut pieces = Vec::with_capacity(len.div_ceil(32));
        for done in (0..len).step_by(32) {
            let len = (len - done).min(32);
            let bytes = self.code.get(from.saturating_add(done)..);
            let mut word = [0; 32];
            for (to, &byte) in word[..len].iter_mut().zip(bytes.unwrap_or_default()) {
                *to = byte;
            }
            pieces.push(Piece {
                value: self.values.constant(word),
                skip: 0,
                len: len as u8,
            });
        }
        Some(pieces)
    }

    /// What a `CALLDATACOPY` of `len` bytes writes. Behind the calldata there are zeros for it as for a `CALLDATALOAD`.
    fn calldata(&mut self, from: ValueId, len: usize) -> Option<Vec<Piece>> {
        let is_end = matches!(self.values.get(from), Value::Op { op: 0x36, .. });
        let first = self.values.as_const(from).and_then(number);
        // The sum for a second word could be too large, and then it would be 0 again. A copy never starts again.
        if len > MAX_READ || (len > 32 && first.is_none() && !is_end) {
            return None;
        }
        let mut pieces = Vec::with_capacity(len.div_ceil(32) + 1);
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
                pieces.push(Piece {
                    value: self.values.constant(selector),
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
        Some(pieces)
    }
}
