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
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

/// Bytes of calldata that are tried.
const MAX_CALLDATA: usize = 1 << 13;
/// No block has the gas for an argument that is longer.
const MAX_LENGTH: i128 = 1 << 25;
/// Numbers from here on have nothing to do with lengths.
const HUGE: u128 = 1 << 100;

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

/// The bytes of a word, from the lowest on, that a value of this elementary type uses as a whole.
pub(super) fn used_bytes(ty: &str) -> Option<Range<usize>> {
    match width_of(ty) {
        _ if ty == "bool" => Some(0..0),
        Some((len, _)) => Some(0..len),
        None => {
            let len = ty.strip_prefix("bytes")?.parse::<usize>().ok()?;
            Some(32usize.checked_sub(len)?..32)
        }
    }
}

/// Whether the caller can write a value of these types in another way than the ABI wants.
pub(super) fn have_unused_bits(types: &[AbiType]) -> bool {
    types.iter().any(|ty| match &ty.base {
        TypeBase::Tuple(members) => have_unused_bits(members),
        TypeBase::Elementary(name) => used_bytes(name).is_some_and(|used| used != (0..32)),
    })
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

/// How many values of `types` do not lie where they are declared, but at a place that the caller writes there.
pub(super) fn count_places(types: &[AbiType]) -> usize {
    let count = |ty: &AbiType| match (ty.dims.last(), &ty.base) {
        (Some(outer), _) => usize::from(outer.is_none()),
        (None, TypeBase::Tuple(members)) if parts(members).is_empty() => 0,
        (None, TypeBase::Tuple(members)) => 1 + count_places(members),
        (None, TypeBase::Elementary(_)) => usize::from(!parts(std::slice::from_ref(ty)).is_empty()),
    };
    types.iter().map(count).sum()
}

/// Where the values are that do not lie where they are declared. Compilers put them behind the others, one after
/// another. The ABI does not demand it, and code can ask for the place, so it is something else that callers choose.
#[derive(Debug, Clone)]
pub(super) struct Places {
    /// Numbers of bytes in front of each, one for each of [`count_places`]. They can be anything.
    pub(super) gaps: Vec<usize>,
    /// Whether the last one comes first.
    pub(super) are_reversed: bool,
}

/// What the ABI makes of some values of `types`. Those for which `named` gives a word have that one.
///
/// Elements that have a length themselves are not supported.
pub(super) fn encode(
    types: &[AbiType],
    lengths: &mut impl Iterator<Item = usize>,
    places: &mut (impl Iterator<Item = usize>, bool),
    sources: &mut Sources,
    named: &mut dyn FnMut(&mut Sources, usize) -> Option<[Byte; 32]>,
) -> Option<Vec<Byte>> {
    let mut values = Vec::new();
    for (number, ty) in types.iter().enumerate() {
        let value = match named(sources, number) {
            Some(word) => (false, high_first(&word)),
            None => encoded(ty, lengths, places, sources)?,
        };
        values.push(value);
    }
    let size = |(has_length, value): &(bool, Vec<Byte>)| if *has_length { 32 } else { value.len() };
    let start: usize = values.iter().map(size).sum();
    let mut order: Vec<usize> = (0..values.len()).filter(|&at| values[at].0).collect();
    if places.1 {
        order.reverse();
    }
    let mut tail = Vec::new();
    for at in order {
        let end = tail.len() + places.0.next().filter(|&gap| gap <= MAX_CALLDATA)?;
        while tail.len() < end {
            tail.extend(sources.unknown());
        }
        tail.truncate(end);
        let place = number(start + tail.len());
        tail.extend(std::mem::replace(&mut values[at].1, place));
    }
    let mut head: Vec<Byte> = values.into_iter().flat_map(|(_, value)| value).collect();
    head.extend(tail);
    (head.len() <= MAX_CALLDATA).then_some(head)
}

/// Some value of type `ty`, and whether it is encoded behind the others.
fn encoded(
    ty: &AbiType,
    lengths: &mut impl Iterator<Item = usize>,
    places: &mut (impl Iterator<Item = usize>, bool),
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
            let (_, element) = encoded(&element, lengths, places, sources)?;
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
            let value = encode(members, lengths, places, sources, &mut |_, _| None)?;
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
            let word = sources.given(word, used_bytes(name)?);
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

/// The decisions of one call.
type Decided = [(usize, Decision)];
/// The same, as it was recorded, and three sizes.
type Log = Vec<(usize, Decision)>;
type Lengths = [usize; 3];

/// Where a decision that three calls with these lengths make turns: the last length for which its first number is not
/// beyond the second one. `Some(None)` if it never does, and `None` if that cannot be told. `is_one_word` if the
/// lengths are the ends and the middle of one word, and not some with the same rest.
fn turn(lengths: [usize; 3], [a, b, c]: [Decision; 3], is_one_word: bool) -> Option<Option<i128>> {
    if a == b && b == c {
        return Some(None);
    }
    match (a, b, c) {
        (Decision::Between(op, a, x), Decision::Between(p, b, y), Decision::Between(q, c, z))
        | (Decision::Mixed(op, a, x), Decision::Mixed(p, b, y), Decision::Mixed(q, c, z)) => {
            let first = Line::new(lengths, [a, b, c])?;
            let second = Line::new(lengths, [x, y, z])?;
            (op == p && op == q).then(|| first.minus(second).zero())
        }
        (Decision::Uneven(op, a, x), Decision::Uneven(p, b, y), Decision::Uneven(q, c, z)) => {
            let is_even = is_even(op, [a, b, c], [x, y, z], is_one_word);
            (op == p && op == q && is_even).then_some(None)
        }
        (Decision::Memory(a, x), Decision::Memory(b, y), Decision::Memory(c, z)) => {
            // What else is there is a question for all of them together, see `Regions`.
            Line::new(lengths, [a, b, c])?;
            Line::new(lengths, [x, y, z])?;
            Some(None)
        }
        _ => None,
    }
}

/// Whether the result of `op` may change if the distance of its two numbers can be anything from `low` to `high`.
fn can_change(op: u8, low: i128, high: i128) -> bool {
    match op {
        // `LT`, and a difference that wraps.
        0x01 | 0x03 | 0x10 | 0x12 => low < 0 && high >= 0,
        0x11 | 0x13 => low <= 0 && high > 0,
        _ => low < high && low <= 0 && high >= 0,
    }
}

/// Adds the lengths to try because of one decision to `found`.
fn add_turns(
    found: &mut Vec<usize>,
    lengths: [usize; 3],
    rounds: bool,
    least: usize,
    decisions: [Decision; 3],
) -> Option<()> {
    let [first, second, third] = decisions;
    if first == second && second == third {
        return Some(());
    }
    let at = turn(lengths, decisions, false)?;
    if let [
        Decision::Mixed(op, a, x),
        Decision::Mixed(_, b, y),
        Decision::Mixed(_, c, z),
    ] = decisions
    {
        // Trying the lengths around it does not show what it does together with the others.
        let line = Line::new(lengths, [a, b, c])?.minus(Line::new(lengths, [x, y, z])?);
        let [first, last] = [line.at(least as i128)?, line.at(MAX_LENGTH)?];
        let changes = can_change(op, first.min(last), first.max(last));
        return (!changes).then_some(());
    }
    add_lengths_around(found, at, rounds, least);
    Some(())
}

/// Adds the lengths around the one at which something turns, if there is one from `least` on.
fn add_lengths_around(found: &mut Vec<usize>, at: Option<i128>, rounds: bool, least: usize) {
    let at = at.filter(|at| (least as i128..=MAX_LENGTH).contains(at));
    let Some(at) = at.and_then(|at| usize::try_from(at).ok()) else {
        return;
    };
    let words = at / 32 * 32;
    // What is filled up to words turns with the word, which may be the one before or behind.
    let turns = [at, words, words + 32];
    for around in &turns[..if rounds { 3 } else { 1 }] {
        found.extend([around.saturating_sub(1), *around, around + 1]);
    }
    found.retain(|&length| length >= least);
}

/// Where the memory starts and ends that instructions read or write, as lines for the same three lengths.
#[derive(Default)]
struct Regions {
    starts: BTreeSet<Line>,
    ends: BTreeSet<Line>,
}

impl Regions {
    /// Adds what one instruction does for each length, or what it does in a loop, from the `first` time to the `last`.
    fn add(
        &mut self,
        lengths: [usize; 3],
        first: [Decision; 3],
        last: [Decision; 3],
    ) -> Option<()> {
        let below = |word: Word| Some(word.as_u128().filter(|&value| value < HUGE)? as i128);
        let (mut starts, mut ends) = ([0; 3], [0; 3]);
        for (i, both) in first.into_iter().zip(last).enumerate() {
            let (Decision::Memory(from, _), Decision::Memory(to, len)) = both else {
                return Some(());
            };
            starts[i] = below(from)?;
            ends[i] = below(to)? + below(len)?;
        }
        self.starts.insert(Line::through(lengths, starts)?);
        self.ends.insert(Line::through(lengths, ends)?);
        Some(())
    }

    /// The last lengths before one of them reaches another one, or stops to do so. What is there from then on was not
    /// seen with lengths on the other side.
    fn meetings(&self) -> impl Iterator<Item = i128> {
        let pairs =
            (self.ends.iter()).flat_map(|end| self.starts.iter().map(|start| (*end, *start)));
        pairs.filter_map(|(end, start)| end.minus(start).zero())
    }
}

/// Lengths from `least` on to try, for one that three calls had with these decisions. `None` if some other length may
/// lead to another end that cannot be found. `rounds` if something is computed from the rest that a length leaves.
pub(super) fn turning_points(
    lengths: [usize; 3],
    rounds: bool,
    least: usize,
    logs: [&Decided; 3],
) -> Option<Vec<usize>> {
    let [first, second, third] = logs;
    if first.len() != second.len() || first.len() != third.len() {
        return None;
    }
    let mut found = Vec::new();
    let mut regions = Regions::default();
    for ((a, b), c) in first.iter().zip(second).zip(third) {
        if a.0 != b.0 || a.0 != c.0 {
            return None;
        }
        add_turns(&mut found, lengths, rounds, least, [a.1, b.1, c.1])?;
        regions.add(lengths, [a.1, b.1, c.1], [a.1, b.1, c.1])?;
    }
    for at in regions.meetings() {
        add_lengths_around(&mut found, Some(at), rounds, least);
    }
    found.sort_unstable();
    found.dedup();
    Some(found)
}

/// Like [`turning_points`] for a text in storage, of which each word is copied in a loop. The loop runs more often for
/// longer texts, so decisions are compared by their place in the code.
pub(super) fn turning_points_of_text(
    lengths: [usize; 3],
    least: usize,
    logs: [&Decided; 3],
) -> Option<Vec<usize>> {
    let [first, second, third] = logs.map(by_place);
    if !first.keys().eq(second.keys()) || !first.keys().eq(third.keys()) {
        return None;
    }
    let mut found = Vec::new();
    let mut regions = Regions::default();
    for (place, a) in &first {
        let runs = [a, &second[place], &third[place]];
        let [a, b, c] = runs;
        if a.len() == b.len() && a.len() == c.len() {
            for ((a, b), c) in a.iter().zip(b).zip(c) {
                add_turns(&mut found, lengths, true, least, [*a, *b, *c])?;
                regions.add(lengths, [*a, *b, *c], [*a, *b, *c])?;
            }
        } else if repeats_evenly([a, b, c]) {
            regions.add(
                lengths,
                runs.map(|run| run[0]),
                runs.map(|run| run[run.len() - 1]),
            )?;
        } else {
            return None;
        }
    }
    for at in regions.meetings() {
        add_lengths_around(&mut found, Some(at), true, least);
    }
    found.sort_unstable();
    found.dedup();
    Some(found)
}

fn by_place(log: &Decided) -> BTreeMap<usize, Vec<Decision>> {
    let mut places: BTreeMap<usize, Vec<Decision>> = BTreeMap::new();
    for (place, decision) in log {
        places.entry(*place).or_default().push(*decision);
    }
    places
}

/// The places in the code where one of `logs` decides about something else than the first one.
pub(super) fn moved_places(logs: &[&Decided]) -> BTreeSet<usize> {
    let Some((first, rest)) = logs.split_first() else {
        return BTreeSet::new();
    };
    let first = by_place(first);
    let rest: Vec<_> = rest.iter().map(|log| by_place(log)).collect();
    let places = first.keys().chain(rest.iter().flat_map(BTreeMap::keys));
    let moves = |place: &usize| rest.iter().any(|log| log.get(place) != first.get(place));
    places.copied().filter(moves).collect()
}

/// Whether one number of each comparison is always the same, and the other one starts so far from it and from where
/// numbers wrap that no loop gets there with steps like these. The place of the next word of a text in storage is
/// such a number, since the first one is at a hash.
fn stays_apart(runs: [&[Decision]; 3]) -> bool {
    let pair = |decision: &Decision| match *decision {
        // With a sign, half of the numbers would be another place where the order changes.
        Decision::Between(op, a, b) if !matches!(op, 0x12 | 0x13) => Some((op, a, b)),
        _ => None,
    };
    let minus = |a: Word, b: Word| Word::apply(0x03, a, b).unwrap_or(Word::ZERO);
    let size = |difference: Word| difference.min(inverted(difference));
    let [Some((op, a, b)), Some((_, c, d))] = [runs[0].first(), runs[0].get(1)].map(|n| pair(n?))
    else {
        return false;
    };
    let steps = (minus(c, a), minus(d, b));
    let (start, other, step) = match steps {
        (Word::ZERO, step) => (b, a, step),
        (step, Word::ZERO) => (a, b, step),
        _ => return false,
    };
    // No text is longer than `MAX_LENGTH`, so the number moves by less than 2^64.
    size(step) < Word::new(1 << 32)
        && size(start) > Word::new(HUGE)
        && size(minus(start, other)) > Word::new(HUGE)
        && runs.iter().all(|run| {
            let is_next = |pair_of: &[Decision]| match (pair(&pair_of[0]), pair(&pair_of[1])) {
                (Some((p, a, b)), Some((q, c, d))) => {
                    p == op && q == op && (minus(c, a), minus(d, b)) == steps
                }
                _ => false,
            };
            pair(&run[0]) == Some((op, a, b)) && run.windows(2).all(is_next)
        })
}

/// Whether an instruction that runs more often for longer texts does the same each time but the last one, whatever
/// the length is. Its numbers have to grow by the same step each time. A comparison ends the loop if its numbers are
/// equally far apart at the end for each length. All steps before are further away, on the same side.
fn repeats_evenly(runs: [&[Decision]; 3]) -> bool {
    let first = runs[0][0];
    if runs.iter().all(|run| run.iter().all(|step| *step == first)) {
        return true;
    }
    let [a, b, c] = runs.map(<[Decision]>::len);
    if a < 2 || b <= a || c <= b || b - a != c - b {
        return false;
    }
    if stays_apart(runs) {
        return true;
    }
    let below = |word: Word| Some(word.as_u128().filter(|&value| value < HUGE)? as i128);
    let number = |decision: &Decision| match (first, *decision) {
        (Decision::Memory(_, len), Decision::Memory(from, other)) if len == other => below(from),
        (Decision::Between(op, ..), Decision::Between(other, a, b)) if op == other => {
            Some(below(a)? - below(b)?)
        }
        _ => None,
    };
    let steps = |run: &[Decision]| run.iter().map(number).collect::<Option<Vec<i128>>>();
    let (Some(a), Some(b), Some(c)) = (steps(runs[0]), steps(runs[1]), steps(runs[2])) else {
        return false;
    };
    let step = a[1] - a[0];
    let is_even = |run: &[i128]| run.windows(2).all(|pair| pair[1] - pair[0] == step);
    if step == 0 || ![&a, &b, &c].iter().all(|run| is_even(run)) {
        return false;
    }
    let last = |run: &[i128]| run[run.len() - 1];
    match first {
        // Where it starts and ends has to grow evenly too, see `Regions`.
        Decision::Memory(..) => true,
        _ => {
            let before = last(&a) - step;
            last(&a) == last(&b) && last(&b) == last(&c) && before.signum() == -step.signum()
        }
    }
}

/// Whether three calls that get answers with these sizes, the ends and the middle of one word, decide the same as those
/// with all sizes between them.
pub(super) fn is_same_inside_a_word(lengths: [usize; 3], logs: [&Decided; 3]) -> bool {
    let [first, second, third] = logs;
    let [start, _, end] = lengths.map(|length| length as i128);
    let is_outside = |at: i128| at < start || at >= end;
    let mut regions = Regions::default();
    let mut is_same = |at: usize| {
        let [a, b, c] = logs.map(|log| log[at]);
        let three = [a.1, b.1, c.1];
        let turn = turn(lengths, three, true);
        a.0 == b.0
            && a.0 == c.0
            && turn.is_some_and(|at| at.is_none_or(is_outside))
            && regions.add(lengths, three, three).is_some()
    };
    first.len() == second.len()
        && first.len() == third.len()
        && (0..first.len()).all(&mut is_same)
        && regions.meetings().all(is_outside)
}

/// How far the two numbers of a comparison are apart. Those that have nothing to do with lengths are all the same.
fn distance(decision: Decision) -> Option<(u8, i128)> {
    let number = |word: Word| word.as_u128().filter(|&n| n < HUGE).unwrap_or(HUGE) as i128;
    match decision {
        Decision::Between(op, a, b) | Decision::Mixed(op, a, b) => {
            Some((op, number(a) - number(b)))
        }
        Decision::Uneven(..) | Decision::Memory(..) => None,
    }
}

/// How much closer together and how much further apart than for `usual` the numbers of each comparison can be if one
/// size is another one. `lines` holds three calls each whose size leaves the same rest, and `others` single ones.
pub(super) fn spread(
    usual: &Decided,
    lines: &[(Lengths, [Log; 3])],
    others: &[Log],
) -> Option<Vec<(i128, i128)>> {
    let of = |(at, (_, decision)): (usize, &(usize, Decision))| {
        let Some((_, base)) = distance(*decision) else {
            return Some((0, 0));
        };
        let (mut low, mut high) = (0, 0);
        let mut include = |distance: i128| {
            low = low.min(distance - base);
            high = high.max(distance - base);
        };
        for log in others {
            include(distance(log.get(at)?.1)?.1);
        }
        for (lengths, logs) in lines {
            let [a, b, c] = [&logs[0], &logs[1], &logs[2]].map(|log| log.get(at));
            let (a, b, c) = (a?.1, b?.1, c?.1);
            let values = [distance(a)?.1, distance(b)?.1, distance(c)?.1];
            let line = Line::through(*lengths, values)?;
            include(line.at(0)?);
            include(line.at(MAX_LENGTH)?);
        }
        Some((low, high))
    };
    usual.iter().enumerate().map(of).collect()
}

/// Whether two sizes or more change the numbers of one comparison, and some of them may change its result together.
/// Then trying one size at a time does not show it. `spreads` has an entry for each size.
pub(super) fn turns_together(usual: &Decided, spreads: &[Vec<(i128, i128)>]) -> bool {
    usual.iter().enumerate().any(|(at, (_, decision))| {
        let Some((op, mut low)) = distance(*decision) else {
            return false;
        };
        let mut high = low;
        let mut moving = 0;
        for (down, up) in spreads.iter().map(|spread| spread[at]) {
            moving += usize::from((down, up) != (0, 0));
            low = low.saturating_add(down);
            high = high.saturating_add(up);
        }
        moving > 1 && can_change(op, low, high)
    })
}

/// Whether the numbers of a comparison are in another order for these two calls, which only differ in the order of their
/// data. Then there is a call for which they are equal. The same goes for what does not grow evenly.
pub(super) fn swaps_numbers(usual: &Decided, other: &Decided) -> bool {
    let is_swapped = |(a, b): (Decision, Decision)| match (distance(a), distance(b)) {
        (Some((_, a)), Some((_, b))) => a.signum() != b.signum(),
        _ => a != b && !matches!((a, b), (Decision::Memory(..), Decision::Memory(..))),
    };
    usual.len() != other.len() || (usual.iter().zip(other)).any(|(a, b)| is_swapped((a.1, b.1)))
}

/// Whether some decision turns at no gap or a negative one. Data can lie further in front than usual, even in the head,
/// and no call here has it there.
pub(super) fn turns_in_front(lengths: [usize; 3], [first, second, third]: [&Decided; 3]) -> bool {
    let logs = first.iter().zip(second).zip(third);
    first.len() != second.len()
        || first.len() != third.len()
        || logs.into_iter().any(|((a, b), c)| {
            let at = turn(lengths, [a.1, b.1, c.1], false);
            at.flatten().is_some_and(|at| at <= 0)
        })
}

/// Whether something may be computed from the rest that a length leaves divided by 32, which differs between
/// these calls.
pub(super) fn depends_on_rest(some: &[(usize, Decision)], other: &[(usize, Decision)]) -> bool {
    let is_uneven = |decision: &Decision| matches!(decision, Decision::Uneven(..));
    (some.iter().zip(other)).any(|(a, b)| a != b && is_uneven(&a.1))
}

/// A number that grows evenly with a length: `(start + length * slope) / over`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Line {
    start: i128,
    slope: i128,
    over: i128,
}

impl Line {
    /// The line through `values` at `lengths`, if there is one. All constants from [`HUGE`] on count as that number, so
    /// what grows has to stay below it for every length: beyond, it could still be smaller than the constant.
    fn new(lengths: [usize; 3], values: [Word; 3]) -> Option<Self> {
        let is_constant = values[0] == values[1] && values[1] == values[2];
        let value = |word: Word| match word.as_u128().filter(|&value| value < HUGE) {
            Some(value) => Some(value as i128),
            None => is_constant.then_some(HUGE as i128),
        };
        let line = Self::through(
            lengths,
            [value(values[0])?, value(values[1])?, value(values[2])?],
        )?;
        let is_below = |length| line.at(length).is_some_and(|value| value < HUGE as i128);
        (is_constant || is_below(0) && is_below(MAX_LENGTH)).then_some(line)
    }

    fn through(lengths: [usize; 3], [a, b, c]: [i128; 3]) -> Option<Self> {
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

    fn at(self, length: i128) -> Option<i128> {
        let grown = self.slope.checked_mul(length)?.checked_add(self.start)?;
        Some(grown.div_euclid(self.over))
    }

    /// The last length at which this is not beyond zero.
    fn zero(self) -> Option<i128> {
        (self.slope != 0).then(|| (-self.start * self.slope.signum()).div_euclid(self.slope.abs()))
    }
}

/// Whether the result of `op` grows evenly with its operands, for lengths with the same rest.
fn is_even(op: u8, a: [Word; 3], b: [Word; 3], is_one_word: bool) -> bool {
    let is_constant = |x: [Word; 3]| x[0] == x[1] && x[1] == x[2];
    let grows_by_words = |x: [Word; 3]| {
        let rest = |word: Word| word.to_be_bytes()[31] % 32;
        is_one_word || rest(x[0]) == rest(x[1]) && rest(x[1]) == rest(x[2])
    };
    let is_mask = |mask: Word, grown: [Word; 3]| {
        let rest = Word::new(31);
        let cuts_nothing = is_low_mask(mask) && mask >= Word::new(u32::MAX.into());
        // Of numbers with the same rest, all of its bits are the same.
        let is_rest = mask == rest || mask < rest && !is_one_word;
        cuts_nothing || grows_by_words(grown) && (is_rest || inverted(mask) == rest)
    };
    let is_small = |(a, b): (Word, Word)| {
        let product = a.as_u128().zip(b.as_u128());
        product.is_some_and(|(a, b)| a.checked_mul(b).is_some_and(|product| product < HUGE))
    };
    match op {
        // Larger products wrap for some lengths.
        0x02 => (is_constant(a) || is_constant(b)) && a.into_iter().zip(b).all(is_small),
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
        turning_points(LENGTHS, false, 0, [&a, &b, &c])
    }

    #[test]
    fn a_comparison_turns_where_both_sides_are_equal() {
        let between = |f: fn(usize) -> usize, to: usize| {
            turns(move |length| Decision::Between(0x14, word(f(length)), word(to)))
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

    /// All constants from 2^100 on count as the same, so a number that gets there is not compared with one.
    #[test]
    fn a_number_that_reaches_the_largest_ones_is_not_followed() {
        let far = |start: u128, to: u128| {
            let number = move |length: usize| Word::new(start + length as u128);
            turns(move |length| Decision::Between(0x14, number(length), Word::new(to)))
        };
        assert_eq!(far(0, HUGE + 0x100), Some(vec![]));
        assert_eq!(far(HUGE - (1 << 26), HUGE + 0x100), Some(vec![]));
        for start in [HUGE - (1 << 25), HUGE - 0x800] {
            assert_eq!(far(start, HUGE + 0x100), None);
            // This constant is known, but a third number may be involved.
            assert_eq!(far(start, 7), None);
        }
        // The same if it shrinks, and is too large only for shorter lengths.
        let shrinking = |start: u128| {
            let number = move |length: usize| Word::new(start - length as u128);
            turns(move |length| Decision::Between(0x14, number(length), Word::new(HUGE + 7)))
        };
        assert_eq!(shrinking(HUGE - 1), Some(vec![]));
        assert_eq!(shrinking(HUGE + LENGTHS[0] as u128 - 1), None);
    }

    /// Whether a loop does the same in each round, if it decides this in round `n` of 3, 5, and 7.
    fn is_even_loop(decision: impl Fn(usize, u128) -> Decision) -> bool {
        let runs = [3, 5, 7].map(|rounds| -> Vec<Decision> {
            (0..rounds as u128).map(|n| decision(rounds, n)).collect()
        });
        repeats_evenly([&runs[0], &runs[1], &runs[2]])
    }

    #[test]
    fn a_number_behind_a_hash_does_not_wrap_in_a_loop() {
        let hash = |n: u128| {
            let mut bytes = [0x5a; 32];
            bytes[16..].copy_from_slice(&n.to_be_bytes());
            Word::from_be_bytes(bytes)
        };
        let (one, last) = (word(1), Word::from_be_bytes([0xff; 32]));
        // `slot + 1` is a comparison of 1 with the negated slot, see `Decision::Between`.
        assert!(is_even_loop(|_, n| Decision::Between(
            1,
            one,
            hash(1000 - n)
        )));
        assert!(is_even_loop(|_, n| Decision::Between(1, hash(n), last)));
        for (name, is_even) in [
            ("it reaches the other number", {
                is_even_loop(|_, n| Decision::Between(0x10, hash(n), hash(1000)))
            }),
            ("numbers wrap close to it", {
                let near = |n| Word::apply(0x03, last, Word::new(1000 - n)).unwrap();
                is_even_loop(|_, n| Decision::Between(1, one, near(n)))
            }),
            ("the steps grow", {
                is_even_loop(|_, n| Decision::Between(1, one, hash(n * n)))
            }),
            ("the steps are large", {
                is_even_loop(|_, n| Decision::Between(1, one, hash(n << 40)))
            }),
            ("it starts at another place for each length", {
                is_even_loop(|rounds, n| Decision::Between(1, one, hash(n + rounds as u128)))
            }),
            ("the other number moves as well", {
                is_even_loop(|_, n| Decision::Between(1, Word::new(n), hash(n)))
            }),
            ("half of the numbers are negative", {
                is_even_loop(|_, n| Decision::Between(0x12, one, hash(n)))
            }),
        ] {
            assert!(!is_even, "{name}");
        }
    }

    #[test]
    fn bytes_that_are_filled_up_turn_with_a_word() {
        let log = LENGTHS.map(|length| [(0, Decision::Between(0x14, word(length), word(65)))]);
        let found = turning_points(LENGTHS, true, 0, [&log[0], &log[1], &log[2]]).unwrap();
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

    /// The lengths to try if this memory is used, as address and number of bytes.
    fn turns_in_memory(uses: &[&dyn Fn(usize) -> (usize, usize)]) -> Option<Vec<usize>> {
        let logs = LENGTHS.map(|length| {
            let decision = |(place, using): (usize, &&dyn Fn(usize) -> (usize, usize))| {
                let (from, len) = using(length);
                (place, Decision::Memory(word(from), word(len)))
            };
            uses.iter().enumerate().map(decision).collect::<Vec<_>>()
        });
        turning_points(LENGTHS, false, 0, [&logs[0], &logs[1], &logs[2]])
    }

    #[test]
    fn a_text_that_grows_into_other_memory_is_tried_there() {
        // A text at 0x80 that the code copies, and the word behind it.
        let text = |length: usize| (0x80, length);
        let behind = |length: usize| (0x80 + length, 32);
        assert_eq!(turns_in_memory(&[&text, &behind]), Some(vec![0, 1]));
        // The first texts that reach a word far behind it, which is there for each of these lengths.
        let far = |_| (0x1080, 32);
        let expected = vec![0, 1, 0xfff, 0x1000, 0x1001];
        assert_eq!(turns_in_memory(&[&text, &far]), Some(expected));
        // Two texts that grow, but not by as much, and one of which is in front of the other for these lengths.
        let slower = |length: usize| (0x480 + length / 2, 32);
        let found = turns_in_memory(&[&text, &slower]).unwrap();
        assert!(
            [0x7ff, 0x800, 0x801].iter().all(|at| found.contains(at)),
            "{found:?}"
        );
        // What does not grow evenly is not understood.
        let uneven = |length: usize| (0x80, length * length);
        assert_eq!(turns_in_memory(&[&text, &uneven]), None);
    }

    #[test]
    fn a_word_of_an_answer_may_reach_other_memory() {
        let lengths = [1, 16, 31];
        let is_same = |uses: &[&dyn Fn(usize) -> (usize, usize)]| {
            let logs = lengths.map(|length| {
                let used = uses.iter().map(|using| using(length));
                let decisions =
                    used.map(|(from, len)| (7, Decision::Memory(word(from), word(len))));
                decisions.collect::<Vec<_>>()
            });
            is_same_inside_a_word(lengths, [&logs[0], &logs[1], &logs[2]])
        };
        let text = |length: usize| (0x80, length);
        assert!(is_same(&[&text, &|_| (0xa0, 32), &|_| (0x40, 32)]));
        assert!(!is_same(&[&text, &|_| (0x8a, 32)]));
    }

    #[test]
    fn calls_that_go_different_ways_are_not_compared() {
        let step = |pc| (pc, Decision::Between(0x14, word(1), word(2)));
        let (one, other, longer) = ([step(5)], [step(6)], [step(5), step(6)]);
        assert!(turning_points(LENGTHS, true, 0, [&one, &one, &one]).is_some());
        assert!(turning_points(LENGTHS, true, 0, [&one, &one, &other]).is_none());
        assert!(turning_points(LENGTHS, true, 0, [&one, &longer, &one]).is_none());
    }

    #[test]
    fn arguments_are_encoded_as_the_abi_says() {
        let encoded = |signature: &str, lengths: &[usize]| {
            let kind = super::super::SigKind::Function;
            let params = super::super::parse_signature(signature, kind)?.params;
            let mut sources = Sources::default();
            let mut lengths = lengths.iter().copied();
            let mut places = (std::iter::repeat(0), false);
            let data = encode(
                &params,
                &mut lengths,
                &mut places,
                &mut sources,
                &mut |_, _| None,
            )?;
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
