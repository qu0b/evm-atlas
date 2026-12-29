//! Abstract values as small numbers.
//!
//! A contract computes a few hundred different values, but an exploration keeps tens of thousands of
//! states with dozens of them each. States therefore hold a number per value: copying one is cheap, and
//! equal values have equal numbers.

use super::domain::{AbsVal, Position, Region};
use super::hash::Seeded;
use super::word::{Word, keccak};
use std::collections::{BTreeSet, HashMap};
use std::rc::Rc;

/// Different values one exploration may tell apart. Hostile code can compute a new one with every
/// instruction, and compiled contracts stay below a thousand.
const MAX_VALUES: usize = 1 << 17;

/// Results of joins that are kept. Two states often differ in the same way in many words.
const RECENT_JOINS: usize = 256;

/// Different hashes of constants one exploration computes. Each takes as long as dozens of instructions, and limits
/// on instructions count it as one.
const MAX_HASHES: usize = 1 << 10;

/// Words of constants that are hashed at most.
pub(super) const HASHED_WORDS: usize = 4;

/// Marks a `ValueId` that is itself the constant.
const INLINE: u32 = 1 << 31;

/// Number of an `AbsVal` in `Values`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct ValueId(u32);

impl ValueId {
    pub(super) const TOP: Self = Self(0);
    pub(super) const VARYING: Self = Self(1);
    pub(super) const CALL_VALUE: Self = Self(2);
    const CALL_VALUE_IS_ZERO: Self = Self(3);
    /// The constant 0, see `inline`.
    pub(super) const ZERO: Self = Self(INLINE);

    pub(super) fn is_unknown(self) -> bool {
        self == Self::TOP || self == Self::VARYING
    }

    /// The constant `n`, if it has a number without being stored.
    fn inline(n: u64) -> Option<Self> {
        let n = u32::try_from(n).ok().filter(|n| n & INLINE == 0)?;
        Some(Self(n | INLINE))
    }

    fn as_inline(self) -> Option<u32> {
        (self.0 & INLINE != 0).then_some(self.0 & !INLINE)
    }
}

/// The values of one exploration.
pub(super) struct Values {
    stored: Vec<AbsVal>,
    ids: HashMap<AbsVal, ValueId, Seeded>,
    limit: usize,
    /// One bit per code address: whether a value with this number can act as a return address.
    return_pcs: Rc<[u64]>,
    /// Constants of at least 2^248 that tell contexts apart, and by `ValueId` whether it is one of them.
    literals: BTreeSet<Word>,
    is_literal: Vec<bool>,
    recent_joins: Vec<Option<Join>>,
    /// The hashes of the first bytes of some words, by these words and the number of bytes.
    hashes: HashMap<([ValueId; HASHED_WORDS], usize), ValueId, Seeded>,
}

/// The operands of `Values::join`, and its result.
type Join = ((ValueId, ValueId, bool), ValueId);

/// One bit per code address: whether a value with this number can act as a return address.
pub(super) fn return_pcs(jumpdests: &BTreeSet<usize>) -> Rc<[u64]> {
    let words = jumpdests.last().map_or(0, |last| last / 64 + 1);
    let mut return_pcs = vec![0; words];
    for &pc in jumpdests {
        // These are overwhelmingly memory offsets and lengths.
        if pc > 0x04 && !matches!(pc, 0x20 | 0x40 | 0x60 | 0x80) {
            return_pcs[pc / 64] |= 1 << (pc % 64);
        }
    }
    return_pcs.into()
}

impl Values {
    pub(super) fn new(return_pcs: Rc<[u64]>, literals: BTreeSet<Word>) -> Self {
        Self::with_limit(return_pcs, literals, MAX_VALUES)
    }

    pub(super) fn with_limit(
        return_pcs: Rc<[u64]>,
        literals: BTreeSet<Word>,
        limit: usize,
    ) -> Self {
        Self {
            // In the order of the `ValueId` constants.
            stored: vec![
                AbsVal::Top,
                AbsVal::Varying,
                AbsVal::CallValue,
                AbsVal::CallValueIsZero,
            ],
            ids: HashMap::default(),
            limit,
            return_pcs,
            literals,
            is_literal: vec![false; 4],
            recent_joins: vec![None; RECENT_JOINS],
            hashes: HashMap::default(),
        }
    }

    /// The number of `value`. When there are too many values, a new one becomes `Varying`, which claims
    /// nothing.
    pub(super) fn id(&mut self, value: AbsVal) -> ValueId {
        match value {
            AbsVal::Top => return ValueId::TOP,
            AbsVal::Varying => return ValueId::VARYING,
            AbsVal::CallValue => return ValueId::CALL_VALUE,
            AbsVal::CallValueIsZero => return ValueId::CALL_VALUE_IS_ZERO,
            AbsVal::Const(_) => {
                if let Some(id) = value.as_u64().and_then(ValueId::inline) {
                    return id;
                }
            }
            AbsVal::DeployConst(_)
            | AbsVal::Region(_)
            | AbsVal::Elements(_)
            | AbsVal::Range(_)
            | AbsVal::Loaded(_)
            | AbsVal::TableEntry(_) => {}
        }
        if let Some(&id) = self.ids.get(&value) {
            return id;
        }
        let next = u32::try_from(self.stored.len()).ok();
        let Some(next) = next.filter(|_| self.stored.len() < self.limit) else {
            return ValueId::VARYING;
        };
        self.stored.push(value);
        let word = value.as_word32();
        let is_literal = word.is_some_and(|w| w[0] != 0 && self.literals.contains(&w));
        self.is_literal.push(is_literal);
        self.ids.insert(value, ValueId(next));
        ValueId(next)
    }

    /// The number of what a `PUSH` with this immediate pushes, if it is short and small.
    pub(super) fn of_short_push(immediate: &[u8]) -> Option<ValueId> {
        let is_short = immediate.len() <= 4;
        let number = is_short.then(|| immediate.iter().fold(0, |n, &b| n << 8 | u64::from(b)));
        ValueId::inline(number?)
    }

    pub(super) fn get(&self, id: ValueId) -> AbsVal {
        match id.as_inline() {
            Some(n) => AbsVal::from_u64(u64::from(n)),
            None => self.stored[id.0 as usize],
        }
    }

    /// The value to compute with: a hash of constants is one itself, whatever is stored there.
    pub(super) fn number(&self, id: ValueId) -> AbsVal {
        match self.get(id) {
            AbsVal::Region(Region {
                position: Position::Start(hash),
                ..
            }) if !hash.is_unknown() => self.get(hash),
            value => value,
        }
    }

    /// The hash of the first `len` bytes of `words`, if all of them are constants, and unknown after too many others.
    /// A loop or a function that many others call hashes the same words again and again.
    pub(super) fn hash(&mut self, words: [ValueId; HASHED_WORDS], len: usize) -> ValueId {
        if let Some(&known) = self.hashes.get(&(words, len)) {
            return known;
        }
        let mut bytes = [0; 0x20 * HASHED_WORDS];
        let mut is_deploy_const = false;
        for (chunk, word) in bytes.chunks_mut(0x20).zip(words) {
            let value = self.number(word);
            let Some(word) = value.as_word32() else {
                return ValueId::TOP;
            };
            is_deploy_const |= matches!(value, AbsVal::DeployConst(_));
            chunk.copy_from_slice(&word);
        }
        if self.hashes.len() >= MAX_HASHES {
            return ValueId::TOP;
        }
        let hash = keccak(&[&bytes[..len]]);
        let hash = self.id(if is_deploy_const {
            AbsVal::DeployConst(hash)
        } else {
            AbsVal::Const(hash)
        });
        self.hashes.insert((words, len), hash);
        hash
    }

    pub(super) fn word(&self, id: ValueId) -> Option<Word> {
        self.get(id).as_word32()
    }

    pub(super) fn has_literals(&self) -> bool {
        !self.literals.is_empty()
    }

    /// The constant, if it is one of those that tell contexts apart.
    pub(super) fn literal(&self, id: ValueId) -> Option<Word> {
        let is_literal = id.as_inline().is_none() && self.is_literal[id.0 as usize];
        is_literal.then(|| self.word(id))?
    }

    /// The value as a `JUMPDEST` that can act as a return address.
    // Asked for every item of every state. Without `always`, whether it is inlined changes with other code.
    #[inline(always)]
    pub(super) fn return_pc(&self, id: ValueId) -> Option<u32> {
        let pc = match id.as_inline() {
            Some(n) => n,
            None if id.is_unknown() => return None,
            None => u32::try_from(self.get(id).as_u64()?).ok()?,
        };
        let bits = self.return_pcs.get(pc as usize / 64)?;
        (bits >> (pc % 64) & 1 == 1).then_some(pc)
    }

    /// `AbsVal::join` of two numbers.
    pub(super) fn join(&mut self, a: ValueId, b: ValueId, is_loop: bool) -> ValueId {
        if a == b {
            return a;
        }
        let at = (a.0 ^ b.0.rotate_left(5)) as usize % RECENT_JOINS;
        let operands = (a, b, is_loop);
        if let Some((known, joined)) = self.recent_joins[at]
            && known == operands
        {
            return joined;
        }
        let joined = self.get(a).join(self.get(b), is_loop);
        let joined = self.id(joined);
        self.recent_joins[at] = Some((operands, joined));
        joined
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn word(byte: u8) -> Word {
        [byte; 32]
    }

    #[test]
    fn equal_values_have_equal_numbers_and_read_back() {
        let mut values = Values::new(return_pcs(&BTreeSet::new()), BTreeSet::new());
        let numbers = [0, 1, 0x80, 0x7fff_ffff, 0x8000_0000, u64::MAX];
        let mut all: Vec<AbsVal> = numbers.map(AbsVal::from_u64).to_vec();
        all.extend(numbers.map(|n| AbsVal::DeployConst(AbsVal::from_u64(n).as_word32().unwrap())));
        all.extend([AbsVal::Const(word(1)), AbsVal::DeployConst(word(1))]);
        all.extend([AbsVal::CallValue, AbsVal::CallValueIsZero]);
        all.extend([AbsVal::Top, AbsVal::Varying]);
        all.extend([AbsVal::Top.at_most(7), AbsVal::Varying.at_most(7)]);
        let ids: Vec<ValueId> = all.iter().map(|&v| values.id(v)).collect();
        for (i, (&value, &id)) in all.iter().zip(&ids).enumerate() {
            assert_eq!(values.get(id), value);
            assert_eq!(values.id(value), id);
            assert_eq!(id.is_unknown(), value.is_unknown());
            assert!(!ids[..i].contains(&id), "{value:?} shares a number");
        }
    }

    #[test]
    fn a_short_push_has_the_number_of_its_constant() {
        let mut values = Values::new(return_pcs(&BTreeSet::new()), BTreeSet::new());
        let bytes = [0, 1, 0x7f, 0x80, 0xff];
        let mut immediates = vec![vec![]];
        for len in 1..=6 {
            immediates.extend(bytes.map(|first| [vec![first], vec![0x81; len - 1]].concat()));
        }
        let mut short = 0;
        for immediate in &immediates {
            let n = immediate.iter().fold(0, |n, &b| n << 8 | u64::from(b));
            if let Some(id) = Values::of_short_push(immediate) {
                assert_eq!(id, values.id(AbsVal::from_u64(n)), "{immediate:?}");
                short += 1;
            }
        }
        // Up to four bytes, but not 0x80 and 0xff in front of three others.
        assert_eq!(short, 1 + 4 * bytes.len() - 2);
    }

    #[test]
    fn hashes_are_computed_once_and_not_without_end() {
        let mut values = Values::new(return_pcs(&BTreeSet::new()), BTreeSet::new());
        let one_word = |id| [id, ValueId::ZERO, ValueId::ZERO, ValueId::ZERO];
        let numbers: Vec<_> = (0..=MAX_HASHES as u64)
            .map(|n| values.id(AbsVal::from_u64(n)))
            .collect();
        let hashes: Vec<_> = numbers
            .iter()
            .map(|&n| values.hash(one_word(n), 0x20))
            .collect();
        let (last, known) = hashes.split_last().expect("some hashes");
        for (n, &hash) in known.iter().enumerate() {
            let word = AbsVal::from_u64(n as u64).as_word32().unwrap();
            assert_eq!(values.word(hash), Some(keccak(&[&word])));
        }
        assert!(last.is_unknown(), "one too many");
        // Those that are known stay known.
        assert_eq!(values.hash(one_word(numbers[7]), 0x20), known[7]);

        let mut values = Values::new(return_pcs(&BTreeSet::new()), BTreeSet::new());
        let text = values.id(AbsVal::Const(word(0x41)));
        for len in [1, 5, 0x20, 0x21, 0x80] {
            let hash = values.hash([text; HASHED_WORDS], len);
            assert_eq!(
                values.get(hash),
                AbsVal::Const(keccak(&[&[0x41; 0x80][..len]]))
            );
        }
        // An immutable makes the hash one that only this deployment has.
        let immutable = values.id(AbsVal::DeployConst(word(0x41)));
        let hash = values.hash([text, immutable, text, text], 0x40);
        assert_eq!(
            values.get(hash),
            AbsVal::DeployConst(keccak(&[&[0x41; 0x40]]))
        );
        for unknown in [ValueId::TOP, ValueId::VARYING, ValueId::CALL_VALUE] {
            assert!(values.hash(one_word(unknown), 0x20).is_unknown());
        }
    }

    #[test]
    fn a_full_table_claims_nothing_about_new_values() {
        let mut values = Values::with_limit(return_pcs(&BTreeSet::new()), BTreeSet::new(), 5);
        let known = values.id(AbsVal::Const(word(1)));
        assert_eq!(values.id(AbsVal::Const(word(2))), ValueId::VARYING);
        assert_eq!(values.id(AbsVal::Const(word(1))), known);
        // What needs no entry is still exact.
        let small = values.id(AbsVal::from_u64(3));
        assert_eq!(values.get(small), AbsVal::from_u64(3));
        assert_eq!(values.id(AbsVal::CallValue), ValueId::CALL_VALUE);
    }

    #[test]
    fn return_addresses_are_jumpdests_that_are_no_memory_offsets() {
        let jumpdests = BTreeSet::from([0x03, 0x40, 0x41, 0x1234]);
        let mut values = Values::new(return_pcs(&jumpdests), BTreeSet::new());
        let is_return = |values: &mut Values, v: AbsVal| {
            let id = values.id(v);
            values.return_pc(id).is_some()
        };
        for n in [0x03, 0x40, 0x42, 0x1235, 0x1_0000_0041, u64::MAX] {
            assert!(!is_return(&mut values, AbsVal::from_u64(n)), "{n:#x}");
        }
        for n in [0x41, 0x1234] {
            let value = AbsVal::from_u64(n);
            let immutable = AbsVal::DeployConst(value.as_word32().unwrap());
            assert!(is_return(&mut values, value), "{n:#x}");
            assert!(is_return(&mut values, immutable), "{n:#x}");
        }
        assert!(!is_return(&mut values, AbsVal::Top.at_most(0x41)));
        assert!(!is_return(&mut values, AbsVal::CallValue));
    }
}
