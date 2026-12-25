//! Abstract values as small numbers.
//!
//! A contract computes a few hundred different values, but an exploration keeps tens of thousands of
//! states with dozens of them each. States therefore hold a number per value: copying one is cheap, and
//! equal values have equal numbers.

use super::domain::AbsVal;
use super::word::Word;
use std::collections::{BTreeSet, HashMap};

/// Different values one exploration may tell apart. Hostile code can compute a new one with every
/// instruction, and compiled contracts stay below a thousand.
const MAX_VALUES: usize = 1 << 17;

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
    ids: HashMap<AbsVal, ValueId>,
    limit: usize,
    /// One bit per code address: whether a value with this number can act as a return address.
    return_pcs: Vec<u64>,
}

impl Values {
    pub(super) fn new(jumpdests: &BTreeSet<usize>) -> Self {
        Self::with_limit(jumpdests, MAX_VALUES)
    }

    pub(super) fn with_limit(jumpdests: &BTreeSet<usize>, limit: usize) -> Self {
        let words = jumpdests.last().map_or(0, |last| last / 64 + 1);
        let mut return_pcs = vec![0; words];
        for &pc in jumpdests {
            // These are overwhelmingly memory offsets and lengths.
            if pc > 0x04 && !matches!(pc, 0x20 | 0x40 | 0x60 | 0x80) {
                return_pcs[pc / 64] |= 1 << (pc % 64);
            }
        }
        Self {
            // In the order of the `ValueId` constants.
            stored: vec![
                AbsVal::Top,
                AbsVal::Varying,
                AbsVal::CallValue,
                AbsVal::CallValueIsZero,
            ],
            ids: HashMap::new(),
            limit,
            return_pcs,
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
            AbsVal::DeployConst(_) | AbsVal::Region(_) | AbsVal::Range(_) => {}
        }
        if let Some(&id) = self.ids.get(&value) {
            return id;
        }
        let next = u32::try_from(self.stored.len()).ok();
        let Some(next) = next.filter(|_| self.stored.len() < self.limit) else {
            return ValueId::VARYING;
        };
        self.stored.push(value);
        self.ids.insert(value, ValueId(next));
        ValueId(next)
    }

    pub(super) fn get(&self, id: ValueId) -> AbsVal {
        match id.as_inline() {
            Some(n) => AbsVal::from_u64(u64::from(n)),
            None => self.stored[id.0 as usize],
        }
    }

    pub(super) fn word(&self, id: ValueId) -> Option<Word> {
        self.get(id).as_word32()
    }

    /// A constant that is at least 2^248, which no address or number in ordinary code is.
    pub(super) fn long_word(&self, id: ValueId) -> Option<Word> {
        if id.as_inline().is_some() {
            return None;
        }
        self.word(id).filter(|w| w[0] != 0)
    }

    /// The value as a `JUMPDEST` that can act as a return address.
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
    pub(super) fn join(&mut self, a: ValueId, b: ValueId, range: bool) -> ValueId {
        if a == b {
            return a;
        }
        let joined = self.get(a).join(self.get(b), range);
        self.id(joined)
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
        let mut values = Values::new(&BTreeSet::new());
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
    fn a_full_table_claims_nothing_about_new_values() {
        let mut values = Values::with_limit(&BTreeSet::new(), 5);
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
        let mut values = Values::new(&jumpdests);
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
