//! How large a number can get.
//!
//! A loop could make its variable larger on every turn, so no limit of it seems to last. But a turn costs gas. A number
//! that starts small and only grows by small steps stays far below any hash, however long the loop runs: that is why
//! `sstore(add(keccak256(0, 32), i), 0)` with `i := add(i, 1)` stays in its variable, whatever the loop compares `i` with.
//!
//! This only holds for additions of small numbers. A number that a turn doubles, or adds to itself, reaches every slot after
//! a few hundred turns.

/// An upper limit, inclusive.
///
/// `COUNTED` is the limit of what was small once and has only grown by small steps since then. Adding another one does not
/// change that. After any other operation the limit is an exact number again, and larger than one to start counting from
/// unless the operation made the number small, like a mask.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Limit(u128);

/// The largest number to start counting from. No assumed limit of a stored number is larger.
const MAX_START: u128 = 1 << 96;
/// The largest step. An `ADD` costs 3 gas and gas is a number of 64 bits, so all steps of a transaction together are less
/// than 2^95.
const MAX_STEP: u128 = 1 << 32;

impl Limit {
    const COUNTED: Self = Self(1 << 97);

    /// A limit that was computed. One that happens to be `COUNTED` gets one more, so that it does not count as that.
    pub(super) fn exact(n: u128) -> Self {
        Self(if n == Self::COUNTED.0 { n + 1 } else { n })
    }

    /// The limit that [`Self::number`] was called on.
    pub(super) fn of_number(n: u128) -> Self {
        Self(n)
    }

    pub(super) fn number(self) -> u128 {
        self.0
    }

    /// The limit of the distance to `start`, for a number that is not below it.
    pub(super) fn behind(self, start: u128) -> Self {
        if self == Self::COUNTED {
            self
        } else {
            Self::exact(self.0.saturating_sub(start))
        }
    }

    /// The limit of the sum of two numbers.
    pub(super) fn plus(self, other: Self) -> Option<Self> {
        let is_step = |by: Self, to: Self| to == Self::COUNTED && by.0 <= MAX_STEP;
        if is_step(self, other) || is_step(other, self) {
            return Some(Self::COUNTED);
        }
        self.0.checked_add(other.0).map(Self::exact)
    }

    /// The limit of a number that has one of these on two ways, of which one may be a turn of a loop.
    pub(super) fn join(self, other: Self, is_loop: bool) -> Option<Self> {
        if self == other {
            return Some(self);
        }
        let may_count = |limit: Self| limit == Self::COUNTED || limit.0 <= MAX_START;
        let is_counted = is_loop || [self, other].contains(&Self::COUNTED);
        if is_counted && may_count(self) && may_count(other) {
            return Some(Self::COUNTED);
        }
        (!is_loop).then(|| Self::exact(self.0.max(other.0)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_small_steps_from_a_small_start_count() {
        let exact = Limit::exact;
        let counted = Limit::COUNTED;
        // Up to here, one may start to count. A loop then adds any number of small steps.
        for (a, b) in [(0, 1), (5, 0), (0, MAX_START), (MAX_START - 1, MAX_START)] {
            assert_eq!(exact(a).join(exact(b), true), Some(counted));
            assert_eq!(exact(a).join(exact(b), false), Some(exact(a.max(b))));
            assert_eq!(counted.join(exact(a), false), Some(counted));
            assert_eq!(exact(a).join(counted, true), Some(counted));
        }
        for by in [0, 1, MAX_STEP] {
            assert_eq!(counted.plus(exact(by)), Some(counted));
            assert_eq!(exact(by).plus(counted), Some(counted));
        }
        // A larger step, or what counts itself.
        for by in [exact(MAX_STEP + 1), exact(MAX_START), counted] {
            let sum = counted.plus(by).expect("less than 2^128");
            assert_eq!(sum.number(), counted.number() + by.number());
            assert_eq!(counted.join(sum, true), None);
            assert_eq!(counted.join(sum, false), Some(sum));
        }
        // A limit that does not change is one, however large it is.
        for n in [MAX_START + 1, counted.number(), u128::MAX] {
            assert_eq!(exact(n).join(exact(n), true), Some(exact(n)));
            assert_eq!(exact(n).join(exact(0), true), None);
        }
        assert_eq!(exact(u128::MAX).plus(exact(1)), None);
    }

    #[test]
    fn a_number_that_was_computed_never_counts() {
        let counted = Limit::COUNTED;
        let same = Limit::exact(counted.number());
        assert_eq!(same.number(), counted.number() + 1);
        let half = Limit::exact(counted.number() / 2);
        assert_ne!(half.plus(half), Some(counted));
        assert_ne!(
            half.join(Limit::exact(counted.number() - 1), false),
            Some(counted)
        );
        assert_ne!(
            counted.join(Limit::exact(MAX_START + 1), false),
            Some(counted)
        );
        assert_eq!(counted.behind(7), counted);
        assert_eq!(Limit::exact(9).behind(7), Limit::exact(2));
    }

    /// All steps of a transaction are not enough to pass the limit.
    #[test]
    fn gas_ends_every_loop_before_the_limit() {
        let additions = u128::from(u64::MAX) / 3;
        assert!(MAX_START + additions * MAX_STEP < Limit::COUNTED.number());
    }
}
