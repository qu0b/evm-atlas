//! Recovers `selector -> entry` by evaluating the dispatcher instead of matching its shape.
//!
//! The runtime is interpreted from PC 0 with everything concrete except the call environment. The
//! one symbolic input that matters is the selector `calldataload(0) >> 224`. A branch yields a
//! function only if taking it proves `selector == c`, so constants compared with anything else
//! (call value, code size, a return flag) never become selectors, however similar the code looks.
//!
//! Jump tables need no compiler-specific layout. Vyper >=0.3.10 hashes the selector into a small
//! index (`selector % n`, or `& (2^k - 1)`) and reads the jump target from a record in the code.
//! Evaluation forks over the possible indices, after which every offset, `CODECOPY`, and target is
//! concrete. Each fork keeps the assumption it made, so a constant that could not have reached
//! that table entry is rejected.
//!
//! Source code can test the selector too, typically `msg.sig == X` in a fallback, combined with
//! other conditions, kept left-aligned, or after a state change. No single branch proves such a
//! match, so the walk only collects the constants compared with the selector. Each is then decided
//! by running the call: it is a function if the call can succeed in a way that a call with an
//! unmatched selector cannot.
//!
//! Code that hides a function computes something from the selector first, `uint32(msg.sig) ^ KEY == X`.
//! Such a test is solved for the selector if only one passes. Everything else stays open: a report says
//! that no other call is accepted only if a call with any other selector fails whatever the tests that
//! could not be solved say, and if there was enough budget to find out.

use super::Effects;
use super::word::Word;
use crate::cfa::hash::Seeded;
use crate::cfg::ControlFlowGraph;
use crate::disasm::Instruction;
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque, hash_map};
use std::hash::{BuildHasher, Hash, Hasher, RandomState};
use std::ops::RangeInclusive;
use std::rc::Rc;
use std::sync::LazyLock;

/// Total instructions evaluated and table indices enumerated per contract. A dispatcher costs
/// about ten per selector, or a few dozen when it hashes.
const MAX_INSTRUCTIONS: usize = 50_000;
/// Total basic-block visits per contract.
const MAX_BLOCK_VISITS: usize = 4_096;
/// Largest selector-derived table index that is enumerated.
const MAX_FANOUT: u128 = 1_024;
/// Operand stack entries kept per path; deeper entries read as unknown. With 64, some functions of verified
/// contracts lose the return addresses below a long chain of calls. More than 128 gains nothing there.
const MAX_STACK: usize = 128;
/// Operations tracked on top of the raw selector (Vyper's densest hash uses three).
const MAX_HASH_STEPS: usize = 8;
/// Memory bytes tracked per path; the lowest addresses are kept.
const MAX_MEMORY_BYTES: usize = 1_024;
/// Leading bytes of a single write that are tracked. Dispatchers store words and short table
/// records, or copy the calldata and read the selector back.
const MAX_TRACKED_WRITE: usize = 64;
/// Instructions evaluated per function to decide whether it rejects a call value.
const MAX_VALUE_CHECK_INSTRUCTIONS: usize = 2_000;
/// Visits of one block with exact state, enough to return from shared helpers, before a loop is
/// summarized by forgetting the state.
const MAX_EXACT_VISITS: usize = 8;
/// Backward jumps on one path of the dispatcher walk to a place where it has been before, with the same way back, before
/// each further one is taken with its state forgotten. A loop over concrete values, such as copying a long constant, would
/// otherwise run until the budget is spent. Counting visits per block instead would also hit blocks that many functions
/// share, and counting all backward jumps a long chain of comparisons, which solc with `viaIR` may lay out from the end.
const MAX_EXACT_BACKWARD_JUMPS: u32 = 64;
/// How many tracked bytes of memory a path copies for the price of one instruction.
const COPIED_BYTES_PER_INSTRUCTION: usize = 4;
/// How many hash steps are evaluated for the price of one instruction.
const STEPS_PER_INSTRUCTION: usize = 128;

/// Instructions evaluated behind the first state change of an unmatched call. Here and in the next
/// budget, entering a block costs extra for the state that must be compared with earlier visits.
const MAX_LATE_INSTRUCTIONS: usize = 10_000;
/// Instructions from one question about the selector to the next, in the dispatcher of a compiler. A path that has asked so
/// recently is followed before any other.
const MAX_DISPATCHER_GAP: usize = 32;
/// Instructions evaluated per contract to run calls with a fixed selector.
const MAX_CALL_INSTRUCTIONS: usize = 50_000;
/// For the calls of all candidates together. A contract that hands unknown selectors to others compares them one after
/// the other, and each candidate goes through all comparisons in front of its own: 78 of them took 52,000.
const MAX_CANDIDATE_INSTRUCTIONS: usize = 200_000;
/// Instructions evaluated per contract to follow such calls on every way to the function they get to.
const MAX_WAYS_INSTRUCTIONS: usize = 100_000;
/// Instructions evaluated per contract to look for ways on which a call ends before it gets to its function.
const MAX_FRONT_INSTRUCTIONS: usize = 200_000;
/// Work to follow all paths of a function: instructions evaluated, and the size of the state for each
/// block entered. Every function is tried with the first limit before any is tried again with the next,
/// so large functions cannot use up what the others need. Of 42,000 functions of verified contracts,
/// 1.4% need more than the first limit, and seven more than the last.
pub(super) const BODY_WORK_LIMITS: [usize; 3] = [20_000, 100_000, 400_000];
/// Callers of the same code that pass different constants are told apart, up to so many. All others share one frame.
/// Without a limit, a function that calls itself with one less each time would be followed for each number.
const MAX_VARIANTS: usize = 8;
/// Limits on the same two walks for all functions of a contract together. Entering a block costs extra
/// for its state. Of 5,441 deployed contracts, none needs more than 29,000 for value checks.
const MAX_CONTRACT_VALUE_CHECK_WORK: usize = 200_000;
const MAX_CONTRACT_BODY_WORK: usize = 4_000_000;

const SELECTOR_SHIFT: Word = Word::new(224);
/// `selector << 224`, the value of `msg.sig`.
const LEFT_ALIGN: HashStep = HashStep {
    op: 0x1b,
    constant: SELECTOR_SHIFT,
    constant_on_top: true,
};

/// A function found by the dispatcher walk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Entry {
    pub(super) pc: usize,
    /// Every path to `pc` has already reverted on `CALLVALUE != 0`.
    pub(super) value_rejected: bool,
    /// `pc` came from a jump-table record. The value check then sits in the shared table code,
    /// driven by a bit of the record, so `value_rejected` is exact in both directions.
    pub(super) from_table: bool,
    /// The selector was tested by source code or behind a state change, so `pc` may be in the
    /// middle of a function and return to code that is not reachable from `pc` alone.
    pub(super) in_source: bool,
    /// What a call of the function can do with chain state on its way to `pc`, or where it ends before that.
    pub(super) before: Effects,
    /// A call of the function can take a value without getting to `pc`.
    pub(super) takes_value_elsewhere: bool,
}

#[derive(Debug, Clone, Default)]
pub(super) struct Dispatcher {
    pub(super) entries: BTreeMap<[u8; 4], Entry>,
    /// Blocks of the compiler's dispatcher whose outgoing edge depends on the selector.
    pub(super) blocks: BTreeSet<usize>,
    /// Blocks of source code whose outgoing edge depends on the selector.
    pub(super) source_blocks: BTreeSet<usize>,
    /// A call that matches no selector can do something other than revert.
    pub(super) accepts_unmatched_calls: bool,
    /// The walk ended early, and a path that was left can still ask for the selector. So functions may be missing.
    pub(super) is_cut: bool,
    /// Where a binary search splits the selectors in two: the lowest one on each upper side.
    halves: BTreeSet<u32>,
}

/// One operation applied to the selector: `op(constant, x)` or `op(x, constant)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct HashStep {
    op: u8,
    constant: Word,
    constant_on_top: bool,
}

/// A value computed from the selector and constants only. No steps means the selector itself.
///
/// States hold many of these and are looked up at every block, so the digest is taken only once.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SelectorHash {
    digest: u64,
    steps: Rc<[HashStep]>,
}

impl FromIterator<HashStep> for SelectorHash {
    fn from_iter<I: IntoIterator<Item = HashStep>>(steps: I) -> Self {
        let steps: Rc<[HashStep]> = steps.into_iter().collect();
        Self {
            digest: keyed_hash(&steps),
            steps,
        }
    }
}

impl Hash for SelectorHash {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.digest.hash(state);
    }
}

impl std::ops::Deref for SelectorHash {
    type Target = [HashStep];

    fn deref(&self) -> &[HashStep] {
        &self.steps
    }
}

/// A hash that stands for `value`. Every process draws the key. Whoever knew it could write a contract with two states of
/// the same digest, and the walks would take the second for the first, and not see what it leads to.
///
/// [`Seeded`] is cheaper, but not good enough: in an XOR of its hashes, two bytes at two addresses often cancel out.
fn keyed_hash(value: impl Hash) -> u64 {
    static KEY: LazyLock<RandomState> = LazyLock::new(RandomState::new);
    KEY.hash_one(value)
}

/// The four selector bytes at the top of a word.
fn selector_mask() -> Word {
    left_align(Word::new(u32::MAX.into()))
}

fn left_align(word: Word) -> Word {
    Word::apply(LEFT_ALIGN.op, LEFT_ALIGN.constant, word).unwrap_or(Word::ZERO)
}

/// Whether `op` with this constant operand moves the top four bytes of a word to the bottom.
fn is_shift_down(op: u8, constant: Word, constant_on_top: bool) -> bool {
    match op {
        0x1c => constant_on_top && constant == SELECTOR_SHIFT,
        0x04 => !constant_on_top && constant == left_align(Word::ONE),
        _ => false,
    }
}

/// What makes `SHR(constant, head)` or `BYTE(constant, head)` from the selector, for the first word of the calldata, if
/// only the selector is in the result. Small contracts compare its first byte before the rest.
fn first_bytes(op: u8, constant: Word) -> Option<SelectorHash> {
    let step = |op, constant: usize| HashStep {
        op,
        constant: Word::new(constant as u128),
        constant_on_top: true,
    };
    match (op, constant.as_usize()?) {
        (0x1c, by @ 225..256) => Some(SelectorHash::from_iter([step(0x1c, by - 224)])),
        (0x1a, at @ 0..4) => {
            let steps = [step(0x1c, 24 - 8 * at), step(0x16, 0xff)];
            Some(SelectorHash::from_iter(steps))
        }
        _ => None,
    }
}

/// A number that `hash` turns into `result`, if any does. `None` if it has a step that cannot be taken back.
fn invert(hash: &[HashStep], result: Word) -> Option<Word> {
    hash.iter().rev().try_fold(result, |result, step| {
        let constant = step.constant;
        match (step.op, step.constant_on_top) {
            (0x18, _) => Word::apply(0x18, result, constant),
            (0x01, _) => Word::apply(0x03, result, constant),
            (0x03, true) => Word::apply(0x03, constant, result),
            (0x03, false) => Word::apply(0x01, result, constant),
            (0x02, _) => Some(result.unmultiply(constant)),
            (0x1b, true) => Word::apply(0x1c, constant, result),
            (0x16, _) if is_low_mask(constant) => Some(result),
            _ => None,
        }
    })
}

/// Whether this mask keeps all low bits up to some place, and none above it.
fn is_low_mask(mask: Word) -> bool {
    let above = Word::apply(0x01, mask, Word::ONE);
    above.and_then(|above| Word::apply(0x16, mask, above)) == Some(Word::ZERO)
}

/// All bits that can be set in a value computed like this.
fn occupied(hash: &[HashStep]) -> Option<Word> {
    let selector = Word::new(u32::MAX.into());
    hash.iter().try_fold(selector, |bits, step| {
        match (step.op, step.constant_on_top) {
            (0x17 | 0x18, _) => Word::apply(0x17, bits, step.constant),
            (0x16, _) => Word::apply(0x16, bits, step.constant),
            (0x1b | 0x1c, true) => Word::apply(step.op, step.constant, bits),
            _ => None,
        }
    })
}

/// All selectors with the same lowest bits as one of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Solutions {
    lowest: u32,
    /// How many bits they have in common, 32 if there is only one.
    common_bits: u32,
}

impl Solutions {
    /// Those in `range`, in ascending order.
    fn within(self, range: RangeInclusive<u32>) -> impl Iterator<Item = u32> {
        let step = 1u64 << self.common_bits;
        let (lowest, start) = (u64::from(self.lowest), u64::from(*range.start()));
        let first = lowest + start.saturating_sub(lowest).div_ceil(step) * step;
        (0..)
            .map(move |n| first + n * step)
            .map_while(move |s| u32::try_from(s).ok().filter(|s| s <= range.end()))
    }

    /// Those that calldata of `len` bytes can read as: all bits behind it are zero.
    fn of_few_bytes(self, len: u8) -> Option<Self> {
        let zeros = 32 - 8 * u32::from(len);
        if self.common_bits < zeros {
            let all = Self {
                lowest: 0,
                common_bits: zeros,
            };
            return (self.lowest == 0).then_some(all);
        }
        (self.lowest.trailing_zeros() >= zeros).then_some(self)
    }

    /// The only one in `range`.
    fn only(self, range: RangeInclusive<u32>) -> Option<u32> {
        let mut found = self.within(range);
        found.next().filter(|_| found.next().is_none())
    }
}

/// The selectors that `hash` turns into `result`, or that there is none. `None` if it has a step that cannot be
/// taken back.
///
/// No step that [`invert`] takes back mixes a bit into lower ones. So how far up two numbers have the same bits
/// changes by the same amount for all of them, and those with the same result are the ones that have their lowest
/// bits in common.
fn solve(hash: &[HashStep], result: Word) -> Option<Option<Solutions>> {
    let selector = invert(hash, result)?.low_u32();
    let gives_result = |selector| Some(eval_hash(hash, selector)? == result);
    if !gives_result(selector)? {
        return Some(None);
    }
    // The lowest bit that makes no difference. None above it does either.
    let (mut common_bits, mut free) = (0, 32);
    if !gives_result(selector ^ 1 << 31)? {
        common_bits = 32;
    }
    while common_bits < free {
        let middle = (common_bits + free) / 2;
        if gives_result(selector ^ 1 << middle)? {
            free = middle;
        } else {
            common_bits = middle + 1;
        }
    }
    let lowest = selector & 1u32.checked_shl(common_bits).unwrap_or(0).wrapping_sub(1);
    Some(Some(Solutions {
        lowest,
        common_bits,
    }))
}

fn eval_hash(hash: &[HashStep], selector: u32) -> Option<Word> {
    hash.iter().try_fold(Word::new(selector.into()), |x, step| {
        if step.constant_on_top {
            Word::apply(step.op, step.constant, x)
        } else {
            Word::apply(step.op, x, step.constant)
        }
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Predicate {
    /// `op(hash(selector), constant)` for `op` in `EQ`, `LT`, `GT`.
    Selector {
        hash: SelectorHash,
        op: u8,
        constant: Word,
        /// The constant was read from the contract's own code (a table record).
        from_code: bool,
    },
    ValueIsZero,
    /// The call has less than four bytes, so it calls no function.
    IsShort,
}

impl Predicate {
    /// `hash(selector) == constant`. What is added to both sides, or taken from both, is left out: then a test of
    /// the selector itself looks the same however it is written.
    fn equals(mut hash: SelectorHash, mut constant: Word, from_code: bool) -> Self {
        let mut steps = &hash[..];
        while let Some((last, before)) = steps.split_last()
            && matches!(last.op, 0x01 | 0x03 | 0x18)
            && let Some(other) = invert(&[*last], constant)
        {
            constant = other;
            steps = before;
        }
        // Copying the steps and taking their digest is most of the work here, so it is done once.
        if steps.len() < hash.len() {
            hash = steps.iter().copied().collect();
        }
        Self::Selector {
            hash,
            op: 0x14,
            constant,
            from_code,
        }
    }

    /// The selectors for which this holds, or that it holds for none, if it is an equality test that can
    /// be solved.
    fn solutions(&self) -> Option<Option<Solutions>> {
        match self {
            Self::Selector {
                hash,
                op: 0x14,
                constant,
                from_code: false,
            } => solve(hash, *constant),
            _ => None,
        }
    }

    /// The only selector for which this holds.
    fn selector(&self) -> Option<u32> {
        self.solutions()??.only(0..=u32::MAX)
    }

    /// The lowest selector on the upper side of this comparison, if it splits the selectors in two.
    fn upper_side(&self) -> Option<u32> {
        let Self::Selector {
            hash,
            op: op @ (0x10 | 0x11),
            constant,
            ..
        } = self
        else {
            return None;
        };
        let (selector, is_exact) = match &**hash {
            [] => (*constant, true),
            [LEFT_ALIGN] => {
                let selector = Word::apply(0x1c, SELECTOR_SHIFT, *constant)?;
                (selector, left_align(selector) == *constant)
            }
            _ => return None,
        };
        let is_below = *op == 0x11 || !is_exact;
        u32::try_from(selector.as_u128()? + u128::from(is_below)).ok()
    }

    /// Whether this holds for a call with `selector`, if that decides it.
    fn holds_for(&self, selector: u32) -> Option<bool> {
        let Self::Selector {
            hash, op, constant, ..
        } = self
        else {
            return None;
        };
        let value = eval_hash(hash, selector)?;
        Word::apply(*op, value, *constant).map(|word| word != Word::ZERO)
    }
}

/// A stack value whose truthiness decides `predicate`, at least in one direction.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Condition {
    predicate: Predicate,
    if_nonzero: Option<bool>,
    if_zero: Option<bool>,
    /// Joined with a check of the call value: `Some(true)` if a nonzero word shows that no value was sent,
    /// `Some(false)` if a zero does.
    no_value_if: Option<bool>,
    /// The value itself, if it is the difference of the compared numbers. Code can go on with it:
    /// `(msg.sig ^ KEY) & mask == X`.
    number: Option<SelectorHash>,
}

impl Condition {
    /// What says `is_nonzero` in every call with a selector.
    fn unless_short(is_nonzero: bool) -> Self {
        Self {
            predicate: Predicate::IsShort,
            if_nonzero: (!is_nonzero).then_some(true),
            if_zero: is_nonzero.then_some(true),
            no_value_if: None,
            number: None,
        }
    }

    /// Whether the predicate holds, if the word turns out to be nonzero or not.
    fn implies(&self, is_nonzero: bool) -> Option<bool> {
        if is_nonzero {
            self.if_nonzero
        } else {
            self.if_zero
        }
    }

    /// Whether a word that is nonzero or not shows that no value was sent.
    fn excludes_value(&self, is_nonzero: bool) -> bool {
        self.no_value_if == Some(is_nonzero)
            || self.predicate == Predicate::ValueIsZero && self.implies(is_nonzero) == Some(true)
    }

    /// `AND` or `OR` of two conditions. A nonzero `AND` needs both operands nonzero, a zero `OR` both zero, so
    /// on that side both say something, and on the other side neither does.
    fn join(op: u8, x: Self, y: Self) -> Value {
        let side = op == 0x16;
        let excludes_value = x.excludes_value(side) || y.excludes_value(side);
        // Only one predicate can be tracked besides the call value: the one that can prove a selector match, or
        // else one about the selector.
        let rank = |c: &Self| match c.predicate {
            Predicate::Selector { op: 0x14, .. } if c.implies(side) == Some(true) => 3,
            Predicate::Selector { .. } => 2,
            Predicate::ValueIsZero => 1,
            Predicate::IsShort => 0,
        };
        let mut kept = if rank(&y) > rank(&x) { y } else { x };
        // The one that is kept may be about the value and still not show this: `msg.value & x` can be zero for any.
        if excludes_value && !kept.excludes_value(side) {
            kept.no_value_if = Some(side);
        }
        weaken(op, kept)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Value {
    Const {
        word: Word,
        from_code: bool,
    },
    /// A word whose top four bytes are `calldata[0..4]`.
    CalldataHead,
    Selector(SelectorHash),
    Condition(Rc<Condition>),
    /// The calldata size of a call with a selector: at least four.
    CallSize,
    /// The calldata size of any call. Only told apart from `Unknown` in the walk of the dispatcher.
    AnyCallSize,
    /// What the call or creation at `pc` returned when it last ran, or whether that `is_zero`. Only told
    /// apart from `Unknown` inside functions.
    Returned {
        pc: usize,
        is_zero: Option<bool>,
    },
    Unknown,
}

impl Value {
    const ZERO: Self = Self::constant(Word::ZERO);

    const fn constant(word: Word) -> Self {
        Self::Const {
            word,
            from_code: false,
        }
    }

    fn as_word(&self) -> Option<Word> {
        match self {
            Self::Const { word, .. } => Some(*word),
            _ => None,
        }
    }

    fn is_from_code(&self) -> bool {
        matches!(
            self,
            Self::Const {
                from_code: true,
                ..
            }
        )
    }

    /// Whether the sign bit is known to be zero.
    fn is_positive(&self) -> bool {
        let bits = match self {
            Self::Const { word, .. } => Some(*word),
            Self::Selector(hash) => occupied(hash),
            _ => None,
        };
        bits.and_then(|bits| Word::apply(0x1c, Word::new(255), bits)) == Some(Word::ZERO)
    }

    fn as_usize(&self) -> Option<usize> {
        self.as_word().and_then(Word::as_usize)
    }

    fn call_value() -> Self {
        Self::Condition(Rc::new(Condition {
            predicate: Predicate::ValueIsZero,
            if_nonzero: Some(false),
            if_zero: Some(true),
            no_value_if: None,
            number: None,
        }))
    }

    /// What learning whether this value is zero says about the selector or the call value.
    fn as_condition(&self) -> Option<Condition> {
        match self {
            Self::Condition(condition) => Some(condition.as_ref().clone()),
            Self::Selector(hash) => Some(Condition {
                predicate: Predicate::equals(hash.clone(), Word::ZERO, false),
                if_nonzero: Some(false),
                if_zero: Some(true),
                no_value_if: None,
                number: Some(hash.clone()),
            }),
            Self::AnyCallSize => Some(Condition::unless_short(true)),
            _ => None,
        }
    }
}

impl Value {
    /// Whether a `JUMPI` on this value can be `taken` in a call for which `holds` tells what is known, and if
    /// so, whether that proves the call value to be zero.
    fn outcome(&self, taken: bool, holds: impl Fn(&Predicate) -> Option<bool>) -> Option<bool> {
        if let Some(word) = self.as_word() {
            return (taken == (word != Word::ZERO)).then_some(false);
        }
        if *self == Self::CallSize {
            return taken.then_some(false);
        }
        let Some(condition) = self.as_condition() else {
            return Some(false);
        };
        let excludes_value = condition.excludes_value(taken);
        if condition.predicate == Predicate::ValueIsZero {
            return Some(excludes_value);
        }
        let (implied, holds) = (condition.implies(taken), holds(&condition.predicate));
        (implied.is_none() || holds.is_none() || implied == holds).then_some(excludes_value)
    }
}

/// `op(a, b)` with `a` on top of the stack.
fn binary(op: u8, a: Value, b: Value) -> Value {
    if let (Some(x), Some(y)) = (a.as_word(), b.as_word()) {
        return Word::apply(op, x, y).map_or(Value::Unknown, |word| Value::Const {
            word,
            from_code: a.is_from_code() || b.is_from_code(),
        });
    }
    if let (0x16 | 0x17, Some(x), Some(y)) = (op, a.as_condition(), b.as_condition()) {
        return Condition::join(op, x, y);
    }
    if let Some(known) = compare_call_size(op, &a, &b) {
        return if [&a, &b].contains(&&Value::AnyCallSize) {
            Value::Condition(Rc::new(Condition::unless_short(known)))
        } else {
            Value::constant(Word::from_bool(known))
        };
    }
    let (constant, other, constant_on_top) = match (&a, &b) {
        (Value::Const { word, .. }, _) => (Some(*word), &b, true),
        (_, Value::Const { word, .. }) => (Some(*word), &a, false),
        (Value::Condition(_), _) => (None, &a, false),
        _ => (None, &b, true),
    };
    let number = match other {
        Value::Condition(condition) if constant.is_some() => condition.number.clone(),
        _ => None,
    };
    let number = number.map(Value::Selector);
    let other = number.as_ref().unwrap_or(other);
    if let Some(word) = constant {
        match (op, word) {
            // Absorbing and identity elements hold for any operand, known or not.
            (0x02 | 0x16, Word::ZERO) => return Value::ZERO,
            (0x01 | 0x17 | 0x18, Word::ZERO) | (0x02, Word::ONE) => return other.clone(),
            (0x03, Word::ZERO) if !constant_on_top => return other.clone(),
            (0x14, Word::ZERO) => return is_zero(other),
            _ => {}
        }
        // `x > 0` is nonzero exactly when `x` is, and `x < 1` when `x` is not.
        if matches!(other, Value::Condition(_) | Value::Selector(_)) {
            match (op, word, constant_on_top) {
                (0x11, Word::ZERO, false) | (0x10, Word::ZERO, true) => {
                    return is_zero(&is_zero(other));
                }
                (0x10, Word::ONE, false) | (0x11, Word::ONE, true) => return is_zero(other),
                _ => {}
            }
        }
        match other {
            Value::CalldataHead => {
                if is_shift_down(op, word, constant_on_top) {
                    return Value::Selector(SelectorHash::from_iter([]));
                }
                if op == 0x16 && word == selector_mask() {
                    return Value::Selector(SelectorHash::from_iter([LEFT_ALIGN]));
                }
                if constant_on_top && let Some(steps) = first_bytes(op, word) {
                    return Value::Selector(steps);
                }
                // The whole word equals `selector || 0..0`: the arguments decide as well.
                if matches!(op, 0x14 | 0x03 | 0x18)
                    && Word::apply(0x16, word, selector_mask()) == Some(word)
                {
                    let equal = Some(true);
                    return Value::Condition(Rc::new(Condition {
                        predicate: Predicate::Selector {
                            hash: SelectorHash::from_iter([LEFT_ALIGN]),
                            op: 0x14,
                            constant: word,
                            from_code: a.is_from_code() || b.is_from_code(),
                        },
                        if_nonzero: equal.filter(|_| op == 0x14),
                        if_zero: equal.filter(|_| op != 0x14),
                        no_value_if: None,
                        number: None,
                    }));
                }
                if let Some((op, selector)) = compare_head(op, word, constant_on_top) {
                    return Value::Condition(Rc::new(Condition {
                        predicate: Predicate::Selector {
                            hash: SelectorHash::from_iter([]),
                            op,
                            constant: selector,
                            from_code: a.is_from_code() || b.is_from_code(),
                        },
                        if_nonzero: Some(true),
                        if_zero: Some(false),
                        no_value_if: None,
                        number: None,
                    }));
                }
            }
            Value::Selector(hash) => {
                // `XOR`/`SUB` are zero exactly when both sides are equal. solc folds the `SUB` of a
                // constant into the `ADD` of its negation, so the selector itself is not in the code.
                let comparison = match (op, constant_on_top) {
                    (0x14 | 0x01 | 0x03 | 0x18, _) => Some(0x14),
                    (0x10, false) | (0x11, true) => Some(0x10),
                    (0x11, false) | (0x10, true) => Some(0x11),
                    _ => None,
                };
                let step = HashStep {
                    op,
                    constant: word,
                    constant_on_top,
                };
                let next = || hash.iter().copied().chain([step]).collect();
                if let Some(comparison) = comparison {
                    let from_code = a.is_from_code() || b.is_from_code();
                    let is_difference = matches!(op, 0x01 | 0x03 | 0x18);
                    let word = if op == 0x01 {
                        Word::apply(0x03, Word::ZERO, word).unwrap_or(word)
                    } else {
                        word
                    };
                    return Value::Condition(Rc::new(Condition {
                        predicate: if comparison == 0x14 {
                            Predicate::equals(hash.clone(), word, from_code)
                        } else {
                            Predicate::Selector {
                                hash: hash.clone(),
                                op: comparison,
                                constant: word,
                                from_code,
                            }
                        },
                        if_nonzero: Some(!is_difference),
                        if_zero: Some(is_difference),
                        no_value_if: None,
                        number: (is_difference && !from_code && hash.len() < MAX_HASH_STEPS)
                            .then(next),
                    }));
                }
                // Only 32 bits can be set, so the compiler's cleanup masks change nothing.
                if op == 0x16
                    && occupied(hash)
                        .is_some_and(|bits| Word::apply(0x16, word, bits) == Some(bits))
                {
                    return other.clone();
                }
                if **hash == [LEFT_ALIGN] && is_shift_down(op, word, constant_on_top) {
                    return Value::Selector(SelectorHash::from_iter([]));
                }
                if hash.is_empty() && op == 0x02 && word == left_align(Word::ONE) {
                    return Value::Selector(SelectorHash::from_iter([LEFT_ALIGN]));
                }
                if hash.len() < MAX_HASH_STEPS {
                    return Value::Selector(next());
                }
            }
            _ => {}
        }
    }
    match (op, other) {
        (0x16 | 0x17, Value::Condition(condition)) => weaken(op, condition.as_ref().clone()),
        _ => Value::Unknown,
    }
}

/// `LT` or `GT` of the selector with a number, if that is the same as comparing the first word of the calldata
/// with `constant`. Behind the selector are the arguments. They make no difference if the constant goes on with
/// zeros there and the word has to be less, or with ones and it has to be greater.
fn compare_head(op: u8, constant: Word, constant_on_top: bool) -> Option<(u8, Word)> {
    let selector = Word::apply(0x1c, SELECTOR_SHIFT, constant)?;
    let rest = Word::apply(0x18, constant, left_align(selector))?;
    let (op, needed) = match (op, constant_on_top) {
        (0x10, false) | (0x11, true) => (0x10, Word::ZERO),
        (0x11, false) | (0x10, true) => {
            (0x11, Word::apply(0x03, left_align(Word::ONE), Word::ONE)?)
        }
        _ => return None,
    };
    (rest == needed).then_some((op, selector))
}

/// Comparisons of the calldata size with a constant that any calldata of at least four bytes decides.
fn compare_call_size(op: u8, a: &Value, b: &Value) -> Option<bool> {
    let is_size = |value: &Value| matches!(value, Value::CallSize | Value::AnyCallSize);
    let (op, constant) = match (op, a, b) {
        (_, size, c) if is_size(size) => (op, c.as_word()?),
        // `c < size` is `size > c`.
        (0x10 | 0x11, c, size) if is_size(size) => (op ^ 1, c.as_word()?),
        (_, c, size) if is_size(size) => (op, c.as_word()?),
        _ => return None,
    };
    let four = Word::new(4);
    match op {
        0x10 => (constant <= four).then_some(false),
        0x11 => (constant < four).then_some(true),
        0x14 => (constant < four).then_some(false),
        _ => None,
    }
}

/// `AND`/`OR` of a condition with an unrelated value keeps one direction only: a nonzero `AND`
/// needs both operands nonzero, a zero `OR` needs both operands zero.
fn weaken(op: u8, mut condition: Condition) -> Value {
    let side = op == 0x16;
    condition.number = None;
    condition.no_value_if = condition.no_value_if.filter(|&shown| shown == side);
    if side {
        condition.if_zero = None;
    } else {
        condition.if_nonzero = None;
    }
    Value::Condition(Rc::new(condition))
}

fn is_zero(value: &Value) -> Value {
    if let Some(word) = value.as_word() {
        return Value::constant(Word::from_bool(word == Word::ZERO));
    }
    if *value == Value::CallSize {
        return Value::ZERO;
    }
    if let Value::Returned { pc, is_zero } = *value {
        let is_zero = Some(is_zero != Some(true));
        return Value::Returned { pc, is_zero };
    }
    value.as_condition().map_or(Value::Unknown, |c| {
        Value::Condition(Rc::new(Condition {
            if_nonzero: c.if_zero,
            if_zero: c.if_nonzero,
            no_value_if: c.no_value_if.map(|shown| !shown),
            predicate: c.predicate,
            number: None,
        }))
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Byte {
    Const {
        byte: u8,
        from_code: bool,
    },
    /// Byte `index` of `calldata[0..4]`.
    Calldata(u8),
    /// Byte `index` of a stored value that is not a constant.
    Of(Value, u8),
    Unknown,
}

const ZERO_BYTE: Byte = Byte::Const {
    byte: 0,
    from_code: false,
};

/// Memory contents that keep their hash up to date. Every block entry looks up the state of its
/// path, and most blocks leave the memory alone.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Contents {
    bytes: BTreeMap<usize, Byte>,
    /// XOR of the hashes of all entries.
    digest: u64,
}

impl Contents {
    fn set(&mut self, at: usize, byte: Option<Byte>) {
        let old = match byte {
            Some(byte) => {
                self.digest ^= keyed_hash((at, &byte));
                self.bytes.insert(at, byte)
            }
            None => self.bytes.remove(&at),
        };
        if let Some(old) = old {
            self.digest ^= keyed_hash((at, &old));
        }
    }

    fn retain(&mut self, keep: impl Fn(usize, &Byte) -> bool) {
        let digest = &mut self.digest;
        self.bytes.retain(|&at, byte| {
            let kept = keep(at, byte);
            if !kept {
                *digest ^= keyed_hash((at, byte));
            }
            kept
        });
    }
}

impl Hash for Contents {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.digest.hash(state);
    }
}

/// Copy-on-write memory, so forking a path is cheap.
///
/// It is sparse because solc's via-IR pipeline moves variables that do not fit the stack, the
/// dispatcher's included, to fixed addresses above `0x80`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Memory {
    /// Bytes that differ from what an unwritten address reads as.
    contents: Rc<Contents>,
    /// Unwritten addresses read as zero below this and as unknown from here on.
    unknown_from: usize,
}

impl Memory {
    fn new() -> Self {
        Self {
            contents: Rc::default(),
            unknown_from: usize::MAX,
        }
    }

    fn unknown() -> Self {
        Self {
            contents: Rc::default(),
            unknown_from: 0,
        }
    }

    fn clobber(&mut self) {
        *self = Self::unknown();
    }

    fn unwritten(&self, at: usize) -> Byte {
        if at < self.unknown_from {
            ZERO_BYTE
        } else {
            Byte::Unknown
        }
    }

    fn byte(&self, at: usize) -> Byte {
        self.contents
            .bytes
            .get(&at)
            .cloned()
            .unwrap_or_else(|| self.unwritten(at))
    }

    /// Write `len` bytes at `offset`; an unknown destination or length may touch anything.
    fn write(&mut self, offset: &Value, len: &Value, byte_at: impl Fn(usize) -> Byte) {
        let (Some(offset), Some(len)) = (offset.as_word(), len.as_word()) else {
            return self.clobber();
        };
        let Some(start) = offset.as_usize().filter(|_| len != Word::ZERO) else {
            // Nothing is written, or the address is too high to pay for.
            return;
        };
        let end = start.saturating_add(len.as_usize().unwrap_or(usize::MAX));
        let tracked = end.min(start.saturating_add(MAX_TRACKED_WRITE));
        if tracked < end {
            self.forget_from(tracked, end);
        }
        for at in start..tracked {
            let byte = byte_at(at - start);
            let unwritten = self.unwritten(at);
            // Store differences only, so equal memories compare equal.
            let differs = byte != unwritten;
            Rc::make_mut(&mut self.contents).set(at, differs.then_some(byte));
        }
        let bytes = &self.contents.bytes;
        if bytes.len() > MAX_MEMORY_BYTES
            && let Some((&at, _)) = bytes.iter().nth(MAX_MEMORY_BYTES)
        {
            self.forget_from(at, usize::MAX);
        }
    }

    /// Make every byte in `start..end` unknown, and unwritten bytes above `start` with them.
    fn forget_from(&mut self, start: usize, end: usize) {
        self.unknown_from = self.unknown_from.min(start);
        let limit = self.unknown_from;
        Rc::make_mut(&mut self.contents).retain(|at, byte| {
            !(start..end).contains(&at) && (at < limit || *byte != Byte::Unknown)
        });
    }

    fn store_word(&mut self, offset: &Value, value: &Value) {
        let len = Value::constant(Word::new(32));
        match value {
            Value::Const { word, from_code } => {
                let bytes = word.to_be_bytes();
                self.write(offset, &len, |i| Byte::Const {
                    byte: bytes[i],
                    from_code: *from_code,
                });
            }
            Value::CalldataHead => self.write(offset, &len, calldata_byte),
            Value::Unknown => self.write(offset, &len, |_| Byte::Unknown),
            _ => self.write(offset, &len, |i| Byte::Of(value.clone(), i as u8)),
        }
    }

    fn load_word(&self, offset: &Value) -> Value {
        let Some(range) = offset
            .as_usize()
            .and_then(|start| Some(start..start.checked_add(32)?))
        else {
            return Value::Unknown;
        };
        let bytes: Vec<Byte> = range.map(|at| self.byte(at)).collect();
        let mut word = [0u8; 32];
        let mut any_from_code = false;
        let mut constant_len = 0;
        for (slot, byte) in word.iter_mut().zip(&bytes) {
            let Byte::Const { byte, from_code } = byte else {
                break;
            };
            *slot = *byte;
            any_from_code |= from_code;
            constant_len += 1;
        }
        let holds_selector_at =
            |at: usize| (0..4).all(|i| bytes[at + i] == Byte::Calldata(i as u8));
        match &bytes[0] {
            _ if constant_len == 32 => Value::Const {
                word: Word::from_be_bytes(word),
                from_code: any_from_code,
            },
            // `calldata[0..4]` right-aligned after 28 zero bytes is the shifted selector.
            _ if constant_len == 28 && word == [0; 32] && holds_selector_at(28) => {
                Value::Selector(SelectorHash::from_iter([]))
            }
            Byte::Calldata(0) if holds_selector_at(0) => Value::CalldataHead,
            Byte::Of(value, 0)
                if bytes
                    .iter()
                    .enumerate()
                    .all(|(i, b)| *b == Byte::Of(value.clone(), i as u8)) =>
            {
                value.clone()
            }
            _ => Value::Unknown,
        }
    }
}

fn calldata_byte(index: usize) -> Byte {
    if index < 4 {
        Byte::Calldata(index as u8)
    } else {
        Byte::Unknown
    }
}

/// Assumptions made along a path, newest first.
#[derive(Debug, Clone, Default)]
struct Facts(Option<Rc<Fact>>);

#[derive(Debug)]
struct Fact {
    predicate: Predicate,
    holds: bool,
    rest: Facts,
    /// Hash steps to evaluate for this fact and all older ones.
    steps: usize,
}

/// Unlinks iteratively: a long dispatcher chain must not recurse once per comparison.
impl Drop for Facts {
    fn drop(&mut self) {
        let mut next = self.0.take();
        while let Some(mut fact) = next.and_then(|rc| Rc::try_unwrap(rc).ok()) {
            next = fact.rest.0.take();
        }
    }
}

impl Facts {
    /// The selectors that the comparisons on this path let through.
    fn range(&self) -> RangeInclusive<u32> {
        let (mut start, mut end) = (0, u32::MAX);
        let mut next = &self.0;
        while let Some(fact) = next {
            if let Some(upper) = fact.predicate.upper_side()
                && let Predicate::Selector { op, .. } = fact.predicate
            {
                if (op == 0x11) == fact.holds {
                    start = start.max(upper);
                } else if let Some(below) = upper.checked_sub(1) {
                    end = end.min(below);
                } else {
                    // No selector is less than zero.
                    (start, end) = (1, 0);
                }
            }
            next = &fact.rest.0;
        }
        start..=end
    }

    fn with(&self, predicate: Predicate, holds: bool) -> Self {
        let own = match &predicate {
            Predicate::Selector { hash, .. } => 1 + hash.len(),
            Predicate::ValueIsZero | Predicate::IsShort => 1,
        };
        Self(Some(Rc::new(Fact {
            predicate,
            holds,
            rest: self.clone(),
            steps: own + self.steps(),
        })))
    }

    fn steps(&self) -> usize {
        self.0.as_ref().map_or(0, |fact| fact.steps)
    }

    /// Whether `selector` can take this path, judged by its equality facts: comparisons already
    /// failed and table indices assumed. Binary-search pivots are followed but not enforced, so a
    /// dispatcher that sends selectors to the wrong half still lists its (unreachable) functions.
    fn admit(&self, selector: u32) -> bool {
        let mut next = &self.0;
        while let Some(fact) = next {
            if let Predicate::Selector {
                hash,
                op: 0x14,
                constant,
                ..
            } = &fact.predicate
                && let Some(value) = eval_hash(hash, selector)
                && (value == *constant) != fact.holds
            {
                return false;
            }
            next = &fact.rest.0;
        }
        true
    }
}

/// The only selector for which `predicate` holds on a path with these facts.
///
/// An optimizer that knows from the comparisons before a test that the highest bits are zero leaves them out of
/// it: `selector & 0x3fffffff == X` behind `selector < 0x2f9991e2`.
fn only_selector(predicate: &Predicate, facts: &Facts, steps: &mut usize) -> Option<u32> {
    let solutions = predicate.solutions()??;
    solutions.only(0..=u32::MAX).or_else(|| {
        *steps += facts.steps();
        solutions.only(facts.range())
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Machine {
    stack: Vec<Value>,
    memory: Memory,
    /// The path has reverted on `CALLVALUE != 0`.
    value_rejected: bool,
    /// Selector already proven on this path, and where it goes on then, while its table record is still being read.
    matched: Option<([u8; 4], usize)>,
    /// What the path has done with chain state.
    effects: Effects,
    /// A call or creation may have left return data. Until the first one there is none (EIP-211).
    may_have_return_data: bool,
    /// An instruction may have used memory. Until the first one, its size is zero.
    may_have_used_memory: bool,
}

impl Machine {
    /// Before the first instruction of a call.
    fn at_call_start() -> Self {
        Self {
            stack: Vec::new(),
            memory: Memory::new(),
            value_rejected: false,
            matched: None,
            effects: Effects::default(),
            may_have_return_data: false,
            may_have_used_memory: false,
        }
    }

    /// Somewhere inside a call: nothing is known, though unread stack entries may exist.
    fn anywhere() -> Self {
        Self {
            memory: Memory::unknown(),
            may_have_return_data: true,
            may_have_used_memory: true,
            ..Self::at_call_start()
        }
    }

    /// The places in the code that are on the stack, such as where a path goes on behind a function that it calls. A
    /// function that calls itself adds the same ones again, so their number has an end.
    fn code_addresses(&self, cfg: &ControlFlowGraph) -> Vec<usize> {
        let mut places: Vec<usize> = (self.stack.iter().filter_map(Value::as_word))
            .filter_map(|word| word.as_usize())
            .filter(|pc| cfg.valid_jumpdests.contains(pc))
            .collect();
        places.sort_unstable();
        places.dedup();
        places
    }

    /// The same path with everything it computed forgotten.
    fn forget(&self) -> Self {
        Self {
            value_rejected: self.value_rejected,
            matched: self.matched,
            effects: self.effects,
            may_have_return_data: self.may_have_return_data,
            may_have_used_memory: self.may_have_used_memory,
            ..Self::anywhere()
        }
    }

    /// Note what the first of `insns`, which is about to run, does with chain state.
    fn note_effects(&mut self, insns: &[Instruction], block: &crate::cfg::BasicBlock, at: usize) {
        let insn = &insns[at];
        let stateless = is_gas_argument(&insns[at..block.insn_end])
            || calls_builtin(self, insn)
            // solc makes each call of a library read `ADDRESS`, also those of `pure` functions.
            || block.start_pc == 0 && is_library_check(&insns[block.insn_start..block.insn_end], at);
        if !stateless {
            self.effects.writes |= insn.opcode.is_state_modifying;
            self.effects.reads |= insn.opcode.is_state_reading;
        }
    }

    /// The path goes on only if no value was sent. Then what `CALLVALUE` has left on the stack is a zero.
    fn reject_value(&mut self) {
        self.value_rejected = true;
        let call_value = Value::call_value();
        for value in &mut self.stack {
            if *value == call_value {
                *value = Value::ZERO;
            }
        }
    }

    /// What comparing this state costs, in instructions.
    fn weight(&self) -> usize {
        (self.stack.len() + self.memory.contents.bytes.len()) / 16
    }

    /// Replace what `insn` just computed from the calldata by its value in `call`, for which `holds` tells
    /// what is known.
    fn assume(
        &mut self,
        call: Call,
        insn: &Instruction,
        holds: impl Fn(&Predicate) -> Option<bool>,
    ) {
        let known = match (self.stack.last(), call.selector()) {
            (Some(Value::Unknown), _) if insn.opcode.byte == 0x36 => {
                self.pop();
                self.push(match call {
                    Call::Zeros(len) | Call::Few(len, _) => Value::constant(Word::new(len.into())),
                    Call::Selector(_) | Call::Other(_) => Value::CallSize,
                });
                return;
            }
            (Some(Value::CalldataHead), _) if matches!(call, Call::Zeros(_)) => Some(Word::ZERO),
            (Some(Value::Selector(hash)), Some(selector)) => eval_hash(hash, selector),
            // A nonzero value would contradict the selector.
            (Some(Value::Condition(c)), _)
                if holds(&c.predicate).is_some_and(|holds| c.if_nonzero == Some(!holds)) =>
            {
                Some(Word::ZERO)
            }
            _ => return,
        };
        self.pop();
        self.push(known.map_or(Value::Unknown, Value::constant));
    }

    /// Use in all copies what a jump on `condition` shows about the result of a call.
    ///
    /// Legacy solc tests that result twice in a `try`. Without this, a failed call would also run the code for
    /// one that succeeded, where the returned values lie on top of the return address.
    fn learn(&mut self, condition: &Value, is_nonzero: bool) {
        let Value::Returned { pc, is_zero } = *condition else {
            return;
        };
        let failed = (is_zero == Some(true)) == is_nonzero;
        for value in &mut self.stack {
            *value = match *value {
                Value::Returned { pc: at, is_zero } if at == pc => match is_zero {
                    Some(is_zero) => Value::constant(Word::from_bool(is_zero == failed)),
                    None if failed => Value::ZERO,
                    None => continue,
                },
                _ => continue,
            };
        }
    }

    /// Entry `n` of the operand stack, counted from the top.
    fn peek(&self, n: usize) -> Option<&Value> {
        self.stack.iter().rev().nth(n)
    }

    fn pop(&mut self) -> Value {
        self.stack.pop().unwrap_or(Value::Unknown)
    }

    fn push(&mut self, value: Value) {
        self.stack.push(value);
        if self.stack.len() > MAX_STACK {
            self.stack.remove(0);
        }
    }

    fn dup(&mut self, n: usize) {
        let value = self
            .stack
            .len()
            .checked_sub(n)
            .map_or(Value::Unknown, |i| self.stack[i].clone());
        self.push(value);
    }

    fn swap(&mut self, n: usize) {
        while self.stack.len() <= n {
            self.stack.insert(0, Value::Unknown);
        }
        let top = self.stack.len() - 1;
        self.stack.swap(top, top - n);
    }
}

struct Path {
    block_pc: usize,
    insn: usize,
    machine: Machine,
    history: History,
}

/// How a path got to where it is.
#[derive(Debug, Clone, Default)]
struct History {
    facts: Facts,
    /// The path has changed state or called out, so the compiler's dispatcher is behind it.
    late: bool,
    /// Instructions since the path asked for the selector.
    since_question: usize,
    /// Where the path has jumped back to, and how often to a place where it had been.
    turned: Rc<BTreeSet<u64>>,
    backward_jumps: u32,
    /// An end of this path says nothing about a function: the call is too short for a selector, or what was known
    /// about it is in `Walker::ends` already.
    is_settled: bool,
}

impl History {
    fn is_asking(&self) -> bool {
        self.since_question <= MAX_DISPATCHER_GAP
    }

    /// The path has just picked one of the places in a jump table. The code is the same for all of them, so that another
    /// path has run it says nothing about the function at this place.
    fn is_in_table(&self) -> bool {
        let picks = |fact: &Fact| {
            fact.holds && matches!(fact.predicate, Predicate::Selector { op: 0x14, .. })
        };
        self.is_asking() && self.facts.0.as_deref().is_some_and(picks)
    }

    /// The path has asked something about the selector, and goes on as if this were the answer.
    fn assuming(&self, predicate: Predicate, holds: bool) -> Self {
        Self {
            facts: self.facts.with(predicate, holds),
            since_question: 0,
            turned: self.turned.clone(),
            ..*self
        }
    }
}

enum Step {
    Next,
    Jump(Value),
    Branch(Value, Value),
    /// The top of the stack is selector-derived and below this bound: enumerate it.
    Fork(HashStep, SelectorHash, u128),
    /// Reverts, or otherwise cannot continue.
    Abort,
    /// Succeeds or touches state: a dispatcher is over by now.
    Accept,
}

struct Walker<'a> {
    cfg: &'a ControlFlowGraph,
    insns: &'a [Instruction],
    code: &'a [u8],
    /// Paths that are in the dispatcher. They come first: a fallback, which is next to the first comparison if the calldata
    /// is too short for a selector, can have so many ways through it that nothing is left for the last functions.
    asking: VecDeque<Path>,
    queue: VecDeque<Path>,
    /// Paths behind a state change. They wait, so they cannot use up the dispatcher's budget.
    late: VecDeque<Path>,
    found: Dispatcher,
    /// Hash steps evaluated to check selectors against the facts of their path, not yet paid for.
    checked_steps: usize,
    /// Constants compared with the selector, whatever the result is used for.
    candidates: BTreeSet<u32>,
    /// Whether the visits of a block in [`Walker::follow_call`] are counted for each place where the path goes on behind
    /// the functions that it is in.
    tells_callers_apart: bool,
    /// Whether that made a difference: a block was entered with two ways back.
    has_two_callers: Cell<bool>,
    /// What is known about the selector on each path that may end in success without a function, up to where it does,
    /// is not followed any further, or meets another path. And whether it may take a value.
    ends: Vec<(Facts, bool)>,
    /// Functions that another path may get to at another place, or not at all, and whether it may take a value.
    elsewhere: BTreeMap<[u8; 4], bool>,
}

/// Work left for the walks that run once per function.
///
/// Functions are cut off when it is used up: their value check is not proven, and their paths count as
/// not followed. Neither can produce a label that is stricter than the code.
pub(super) struct Limits {
    value_checks: usize,
    bodies: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            value_checks: MAX_CONTRACT_VALUE_CHECK_WORK,
            bodies: MAX_CONTRACT_BODY_WORK,
        }
    }
}

/// Take `cost` from `left`. `None` if there is not enough, and then nothing remains for others.
fn spend(left: &mut usize, cost: usize) -> Option<()> {
    let enough = *left >= cost;
    *left = left.saturating_sub(cost);
    enough.then_some(())
}

/// Runtime bytes behind `insns`.
pub(super) fn assemble(insns: &[Instruction]) -> Vec<u8> {
    let mut code = Vec::new();
    for insn in insns {
        code.push(insn.opcode.byte);
        code.extend_from_slice(&insn.immediate);
    }
    code
}

/// Whether the function at `entry_pc` fails whenever `msg.value != 0`.
///
/// Every branch on the call value is taken the way a nonzero value takes it, all others both ways.
/// If no path can then succeed, the value was rejected, wherever the check sits. A function that
/// fails without looking at the value does not count, and neither does one that cannot be followed.
pub(super) fn rejects_value(
    code: &[u8],
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    entry_pc: usize,
    limits: &mut Limits,
) -> bool {
    let mut paths = vec![(entry_pc, Machine::anywhere())];
    let mut seen = Visits::default();
    let mut visits: HashMap<usize, usize> = HashMap::new();
    let mut budget = MAX_VALUE_CHECK_INSTRUCTIONS;
    let mut value_decided = false;
    while let Some((pc, mut machine)) = paths.pop() {
        let Some(block) = cfg.blocks.get(&pc) else {
            return false; // Running off the end of the code is an implicit `STOP`.
        };
        let visit = visits.entry(pc).or_default();
        *visit += 1;
        if *visit > MAX_EXACT_VISITS {
            machine = Machine::anywhere();
        }
        if seen.count(pc, &machine) > 1 {
            continue;
        }
        let cost = machine.weight() + block.insn_end - block.insn_start;
        if spend(&mut limits.value_checks, cost).is_none() {
            return false;
        }
        let mut next = vec![block.end_pc];
        for insn in &insns[block.insn_start..block.insn_end] {
            let Some(left) = budget.checked_sub(1) else {
                return false;
            };
            budget = left;
            // `if (IMMUTABLE) require(msg.value == 0)`: another deployment takes a value.
            if may_be_immutable(insn) {
                machine.push(Value::Unknown);
                continue;
            }
            let (target, condition) = match execute(code, &mut machine, insn) {
                Step::Next => continue,
                Step::Accept if insn.opcode.is_terminator => return false,
                // Vyper takes its `@nonreentrant` lock before checking the call value.
                Step::Accept => continue,
                Step::Fork(..) => {
                    machine.push(Value::Unknown);
                    continue;
                }
                Step::Abort => {
                    next.clear();
                    break;
                }
                Step::Jump(target) => (target, Value::constant(Word::ONE)),
                Step::Branch(target, condition) => (target, condition),
            };
            let decided = condition.as_word().map(|word| word != Word::ZERO);
            let on_value = condition
                .as_condition()
                .filter(|c| c.excludes_value(true) || c.excludes_value(false));
            let possible = |taken: bool| {
                let needs_no_value = on_value.as_ref().is_some_and(|c| c.excludes_value(taken));
                decided.is_none_or(|d| d == taken) && !needs_no_value
            };
            value_decided |= on_value.is_some();
            if !possible(false) {
                next.clear();
            }
            if possible(true) {
                match target.as_word() {
                    // solc before 0.4.10 compiles `throw` to a jump to an invalid destination.
                    Some(word) => next.extend(
                        word.as_usize()
                            .filter(|pc| cfg.valid_jumpdests.contains(pc)),
                    ),
                    None => return false,
                }
            }
        }
        paths.extend(next.into_iter().map(|pc| (pc, machine.clone())));
    }
    value_decided
}

/// Whether `block` writes, and whether it reads, chain state.
///
/// Calls to the precompiles behind `ecrecover`, `sha256`, `ripemd160`, and the memory copies of old
/// compilers do neither, and both languages allow them in `pure` functions. `builtin_calls` holds
/// those that the block alone does not show to be one.
pub(super) fn state_access(block: &[Instruction], builtin_calls: &BTreeSet<usize>) -> (bool, bool) {
    let mut machine = Machine::anywhere();
    // Only the operands of these are looked at, and few blocks have one.
    let last_call = (block.iter()).rposition(|insn| matches!(insn.opcode.byte, 0xf1 | 0xfa));
    let (mut writes, mut reads) = (false, false);
    for (i, insn) in block.iter().enumerate() {
        let stateless = is_gas_argument(&block[i..])
            || builtin_calls.contains(&insn.pc)
            || calls_builtin(&machine, insn);
        writes |= insn.opcode.is_state_modifying && !stateless;
        reads |= insn.opcode.is_state_reading && !stateless;
        if last_call.is_some_and(|last| i < last) {
            execute_in_body(&mut machine, insn);
        }
    }
    (writes, reads)
}

/// Whether the first of `insns` is the `GAS` argument of a call. The call then decides what it means.
fn is_gas_argument(insns: &[Instruction]) -> bool {
    matches!(insns, [gas, call, ..] if gas.opcode.byte == 0x5a && call.opcode.is_call())
}

/// Whether `insn`, about to run on `machine`, calls a builtin precompile without sending value.
fn calls_builtin(machine: &Machine, insn: &Instruction) -> bool {
    let word = |n| machine.peek(n).and_then(Value::as_word);
    matches!(insn.opcode.byte, 0xf1 | 0xfa)
        && word(1).is_some_and(|to| to != Word::ZERO && to <= Word::new(4))
        && (insn.opcode.byte == 0xfa || word(2) == Some(Word::ZERO))
}

/// Whether solc left room here for an immutable, which deployment fills in. Literals are pushed at
/// their minimal width, so a `PUSH32` with a leading zero byte is one.
pub(super) fn is_patched_immutable(insn: &Instruction) -> bool {
    insn.opcode.byte == 0x7f && insn.immediate.len() == 32 && insn.immediate[0] == 0
}

/// Whether `insn` may push an immutable. One that fills the word, as hashes and short texts do, looks
/// like a literal, so which way a condition on it goes is open. Only masks and negative numbers meet
/// other constants in all kinds of code, and those begin with ones.
fn may_be_immutable(insn: &Instruction) -> bool {
    insn.opcode.byte == 0x7f && insn.immediate.first() != Some(&0xff)
}

/// Execute one instruction of a function. Only the operand stack is followed: whatever is read from
/// memory is unknown. So is what deployment fills in, because results must not depend on the
/// constructor arguments of this copy.
fn execute_in_body(machine: &mut Machine, insn: &Instruction) -> Step {
    let uses_memory = matches!(
        insn.opcode.byte,
        0x37 | 0x39 | 0x3c | 0x3e | 0x51..=0x53 | 0x5e
    );
    if uses_memory || is_patched_immutable(insn) {
        machine.may_have_used_memory |= uses_memory;
        for _ in 0..insn.opcode.inputs {
            machine.pop();
        }
        for _ in 0..insn.opcode.outputs {
            machine.push(Value::Unknown);
        }
        return Step::Next;
    }
    let step = execute(&[], machine, insn);
    if matches!(step, Step::Fork(..)) {
        machine.push(Value::Unknown);
    }
    if matches!(insn.opcode.byte, 0xf0..=0xf2 | 0xf4 | 0xf5 | 0xfa) {
        let is_older =
            |value: &Value| matches!(value, Value::Returned { pc, .. } if *pc == insn.pc);
        for value in machine.stack.iter_mut().filter(|value| is_older(value)) {
            *value = Value::Unknown;
        }
        machine.pop();
        machine.push(Value::Returned {
            pc: insn.pc,
            is_zero: None,
        });
    }
    step
}

/// Everything a function can run.
#[derive(Debug, Default)]
pub(super) struct Body {
    pub blocks: BTreeSet<usize>,
    /// Calls that go to a builtin precompile on every path.
    ///
    /// Legacy solc pushes the address of `sha256` first and copies the arguments afterwards, in a
    /// loop or a helper function, so the block of the call does not contain it.
    pub builtin_calls: BTreeSet<usize>,
}

/// A block, how much of the stack belongs to the [`Frame`] in which it is entered, and the return addresses in that
/// part: `(depth, address)`.
type CallSite = (usize, usize, Vec<(usize, usize)>);

/// Code that works on the top of the stack, such as an internal function, until it goes on with what lies below.
///
/// What lies below makes no difference to it, so it is followed once for all its callers. That is what ends a
/// recursion: a function that calls itself is a caller of the same frame.
#[derive(Default)]
struct Frame {
    /// Frames that go on after this one, each with the part of its stack that waits below.
    callers: Vec<(usize, Vec<Value>)>,
    /// How they go on: a block, and what this frame leaves on the stack.
    exits: Vec<(usize, Vec<Value>)>,
}

/// Frames that start with the same return addresses, by the constants between them.
type Variants = Vec<(Vec<Option<Word>>, usize)>;

/// Why some paths of a function were not followed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Unfollowed {
    /// The first jump with an unknown target is in the block at this address.
    UnknownJump(usize),
    /// More of the stack is in use than is kept.
    DeepStack,
    OutOfWork,
}

/// What following a function asks about the code at every block. Finding it out again each time would take longer
/// than following a small function.
pub(super) struct Blocks {
    /// Whether each address is a `JUMPDEST`. Every constant on the stack is looked up.
    is_jumpdest: Vec<bool>,
    stack_use: HashMap<usize, StackUse>,
}

/// How many entries of the stack a block reads or removes, and by how many the stack grows at most.
#[derive(Debug, Clone, Copy, Default)]
struct StackUse {
    needed: usize,
    growth: usize,
}

impl Blocks {
    pub(super) fn new(insns: &[Instruction], cfg: &ControlFlowGraph) -> Self {
        let mut is_jumpdest = vec![false; insns.last().map_or(0, |insn| insn.pc + 1)];
        for pc in &cfg.valid_jumpdests {
            is_jumpdest[*pc] = true;
        }
        let stack_use = (cfg.blocks.values())
            .map(|block| {
                let insns = &insns[block.insn_start..block.insn_end];
                (block.start_pc, StackUse::of(insns))
            })
            .collect();
        Self {
            is_jumpdest,
            stack_use,
        }
    }

    fn is_jumpdest(&self, pc: usize) -> bool {
        self.is_jumpdest.get(pc) == Some(&true)
    }
}

impl StackUse {
    fn of(block: &[Instruction]) -> Self {
        let (mut height, mut found) = (0, Self::default());
        for insn in block {
            // `height` counts from `needed` below the start, so it never is negative.
            let inputs = usize::from(insn.opcode.inputs);
            found.needed += inputs.saturating_sub(height);
            height = height.max(inputs) - inputs + usize::from(insn.opcode.outputs);
            found.growth = found.growth.max(height.saturating_sub(found.needed));
        }
        found
    }
}

/// Follow every path through the function at `entry_pc`, with at most `max_work`. A result leaves
/// nothing out.
///
/// Immutables count as unknown, so that branches which this deployment never takes are included.
///
/// A block that needs nothing below the topmost return address on the stack starts a [`Frame`], and the rest of the
/// stack waits in the one that it came from. A block that needs more than its frame has goes on in all callers. So
/// nothing gets lost wherever the stack is cut. Where that is only decides what callers share.
///
/// States of one frame that will return to the same places are merged, and an entry on which they differ becomes
/// unknown, so a loop ends after a few rounds. The same goes for what the callers of one frame pass to it.
pub(super) fn follow_all_paths(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    blocks: &Blocks,
    (selector, entry_pc): ([u8; 4], usize),
    max_work: usize,
    limits: &mut Limits,
) -> Result<Body, Unfollowed> {
    let mut body = Body::default();
    let mut other_calls = BTreeSet::new();
    let mut states: HashMap<(usize, CallSite), Vec<Value>, Seeded> = HashMap::default();
    // The first frame is the function itself. Nothing is known about the stack below it.
    let mut frames = vec![Frame::default()];
    let mut entered: HashMap<CallSite, Variants, Seeded> = HashMap::default();
    let mut known_callers = HashSet::<_, Seeded>::default();
    let mut work: Vec<(usize, usize, Vec<Value>)> = vec![(0, entry_pc, Vec::new())];
    let mut budget = max_work;
    let mut pay = |cost| {
        spend(&mut budget, cost).ok_or(Unfollowed::OutOfWork)?;
        spend(&mut limits.bodies, cost).ok_or(Unfollowed::OutOfWork)
    };
    while let Some((frame, pc, mut stack)) = work.pop() {
        let Some(block) = cfg.blocks.get(&pc) else {
            continue; // Running off the end of the code is an implicit `STOP`.
        };
        let insns = &insns[block.insn_start..block.insn_end];
        let mut addresses: Vec<(usize, usize)> = (stack.iter().rev().enumerate())
            .filter_map(|(depth, value)| Some((depth, value.as_usize()?)))
            .filter(|(_, address)| blocks.is_jumpdest(*address))
            .collect();
        let StackUse { needed, growth } = blocks.stack_use.get(&pc).copied().unwrap_or_default();
        let own = (addresses.iter().map(|(depth, _)| depth + 1)).find(|size| *size >= needed);
        if let Some(size) = own.filter(|size| *size < stack.len()) {
            let top = stack.split_off(stack.len() - size);
            // The same call may run again before this part of the stack is read.
            for value in &mut stack {
                if matches!(value, Value::Returned { .. }) {
                    *value = Value::Unknown;
                }
            }
            addresses.retain(|(depth, _)| *depth < size);
            let variants = entered.entry((pc, size, addresses)).or_default();
            pay(stack.len() + size * (1 + variants.len()))?;
            let passed: Vec<Option<Word>> = top.iter().map(Value::as_word).collect();
            let variant = variants.iter().position(|(known, _)| *known == passed);
            let variant = variant.unwrap_or(variants.len()).min(MAX_VARIANTS);
            if variant == variants.len() {
                variants.push((passed, frames.len()));
                frames.push(Frame::default());
            }
            let next = variants[variant].1;
            if known_callers.insert((next, frame, stack.clone())) {
                for (pc, left) in &frames[next].exits {
                    pay(stack.len() + left.len())?;
                    work.push((frame, *pc, [&stack[..], left].concat()));
                }
                frames[next].callers.push((frame, stack));
            }
            work.push((next, pc, top));
            continue;
        }
        let is_function = frame == 0;
        let len = if is_function { 0 } else { stack.len() };
        match states.entry((frame, (pc, len, addresses))) {
            hash_map::Entry::Vacant(entry) => {
                entry.insert(stack.clone());
            }
            hash_map::Entry::Occupied(mut entry) => {
                merge_stacks(&mut stack, entry.get());
                if *entry.get() == stack {
                    continue;
                }
                entry.insert(stack.clone());
            }
        }
        if own.is_none() && !is_function {
            for (caller, below) in &frames[frame].callers {
                pay(below.len() + stack.len())?;
                work.push((*caller, pc, [below, &stack[..]].concat()));
            }
            frames[frame].exits.push((pc, stack));
            continue;
        }
        pay(insns.len() + stack.len())?;
        if !is_function && stack.len() + growth > MAX_STACK {
            // The entries at the bottom would get lost, and those of a caller would take their place.
            return Err(Unfollowed::DeepStack);
        }
        body.blocks.insert(pc);
        let mut machine = Machine {
            stack,
            ..Machine::anywhere()
        };
        let (mut goes_on, mut jumps_to, mut tested) = (true, None, Value::Unknown);
        for insn in insns {
            if matches!(insn.opcode.byte, 0xf1 | 0xfa) {
                // A later round knows no more than this one, so one that cannot tell is enough.
                if calls_builtin(&machine, insn) {
                    body.builtin_calls.insert(insn.pc);
                } else {
                    other_calls.insert(insn.pc);
                }
            }
            if may_be_immutable(insn) {
                machine.push(Value::Unknown);
                continue;
            }
            let (target, condition) = match execute_in_body(&mut machine, insn) {
                Step::Accept if !insn.opcode.is_terminator => continue,
                Step::Next | Step::Fork(..) => continue,
                Step::Accept | Step::Abort => {
                    goes_on = false;
                    break;
                }
                Step::Jump(target) => (target, Value::constant(Word::ONE)),
                Step::Branch(target, condition) => (target, condition),
            };
            let taken = condition.as_word().map(|word| word != Word::ZERO);
            goes_on = taken != Some(true);
            if taken != Some(false) {
                match target {
                    // A known target that is no `JUMPDEST` halts.
                    Value::Const { .. } => {
                        jumps_to = target.as_usize().filter(|pc| blocks.is_jumpdest(*pc));
                    }
                    // The calldata begins with the selector. If that is not zero, no address is as large.
                    Value::CalldataHead if selector != [0; 4] => {}
                    _ => return Err(Unfollowed::UnknownJump(block.start_pc)),
                }
            }
            tested = condition;
        }
        let next = goes_on.then_some(block.end_pc);
        if let Some((next, _)) = next.zip(jumps_to) {
            let mut machine = machine.clone();
            machine.learn(&tested, false);
            work.push((frame, next, machine.stack));
        }
        if let Some(pc) = jumps_to.or(next) {
            machine.learn(&tested, jumps_to.is_some());
            work.push((frame, pc, machine.stack));
        }
    }
    body.builtin_calls.retain(|pc| !other_calls.contains(pc));
    Ok(body)
}

/// Keep what both stacks hold, counted from the top.
fn merge_stacks(stack: &mut Vec<Value>, other: &[Value]) {
    let len = stack.len().min(other.len());
    stack.drain(..stack.len() - len);
    for (value, other) in stack.iter_mut().zip(&other[other.len() - len..]) {
        if value != other {
            *value = Value::Unknown;
        }
    }
}

/// The `LOG1`..`LOG4` instructions of a block whose topic0 is the same for every entry state.
pub(super) fn logged_topics(block: &[Instruction]) -> Vec<(&Instruction, [u8; 32])> {
    // Operands: offset, size, topic0, ...
    (operands(block, 0xa1..=0xa4, [2]).into_iter())
        .filter_map(|(insn, [topic])| Some((insn, topic?.to_be_bytes())))
        .collect()
}

/// Where in the code each `CODECOPY` of a block reads, or `None` if the block does not determine it.
/// A copy of zero bytes reads nothing. The first number is the address of the instruction.
pub(super) fn copied_code(block: &[Instruction]) -> Vec<(usize, Option<usize>)> {
    // Operands: destination, source, size. Reading past any possible code yields zeros.
    (operands(block, 0x39..=0x39, [1, 2]).into_iter())
        .filter(|(_, [_, size])| *size != Some(Word::ZERO))
        .map(|(insn, [source, _])| {
            let source = source.map(|word| word.as_usize().unwrap_or(usize::MAX));
            (insn.pc, source)
        })
        .collect()
}

/// The operands at `positions`, counted from the top of the stack, of each instruction in `opcodes`.
/// `None` if one depends on the state in which the block is entered.
fn operands<const N: usize>(
    block: &[Instruction],
    opcodes: RangeInclusive<u8>,
    positions: [usize; N],
) -> Vec<(&Instruction, [Option<Word>; N])> {
    let mut found = Vec::new();
    let Some(last) = block.iter().rposition(|i| opcodes.contains(&i.opcode.byte)) else {
        return found;
    };
    let mut machine = Machine::anywhere();
    for insn in &block[..=last] {
        if opcodes.contains(&insn.opcode.byte) {
            let operands = positions.map(|n| machine.peek(n).and_then(Value::as_word));
            found.push((insn, operands));
        }
        execute_in_body(&mut machine, insn);
    }
    found
}

/// Whether the runtime is a solc library.
pub(super) fn is_solidity_library(insns: &[Instruction], cfg: &ControlFlowGraph) -> bool {
    cfg.blocks.get(&0).is_some_and(|entry| {
        let insns = &insns[entry.insn_start..entry.insn_end];
        (0..insns.len()).any(|at| is_library_check(insns, at))
    })
}

/// Whether the instruction `at` this place in the first block is the `ADDRESS` with which a solc library
/// starts: before dispatching, it compares the result with its own address, which deployment patched into
/// the code, to tell delegated calls from direct ones.
fn is_library_check(first_block: &[Instruction], at: usize) -> bool {
    let is = |at: usize, bytes: &[u8]| {
        let insn = first_block.get(at);
        insn.is_some_and(|insn| bytes.contains(&insn.opcode.byte))
    };
    let patched = [0x73, 0x7f];
    is(at, &[0x30])
        && (is(at + 1, &patched) && is(at + 2, &[0x14])
            || at > 0 && is(at - 1, &patched) && is(at + 1, &[0x14]))
}

/// What a contract does with calls that match none of its functions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct UnmatchedCalls {
    /// Calls without data may send value, and the contract tells them from calls with one to three
    /// bytes, or no other unmatched call may. A `fallback` alone does not: compilers only test whether there
    /// are four.
    pub(crate) receive: bool,
    /// Any other unmatched call succeeds: one with an unknown selector, one with too few bytes for a
    /// selector, or one without data that is not for `receive`.
    pub(crate) fallback: bool,
    /// One of the calls for `fallback` may send value.
    pub(crate) fallback_payable: bool,
}

/// Run calls with zero to three bytes, and one with a selector that is not in `functions`. `None` if the
/// budget does not cover them.
pub(super) fn unmatched_calls(
    code: &[u8],
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    functions: &BTreeSet<u32>,
) -> Option<UnmatchedCalls> {
    // Only the selectors matter here.
    let entry = Entry {
        pc: 0,
        value_rejected: false,
        from_table: false,
        in_source: false,
        before: Effects::default(),
        takes_value_elsewhere: false,
    };
    let entries = functions.iter().map(|s| (s.to_be_bytes(), entry));
    let walker = Walker {
        cfg,
        insns,
        code,
        asking: VecDeque::new(),
        queue: VecDeque::new(),
        late: VecDeque::new(),
        found: Dispatcher {
            entries: entries.collect(),
            ..Dispatcher::default()
        },
        checked_steps: 0,
        candidates: BTreeSet::new(),
        tells_callers_apart: false,
        has_two_callers: Cell::new(false),
        ends: Vec::new(),
        elsewhere: BTreeMap::new(),
    };
    // Whatever the code compares with is somewhere in it.
    let in_code: HashSet<&[u8]> = code.windows(4).collect();
    let unknown = (0x9e37_79b9u32..)
        .find(|s| !functions.contains(s) && !in_code.contains(s.to_be_bytes().as_slice()))?;
    let mut budget = MAX_CALL_INSTRUCTIONS;
    let mut follow = |call| walker.follow_call(call, None, None, &mut budget);
    let data = follow(Call::Selector(unknown))?;
    let empty = follow(Call::Zeros(0))?;
    let mut short = vec![follow(Call::Zeros(1))?];
    // Few contracts tell two or three bytes from one. With a budget of their own, these calls fit where one byte does.
    for len in 2..4 {
        let budget = &mut { MAX_CALL_INSTRUCTIONS };
        short.push(walker.follow_call(Call::Zeros(len), None, None, budget)?);
    }
    // The code can ask what these bytes are.
    let few = |len| {
        let budget = &mut { MAX_CALL_INSTRUCTIONS };
        walker.follow_call(Call::Few(len, None), None, None, budget)
    };
    let few: Vec<_> = (1..4).map(few).collect::<Option<_>>()?;
    let is_separate = !(short.iter()).any(|call| empty.blocks.is_subset(&call.blocks))
        || !(short.iter().chain([&data])).any(|call| call.accepts_value);
    // `receive` is always payable.
    let receive = empty.accepts_value && is_separate;
    let others = || {
        let empty = (!receive).then_some(&empty);
        short.iter().chain(&few).chain([&data]).chain(empty)
    };
    Some(UnmatchedCalls {
        receive,
        fallback: others().any(|call| call.succeeds),
        fallback_payable: others().any(|call| call.accepts_value),
    })
}

/// Evaluate the dispatcher of a runtime from PC 0.
pub(super) fn walk(code: &[u8], insns: &[Instruction], cfg: &ControlFlowGraph) -> Dispatcher {
    let mut walker = Walker {
        cfg,
        insns,
        code,
        asking: VecDeque::new(),
        queue: VecDeque::new(),
        late: VecDeque::new(),
        found: Dispatcher::default(),
        checked_steps: 0,
        candidates: BTreeSet::new(),
        tells_callers_apart: false,
        has_two_callers: Cell::new(false),
        ends: Vec::new(),
        elsewhere: BTreeMap::new(),
    };
    let nothing_asked = History {
        since_question: usize::MAX,
        ..History::default()
    };
    walker.enter(0, Machine::at_call_start(), nothing_asked);
    walker.run();
    walker.decide_candidates();
    walker.look_in_front();
    walker.found
}

/// The calldata of a call that is followed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Call {
    /// Less than four bytes, all of them zero. They read like empty calldata, so only `CALLDATASIZE` tells these
    /// calls apart.
    Zeros(u8),
    /// One to three bytes, whatever they are. What is behind them reads as zero. Where the code only asks how large the
    /// selector is that they read as, the answer is the one for this selector, or any.
    Few(u8, Option<u32>),
    /// At least four bytes, starting with this selector.
    Selector(u32),
    /// At least four bytes, starting with any selector that is not run on its own. Where the code only asks how
    /// large it is, the answer is the one for this selector, or any.
    Other(Option<u32>),
}

impl Call {
    /// What `msg.sig` reads as, if that is known; missing calldata is zero.
    fn selector(self) -> Option<u32> {
        match self {
            Self::Zeros(_) => Some(0),
            Self::Selector(selector) => Some(selector),
            Self::Few(..) | Self::Other(_) => None,
        }
    }
}

/// What a call can do.
#[derive(Debug, Default)]
struct Behavior {
    blocks: BTreeSet<usize>,
    /// PCs of state changes, calls, and successful ends.
    effects: BTreeSet<usize>,
    succeeds: bool,
    /// Some path succeeds without proving that no value was sent.
    accepts_value: bool,
    /// Where the first path to succeed in a new way left the blocks of the unmatched call.
    entry: Option<Entry>,
    /// What any path has done that got to where it was told to stop, or that succeeded in another new way.
    done: Effects,
    /// One of these paths takes a call value.
    takes_value: bool,
    /// What any path has done that ended in success, and not where it was told to stop.
    ends: Effects,
}

/// One path of a call.
struct CallPath {
    pc: usize,
    machine: Machine,
    entry: Option<Entry>,
    /// It has done something that an unmatched call never does.
    differs: bool,
}

impl Behavior {
    /// `path` does something observable at `pc`.
    fn observe(&mut self, pc: usize, path: &mut CallPath, baseline: Option<&Self>) {
        self.effects.insert(pc);
        path.differs |= baseline.is_some_and(|b| !b.effects.contains(&pc));
    }

    /// `path` ends in success at `pc`. Returns whether that shows a function.
    fn succeed(&mut self, pc: usize, path: &mut CallPath, baseline: Option<&Self>) -> bool {
        self.observe(pc, path, baseline);
        self.succeeds = true;
        self.accepts_value |= !path.machine.value_rejected;
        self.ends = self.ends.or(path.machine.effects);
        self.entry = path.entry.filter(|_| path.differs);
        if self.entry.is_some() {
            self.join(&path.machine);
        }
        self.entry.is_some()
    }

    fn join(&mut self, machine: &Machine) {
        self.done = self.done.or(machine.effects);
        self.takes_value |= !machine.value_rejected;
    }
}

/// How often each block was entered in each state.
///
/// Only a hash of each state is kept, since a state can hold a kilobyte of memory and a walk can
/// enter thousands. If two of them ever had the same hash, one path would not be followed.
#[derive(Default)]
struct Visits(HashMap<u64, u8, Seeded>);

impl Visits {
    /// Count this visit and return the number so far.
    fn count(&mut self, pc: usize, machine: &Machine) -> u8 {
        let seen = self.0.entry(keyed_hash((pc, machine))).or_default();
        *seen = seen.saturating_add(1);
        *seen
    }
}

/// How often the walk of one call entered each block. A function that many places call is no loop, so they are told apart
/// by where the path goes on behind it, see [`Machine::code_addresses`].
#[derive(Default)]
struct CallVisits {
    /// The places that were on the stack at the first visit of a block, and the number of visits with the same ones.
    first: HashMap<usize, (Vec<usize>, usize), Seeded>,
    /// The visits with others.
    others: HashMap<(usize, Vec<usize>), usize, Seeded>,
}

impl CallVisits {
    /// Count this visit and return the number so far.
    fn count(&mut self, pc: usize, ways_back: Vec<usize>) -> usize {
        let count = match self.first.entry(pc) {
            hash_map::Entry::Vacant(entry) => &mut entry.insert((ways_back, 0)).1,
            hash_map::Entry::Occupied(entry) if entry.get().0 == ways_back => {
                &mut entry.into_mut().1
            }
            hash_map::Entry::Occupied(_) => self.others.entry((pc, ways_back)).or_default(),
        };
        *count += 1;
        *count
    }
}

/// What may have happened before each block, and the blocks where that is news.
#[derive(Default)]
struct Before {
    known: BTreeMap<usize, Effects>,
    work: Vec<usize>,
}

impl Before {
    fn join(&mut self, pc: usize, effects: Effects) {
        let known = self.known.get(&pc).copied();
        let joined = known.unwrap_or_default().or(effects);
        if known != Some(joined) {
            self.known.insert(pc, joined);
            self.work.push(pc);
        }
    }
}

impl Walker<'_> {
    fn enter(&mut self, pc: usize, machine: Machine, history: History) {
        if let Some(block) = self.cfg.blocks.get(&pc) {
            let insn = block.insn_start;
            self.enqueue(Path {
                block_pc: pc,
                insn,
                machine,
                history,
            });
        }
    }

    fn enqueue(&mut self, path: Path) {
        let queue = if path.history.late {
            &mut self.late
        } else if path.history.is_asking() {
            &mut self.asking
        } else {
            &mut self.queue
        };
        queue.push_back(path);
    }

    fn run(&mut self) {
        let mut visits = Visits::default();
        let mut late_visits: HashMap<usize, usize> = HashMap::new();
        let mut instructions = 0usize;
        let mut late_instructions = 0usize;
        let mut blocks = 0usize;
        // Blocks that some path has run to their end.
        let mut done: HashSet<usize> = HashSet::new();
        while let Some(mut path) = self.next_path() {
            let block = &self.cfg.blocks[&path.block_pc];
            if path.insn == block.insn_start {
                blocks += 1;
                if path.history.late {
                    late_instructions += path.machine.weight();
                    let visit = late_visits.entry(path.block_pc).or_default();
                    *visit += 1;
                    if *visit > MAX_EXACT_VISITS {
                        path.machine = path.machine.forget();
                    }
                }
                // Identical states only differ in their assumptions. Explore the first as is and
                // the second without any, which covers every later one.
                let visit = visits.count(path.block_pc, &path.machine);
                if visit > 1 {
                    self.settle(&path.machine, &mut path.history);
                    path.history.facts = Facts::default();
                }
                if visit > 2 {
                    continue;
                }
            }
            if blocks > MAX_BLOCK_VISITS {
                self.stop_early(path, &done);
                return;
            }
            let (spent, limit) = if path.history.late {
                (&mut late_instructions, MAX_LATE_INSTRUCTIONS)
            } else {
                (&mut instructions, MAX_INSTRUCTIONS)
            };
            let mut step = Step::Next;
            let memory = Rc::as_ptr(&path.machine.memory.contents);
            while matches!(step, Step::Next) && path.insn < block.insn_end {
                *spent += 1;
                if *spent > limit {
                    self.stop_early(path, &done);
                    return;
                }
                let insn = &self.insns[path.insn];
                path.machine.note_effects(self.insns, block, path.insn);
                step = execute(self.code, &mut path.machine, insn);
                if insn.opcode.byte == 0x36 {
                    path.machine.pop();
                    path.machine.push(Value::AnyCallSize);
                }
                path.insn += 1;
                path.history.since_question = path.history.since_question.saturating_add(1);
                if let Some(Value::Condition(condition)) = path.machine.peek(0) {
                    let predicate = &condition.predicate;
                    self.candidates.extend(only_selector(
                        predicate,
                        &path.history.facts,
                        &mut self.checked_steps,
                    ));
                    self.found.halves.extend(predicate.upper_side());
                }
            }
            if memory != Rc::as_ptr(&path.machine.memory.contents) {
                // The first write after a fork made a copy.
                *spent += path.machine.memory.contents.bytes.len() / COPIED_BYTES_PER_INSTRUCTION;
            }
            if let Step::Fork(_, _, bound) = &step {
                // Each fork is a path to store and resume, so it spends the same budget. It has a stack
                // of its own, but shares the memory until it writes to it.
                let size = 1 + path.machine.stack.len() / 16;
                *spent = spent.saturating_add(*bound as usize * size);
            }
            if path.insn == block.insn_end {
                done.insert(path.block_pc);
            }
            self.follow(path, step, block.end_pc);
            let checked = std::mem::take(&mut self.checked_steps) / STEPS_PER_INSTRUCTION;
            instructions = instructions.saturating_add(checked);
        }
    }

    fn next_path(&mut self) -> Option<Path> {
        let queues = [&mut self.asking, &mut self.queue, &mut self.late];
        queues.into_iter().find_map(VecDeque::pop_front)
    }

    /// The walk ends, although `path` and the queued ones do not. Each function that one of them may still
    /// get to, by the edges in the code and the addresses that it writes, gets what happens on the way.
    ///
    /// `done` are the blocks that some path has run to their end.
    fn stop_early(&mut self, path: Path, done: &HashSet<usize>) {
        let (insns, cfg) = (self.insns, self.cfg);
        let entries: BTreeSet<usize> = self.found.entries.values().map(|e| e.pc).collect();
        // A number on the stack can be anything. Compilers push a return address at the width of an address,
        // and not for the jump right behind it.
        let width = super::address_width(insns);
        let returns: BTreeSet<usize> = (insns.windows(2))
            .filter(|w| w[0].immediate.len() >= width && !matches!(w[1].opcode.byte, 0x56 | 0x57))
            .filter_map(|w| Word::from_be_bytes(w[0].imm_as_word32()?).as_usize())
            .chain(super::relative_addresses(insns))
            .filter(|pc| cfg.valid_jumpdests.contains(pc))
            .collect();
        // Addresses that are on the stack somewhere, and what has happened at any jump that may take one.
        let mut open = BTreeSet::new();
        let mut returning: Option<Effects> = None;
        let mut before = Before::default();
        let in_table = (self.asking.iter().chain([&path])).any(|path| path.history.is_in_table());
        let left = [&mut self.asking, &mut self.queue, &mut self.late].map(std::mem::take);
        for mut path in [path].into_iter().chain(left.into_iter().flatten()) {
            let words = path.machine.stack.iter().filter_map(Value::as_word);
            open.extend(
                (words.filter_map(|word| word.as_usize())).filter(|pc| returns.contains(pc)),
            );
            before.join(path.block_pc, path.machine.effects);
            self.end(&path.machine, &mut path.history);
        }
        while let Some(pc) = before.work.pop() {
            let Some(block) = cfg.blocks.get(&pc).filter(|_| !entries.contains(&pc)) else {
                continue;
            };
            let mut machine = Machine::anywhere();
            machine.effects = before.known[&pc];
            for at in block.insn_start..block.insn_end {
                machine.note_effects(insns, block, at);
                execute_in_body(&mut machine, &insns[at]);
            }
            for edge in &block.edges {
                before.join(edge.target_pc, machine.effects);
            }
            for written in super::written_in(insns, block).filter(|pc| returns.contains(pc)) {
                if open.insert(written)
                    && let Some(effects) = returning
                {
                    before.join(written, effects);
                }
            }
            if block.has_dynamic_jump {
                let joined = returning.unwrap_or_default().or(machine.effects);
                if returning != Some(joined) {
                    returning = Some(joined);
                    open.iter().for_each(|pc| before.join(*pc, joined));
                }
            }
        }
        let before = before.known;
        let mut not_run = (before.keys().filter(|pc| !done.contains(pc)))
            .filter_map(|pc| cfg.blocks.get(pc))
            .map(|block| &insns[block.insn_start..block.insn_end]);
        self.found.is_cut = in_table || not_run.any(may_ask_for_selector);
        for entry in self.found.entries.values_mut() {
            let assumed = before.get(&entry.pc).copied().unwrap_or_default();
            entry.before = entry.before.or(assumed);
        }
    }

    /// Run a call with each constant that was compared with the selector but not matched by the
    /// compiler's dispatcher, and one with a selector that is not compared with anything.
    ///
    /// Callers of one function are told apart, as a second dispatcher may call the same one for each comparison. Where that
    /// takes too long, the calls are run again without it, which finds fewer functions behind such calls and all others. If
    /// no block has two callers, that would only repeat the same work.
    fn decide_candidates(&mut self) {
        if self.cfg.blocks.is_empty() {
            return;
        }
        let start = self.found.clone();
        self.tells_callers_apart = true;
        if self.decide_as_far_as_possible() || !self.has_two_callers.get() {
            return;
        }
        let exact = std::mem::replace(&mut self.found, start);
        self.tells_callers_apart = false;
        self.decide_as_far_as_possible();
        if exact.entries.len() > self.found.entries.len() {
            // These were decided before the budget ran out.
            self.found.entries.extend(exact.entries);
            self.found.accepts_unmatched_calls = true;
            self.found.is_cut = true;
        }
    }

    /// Returns whether all candidates were decided.
    fn decide_as_far_as_possible(&mut self) -> bool {
        let known = |s: &u32| self.found.entries.contains_key(&s.to_be_bytes());
        // Two bounds can leave a single selector, as `sig > X - 1 && sig < X + 1` does.
        let parts = self.parts();
        let single = parts.iter().filter(|part| part.start() == part.end());
        self.candidates.extend(single.map(|part| *part.start()));
        let is_unmatched = |s: &u32| !known(s) && !self.candidates.contains(s);
        let candidates: Vec<u32> = (self.candidates.iter().copied())
            .filter(|s| !known(s))
            .collect();
        // Any selector will do. This one keeps clear of the values code tends to single out.
        let Some(usual) = (0x9e37_79b9u32..).find(is_unmatched) else {
            return true;
        };
        let mut budget = MAX_CALL_INSTRUCTIONS;
        let Some(unmatched) = self.follow_call(Call::Selector(usual), None, None, &mut budget)
        else {
            // For all that is known, the candidates are functions.
            self.found.accepts_unmatched_calls |= !candidates.is_empty();
            return candidates.is_empty();
        };
        // The walk also saw what the candidates do. It never misses a success, but may invent one.
        let mut asks_few_bytes = false;
        if self.found.accepts_unmatched_calls && !unmatched.succeeds {
            let succeeds = |call, budget: &mut usize| {
                self.follow_call(call, None, None, budget)
                    .is_none_or(|call| call.succeeds)
            };
            let accepts_no_bytes = succeeds(Call::Zeros(0), &mut budget);
            // The code can also let selectors through that the walk could not name, as `keccak256(msg.sig) == X`
            // does. How large they are only matters if some could get through.
            let others = &mut { MAX_CALL_INSTRUCTIONS };
            let accepts_others = succeeds(Call::Other(None), others)
                && (parts.into_iter())
                    .filter_map(|mut part| part.find(is_unmatched))
                    .any(|like| succeeds(Call::Other(Some(like)), others));
            self.found.accepts_unmatched_calls = accepts_no_bytes || accepts_others;
            asks_few_bytes = !self.found.accepts_unmatched_calls;
        }
        let mut is_complete = true;
        let mut decided = BTreeMap::new();
        let mut budget = MAX_CANDIDATE_INSTRUCTIONS;
        for &selector in &candidates {
            let call = Call::Selector(selector);
            let Some(behavior) = self.follow_call(call, Some(&unmatched), None, &mut budget) else {
                // So are those that are left.
                self.found.accepts_unmatched_calls = true;
                self.found.is_cut = true;
                is_complete = false;
                break;
            };
            decided.insert(selector, behavior);
        }
        // Compilers search for the selector in halves. A call that goes to the other half differs from the
        // first comparison on, which says nothing about the candidate, so compare it with one that goes to
        // the same half. This has a budget of its own. Where that ends, the answers above stay.
        let half = |s: u32| self.found.halves.range(..=s).next_back().copied();
        let mut budget = MAX_CANDIDATE_INSTRUCTIONS;
        let mut by_half: BTreeMap<u32, Option<Behavior>> = BTreeMap::new();
        for &selector in candidates.iter().filter(|&&s| half(s) != half(usual)) {
            let start = half(selector).unwrap_or(0);
            let baseline = by_half.entry(start).or_insert_with(|| {
                let mut same = (start..=u32::MAX).take_while(|&s| half(s).unwrap_or(0) == start);
                let same = Call::Selector(same.find(is_unmatched)?);
                self.follow_call(same, None, None, &mut budget)
            });
            let Some(baseline) = baseline else {
                continue;
            };
            let call = Call::Selector(selector);
            let Some(behavior) = self.follow_call(call, Some(baseline), None, &mut budget) else {
                break;
            };
            decided.insert(selector, behavior);
        }
        // That was the shortest way to each function. What a call does on the others counts as well.
        let mut budget = MAX_WAYS_INSTRUCTIONS;
        for (selector, behavior) in decided {
            let Some(mut entry) = behavior.entry else {
                // It gets through, but the test itself jumps to an address that nobody can name.
                self.found.accepts_unmatched_calls |= behavior.succeeds;
                continue;
            };
            let call = Call::Selector(selector);
            let same_half = by_half.get(&half(selector).unwrap_or(0));
            let baseline = same_half.and_then(Option::as_ref).unwrap_or(&unmatched);
            let ways = self.follow_call(call, Some(baseline), Some(entry.pc), &mut budget);
            if let Some(ways) = ways {
                entry.before = ways.done;
                entry.value_rejected = !ways.takes_value;
            } else {
                // A way that was not followed may write, or take a value.
                entry.before.writes = true;
                entry.value_rejected = false;
            }
            self.found.entries.insert(selector.to_be_bytes(), entry);
        }
        // Few contracts tell one to three bytes from none, or one of them from another. They come last, because some read
        // as the selector of a function. Each has a budget of its own, so that the candidates have as much as before.
        if asks_few_bytes {
            let parts = self.parts();
            let succeeds = |len: u8| {
                let budget = &mut { MAX_CALL_INSTRUCTIONS };
                let mut succeeds = |like| {
                    self.follow_call(Call::Few(len, like), None, None, budget)
                        .is_none_or(|call| call.succeeds)
                };
                // The lowest number in each part that so many bytes can read as.
                let step = 1u64 << (32 - 8 * u32::from(len));
                let likes = parts.iter().filter_map(|part| {
                    let like = u64::from(*part.start()).next_multiple_of(step);
                    u32::try_from(like).ok().filter(|like| part.contains(like))
                });
                succeeds(None) && likes.map(Some).any(&mut succeeds)
            };
            self.found.accepts_unmatched_calls |= (1..4).any(succeeds);
        }
        is_complete
    }

    /// A call of a function can end before it gets there: code in front of the dispatcher can ask for anything, such
    /// as the sender or a slot. What it does then is what a call of that function does.
    fn look_in_front(&mut self) {
        let mut budget = MAX_FRONT_INSTRUCTIONS;
        for (selector, may_take_value) in self.functions_that_may_end(&mut budget) {
            let Some(&Entry { pc, .. }) = self.found.entries.get(&selector) else {
                continue;
            };
            let call = Call::Selector(u32::from_be_bytes(selector));
            let ways = self.follow_call(call, None, Some(pc), &mut budget);
            let Some(entry) = self.found.entries.get_mut(&selector) else {
                continue;
            };
            if let Some(ways) = ways {
                entry.before = entry.before.or(ways.ends).or(ways.done);
                entry.takes_value_elsewhere = ways.accepts_value;
                // The dispatcher is not the only way to the function: `if callvalue() { deposit() }` can be another one.
                entry.value_rejected &= !ways.takes_value;
            } else {
                // A way that was not followed may write, and take a value if it has not refused one.
                entry.before = Effects::ANY;
                entry.takes_value_elsewhere = may_take_value;
            }
        }
    }

    /// The functions that some path in `ends` is possible for, or that are `elsewhere`, and whether such a path may take
    /// a value. Most contracts have none: a fallback is behind the comparisons with all functions.
    fn functions_that_may_end(&self, budget: &mut usize) -> BTreeMap<[u8; 4], bool> {
        let mut found = self.elsewhere.clone();
        for takes_value in [true, false] {
            let mut others: BTreeSet<[u8; 4]> = (self.found.entries.keys().copied())
                .filter(|selector| !found.contains_key(selector) || takes_value)
                .collect();
            // All ends of a fallback know the same.
            let mut seen = HashSet::new();
            let ends = self.ends.iter().filter(|(_, takes)| *takes == takes_value);
            for (facts, _) in ends.filter(|end| seen.insert(end.0.0.as_ref().map(Rc::as_ptr))) {
                if others.is_empty() {
                    break;
                }
                let range = facts.range();
                let mut steps = facts.steps();
                let mut possible = Vec::new();
                if !range.is_empty() {
                    let bounds = range.start().to_be_bytes()..=range.end().to_be_bytes();
                    for &selector in others.range(bounds) {
                        steps += 1 + facts.steps();
                        if facts.admit(u32::from_be_bytes(selector)) {
                            possible.push(selector);
                        }
                    }
                }
                if spend(budget, steps.div_ceil(STEPS_PER_INSTRUCTION)).is_none() {
                    // For all that is known, it is possible for each of them.
                    possible = others.iter().copied().collect();
                }
                for selector in possible {
                    others.remove(&selector);
                    found.insert(selector, takes_value);
                }
            }
        }
        found
    }

    /// The selectors in parts within which all tests of how large a selector is have the same result.
    fn parts(&self) -> Vec<RangeInclusive<u32>> {
        let starts = self.found.halves.iter().copied().filter(|&start| start > 0);
        let ends = starts.clone().map(|start| start - 1).chain([u32::MAX]);
        (std::iter::once(0).chain(starts).zip(ends))
            .map(|(start, end)| start..=end)
            .collect()
    }

    /// Whether `predicate` holds in `call`, if its first four bytes decide that.
    fn holds(&self, predicate: &Predicate, call: Call) -> Option<bool> {
        let (like, few_bytes) = match call {
            Call::Zeros(_) => return predicate.holds_for(0),
            Call::Selector(selector) => return predicate.holds_for(selector),
            Call::Few(len, like) => (like, Some(len)),
            Call::Other(like) => (like, None),
        };
        if let Some(start) = predicate.upper_side() {
            // `like` stands for a part that ends at each comparison the walk saw. Where that stopped early, a later
            // comparison may divide the part again.
            let like = like.filter(|_| self.found.halves.contains(&start))?;
            return predicate.holds_for(like);
        }
        // Code that does not ask for the size takes few bytes for the selector of a function that ends with zeros. The run of
        // a candidate that is no function says nothing about them, because it had four bytes.
        let is_run = |s: u32| {
            few_bytes.is_none() && self.candidates.contains(&s)
                || self.found.entries.contains_key(&s.to_be_bytes())
        };
        let solutions = predicate.solutions()?;
        let solutions = solutions.and_then(|all| match few_bytes {
            Some(len) => all.of_few_bytes(len),
            None => Some(all),
        });
        let Some(solutions) = solutions else {
            return Some(false);
        };
        // The walk has run some of them, so they end soon if they are all known.
        let part = like.map_or(0..=u32::MAX, |like| self.part(like));
        (solutions.within(part).all(is_run)).then_some(false)
    }

    /// The part of [`Self::parts`] with this selector.
    fn part(&self, selector: u32) -> RangeInclusive<u32> {
        let halves = &self.found.halves;
        let start = halves.range(..=selector).next_back().copied().unwrap_or(0);
        let next = selector
            .checked_add(1)
            .and_then(|s| halves.range(s..).next());
        start..=next.map_or(u32::MAX, |next| next - 1)
    }

    /// Follow `call`, taking every branch that its first four bytes do not decide both ways.
    ///
    /// With a `baseline`, stop at the first path that succeeds after doing something the baseline
    /// never does, or follow all other paths up to the block `until`. Returns `None` when the budget runs
    /// out first.
    fn follow_call(
        &self,
        call: Call,
        baseline: Option<&Behavior>,
        until: Option<usize>,
        budget: &mut usize,
    ) -> Option<Behavior> {
        let holds = |predicate: &Predicate| self.holds(predicate, call);
        let mut behavior = Behavior::default();
        let mut paths = VecDeque::from([CallPath {
            pc: 0,
            machine: Machine::at_call_start(),
            entry: None,
            differs: false,
        }]);
        // Paths that differ from the baseline are counted apart.
        let mut seen = [Visits::default(), Visits::default()];
        let mut visits = CallVisits::default();
        while let Some(mut path) = paths.pop_front() {
            if until == Some(path.pc) {
                behavior.join(&path.machine);
                continue;
            }
            let Some(block) = self.cfg.blocks.get(&path.pc) else {
                // Running off the end of the code is an implicit `STOP`.
                if behavior.succeed(path.pc, &mut path, baseline) && until.is_none() {
                    return Some(behavior);
                }
                continue;
            };
            let ways_back = if self.tells_callers_apart {
                path.machine.code_addresses(self.cfg)
            } else {
                Vec::new()
            };
            if visits.count(path.pc, ways_back) > MAX_EXACT_VISITS {
                path.machine = path.machine.forget();
            }
            if !visits.others.is_empty() {
                self.has_two_callers.set(true);
            }
            *budget = budget.checked_sub(path.machine.weight())?;
            if seen[usize::from(path.differs)].count(path.pc, &path.machine) > 1 {
                continue;
            }
            behavior.blocks.insert(path.pc);
            if baseline.is_some_and(|b| !b.blocks.contains(&path.pc)) {
                path.entry.get_or_insert(Entry {
                    pc: path.pc,
                    value_rejected: path.machine.value_rejected,
                    from_table: false,
                    in_source: true,
                    before: path.machine.effects,
                    takes_value_elsewhere: false,
                });
            }
            let mut next = vec![(block.end_pc, path.machine.value_rejected)];
            for at in block.insn_start..block.insn_end {
                let insn = &self.insns[at];
                *budget = budget.checked_sub(1)?;
                path.machine.note_effects(self.insns, block, at);
                let step = execute(self.code, &mut path.machine, insn);
                path.machine.assume(call, insn, holds);
                let (target, condition) = match step {
                    Step::Next => continue,
                    Step::Fork(step, hash, _) => {
                        let index: SelectorHash = hash.iter().copied().chain([step]).collect();
                        let index = call.selector().and_then(|s| eval_hash(&index, s));
                        path.machine
                            .push(index.map_or(Value::Unknown, Value::constant));
                        continue;
                    }
                    Step::Abort => {
                        next.clear();
                        break;
                    }
                    Step::Accept => {
                        if !insn.opcode.is_terminator {
                            behavior.observe(insn.pc, &mut path, baseline);
                            continue;
                        }
                        if behavior.succeed(insn.pc, &mut path, baseline) && until.is_none() {
                            return Some(behavior);
                        }
                        next.clear();
                        break;
                    }
                    Step::Jump(target) => (target, Value::constant(Word::ONE)),
                    Step::Branch(target, condition) => (target, condition),
                };
                let before = path.machine.value_rejected;
                let outcome = |taken| condition.outcome(taken, holds);
                next.clear();
                if let Some(value_is_zero) = outcome(false) {
                    next.push((block.end_pc, before || value_is_zero));
                }
                if let Some(value_is_zero) = outcome(true) {
                    match target.as_word() {
                        Some(word) => next.extend(
                            word.as_usize()
                                .filter(|pc| self.cfg.valid_jumpdests.contains(pc))
                                .map(|pc| (pc, before || value_is_zero)),
                        ),
                        // Real code follows, it just cannot be named. A failed test is static.
                        None => {
                            if behavior.succeed(insn.pc, &mut path, baseline) && until.is_none() {
                                return Some(behavior);
                            }
                            // It may write and still get to `until`, or end.
                            behavior.done.writes = true;
                            behavior.ends = Effects::ANY;
                        }
                    }
                }
            }
            let CallPath {
                machine,
                entry,
                differs,
                ..
            } = path;
            let mut go_on = |mut machine: Machine, (pc, value_rejected)| {
                if value_rejected && !machine.value_rejected {
                    machine.reject_value();
                }
                paths.push_back(CallPath {
                    pc,
                    machine,
                    entry,
                    differs,
                });
            };
            // Most blocks have one way on, which takes the state along.
            if let Some((last, others)) = next.split_last() {
                for &other in others {
                    go_on(machine.clone(), other);
                }
                go_on(machine, *last);
            }
        }
        Some(behavior)
    }

    fn follow(&mut self, path: Path, step: Step, next_pc: usize) {
        let Path {
            block_pc,
            insn,
            machine,
            mut history,
        } = path;
        match step {
            Step::Next if self.cfg.blocks.contains_key(&next_pc) => {
                self.enter(next_pc, machine, history);
            }
            // Running off the end of the code is an implicit `STOP`.
            Step::Next => self.end(&machine, &mut history),
            Step::Accept => {
                let ended = self.insns[insn - 1].opcode.is_terminator;
                if ended || machine.matched.is_some() {
                    self.end(&machine, &mut history);
                    return;
                }
                self.found.accepts_unmatched_calls = true;
                self.late.push_back(Path {
                    block_pc,
                    insn,
                    machine,
                    history: History {
                        late: true,
                        ..history
                    },
                });
            }
            Step::Abort => {}
            Step::Jump(target) => self.jump(block_pc, &target, machine, history),
            Step::Branch(target, condition) => {
                let from = (block_pc, next_pc);
                self.branch(from, target, &condition, machine, history);
            }
            Step::Fork(step, hash, bound) => {
                self.found.blocks.insert(block_pc);
                let index: SelectorHash = hash.iter().copied().chain([step]).collect();
                for i in 0..bound {
                    let constant = Word::new(i);
                    let mut fork = machine.clone();
                    fork.push(Value::constant(constant));
                    let predicate = Predicate::Selector {
                        hash: index.clone(),
                        op: 0x14,
                        constant,
                        from_code: false,
                    };
                    self.enqueue(Path {
                        block_pc,
                        insn,
                        machine: fork,
                        history: history.assuming(predicate, true),
                    });
                }
            }
        }
    }

    fn jump(
        &mut self,
        block_pc: usize,
        target: &Value,
        mut machine: Machine,
        mut history: History,
    ) {
        let Value::Const { word, from_code } = target else {
            // Real code follows, it just cannot be named. A failed dispatch would be static.
            self.end(&machine, &mut history);
            return;
        };
        let Some(pc) = word
            .as_usize()
            .filter(|pc| self.cfg.valid_jumpdests.contains(pc))
        else {
            return;
        };
        if *from_code {
            self.found.blocks.insert(block_pc);
            if let Some((selector, proven_at)) = machine.matched {
                let entry = Entry {
                    pc,
                    value_rejected: machine.value_rejected,
                    from_table: true,
                    in_source: history.late,
                    before: machine.effects,
                    takes_value_elsewhere: false,
                };
                self.record(selector, entry, Some(proven_at));
                return;
            }
        }
        if pc <= block_pc {
            let place = keyed_hash((pc, machine.code_addresses(self.cfg)));
            self.checked_steps += history.turned.len();
            let is_new = Rc::make_mut(&mut history.turned).insert(place);
            history.backward_jumps += u32::from(!is_new);
            if history.backward_jumps > MAX_EXACT_BACKWARD_JUMPS {
                machine = machine.forget();
            }
        }
        self.enter(pc, machine, history);
    }

    fn branch(
        &mut self,
        (block_pc, next_pc): (usize, usize),
        target: Value,
        condition: &Value,
        machine: Machine,
        history: History,
    ) {
        let constant = condition.as_word().map(|word| word != Word::ZERO);
        let condition = condition.as_condition();
        let mut in_source = false;
        if let Some(Condition {
            predicate: Predicate::Selector { hash, .. },
            ..
        }) = &condition
        {
            in_source |= hash.first() == Some(&LEFT_ALIGN);
            if in_source || history.late {
                self.found.source_blocks.insert(block_pc);
            } else {
                self.found.blocks.insert(block_pc);
            }
        }
        for taken in [true, false] {
            if constant.is_some_and(|c| c != taken) {
                continue;
            }
            let to = if taken {
                target.clone()
            } else {
                Value::constant(Word::new(next_pc as u128))
            };
            let mut machine = machine.clone();
            let mut history = history.clone();
            let mut proven = None;
            if condition.as_ref().is_some_and(|c| c.excludes_value(taken)) {
                machine.reject_value();
            }
            if let Some(c) = &condition
                && let Some(holds) = c.implies(taken)
            {
                match &c.predicate {
                    Predicate::ValueIsZero => {}
                    Predicate::IsShort => history.is_settled |= holds,
                    Predicate::Selector {
                        hash,
                        op,
                        constant,
                        from_code,
                    } => {
                        if in_source
                            && holds
                            && let Some(selector) = c.predicate.selector()
                        {
                            // Only one selector gets here. Zero is also what a call without calldata
                            // reads; that call is followed later.
                            self.candidates.insert(selector);
                            self.found.accepts_unmatched_calls |= selector == 0;
                            let mut history = history.assuming(c.predicate.clone(), holds);
                            self.settle(&machine, &mut history);
                            continue;
                        }
                        if hash.is_empty() && *op == 0x14 && holds {
                            proven = Some((*constant, *from_code));
                        } else if holds {
                            let only = only_selector(
                                &c.predicate,
                                &history.facts,
                                &mut self.checked_steps,
                            );
                            proven = only.map(|only| (Word::new(only.into()), false));
                        }
                        history = history.assuming(c.predicate.clone(), holds);
                    }
                }
            }
            if let Some((constant, from_code)) = proven {
                let selector = constant.as_u128().and_then(|v| u32::try_from(v).ok());
                self.checked_steps += history.facts.steps();
                let Some(selector) = selector.filter(|&s| history.facts.admit(s)) else {
                    continue;
                };
                // A call without calldata may get here as well, see `decide_candidates`.
                self.found.accepts_unmatched_calls |= selector == 0;
                let selector = selector.to_be_bytes();
                if to.as_word().is_none() {
                    *self.elsewhere.entry(selector).or_default() |= !machine.value_rejected;
                }
                let Some(pc) = to.as_usize().filter(|pc| self.is_entry(*pc, taken)) else {
                    continue;
                };
                if machine.matched.is_none() {
                    let entry = Entry {
                        pc,
                        value_rejected: machine.value_rejected,
                        from_table: false,
                        in_source: history.late,
                        before: machine.effects,
                        takes_value_elsewhere: false,
                    };
                    self.record(selector, entry, None);
                }
                if !from_code {
                    continue;
                }
                machine.matched = Some((selector, pc));
            }
            if taken {
                self.jump(block_pc, &to, machine, history);
            } else if self.cfg.blocks.contains_key(&next_pc) {
                self.enter(next_pc, machine, history);
            } else {
                self.end(&machine, &mut history);
            }
        }
    }

    /// A path can end in success here, or goes on where it is not followed.
    fn end(&mut self, machine: &Machine, history: &mut History) {
        self.found.accepts_unmatched_calls |= machine.matched.is_none();
        self.settle(machine, history);
    }

    /// Remember which functions this path is possible for, because it may end before it gets to them.
    fn settle(&mut self, machine: &Machine, history: &mut History) {
        if std::mem::replace(&mut history.is_settled, true) {
            return;
        }
        let takes_value = !machine.value_rejected;
        if let Some((selector, _)) = machine.matched {
            *self.elsewhere.entry(selector).or_default() |= takes_value;
        } else {
            self.ends.push((history.facts.clone(), takes_value));
        }
    }

    fn is_entry(&self, pc: usize, jumped: bool) -> bool {
        if jumped {
            self.cfg.valid_jumpdests.contains(&pc)
        } else {
            self.cfg.blocks.contains_key(&pc)
        }
    }

    /// A path gets to `selector` at `found`, in a table on the way from `proven_at`.
    fn record(&mut self, selector: [u8; 4], found: Entry, proven_at: Option<usize>) {
        let Some(entry) = self.found.entries.get_mut(&selector) else {
            self.found.entries.insert(selector, found);
            return;
        };
        if entry.pc != found.pc && proven_at != Some(entry.pc) {
            let takes_value = !(entry.value_rejected && found.value_rejected);
            *self.elsewhere.entry(selector).or_default() |= takes_value;
        }
        let before = entry.before.or(found.before);
        if found.from_table && !entry.from_table {
            *entry = found;
        } else if entry.from_table == found.from_table {
            entry.value_rejected &= found.value_rejected;
        }
        entry.before = before;
    }
}

/// Whether a block that was not run may look for a function: it reads the start of the calldata, or compares something with
/// a number of four bytes and branches on the result. Such a number is also in front of a call, where it is shifted and
/// stored.
fn may_ask_for_selector(block: &[Instruction]) -> bool {
    let is = |insn: &Instruction, ops: &[u8]| ops.contains(&insn.opcode.byte);
    let is_zero = |insn: &Instruction| {
        is(insn, &[0x3d, 0x59]) || insn.opcode.is_push() && insn.immediate.iter().all(|&b| b == 0)
    };
    let reads = (block.windows(2)).any(|pair| is_zero(&pair[0]) && is(&pair[1], &[0x35]));
    let number = block.iter().position(|insn| is(insn, &[0x63]));
    let compares = number.is_some_and(|at| {
        let any = |ops| block[at..].iter().any(|insn| is(insn, ops));
        block.last().is_some_and(|last| is(last, &[0x57]))
            && any(&[0x03, 0x10, 0x11, 0x14, 0x18])
            && !any(&[0x1b, 0x52])
    });
    reads || compares
}

/// Whether an instruction can make memory larger, which has no bytes at first. Its size is that of what was used, also by
/// a read, and nothing makes it smaller.
fn uses_memory(op: u8) -> bool {
    matches!(op, 0x20 | 0x37 | 0x39 | 0x3c | 0x3e | 0x51..=0x53 | 0x5e | 0xa0..=0xa4 | 0xf0..=0xf5 | 0xfa)
}

/// Execute one instruction. `code` backs `CODECOPY`.
fn execute(code: &[u8], m: &mut Machine, insn: &Instruction) -> Step {
    let op = insn.opcode.byte;
    m.may_have_used_memory |= uses_memory(op);
    match op {
        0x5f..=0x7f => m.push(
            insn.imm_as_word32()
                .map_or(Value::Unknown, |w| Value::constant(Word::from_be_bytes(w))),
        ),
        0x80..=0x8f => m.dup(usize::from(op - 0x7f)),
        0x90..=0x9f => m.swap(usize::from(op - 0x8f)),
        0x50 => drop(m.pop()),
        0x5b => {}
        0x58 => m.push(Value::constant(Word::new(insn.pc as u128))),
        0x01..=0x04 | 0x06 | 0x0a | 0x10 | 0x11 | 0x14 | 0x16..=0x18 | 0x1a..=0x1c => {
            let (a, b) = (m.pop(), m.pop());
            if let Some(fork) = table_index(op, &a, &b) {
                return fork;
            }
            m.push(binary(op, a, b));
        }
        // Without a sign bit, a comparison is the same with and without a sign.
        0x12 | 0x13 => {
            let (a, b) = (m.pop(), m.pop());
            m.push(if a.is_positive() && b.is_positive() {
                binary(op - 2, a, b)
            } else {
                Value::Unknown
            });
        }
        0x15 => {
            let value = m.pop();
            m.push(is_zero(&value));
        }
        0x19 => {
            let word = m.pop().as_word().and_then(|w| Word::apply_unary(op, w));
            m.push(word.map_or(Value::Unknown, Value::constant));
        }
        0x34 => m.push(if m.value_rejected {
            Value::ZERO
        } else {
            Value::call_value()
        }),
        // Solar and code written by hand use these as a zero that costs less than `PUSH1 0`.
        0x3d if !m.may_have_return_data => m.push(Value::ZERO),
        0x59 if !m.may_have_used_memory => m.push(Value::ZERO),
        0x35 => {
            let offset = m.pop();
            m.push(if offset.as_word() == Some(Word::ZERO) {
                Value::CalldataHead
            } else {
                Value::Unknown
            });
        }
        0x51 => {
            let offset = m.pop();
            m.push(m.memory.load_word(&offset));
        }
        0x52 => {
            let (offset, value) = (m.pop(), m.pop());
            m.memory.store_word(&offset, &value);
        }
        0x53 => {
            let (offset, _) = (m.pop(), m.pop());
            let len = Value::constant(Word::ONE);
            m.memory.write(&offset, &len, |_| Byte::Unknown);
        }
        0x37 | 0x39 | 0x3e | 0x5e => {
            let (dst, src, len) = (m.pop(), m.pop(), m.pop());
            let from = src.as_word().map(|w| w.as_usize().unwrap_or(usize::MAX));
            m.memory.write(&dst, &len, |i| match (op, from) {
                (0x39, Some(from)) => Byte::Const {
                    // Reads past the end of the code are zero.
                    byte: from
                        .checked_add(i)
                        .and_then(|at| code.get(at))
                        .copied()
                        .unwrap_or(0),
                    from_code: true,
                },
                (0x37, Some(from)) => calldata_byte(from.saturating_add(i)),
                _ => Byte::Unknown,
            });
        }
        0x3c => {
            for _ in 0..4 {
                m.pop();
            }
            m.memory.clobber();
        }
        0x56 => return Step::Jump(m.pop()),
        0x57 => {
            let (target, condition) = (m.pop(), m.pop());
            return Step::Branch(target, condition);
        }
        0xfd | 0xfe => return Step::Abort,
        0x00 | 0xf3 | 0xff => return Step::Accept,
        _ if insn.opcode.is_terminator => return Step::Abort,
        _ => {
            for _ in 0..insn.opcode.inputs {
                m.pop();
            }
            // `SWAPN` leaves more than are kept.
            for _ in 0..usize::from(insn.opcode.outputs).min(MAX_STACK) {
                m.push(Value::Unknown);
            }
            m.may_have_return_data |= matches!(op, 0xf0..=0xf2 | 0xf4 | 0xf5 | 0xfa);
            // Storage writes, logs, creates, and calls (which also write their output).
            if matches!(op, 0x55 | 0x5d | 0xa0..=0xa4 | 0xf0..=0xf2 | 0xf4 | 0xf5 | 0xfa) {
                m.memory.clobber();
                return Step::Accept;
            }
        }
    }
    Step::Next
}

/// `hash(selector) % n` and `hash(selector) & (2^k - 1)` select one of a few table entries.
fn table_index(op: u8, a: &Value, b: &Value) -> Option<Step> {
    let (hash, constant, bound) = match (op, a, b) {
        (0x06, Value::Selector(hash), Value::Const { word, .. }) => (hash, *word, word.as_u128()?),
        (0x16, Value::Selector(hash), Value::Const { word, .. })
        | (0x16, Value::Const { word, .. }, Value::Selector(hash)) => {
            let bound = word.as_u128()?.checked_add(1)?;
            (hash, *word, Some(bound).filter(|n| n.is_power_of_two())?)
        }
        _ => return None,
    };
    let step = HashStep {
        op,
        constant,
        constant_on_top: false,
    };
    (1..=MAX_FANOUT)
        .contains(&bound)
        .then(|| Step::Fork(step, hash.clone(), bound))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A state whose first `len` bytes of memory are not zero.
    fn state(len: usize, byte: u8) -> Machine {
        let mut machine = Machine::at_call_start();
        for start in (0..len).step_by(MAX_TRACKED_WRITE) {
            let at = |n: usize| Value::constant(Word::new(n as u128));
            let from_code = false;
            machine
                .memory
                .write(&at(start), &at(MAX_TRACKED_WRITE), |_| Byte::Const {
                    byte,
                    from_code,
                });
        }
        machine
    }

    #[test]
    fn a_visit_is_known_by_its_block_and_state() {
        let mut visits = Visits::default();
        for pc in 0..2 {
            for byte in 1..3 {
                assert_eq!(visits.count(pc, &state(256, byte)), 1);
                assert_eq!(visits.count(pc, &state(256, byte)), 2);
            }
            assert_eq!(visits.count(pc, &state(128, 1)), 1);
            assert_eq!(visits.count(pc, &Machine::at_call_start()), 1);
        }
    }
}
