//! Return types, read from how the code encodes its results.
//!
//! A selector does not cover the return types, so no signature database knows them. The code does:
//! before solc returns a value whose type is narrower than a word, it cleans the unused bits, and
//! how it does that is the type. `ISZERO ISZERO` is a `bool`, `AND` with 160 ones an `address`,
//! `SIGNEXTEND(2, x)` an `int24`.
//!
//! Each function is run from PC 0 with its selector as the only known input. The run follows both
//! sides of every branch that it cannot decide, and records what memory holds at each `RETURN`.
//! All of them encode the same type, so one that is understood is enough, and a path that cannot be
//! followed only loses evidence. That holds for paths which read the selector. Any other one proves
//! nothing, since it could be a path of another function.
//!
//! Some types have the same encoding and cleanup. Those get the most common name of their group:
//! `uint256` for `int256` and `bytes32`, `address` for `uint160`, `string` for `bytes`, and `uint8`
//! for enums. Where the code does not show the type at all, for example because the optimizer
//! folded the cleanup of a constant, nothing is claimed, unless only one type has such constants.
//!
//! What a missing cleanup means depends on the pipeline. The older one of solc optimizes one block at a
//! time, so it cannot drop the cleanup of a value from another block. The via-IR pipeline looks at whole
//! functions and keeps one cleanup of several, wherever that is. [`Machine::settle`] tells them apart.

use super::immutables::Filled;
use super::solar;
use super::vyper;
use crate::ContractAnalysis;
use crate::cfa::hash::Seeded;
use crate::cfg::ControlFlowGraph;
use crate::disasm::{Instruction, disassemble};
use crate::ir::parameter_types;
use crate::selector::word::Word;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::BuildHasher;

/// Instructions evaluated per function and per contract. Entering a block costs extra for its state, and
/// so does an instruction that looks at the whole stack.
/// None of 1,693 deployed and generated contracts needs more than 670,000 in total.
const MAX_FUNCTION_WORK: usize = 40_000;
const MAX_CONTRACT_WORK: usize = 1_200_000;
/// Visits of one block with exact state before its states are merged, so that short loops over a
/// fixed number of results are unrolled.
const MAX_EXACT_VISITS: usize = 8;
/// Largest number of returned words that are declared one by one.
const MAX_RETURNED_WORDS: usize = 32;
/// Different results kept per function.
const MAX_OBSERVED: usize = 64;
/// Memory words tracked per path.
const MAX_CELLS: usize = 256;
/// Execution halts if there are more words on the stack than this. The paths here start at PC 0 with an
/// empty stack, and where some of it is not known, there are fewer words here than in the EVM.
pub(super) const MAX_STACK: usize = 1024;
/// Instructions of a block looked at to find out where an operand comes from.
const MAX_LOOK_BACK: usize = 32;

/// How the code cut a value down to its type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Cleanup {
    Bool,
    Uint(u16),
    Int(u16),
    /// The number of leading bytes that are kept.
    Bytes(u16),
    /// Not a cleanup: the distance between two places in memory, such as the offset of an encoded
    /// element. Never a result by itself.
    Distance,
    /// Not a cleanup: a constant that was loaded from memory, as [`Evidence::copied`].
    Copied,
    /// Not a cleanup: the offset of a `bytes` or `string` among other results.
    Text,
}

/// What is known about a word whose value is not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Evidence {
    cleanup: Option<Cleanup>,
    /// The cleanup came before the code that encodes the result, so it may belong to a conversion such
    /// as `uint256(uint8(x))`.
    early: bool,
    /// The code that encodes the result loaded the value from memory. ABI coder v1 does that with the
    /// elements of arrays and does not clean them.
    copied: bool,
    /// The code that encodes the result compared the value with a small constant, as it does with an
    /// enum: a value past the last member is an error.
    checked: bool,
    /// Two paths disagree.
    mixed: bool,
    /// Some path gives a value that may use all bits and was not cleaned.
    full: bool,
    /// Some path gives a value that fits a narrower type, so a cleanup would have been redundant.
    narrow: bool,
    /// The bits that constants and narrow values without a cleanup may use.
    uncleaned: Word,
    /// A number that was rounded to whole words is a part of this sum. The size of a text is one. That of
    /// an array is not, since its length is multiplied.
    rounded: bool,
    /// The bytes by which some word was shifted left. Shifting it back is a mask.
    shifted: u8,
    /// This is a constant plus a multiple of so many bytes, as the size of a list is with the size of its elements.
    /// Zero if nothing is known about that.
    factor: u16,
}

impl Evidence {
    const NONE: Self = Self {
        cleanup: None,
        early: false,
        copied: false,
        checked: false,
        mixed: false,
        full: false,
        narrow: false,
        uncleaned: Word::ZERO,
        rounded: false,
        shifted: 0,
        factor: 0,
    };
    const FULL: Self = Self {
        full: true,
        ..Self::NONE
    };
    /// Something else than its encoder shows the type of this value, but it is not known what.
    const UNSEEN: Self = Self {
        checked: true,
        ..Self::FULL
    };

    fn cleaned(cleanup: Cleanup) -> Self {
        Self {
            cleanup: Some(cleanup),
            ..Self::NONE
        }
    }

    /// A value that was not cleaned, but cannot use other bits than these.
    fn narrow(bits: Word) -> Self {
        Self {
            narrow: true,
            uncleaned: bits,
            ..Self::NONE
        }
    }

    /// An upper bound of the value, if it is narrow on every path.
    fn largest(self) -> Option<Word> {
        let is_bounded = self.narrow && !self.full && self.cleanup.is_none();
        is_bounded.then_some(self.uncleaned)
    }

    fn join(self, other: Self) -> Self {
        let clash = matches!((self.cleanup, other.cleanup), (Some(a), Some(b)) if a != b);
        Self {
            cleanup: self.cleanup.or(other.cleanup),
            early: self.early || other.early,
            copied: self.copied || other.copied,
            checked: self.checked || other.checked,
            mixed: self.mixed || other.mixed || clash,
            full: self.full || other.full,
            narrow: self.narrow || other.narrow,
            uncleaned: Word::apply(0x17, self.uncleaned, other.uncleaned).unwrap_or(Word::ZERO),
            rounded: self.rounded || other.rounded,
            shifted: if self.shifted == other.shifted {
                self.shifted
            } else {
                0
            },
            factor: if self.factor == other.factor {
                self.factor
            } else {
                0
            },
        }
    }

    /// `None` if the evidence does not decide the type.
    fn type_name(self, compiler: Compiler) -> Option<String> {
        let encoder_cleans = compiler.encoder_cleans;
        let is_cleaned = self.cleanup.is_some() && !self.early;
        let is_uncleaned_element = self.copied && !compiler.cleans_elements;
        if self.mixed || (!is_cleaned && (self.checked || is_uncleaned_element)) {
            return None;
        }
        let full = || Some("uint256".to_string());
        let cleanup = match self.cleanup {
            Some(_) if self.early && encoder_cleans => return full(),
            // Solidity does not convert a `bool` to anything else.
            Some(cleanup) if !self.early || cleanup == Cleanup::Bool => cleanup,
            None if !self.narrow && (self.full || encoder_cleans) => return full(),
            // Constants of this size are addresses. Numbers are smaller, hashes larger.
            None if !self.narrow && is_as_long_as_an_address(self.uncleaned) => Cleanup::Uint(160),
            _ => return None,
        };
        // What was not cleaned must be a value of the type anyway.
        let excess = |op, by: u16| Word::apply(op, Word::new(by.into()), self.uncleaned);
        let (fits, name) = match cleanup {
            Cleanup::Bool => (excess(0x1c, 1), "bool".to_string()),
            Cleanup::Uint(160) => (excess(0x1c, 160), "address".to_string()),
            Cleanup::Uint(bits) => (excess(0x1c, bits), format!("uint{bits}")),
            Cleanup::Int(bits) => (excess(0x1c, bits - 1), format!("int{bits}")),
            Cleanup::Bytes(len) => (excess(0x1b, 8 * len), format!("bytes{len}")),
            Cleanup::Text => (Some(self.uncleaned), "string".to_string()),
            Cleanup::Distance | Cleanup::Copied => return None,
        };
        (!self.full && fits == Some(Word::ZERO)).then_some(name)
    }
}

/// Memory that is addressed on its own: fixed addresses, or what a free memory pointer that is not
/// known pointed to when it was read at this PC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Region {
    Fixed,
    Allocated(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Value {
    Const(Word, Option<Cleanup>),
    Unknown(Evidence),
    /// `at` bytes into `region`, or any distance further on if not `exact`.
    Pointer {
        region: Region,
        at: usize,
        exact: bool,
        /// As in [`Evidence`].
        rounded: bool,
        /// As in [`Evidence`], for the part of the address that is not known.
        factor: u16,
    },
    /// The sum of an address and an unknown length, computed at this PC. Storing it as the free
    /// memory pointer shows that it was one. With the factor of the length, as in [`Evidence`].
    End(usize, u16),
    /// The first word of the calldata, which starts with the selector.
    CalldataHead,
    /// At least four.
    CalldataSize,
}

impl Value {
    const FULL: Self = Self::Unknown(Evidence::FULL);

    fn number(n: usize) -> Self {
        Self::Const(Word::new(n as u128), None)
    }

    fn cleaned(cleanup: Cleanup) -> Self {
        Self::Unknown(Evidence::cleaned(cleanup))
    }

    /// This value where a cleanup of the past does not count as one for the encoder.
    fn cleaned_earlier(self) -> Self {
        match self {
            Self::Const(word, _) => Self::Const(word, None),
            Self::Unknown(evidence) => Self::Unknown(Evidence {
                early: evidence.cleanup.is_some(),
                copied: false,
                checked: false,
                ..evidence
            }),
            other => other,
        }
    }

    /// This value where it was just loaded from memory.
    fn copied(self) -> Self {
        match self.cleaned_earlier() {
            Self::Const(word, _) => Self::Const(word, Some(Cleanup::Copied)),
            Self::Unknown(evidence) => Self::Unknown(Evidence {
                copied: true,
                ..evidence
            }),
            other => other,
        }
    }

    fn word(self) -> Option<Word> {
        match self {
            Self::Const(word, _) => Some(word),
            _ => None,
        }
    }

    fn evidence(self) -> Evidence {
        match self {
            Self::Const(uncleaned, cleanup @ (None | Some(Cleanup::Copied))) => Evidence {
                uncleaned,
                copied: cleanup.is_some(),
                full: needs_a_word(uncleaned),
                ..Evidence::NONE
            },
            Self::Const(_, Some(cleanup)) => Evidence::cleaned(cleanup),
            Self::Unknown(evidence) => evidence,
            Self::Pointer {
                rounded, factor, ..
            } => Evidence {
                rounded,
                factor,
                ..Evidence::FULL
            },
            Self::End(_, factor) => Evidence {
                factor,
                ..Evidence::FULL
            },
            _ => Evidence::FULL,
        }
    }

    /// Like [`Evidence::factor`], but `None` for what is known exactly, which is a constant plus nothing.
    fn factor(self) -> Option<u16> {
        match self {
            Self::Const(..) | Self::Pointer { exact: true, .. } => None,
            _ => Some(self.evidence().factor),
        }
    }

    /// The factor of the sum or the difference of these.
    fn common_factor(self, that: Self) -> u16 {
        match (self.factor(), that.factor()) {
            (Some(0), Some(_)) | (Some(_), Some(0)) => 0,
            (Some(a), Some(b)) => gcd(a, b),
            (a, b) => a.or(b).unwrap_or(0),
        }
    }

    /// The bits that may be set, if there are any that may not.
    fn possible_bits(self) -> Option<Word> {
        match self {
            Self::Const(word, _) => Some(word),
            Self::Unknown(evidence) => match evidence.cleanup {
                Some(Cleanup::Bytes(len)) if !evidence.mixed && !evidence.full => {
                    let all = Word::apply_unary(0x19, Word::ZERO)?;
                    let kept = Word::apply(0x1b, Word::new(256 - 8 * u128::from(len)), all)?;
                    // On another path, there can be a value that was not cleaned.
                    Word::apply(0x17, kept, evidence.uncleaned)
                }
                _ => evidence.largest(),
            },
            _ => None,
        }
    }

    /// Where in memory this points: `(region, at, exact)`.
    fn address(self) -> Option<(Region, usize, bool)> {
        match self {
            Self::Const(word, _) => Some((Region::Fixed, small(word)?, true)),
            Self::Pointer {
                region, at, exact, ..
            } => Some((region, at, exact)),
            _ => None,
        }
    }

    fn join(self, that: Self) -> Self {
        if self == that {
            return self;
        }
        let is_pointer = |value| matches!(value, Self::Pointer { .. });
        if (is_pointer(self) || is_pointer(that))
            && let (Some((region, a, x)), Some((other, b, y))) = (self.address(), that.address())
            && region == other
        {
            return Self::Pointer {
                region,
                at: a.min(b),
                exact: x && y && a == b,
                rounded: self.evidence().rounded || that.evidence().rounded,
                factor: match (self.factor(), that.factor()) {
                    (Some(a), Some(b)) if a != b => 0,
                    (a, b) => a.or(b).unwrap_or(0),
                },
            };
        }
        Self::Unknown(self.evidence().join(that.evidence()))
    }

    /// Whether this is anything but zero in every deployment, if that is known.
    fn is_nonzero(self, filled: &RefCell<Filled>) -> Option<bool> {
        match self {
            Self::Const(word, _) if filled.borrow().contains(word) => None,
            Self::Const(word, _) => Some(word != Word::ZERO),
            Self::Pointer { .. } | Self::CalldataSize => Some(true),
            _ => None,
        }
    }
}

/// Where solc keeps the free memory pointer.
const FREE_POINTER: Value = Value::Const(Word::new(0x40), None);

fn any_bits() -> Word {
    Word::from_be_bytes([0xff; 32])
}

/// A word as a memory address or length. No call can pay for more than this.
fn small(word: Word) -> Option<usize> {
    word.as_usize().filter(|&n| n < 1 << 31)
}

/// The type that `AND` with this word cuts a value down to.
fn mask_cleanup(mask: Word) -> Option<Cleanup> {
    let bytes = mask.to_be_bytes();
    if bytes.iter().any(|b| !matches!(b, 0x00 | 0xff)) {
        return None;
    }
    let ones = bytes.iter().filter(|&&b| b == 0xff).count();
    let run_at = |start: usize| bytes[start..start + ones].iter().all(|&b| b == 0xff);
    match ones {
        1..32 if run_at(32 - ones) => Some(Cleanup::Uint(8 * ones as u16)),
        // solc 0.4 cleans even a `bytes32`, which keeps all bits.
        1..=32 if run_at(0) => Some(Cleanup::Bytes(ones as u16)),
        _ => None,
    }
}

/// `op(a, b)` with `a` on top of the stack.
fn binary(op: u8, a: Value, b: Value, selector: u32, pc: usize, filled: &RefCell<Filled>) -> Value {
    let head = Word::apply(0x1b, Word::new(224), Word::new(selector.into())).unwrap_or(Word::ZERO);
    let is_comparison = matches!(op, 0x10..=0x14);
    if let (Value::Const(x, _), Value::Const(y, _)) = (a, b) {
        let cleanup = match op {
            _ if is_comparison => Some(Cleanup::Bool),
            0x16 => mask_cleanup(x).or(mask_cleanup(y)),
            _ => None,
        };
        if let Some(word) = Word::apply(op, x, y) {
            if !filled.borrow_mut().keeps(&[x, y], word) {
                let [a, b] = [(a, x), (b, y)].map(|(value, word)| {
                    let is_open = filled.borrow().contains(word);
                    if is_open { Value::FULL } else { value }
                });
                return binary(op, a, b, selector, pc, filled);
            }
            return Value::Const(word, cleanup);
        }
    }
    match (op, a, b) {
        // The selector: `SHR(224, head)`, `DIV(head, 2**224)`, or `AND(head, 0xffffffff << 224)`.
        (0x1c, Value::Const(..), Value::CalldataHead)
        | (0x04, Value::CalldataHead, Value::Const(..)) => {
            let known = match op {
                0x1c => a.word().filter(|by| *by >= Word::new(224)),
                _ => b.word().filter(|by| {
                    Word::apply(0x1c, Word::new(224), *by).is_some_and(|w| w != Word::ZERO)
                }),
            };
            let word = known
                .and_then(|_| Word::apply(op, a.word().unwrap_or(head), b.word().unwrap_or(head)));
            return word.map_or(Value::FULL, |word| Value::Const(word, None));
        }
        (0x16, Value::Const(mask, _), Value::CalldataHead)
        | (0x16, Value::CalldataHead, Value::Const(mask, _)) => {
            let rest = Word::apply(0x1b, Word::new(32), mask);
            return match Word::apply(0x16, mask, head) {
                Some(word) if rest == Some(Word::ZERO) => Value::Const(word, None),
                _ => mask_cleanup(mask).map_or(Value::FULL, Value::cleaned),
            };
        }
        // The proxy of Safe compares the whole word with `selector << 224`. If the selectors differ, so do
        // the words.
        (0x14, Value::CalldataHead, Value::Const(word, _))
        | (0x14, Value::Const(word, _), Value::CalldataHead)
            if Word::apply(0x1c, Word::new(224), word) != Some(Word::new(selector.into())) =>
        {
            return Value::Const(Word::ZERO, Some(Cleanup::Bool));
        }
        // At least four bytes of calldata.
        (0x10, Value::CalldataSize, Value::Const(c, _))
        | (0x11, Value::Const(c, _), Value::CalldataSize)
            if c <= Word::new(4) =>
        {
            return Value::Const(Word::ZERO, Some(Cleanup::Bool));
        }
        (0x11, Value::CalldataSize, Value::Const(c, _))
        | (0x10, Value::Const(c, _), Value::CalldataSize)
            if c < Word::new(4) =>
        {
            return Value::Const(Word::ONE, Some(Cleanup::Bool));
        }
        _ => {}
    }
    if let Some(value) = pointer_arithmetic(op, a, b) {
        return value;
    }
    let constant = a.word().or(b.word());
    // solc never allocates below 0x80, and a length is not known if the address is.
    if op == 0x01
        && constant
            .and_then(small)
            .is_some_and(|n| n >= 0x80 && n % 32 == 0)
        && (a.word().is_none() || b.word().is_none())
    {
        return Value::End(pc, a.common_factor(b));
    }
    let is = |value: Value, cleanup| value.evidence().cleanup == Some(cleanup);
    // The bits that are left of any word.
    let narrow = |op, a, b| Evidence::narrow(Word::apply(op, a, b).unwrap_or(any_bits()));
    let result = match (op, constant) {
        _ if is_comparison => Evidence::cleaned(Cleanup::Bool),
        (0x01 | 0x03, Some(_)) if is(a, Cleanup::Distance) || is(b, Cleanup::Distance) => {
            Evidence::cleaned(Cleanup::Distance)
        }
        (0x16 | 0x17, None) if is(a, Cleanup::Bool) && is(b, Cleanup::Bool) => {
            Evidence::cleaned(Cleanup::Bool)
        }
        (0x16, Some(mask)) => mask_cleanup(mask).map_or(Evidence::narrow(mask), Evidence::cleaned),
        (0x0b, _) => match a.word().and_then(small) {
            Some(last @ 0..31) => Evidence::cleaned(Cleanup::Int(8 * (last as u16 + 1))),
            _ => Evidence::FULL,
        },
        // `x + 0` and the like.
        (0x01 | 0x17 | 0x18, Some(Word::ZERO)) => {
            let other = if a.word().is_some() { b } else { a };
            return other;
        }
        (0x1b, _) if shifted_bytes(a).is_some() => Evidence {
            shifted: shifted_bytes(a).unwrap_or(0),
            ..narrow(op, a.word().unwrap_or(Word::ZERO), any_bits())
        },
        // What is left of a word that was shifted by as much in the other direction before.
        (0x1c | 0x1d, _) if shifted_bytes(a).is_some_and(|by| by == b.evidence().shifted) => {
            let bits = 256 - 8 * u16::from(b.evidence().shifted);
            Evidence::cleaned(if op == 0x1c {
                Cleanup::Uint(bits)
            } else {
                Cleanup::Int(bits)
            })
        }
        // Moving a packed field to either end of the word leaves the other bits zero.
        (0x1b | 0x1c, _) if a.word().is_some_and(|by| by != Word::ZERO) => {
            narrow(op, a.word().unwrap_or(Word::ZERO), any_bits())
        }
        (0x04, Some(factor)) if b.word().is_some_and(is_byte_shift) => {
            narrow(op, any_bits(), factor)
        }
        (0x02, Some(factor)) if is_byte_shift(factor) => narrow(op, any_bits(), factor),
        (0x1a, _) => Evidence::narrow(Word::new(0xff)),
        _ => Evidence::FULL,
    };
    Value::Unknown(Evidence {
        rounded: match op {
            0x16 => is_rounding(a, b),
            0x01 | 0x03 => a.evidence().rounded || b.evidence().rounded,
            _ => false,
        },
        factor: match (op, a.word().and_then(small), constant.and_then(small)) {
            (0x01 | 0x03, ..) => a.common_factor(b),
            (0x1b, Some(by @ 0..16), _) => multiplied(b, 1 << by),
            (0x02, _, Some(factor)) => multiplied(if a.word().is_some() { b } else { a }, factor),
            _ => 0,
        },
        ..result
    })
}

/// [`Evidence::factor`] of `value * by`.
fn multiplied(value: Value, by: usize) -> u16 {
    let factor = usize::from(value.evidence().factor.max(1)).checked_mul(by);
    factor.and_then(|n| u16::try_from(n).ok()).unwrap_or(0)
}

/// The distance of a shift by less than a word, if that is whole bytes.
fn shifted_bytes(by: Value) -> Option<u8> {
    let bits = by.word().and_then(small).filter(|by| by % 8 == 0)?;
    (1..32).contains(&(bits / 8)).then_some((bits / 8) as u8)
}

/// `2**8`, `2**16`, ...: how compilers before Constantinople shift by whole bytes.
fn is_byte_shift(word: Word) -> bool {
    let bytes = word.to_be_bytes();
    bytes[31] == 0
        && bytes.iter().filter(|&&b| b == 1).count() == 1
        && bytes.iter().filter(|&&b| b == 0).count() == 31
}

/// Operations on memory addresses. `None` if this is not one.
fn pointer_arithmetic(op: u8, a: Value, b: Value) -> Option<Value> {
    let (pointer, other, pointer_on_top) = match (a, b) {
        (Value::Pointer { .. }, _) => (a, b, true),
        (_, Value::Pointer { .. }) => (b, a, false),
        _ => return None,
    };
    let (region, at, exact) = pointer.address()?;
    let rounded = a.evidence().rounded || b.evidence().rounded;
    let factor = a.common_factor(b);
    let unknown = Value::Unknown(Evidence {
        rounded,
        ..Evidence::FULL
    });
    let moved = |at: Option<usize>, exact| {
        at.map_or(unknown, |at| Value::Pointer {
            region,
            at,
            exact,
            rounded,
            factor,
        })
    };
    let distance = Value::Unknown(Evidence {
        rounded,
        factor,
        ..Evidence::cleaned(Cleanup::Distance)
    });
    // A number, or a small negative one.
    let forward = other.word().and_then(small);
    let back = (other.word())
        .and_then(|word| Word::apply(0x03, Word::ZERO, word))
        .and_then(small);
    Some(match op {
        0x01 => match (forward, back) {
            (Some(n), _) => moved(at.checked_add(n), exact),
            (_, Some(n)) => moved(at.checked_sub(n), exact),
            // Two addresses are never added.
            _ if other.address().is_some() => unknown,
            _ => moved(Some(at), false),
        },
        0x03 if pointer_on_top => match (other, forward, back) {
            (
                Value::Pointer {
                    region: from,
                    at: start,
                    exact: known,
                    ..
                },
                ..,
            ) if from == region => match at.checked_sub(start) {
                Some(distance) if exact && known => Value::number(distance),
                _ => distance,
            },
            (Value::Pointer { .. }, ..) => distance,
            (_, Some(n), _) if region == Region::Fixed && exact && at >= n && n >= 0x80 => {
                Value::number(at - n)
            }
            (_, Some(n), _) => moved(at.checked_sub(n), exact),
            (_, _, Some(n)) => moved(at.checked_add(n), exact),
            // The last word of a text begins `length & 31` bytes in front of its end.
            _ => match other.evidence().largest().and_then(small) {
                Some(n) => moved(at.checked_sub(n), false),
                None => unknown,
            },
        },
        // Allocations are aligned, so rounding only concerns the distance.
        0x16 if back == Some(32) => moved(Some(at & !31), exact),
        0x16 if forward == Some(31) && exact => Value::number(at & 31),
        0x10 | 0x11 | 0x14 => match (a.address(), b.address()) {
            (Some((r, x, true)), Some((s, y, true))) if r == s => {
                let holds = match op {
                    0x10 => x < y,
                    0x11 => x > y,
                    _ => x == y,
                };
                Value::Const(Word::from_bool(holds), Some(Cleanup::Bool))
            }
            _ => Value::cleaned(Cleanup::Bool),
        },
        _ => return None,
    })
}

/// Memory as whole words, which is how solc encodes results.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
struct Memory {
    cells: BTreeMap<(Region, usize), Value>,
    /// Words stored at this address or further on, as in a loop.
    beyond: BTreeMap<(Region, usize), Evidence>,
    /// Where offsets of dynamic elements were stored on some path. They tell a list of texts from a
    /// list of numbers, so vague stores and merged paths do not remove them.
    offsets: BTreeSet<(Region, usize)>,
    /// The bytes from here to the end of the word are zero, although nothing is known of those before. solc ends
    /// a text with a zero right behind it, and Solar copies the text over one.
    ends: BTreeSet<(Region, usize)>,
    /// Words that were stored in the block that read the free memory pointer, and made in an earlier one.
    handed: BTreeSet<(Region, usize)>,
    /// There was no room for a word, see [`MAX_CELLS`]. Any word that is not known may be that one.
    has_lost_a_word: bool,
}

impl Memory {
    /// How much there is to copy and compare.
    fn tracked(&self) -> usize {
        let marks = self.offsets.len() + self.ends.len() + self.handed.len();
        self.cells.len() + self.beyond.len() + marks
    }

    /// Whether the bytes from `at` to the end of the word are zero.
    fn is_end(&self, region: Region, at: usize) -> bool {
        let word = (region, at & !31);
        let bits = (self.cells.get(&word)).and_then(|value| value.possible_bits());
        let behind = |bits| Word::apply(0x1b, Word::new(8 * (at as u128 % 32)), bits);
        bits.and_then(behind) == Some(Word::ZERO)
            || self.ends.range(word..=(region, at)).next().is_some()
    }

    /// Make the bytes from `start` to `end` unknown.
    fn forget(&mut self, region: Region, start: usize, end: usize) {
        let keeps_end = !end.is_multiple_of(32) && self.is_end(region, end);
        let first = (region, start.saturating_sub(31));
        let overlapping: Vec<_> = (self.cells.range(first..))
            .map(|(key, _)| *key)
            .take_while(|&(r, at)| r == region && at < end)
            .collect();
        for key in overlapping {
            self.cells.remove(&key);
        }
        let first = (region, start & !31);
        while let Some(&met) =
            (self.ends.range(first..).next()).filter(|&&(r, at)| r == region && at < end)
        {
            self.ends.remove(&met);
        }
        if keeps_end {
            self.ends.insert((region, end));
        }
    }

    /// A write to `to` of `len` bytes. If the address is not known, it may be any allocation, but
    /// not the words below `0x80` that solc reserves.
    fn clobber(&mut self, to: Value, len: Value) {
        let len = len.word().map(|word| small(word).unwrap_or(usize::MAX));
        match to.address() {
            _ if len == Some(0) => {}
            Some((region, at, true)) => {
                let end = len.map_or(usize::MAX, |len| at.saturating_add(len));
                self.forget(region, at, end);
                // Most stores meet none, and looking at all of them for each store adds up.
                let first = (region, at.saturating_sub(31));
                while let Some(&met) = (self.offsets.range(first..).next())
                    .filter(|&&(r, offset)| r == region && offset < end)
                {
                    self.offsets.remove(&met);
                }
            }
            Some((region, at, false)) => self.forget(region, at, usize::MAX),
            None => {
                self.cells
                    .retain(|&(region, at), _| region == Region::Fixed && at < 0x80);
                self.beyond.clear();
                self.ends.clear();
            }
        }
    }

    fn store(&mut self, to: Value, value: Value) {
        self.clobber(to, Value::number(32));
        match to.address() {
            Some((region, at, true)) => {
                self.cells.insert((region, at), value);
                self.handed.remove(&(region, at));
                self.make_room();
                if value.word() == Some(Word::ZERO) && !at.is_multiple_of(32) {
                    self.ends.insert((region, at));
                }
            }
            Some((region, at, false)) if self.beyond.len() < MAX_CELLS => {
                let known = self.beyond.entry((region, at)).or_insert(Evidence::NONE);
                *known = known.join(value.evidence());
            }
            _ => {}
        }
        if let Some((region, at, _)) = to.address()
            && value.evidence().cleanup == Some(Cleanup::Distance)
            && self.offsets.len() < MAX_CELLS
        {
            self.offsets.insert((region, at));
        }
    }

    /// Forget the first word behind those that solc reserves if there are too many. Results are encoded behind everything
    /// else, so that one is needed least.
    fn make_room(&mut self) {
        let is_full = self.cells.len() > MAX_CELLS;
        let mut words = self.cells.range((Region::Fixed, 0x80)..);
        if let Some((&first, _)) = words.next().filter(|_| is_full) {
            self.cells.remove(&first);
            self.handed.remove(&first);
            self.has_lost_a_word = true;
        }
    }

    /// The word that was just stored at `to` is one of [`Memory::handed`].
    fn hand_over(&mut self, to: Value) {
        if let Some((region, at, true)) = to.address()
            && self.cells.contains_key(&(region, at))
        {
            self.handed.insert((region, at));
        }
    }

    fn load(&self, from: Value) -> Value {
        match from.address() {
            Some((region, at, true)) => self.cells.get(&(region, at)).copied(),
            _ => None,
        }
        .unwrap_or(Value::FULL)
    }

    fn join(&mut self, other: &Self) {
        self.cells.retain(|key, value| {
            let Some(other) = other.cells.get(key) else {
                return false;
            };
            *value = value.join(*other);
            true
        });
        for (key, evidence) in &other.beyond {
            let known = self.beyond.entry(*key).or_insert(Evidence::NONE);
            *known = known.join(*evidence);
        }
        self.offsets.extend(&other.offsets);
        self.ends.retain(|end| other.ends.contains(end));
        self.handed.retain(|word| other.handed.contains(word));
        self.has_lost_a_word |= other.has_lost_a_word;
    }

    fn forget_allocation(&mut self, region: Region) {
        self.cells.retain(|(r, _), _| *r != region);
        self.beyond.retain(|(r, _), _| *r != region);
        self.offsets.retain(|(r, _)| *r != region);
        self.ends.retain(|(r, _)| *r != region);
        self.handed.retain(|(r, _)| *r != region);
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
struct Machine {
    stack: Vec<Value>,
    memory: Memory,
    /// A length was rounded to whole words since the last offset of a dynamic result was stored.
    /// Only `bytes` and `string` need that.
    rounded: bool,
    /// Solar rounds the length of a text before it stores the offset, and none of an array. So a
    /// rounding from before may belong to the result, or to something else.
    may_be_rounded: bool,
    /// The selector was read, so all branches that depend on it are decided. Without that, a path may
    /// belong to any other function.
    selected: bool,
    /// Another contract was called or created. Until then, `RETURNDATASIZE` is zero.
    called: bool,
    /// Where this block read the free memory pointer last.
    read_at: Option<usize>,
    /// This block stored something, and has not read the free memory pointer since.
    has_stored: bool,
}

/// What a call can return.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Returned {
    Words(Vec<Evidence>),
    /// As many words, or fewer of them and a text from storage: one is a constant that leads to another one, which may
    /// be the length of the text. Then other paths return more.
    WordsOrText(Vec<Evidence>),
    /// One text or list among other results.
    Among(Among),
    /// As many words, one of which could also be the offset of something that is not understood.
    Ambiguous(Vec<Evidence>),
    /// The same, but it is known to be no text: more than the zeros that fill its last word follows behind the
    /// end. No result of this function has a text in this place then, whatever other paths look like.
    NoText(Vec<Evidence>),
    /// `bytes` or `string`.
    Text,
    /// A dynamic array. `words` is the encoded size of its elements, if that is known and could be a
    /// multiple of the number of elements.
    Array {
        element: Evidence,
        words: Option<usize>,
    },
    /// A dynamic array of dynamic elements, which are not followed.
    Nested,
    Unclear,
}

/// `values`, one of which is the offset of a text or a list. That offset is the size of all of them, because the
/// data follow right behind.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Among {
    values: Vec<Evidence>,
    /// Which of the values is the offset.
    at: usize,
    /// What it leads to.
    data: Box<Returned>,
    /// They are the members of a struct, which is the only result.
    is_struct: bool,
    /// What this is if the offset is a number.
    otherwise: Box<Returned>,
}

impl Machine {
    fn pop(&mut self) -> Value {
        self.stack.pop().unwrap_or(Value::FULL)
    }

    /// The word at the free memory pointer's address, as a pointer.
    ///
    /// The code that encodes a result starts by reading it, so whatever was cleaned before was cleaned
    /// for another reason.
    fn free_memory(&mut self, pc: usize) -> Value {
        for value in &mut self.stack {
            *value = value.cleaned_earlier();
        }
        (self.read_at, self.has_stored) = (Some(pc), false);
        if let Some((region, at, true)) = self.memory.load(FREE_POINTER).address() {
            return Value::Pointer {
                region,
                at,
                exact: true,
                rounded: false,
                factor: 0,
            };
        }
        self.allocate(pc)
    }

    /// Let the free memory pointer point to memory that nothing was written to, named after `pc`.
    fn allocate(&mut self, pc: usize) -> Value {
        let region = Region::Allocated(pc);
        let start = Value::Pointer {
            region,
            at: 0,
            exact: true,
            rounded: false,
            factor: 0,
        };
        self.memory.forget_allocation(region);
        for value in self.stack.iter_mut().chain(self.memory.cells.values_mut()) {
            if matches!(value, Value::End(at, _) if *at == pc) {
                *value = start;
            } else if matches!(value, Value::Pointer { region: r, .. } if *r == region) {
                *value = Value::FULL;
            }
        }
        self.memory.store(FREE_POINTER, start);
        start
    }

    fn join(&mut self, other: &Self) {
        let len = self.stack.len().min(other.stack.len());
        self.stack.drain(..self.stack.len() - len);
        for (value, other) in self
            .stack
            .iter_mut()
            .zip(&other.stack[other.stack.len() - len..])
        {
            *value = value.join(*other);
        }
        self.memory.join(&other.memory);
        self.rounded |= other.rounded;
        self.may_be_rounded |= other.may_be_rounded;
        self.selected &= other.selected;
        self.called |= other.called;
    }

    /// Read the result that `RETURN(from, len)` hands to the caller.
    fn returned(&self, from: Value, len: Value, is_measured: bool) -> Returned {
        let mut returned = self.encoded(from, len);
        if let Some((region, start, _)) = from.address() {
            self.settle_all(&mut returned, region, start, is_measured);
        }
        returned
    }

    /// [`Machine::settle`] for each word of `returned`, which starts at this address.
    fn settle_all(&self, returned: &mut Returned, region: Region, start: usize, is_measured: bool) {
        let settle = |words: &mut Vec<Evidence>, start| {
            for (i, word) in words.iter_mut().enumerate() {
                self.settle(word, (region, start + 32 * i), is_measured);
            }
        };
        match returned {
            Returned::Words(words)
            | Returned::WordsOrText(words)
            | Returned::Ambiguous(words)
            | Returned::NoText(words) => settle(words, start),
            Returned::Among(among) => {
                let members = start + 32 * usize::from(among.is_struct);
                settle(&mut among.values, members);
                self.settle_all(&mut among.otherwise, region, start, is_measured);
            }
            _ => {}
        }
    }

    /// What the pipeline of the compiler adds to what the returned word at this address shows.
    ///
    /// The older pipeline of solc reads the free memory pointer once more behind the encoder, to measure the
    /// result. In the via-IR pipeline the pointer is a variable, so the results are stored behind the last time
    /// that it was read.
    ///
    /// `is_measured` as in [`Program::measures`]. Inline assembly can read the pointer as often as it likes, and
    /// that it does not clean a word says nothing about the type.
    fn settle(&self, word: &mut Evidence, at: (Region, usize), is_measured: bool) {
        let is_uncleaned = word.cleanup.is_none() || word.early;
        if word.mixed || word.checked || word.copied || !is_uncleaned {
            return;
        }
        if self.has_stored {
            // An address and a number that was made from one have the same code.
            word.early &= word.cleanup != Some(Cleanup::Uint(160));
        } else if is_measured && self.memory.handed.contains(&at) {
            // Only the source can have cleaned it. The encoder would have, too, if the type were narrower.
            *word = Evidence::FULL;
        }
    }

    /// What `RETURN(from, len)` finds in memory.
    fn encoded(&self, from: Value, len: Value) -> Returned {
        let size = len.evidence();
        let len = match len {
            Value::Const(word, _) => match small(word) {
                Some(0) => return Returned::Words(Vec::new()),
                Some(len) if len % 32 == 0 => Some(len),
                _ => return Returned::Unclear,
            },
            _ => None,
        };
        let Some((region, start, true)) = from.address() else {
            return Returned::Unclear;
        };
        let cell = |i: usize| self.memory.cells.get(&(region, start + 32 * i));
        let starts_dynamic =
            matches!(cell(0), Some(Value::Const(word, None)) if *word == Word::new(32));
        let words = len.filter(|len| len / 32 <= MAX_RETURNED_WORDS).map(|len| {
            let words = (0..len / 32).map(|i| cell(i).copied());
            words.collect::<Vec<_>>()
        });
        // A word that nobody stored here has any value, but one that was forgotten can also be an offset.
        let has_unknown = (words.as_ref()).is_some_and(|words| words.contains(&None));
        if has_unknown && self.memory.has_lost_a_word {
            return Returned::Unclear;
        }
        if starts_dynamic && len.is_none_or(|len| len >= 0x40) {
            let returned = self.returned_dynamic(region, start, len, size);
            let found = |words: Vec<_>| words.into_iter().map(evidence_of).collect();
            let mut returned = match (returned, words) {
                (Returned::Unclear, Some(words)) => Returned::Ambiguous(found(words)),
                (Returned::NoText(_), Some(words)) => Returned::NoText(found(words)),
                (returned, _) => returned,
            };
            let (members, rest) = (start + 0x20, len.map(|len| len - 0x20));
            // If the length of a text is a constant, so is the size of the result. So this one is an offset, and there
            // is no text on other paths either.
            let stated = cell(1).and_then(|value| value.word()).and_then(small);
            let is_offset = stated.is_some_and(|n| n > 0 && n % 32 == 0)
                || self.offsets_from(region, members, rest).next().is_some();
            if returned == Returned::Text && len.is_none() && is_offset {
                returned = Returned::Nested;
            }
            return match self.among(region, members, rest, size) {
                Some(among) => Returned::Among(Among {
                    is_struct: true,
                    otherwise: Box::new(returned),
                    ..among
                }),
                None => returned,
            };
        }
        let is_end = |at| start.is_multiple_of(32) && self.memory.is_end(region, start + at);
        let returned = words.map_or(Returned::Unclear, |words| returned_words(&words, is_end));
        if !matches!(returned, Returned::Unclear | Returned::WordsOrText(_)) {
            return returned;
        }
        match self.among(region, start, len, size) {
            Some(among) => Returned::Among(Among {
                otherwise: Box::new(returned),
                ..among
            }),
            None => returned,
        }
    }

    /// Which of the values from `start` on can be the offset of a text or a list, and how many values there are then:
    /// it leads right behind them, to the length.
    fn offsets_from(
        &self,
        region: Region,
        start: usize,
        len: Option<usize>,
    ) -> impl Iterator<Item = (usize, usize)> {
        let cell = move |i: usize| self.memory.cells.get(&(region, start + 32 * i));
        let known = (0..=MAX_RETURNED_WORDS).take_while(|&i| cell(i).is_some());
        let known = known.count();
        // The code that clears the end of a text starts less than a word in front of the data, for all that is known,
        // so the length may be gone.
        let is_vague = move |i: usize| {
            let length = start + 32 * i;
            let mut stores =
                (self.memory.beyond).range((region, length + 1)..(region, length + 32));
            len.is_none() && stores.next().is_some()
        };
        (0..known.min(MAX_RETURNED_WORDS)).filter_map(move |at| {
            let offset = cell(at)?.word().and_then(small)?;
            let size = Some(offset / 32).filter(|size| offset % 32 == 0 && *size > at)?;
            let is_inside = len.is_none_or(|len| size < len / 32);
            let leads_on = size < known || (size == known && is_vague(size));
            (is_inside && leads_on).then_some((at, size))
        })
    }

    /// The values from `start` on, if one of them is the offset of a text or a list behind them. `None` if there is no
    /// such offset, or if more than one word could be it.
    fn among(
        &self,
        region: Region,
        start: usize,
        len: Option<usize>,
        size: Evidence,
    ) -> Option<Among> {
        let mut offsets = self.offsets_from(region, start, len);
        let (at, count) = offsets.next().filter(|_| offsets.next().is_none())?;
        let value = |i: usize| self.memory.cells.get(&(region, start + 32 * i));
        let values = (0..count).map(|i| Some(value(i)?.evidence()));
        let (behind, rest) = (start + 32 * count, len.map(|len| len - 32 * count));
        // Another text or list begins where this one ends. With a constant length, its offset is a constant as well.
        let number = |i: usize| value(i).and_then(|value| value.word()).and_then(small);
        let is_next = |i: usize| {
            let end = |words: usize| words.checked_add(count + 1)?.checked_mul(32);
            number(count)
                .zip(number(i))
                .is_some_and(|(length, offset)| {
                    let ends = [length.div_ceil(32), length].map(end);
                    i != at && ends.contains(&Some(offset)) && len.is_none_or(|len| offset < len)
                })
        };
        let has_nested = self.offsets_from(region, behind, rest).next().is_some();
        let data = if has_nested || (0..count).any(is_next) {
            Returned::Nested
        } else {
            // It reads the offset of an only result in front of the length.
            self.returned_dynamic(region, behind - 0x20, rest.map(|len| len + 0x20), size)
        };
        Some(Among {
            values: values.collect::<Option<_>>()?,
            at,
            data: Box::new(data),
            is_struct: false,
            otherwise: Box::new(Returned::Unclear),
        })
    }

    /// `size` is what the code shows about the size of the result.
    fn returned_dynamic(
        &self,
        region: Region,
        start: usize,
        len: Option<usize>,
        size: Evidence,
    ) -> Returned {
        let data = start + 0x40;
        let end = len.map_or(usize::MAX, |len| start + len);
        let words = len.map(|len| len / 32 - 2);
        let holds_offsets = (self.memory.offsets.range((region, data)..))
            .next()
            .is_some_and(|&(r, at)| r == region && at < end);
        if holds_offsets {
            return Returned::Nested;
        }
        let cells = (self.memory.cells.range((region, data)..))
            .take_while(|((r, at), _)| *r == region && *at < end);
        let beyond: Vec<Evidence> = (self.memory.beyond.range((region, data)..))
            .take_while(|((r, _), _)| *r == region)
            .map(|(_, evidence)| *evidence)
            .collect();
        let element = (cells.clone().map(|(_, value)| value.evidence()))
            .chain(beyond.iter().copied())
            .fold(Evidence::NONE, Evidence::join);
        // Only a text has a terminator right behind its last byte, which is not where a word starts.
        let is_terminated = cells
            .clone()
            .any(|((_, at), _)| !(at - data).is_multiple_of(32));
        // The unused end of its last word may have been cleared.
        let is_empty = beyond.is_empty() && cells.clone().next().is_none();
        let could_be_text = matches!(element.cleanup, None | Some(Cleanup::Bytes(_)));

        let stated = self.memory.cells.get(&(region, start + 0x20));
        if let (Some(words), Some(Value::Const(stated, _))) = (words, stated) {
            // The length counts the bytes of a text or the elements of an array. If it is one, only the
            // terminator tells them apart.
            let stated = small(*stated).unwrap_or(usize::MAX);
            let fits_a_text = stated.div_ceil(32) == words;
            let is_text = fits_a_text && (stated > 1 || is_terminated);
            return if is_text && could_be_text {
                Returned::Text
            } else if stated == words && stated > 1 {
                Returned::Array {
                    element,
                    words: None,
                }
            } else if fits_a_text {
                // Its data can be encoded values, and one word can be the only element of a list.
                Returned::Unclear
            } else {
                // The distance to the first member of a struct, which is a list or a text. While that is empty, the
                // struct has as many bytes behind this word as it says, like a text.
                Returned::NoText(Vec::new())
            };
        }
        // Without a length, a struct has its first member there. It says how far behind that each of its lists and
        // texts begins, and nothing in front of them is left out. A number in a list can lead anywhere.
        let gap = (start + 0x20..)
            .step_by(32)
            .find(|&at| !self.memory.cells.contains_key(&(region, at)));
        let leads_on = |at: usize, value: &Value| {
            let far = value.word().and_then(small).unwrap_or(0);
            let place = start + 0x20 + far;
            far.is_multiple_of(32)
                && place > at
                && place < end
                && gap.is_none_or(|gap| place <= gap)
        };
        // A text or a list whose length is known here has a known size, unless the list is too long to be followed. Then
        // as many of its words are known as rounds of its loop were followed, on every path.
        let is_long = gap == Some(data + 32 * MAX_EXACT_VISITS);
        if !is_long && stated.is_some_and(|value| leads_on(start + 0x20, value)) {
            return Returned::Nested;
        }
        if size.rounded && could_be_text {
            return Returned::Text;
        }
        let is_stated = matches!(stated, Some(Value::Const(..)));
        if !is_stated && cells.clone().any(|((_, at), value)| leads_on(*at, value)) {
            return Returned::Nested;
        }
        // Elements of several words are stored at several distances from the loop's pointer, and each of them makes the
        // result larger by all its words.
        let is_wide = beyond.len() > 1 || size.factor > 32;
        if self.rounded || self.may_be_rounded || is_empty || is_wide {
            return Returned::Unclear;
        }
        Returned::Array { element, words }
    }
}

/// Whether no type that is narrower than a word has this value: that of `uintN` starts with zeros, that of
/// `bytesN` ends with them, and that of `intN` repeats its sign.
pub(super) fn needs_a_word(word: Word) -> bool {
    let bytes = word.to_be_bytes();
    let is_negative = bytes[0] == 0xff && bytes[1] >= 0x80;
    bytes[0] != 0 && bytes[31] != 0 && !is_negative
}

fn is_as_long_as_an_address(word: Word) -> bool {
    let bytes = word.to_be_bytes();
    bytes[..12].iter().all(|&b| b == 0) && bytes[12..14] != [0, 0]
}

/// What a returned word shows. Without one, nothing is known to be stored there.
fn evidence_of(word: Option<Value>) -> Evidence {
    word.unwrap_or(Value::FULL).evidence()
}

/// What Solar has checked about a parameter of this type. A number that is converted to a wider type is checked in the
/// same way, so that is no more than a cleanup from before the encoder. Nothing converts an address or a flag by itself.
fn evidence_of_checked(name: &str) -> Evidence {
    let bits = |prefix| name.strip_prefix(prefix)?.parse::<u16>().ok();
    let cleanup = match name {
        "uint256" => return Evidence::FULL,
        "bool" => Some(Cleanup::Bool),
        "address" => Some(Cleanup::Uint(160)),
        _ => (bits("uint").map(Cleanup::Uint))
            .or_else(|| bits("int").map(Cleanup::Int))
            .or_else(|| bits("bytes").map(Cleanup::Bytes)),
    };
    let checked = |cleanup| Evidence {
        early: !matches!(cleanup, Cleanup::Bool | Cleanup::Uint(160)),
        ..Evidence::cleaned(cleanup)
    };
    cleanup.map_or(Evidence::UNSEEN, checked)
}

/// The results in `words`, which may have texts of a known size among them. Those are encoded as the
/// offset of their length and bytes, which follow behind all results.
///
/// `is_end` tells whether the word at this distance from the first of them is zero from there on.
fn returned_words(words: &[Option<Value>], is_end: impl Fn(usize) -> bool) -> Returned {
    let number = |i: usize| (*words.get(i)?)?.word().and_then(small);
    // The first offset is the size of all results.
    let results = (0..words.len()).find_map(|i| {
        let results = number(i).filter(|n| n % 32 == 0)? / 32;
        let len = number(results).filter(|_| results > i)?;
        (results + 1 + len.div_ceil(32) <= words.len()).then_some(results)
    });
    let types: Vec<_> = words.iter().copied().map(evidence_of).collect();
    let Some(results) = results else {
        let leads_to = |i: usize| {
            let at = number(i).filter(|n| n % 32 == 0).map(|n| n / 32)?;
            (at > i && at < words.len() && number(at).is_none()).then_some(at)
        };
        let mut lengths = (0..words.len()).filter_map(leads_to).peekable();
        return if lengths.peek().is_none() {
            Returned::Words(types)
        } else if lengths.any(|at| words[at].is_none()) {
            // Nobody stored a whole word there, as code does that writes a short text and its length at once.
            Returned::Ambiguous(types)
        } else {
            Returned::WordsOrText(types)
        };
    };
    with_texts(words, is_end, types, results)
}

/// The results of a function that returns `words`, of which the first `results` are values or the offsets of
/// texts, and all others these texts. `types` has what each word shows.
fn with_texts(
    words: &[Option<Value>],
    is_end: impl Fn(usize) -> bool,
    types: Vec<Evidence>,
    results: usize,
) -> Returned {
    let number = |i: usize| (*words.get(i)?)?.word().and_then(small);
    let mut found = types[..results].to_vec();
    let mut next = results;
    for (i, result) in found.iter_mut().enumerate() {
        if number(i) != Some(32 * next) || next == words.len() {
            continue;
        }
        // Each text has an offset of its own, so if another result is the same number, one of them is a value.
        if (i + 1..results).any(|other| number(other) == number(i)) {
            return Returned::Ambiguous(types);
        }
        let Some(len) = number(next) else {
            return Returned::Ambiguous(types);
        };
        let end = next + 1 + len.div_ceil(32);
        // An array with this many elements would take the same space.
        if len < 2 || end > words.len() {
            return Returned::Ambiguous(types);
        }
        // Bytes behind the end of a text are zero. That does not show where it was copied, but whoever stores
        // a word that may have others there does not encode a text.
        let unused = 8 * (len.next_multiple_of(32) - len) as u128;
        let is_longer = |last: Value| match last.possible_bits() {
            Some(bits) => Word::apply(0x1b, Word::new(256 - unused), bits) != Some(Word::ZERO),
            None => !last.evidence().copied,
        };
        let is_longer = words[end - 1].map_or(!is_end(32 * (next + 1) + len), is_longer);
        if unused > 0 && is_longer {
            return Returned::NoText(types);
        }
        *result = Evidence::cleaned(Cleanup::Text);
        next = end;
    }
    if next == words.len() {
        Returned::Words(found)
    } else if next > results {
        // An encoder returns nothing behind the last text.
        Returned::NoText(types)
    } else {
        Returned::Ambiguous(types)
    }
}

/// What the compiler that built the code is known to do.
#[derive(Debug, Clone, Copy)]
pub(super) struct Compiler {
    /// The code that encodes a result cleans it, whatever happened to the value before.
    ///
    /// solc 0.8.2 got an inliner, which can move a value into the block that encodes it, and then the
    /// optimizer drops a cleanup that changes nothing. So does the via-IR pipeline.
    encoder_cleans: bool,
    /// Elements of arrays are cleaned one by one, as ABI coder v2 does. It is the default since 0.8.0;
    /// v1 copies them as they are.
    cleans_elements: bool,
    pub(super) is_solar: bool,
}

impl Compiler {
    /// The compiler of `code`, which `analysis` describes. `None` if this is neither solc nor Solar.
    pub(super) fn of(code: &[u8], analysis: &ContractAnalysis) -> Option<Self> {
        let insns = disassemble(code.get(..analysis.exec_len).unwrap_or(code));
        let cfg = ControlFlowGraph::build(&insns);
        let program = Program {
            code,
            insns: &insns,
            cfg: &cfg,
            is_solar: false,
            is_solc: false,
            checked: BTreeMap::new(),
            filled: RefCell::default(),
        };
        Self::detect(analysis, &program)
    }

    /// `None` if this is neither solc nor Solar, which compiles Solidity too. Others return words as
    /// they are; see [`vyper`] for what shows there. In code of solx, LLVM has dropped or moved the
    /// cleanups, so a `uint8` can look like a `bool`.
    fn detect(analysis: &ContractAnalysis, program: &Program) -> Option<Self> {
        let metadata = analysis.metadata.as_ref();
        let name = compiler_name(analysis);
        let sets_free_pointer = program.sets_free_pointer();
        let is_solar = match name {
            Some(name) => name == "solar",
            // Most contracts of Solar on mainnet have no metadata.
            None => {
                metadata.is_none() && !sets_free_pointer && solar::built(program.insns, program.cfg)
            }
        };
        if is_solar {
            // It cleans a value where it is loaded, elements too, and its encoder relies on that.
            return Some(Self {
                encoder_cleans: false,
                cleans_elements: true,
                is_solar,
            });
        }
        if name != Some("solc") && !(name.is_none() && sets_free_pointer) {
            return None;
        }
        let version = metadata.and_then(|m| {
            if m.keys.iter().any(|key| key == "solc") {
                return m.compiler_version.as_deref().and_then(version_number);
            }
            // solc before 0.5.9 names no version. With any other key, nobody knows who wrote this.
            let is_old = |key: &String| matches!(key.as_str(), "bzzr0" | "experimental");
            m.keys.iter().all(is_old).then_some(([0, 0, 0], true))
        });
        Some(Self {
            encoder_cleans: version.is_some_and(|(number, _)| number < [0, 8, 2]),
            cleans_elements: version.is_some_and(|version| version >= ([0, 8, 0], true)),
            is_solar,
        })
    }
}

/// The compiler that the metadata names.
fn compiler_name(analysis: &ContractAnalysis) -> Option<&str> {
    analysis.metadata.as_ref()?.compiler.as_deref()
}

/// The number in a version of solc, and whether it is the release with that number and not a build from
/// before it. Those write their version as text: `0.8.28-nightly.2024.10.8+commit.fde19a5b`.
fn version_number(version: &str) -> Option<([u32; 3], bool)> {
    let version = version.split('+').next()?;
    let number = version.split('-').next()?;
    let mut parts = number.split('.').map(|part| part.parse().ok());
    let parts = [parts.next()??, parts.next()??, parts.next()??];
    Some((parts, number == version))
}

/// The return types that all observations of one function agree on. `?` stands for a word whose type
/// the code does not show.
fn agreed_types(observed: &[Returned], compiler: Compiler) -> Option<Vec<String>> {
    if observed
        .iter()
        .any(|path| matches!(path, Returned::Among(_)))
    {
        let otherwise = observed.iter().map(|path| match path {
            Returned::Among(among) => (*among.otherwise).clone(),
            other => other.clone(),
        });
        let otherwise: Vec<_> = otherwise.collect();
        return types_among(observed, compiler).or_else(|| agreed_types(&otherwise, compiler));
    }
    let name = |evidence: Evidence| evidence.type_name(compiler);
    let or_unknown = |name: Option<String>| name.unwrap_or_else(|| UNKNOWN.to_string());
    let mut words: Option<Vec<Evidence>> = None;
    let (mut texts, mut arrays, mut doubts) = (false, Vec::new(), Vec::new());
    let is_text = |returned: &Returned| match returned {
        Returned::Text | Returned::Array { .. } => true,
        Returned::Words(found) => found.iter().any(|w| w.cleanup == Some(Cleanup::Text)),
        _ => false,
    };
    // The size of a text from storage depends on its length, and values always have the same one. A path that is not
    // understood may be the one with the longer text.
    let size = |returned: &Returned| match returned {
        Returned::Words(found)
        | Returned::WordsOrText(found)
        | Returned::Ambiguous(found)
        | Returned::NoText(found) => Some(found.len()),
        _ => None,
    };
    let one_size = observed.first().and_then(size);
    let has_one_size = one_size.is_some() && observed.iter().all(|other| size(other) == one_size);
    // What one path returns as a text cannot be anything else on another one.
    let is_denied = |returned: &Returned| matches!(returned, Returned::NoText(_));
    if observed.iter().any(is_text) && observed.iter().any(is_denied) {
        return None;
    }
    for returned in observed {
        match returned {
            Returned::Unclear => {}
            Returned::Ambiguous(words) | Returned::NoText(words) => doubts.push(words),
            Returned::WordsOrText(words) if !has_one_size => doubts.push(words),
            Returned::Nested => return None,
            Returned::Text => texts = true,
            Returned::Array { element, words } => arrays.push((*element, *words)),
            Returned::Words(found) | Returned::WordsOrText(found) => match &mut words {
                Some(known) if known.len() == found.len() => {
                    for (known, found) in known.iter_mut().zip(found) {
                        *known = known.join(*found);
                    }
                }
                Some(_) => return None,
                None => words = Some(found.clone()),
            },
            // Only with other paths like it, see above.
            Returned::Among(_) => return None,
        }
    }
    // If the results are as many words, these are values of the same types.
    if let Some(known) = &mut words {
        let len = known.len();
        for doubt in doubts.iter().filter(|doubt| doubt.len() == len) {
            for (known, doubt) in known.iter_mut().zip(*doubt) {
                *known = known.join(*doubt);
            }
        }
    }
    match (words, texts, arrays.is_empty()) {
        (Some(words), false, true) => {
            Some(words.into_iter().map(|w| or_unknown(name(w))).collect())
        }
        (None, true, true) => Some(vec!["string".to_string()]),
        (None, false, false) => {
            // An array whose length is not known has several sizes. With only one, these are a few words, and
            // the first of them is 32 by chance.
            let size = arrays.first()?.1;
            if size.is_some() && arrays.iter().all(|(_, words)| *words == size) {
                return None;
            }
            // Unrolled rounds of a loop show the size of an element.
            let sizes = arrays.iter().filter_map(|(_, words)| *words);
            let sizes = sizes.map(|words| u16::try_from(words).unwrap_or(1));
            if sizes.reduce(gcd).is_some_and(|size| size > 1) {
                return None;
            }
            let element = (arrays.into_iter())
                .map(|(element, _)| element)
                .reduce(Evidence::join)?;
            let is_known =
                compiler.cleans_elements || (element.cleanup.is_some() && !element.early);
            Some(vec![or_unknown(name(element).filter(|_| is_known)) + "[]"])
        }
        _ => None,
    }
}

/// The types of results, one of which is a text or a list. All paths have to agree on which one that is.
fn types_among(observed: &[Returned], compiler: Compiler) -> Option<Vec<String>> {
    let mut paths = observed.iter().filter_map(|returned| match returned {
        Returned::Among(among) => Some(among),
        _ => None,
    });
    let mut found = paths.next()?.clone();
    let mut data_of = vec![*found.data];
    for path in paths {
        let is_same = (path.at, path.is_struct) == (found.at, found.is_struct);
        if !is_same || path.values.len() != found.values.len() {
            return None;
        }
        for (known, value) in found.values.iter_mut().zip(&path.values) {
            *known = known.join(*value);
        }
        data_of.push((*path.data).clone());
    }
    for returned in observed {
        match returned {
            Returned::Among(_) | Returned::Unclear => {}
            // The size of a result with a list or a text depends on it.
            _ => return None,
        }
    }
    let [data] = &agreed_types(&data_of, compiler)?[..] else {
        return None;
    };
    // A list with a constant length, such as 64, looks like a struct that starts with a list. But such a list is too long
    // for a result of known size.
    let has_known_size = data_of
        .iter()
        .any(|path| matches!(path, Returned::Array { words: Some(_), .. }));
    let could_be_length = found.is_struct && found.at == 0 && !has_known_size;
    // Where the encoder copies elements as they are, only the end of a text is cleared like a `bytesN`.
    let could_be_end = data.starts_with("bytes") && !compiler.cleans_elements;
    if data != "string" && (could_be_length || could_be_end) {
        return None;
    }
    // The offset of another text or list, whose data cannot be told apart from those of the first one.
    let is_offset = |value: &Evidence| value.cleanup == Some(Cleanup::Distance);
    if found.values.iter().any(is_offset) {
        return None;
    }
    let types = found.values.iter().enumerate().map(|(i, value)| {
        if i == found.at {
            data.clone()
        } else {
            (value.type_name(compiler)).unwrap_or_else(|| UNKNOWN.to_string())
        }
    });
    let types: Vec<_> = types.collect();
    Some(if found.is_struct {
        vec![format!("({})", types.join(","))]
    } else {
        types
    })
}

fn gcd(a: u16, b: u16) -> u16 {
    if b == 0 { a } else { gcd(b, a % b) }
}

struct Program<'a> {
    code: &'a [u8],
    insns: &'a [Instruction],
    cfg: &'a ControlFlowGraph,
    is_solar: bool,
    /// The metadata names solc.
    is_solc: bool,
    /// What Solar has checked about each word of the parameters, by selector. It cleans none of them.
    checked: BTreeMap<u32, Vec<Evidence>>,
    filled: RefCell<Filled>,
}

/// A block, and the return addresses on the stack, each with its depth.
type Place = (usize, Vec<(usize, usize)>);

/// States seen at one [`Place`].
#[derive(Default)]
struct Visits {
    /// Their digests, with a key that nobody knows. A contract could otherwise hold two states that look the same.
    exact: Vec<u64>,
    merged: Option<Machine>,
}

impl Program<'_> {
    /// Whether the first block sets up solc's free memory pointer.
    fn sets_free_pointer(&self) -> bool {
        let Some(block) = self.cfg.blocks.get(&0) else {
            return false;
        };
        let mut machine = Machine::default();
        for insn in &self.insns[block.insn_start..block.insn_end] {
            if !matches!(self.step(0, &mut machine, insn), Step::Next) {
                break;
            }
        }
        let start = machine.memory.load(FREE_POINTER).word().and_then(small);
        start.is_some_and(|start| start >= 0x60)
    }

    /// Everything a call with `selector` was seen to return. `exact_visits` as [`MAX_EXACT_VISITS`].
    ///
    /// If the end of some path was not seen, [`Returned::Unclear`] is among it.
    fn run(&self, selector: u32, exact_visits: usize, budget: &mut usize) -> Vec<Returned> {
        let mut observed = Vec::new();
        let mut has_lost_a_path = false;
        let key = Seeded::default();
        let mut visits: HashMap<Place, Visits, Seeded> = HashMap::default();
        let mut work = vec![(0, Machine::default())];
        let mut left = MAX_FUNCTION_WORK.min(*budget);
        let limit = left;
        'paths: while let Some((pc, mut machine)) = work.pop() {
            let Some(block) = self.cfg.blocks.get(&pc) else {
                continue; // Running off the end of the code is an implicit `STOP`.
            };
            let cost = block.insn_end - block.insn_start
                + (machine.stack.len() + machine.memory.tracked()) / 8;
            let Some(rest) = left.checked_sub(cost) else {
                left = 0;
                break;
            };
            left = rest;
            let addresses = (machine.stack.iter().rev().enumerate())
                .filter_map(|(depth, value)| match value {
                    Value::Const(word, None) => Some((depth, small(*word)?)),
                    _ => None,
                })
                .filter(|(_, address)| self.cfg.valid_jumpdests.contains(address))
                .collect();
            (machine.read_at, machine.has_stored) = (None, false);
            let seen = visits.entry((pc, addresses)).or_default();
            if seen.exact.len() < exact_visits {
                let digest = key.hash_one(&machine);
                if seen.exact.contains(&digest) {
                    continue;
                }
                seen.exact.push(digest);
            } else if let Some(merged) = &mut seen.merged {
                let before = merged.clone();
                merged.join(&machine);
                if *merged == before {
                    continue;
                }
                machine = merged.clone();
            } else {
                seen.merged = Some(machine.clone());
            }
            let insns = &self.insns[block.insn_start..block.insn_end];
            let mut next = vec![block.end_pc];
            for insn in insns {
                if matches!(insn.opcode.byte, 0x10 | 0x11 | 0x51) {
                    let Some(rest) = left.checked_sub(machine.stack.len() / 64) else {
                        left = 0;
                        break 'paths;
                    };
                    left = rest;
                }
                let step = self.step(selector, &mut machine, insn);
                if machine.stack.len() > MAX_STACK {
                    next.clear();
                    break;
                }
                match step {
                    Step::Next => {}
                    Step::Return(returned) => {
                        if machine.selected && !observed.contains(&returned) {
                            if observed.len() < MAX_OBSERVED {
                                observed.push(returned);
                            } else {
                                has_lost_a_path = true;
                            }
                        }
                        next.clear();
                        break;
                    }
                    Step::Halt => {
                        next.clear();
                        break;
                    }
                    Step::Jump(target, condition) => {
                        if condition.is_nonzero(&self.filled) == Some(true) {
                            next.clear();
                        }
                        if condition.is_nonzero(&self.filled) != Some(false) {
                            has_lost_a_path |= target.word().is_none();
                            let target = target.word().and_then(small);
                            next.extend(target.filter(|pc| self.cfg.valid_jumpdests.contains(pc)));
                        }
                        break;
                    }
                }
            }
            // The last of them gets the state itself, because copying a deep stack is most of the work.
            let last = next.pop();
            work.extend(next.into_iter().map(|pc| (pc, machine.clone())));
            work.extend(last.map(|pc| (pc, machine)));
        }
        *budget -= limit - left;
        has_lost_a_path |= left == 0;
        if has_lost_a_path && !observed.is_empty() && !observed.contains(&Returned::Unclear) {
            observed.push(Returned::Unclear);
        }
        observed
    }

    fn step(&self, selector: u32, machine: &mut Machine, insn: &Instruction) -> Step {
        let op = insn.opcode;
        if op.is_push() {
            // Deployment fills in immutables, which solc leaves room for with a `PUSH32`. Literals
            // are pushed at their minimal width, so a leading zero byte gives one away.
            let is_immutable = op.byte == 0x7f && insn.immediate.first() == Some(&0);
            let word = insn.imm_as_word32().filter(|_| !is_immutable);
            machine
                .stack
                .push(word.map_or(Value::FULL, |w| Value::Const(Word::from_be_bytes(w), None)));
            return Step::Next;
        }
        if let Some(depth) = op.dup_depth() {
            let at = machine.stack.len().checked_sub(depth.into());
            let value = at.map_or(Value::FULL, |at| machine.stack[at]);
            machine.stack.push(value);
            return Step::Next;
        }
        if let Some((upper, lower)) = insn.swapped_depths() {
            if machine.stack.len() <= lower {
                let missing = lower + 1 - machine.stack.len();
                machine.stack.splice(0..0, vec![Value::FULL; missing]);
            }
            let top = machine.stack.len() - 1;
            machine.stack.swap(top - upper, top - lower);
            return Step::Next;
        }
        let inputs: Vec<Value> = (0..op.inputs).map(|_| machine.pop()).collect();
        machine.called |= may_return_data(op.byte);
        let result = match (op.byte, inputs.as_slice()) {
            (0x00 | 0xfe | 0xff, _) => {
                return if op.byte == 0x00 {
                    Step::Return(Returned::Words(Vec::new()))
                } else {
                    Step::Halt
                };
            }
            (0xf3, &[from, len]) => {
                let is_measured = self.is_solc && self.measures(insn, machine.read_at);
                return Step::Return(machine.returned(from, len, is_measured));
            }
            (0xfd, _) => return Step::Halt,
            (0x56, &[target]) => return Step::Jump(target, Value::number(1)),
            (0x57, &[target, condition]) => return Step::Jump(target, condition),
            // An enum is not cleaned but checked: a value past its last member is an error. Solar also
            // drops the cleanup of a value that was compared with the largest one of its type.
            (0x10 | 0x11, &[value @ Value::Unknown(evidence), Value::Const(members, _)])
            | (0x10 | 0x11, &[Value::Const(members, _), value @ Value::Unknown(evidence)])
                if members <= Word::new(256)
                    || (self.is_solar && mask_cleanup(members).is_some()) =>
            {
                let checked = Value::Unknown(Evidence {
                    early: evidence.early && evidence.cleanup != Some(Cleanup::Uint(8)),
                    checked: true,
                    ..evidence
                });
                for copy in machine.stack.iter_mut().filter(|copy| **copy == value) {
                    *copy = checked;
                }
                Value::cleaned(Cleanup::Bool)
            }
            (0x01..=0x07 | 0x0a | 0x0b | 0x10..=0x14 | 0x16..=0x18 | 0x1a..=0x1d, &[a, b]) => {
                if op.byte == 0x16 && is_rounding(a, b) {
                    machine.rounded = true;
                }
                let is_mask = |value: Value| value.word().and_then(mask_cleanup).is_some();
                let (a, b) =
                    if op.byte == 0x16 && is_mask(a) && is_mask(b) && self.lower_is_newer(insn) {
                        (b, a)
                    } else {
                        (a, b)
                    };
                let result = binary(op.byte, a, b, selector, insn.pc, &self.filled);
                machine.selected |= match (a, b) {
                    // If this is not decided, the constant starts with the selector.
                    (Value::CalldataHead, Value::Const(..))
                    | (Value::Const(..), Value::CalldataHead) => {
                        op.byte == 0x14 || result.word().is_some()
                    }
                    _ => false,
                };
                result
            }
            (0x15, &[value]) => match value.is_nonzero(&self.filled) {
                Some(nonzero) => Value::Const(Word::from_bool(!nonzero), Some(Cleanup::Bool)),
                None => Value::cleaned(Cleanup::Bool),
            },
            (0x19, &[value]) => match value
                .word()
                .zip(value.word().and_then(|w| Word::apply_unary(0x19, w)))
            {
                Some((w, word)) if self.filled.borrow_mut().keeps(&[w], word) => {
                    Value::Const(word, None)
                }
                _ => Value::FULL,
            },
            // Addresses need no cleanup, and the optimizer knows.
            (0x30 | 0x32 | 0x33 | 0x41 | 0xf0 | 0xf5, _) => Value::cleaned(Cleanup::Uint(160)),
            (0x35, &[Value::Const(Word::ZERO, _)]) => Value::CalldataHead,
            (0x35, &[from]) if self.is_solar => {
                Value::Unknown(self.parameter(selector, from.word()))
            }
            (0x36, _) => Value::CalldataSize,
            // Solar and code written by hand use it as a zero that costs less than `PUSH1 0`.
            (0x3d, _) if !machine.called => Value::number(0),
            (0x58, _) => Value::number(insn.pc),
            (0x51, &[from]) if from.word() == Some(Word::new(0x40)) => machine.free_memory(insn.pc),
            (0x51, &[from]) => machine.memory.load(from).copied(),
            (0x52, &[to, Value::End(at, _)]) if to.word() == Some(Word::new(0x40)) => {
                machine.allocate(at);
                return Step::Next;
            }
            (0x52, &[to, value]) => {
                if value == Value::number(32) {
                    machine.may_be_rounded |= self.is_solar && machine.rounded;
                    machine.rounded = false;
                }
                machine.memory.store(to, value);
                if machine.read_at.is_some() && self.maker(insn, 1) == Maker::Before {
                    machine.memory.hand_over(to);
                }
                machine.has_stored = true;
                return Step::Next;
            }
            (0x53, &[to, _]) => {
                machine.memory.clobber(to, Value::number(1));
                return Step::Next;
            }
            (0x39, &[to, from, len]) => {
                machine.memory.clobber(to, len);
                if let Some(word) = self.code_word(from, len) {
                    machine.memory.store(to, Value::Const(word, None));
                }
                return Step::Next;
            }
            (0x37 | 0x3e | 0x5e, &[to, _, len]) | (0x3c, &[_, to, _, len]) => {
                machine.memory.clobber(to, len);
                return Step::Next;
            }
            (0xf1 | 0xf2, &[.., to, len]) | (0xf4 | 0xfa, &[.., to, len]) => {
                machine.memory.clobber(to, len);
                Value::FULL
            }
            _ if op.is_unknown() || op.has_invalid_operand() => return Step::Halt,
            _ => Value::FULL,
        };
        machine
            .stack
            .extend(std::iter::repeat_n(result, op.outputs.into()));
        Step::Next
    }

    /// What Solar has checked about the word of the calldata at this place. It checks the elements of a list, too.
    fn parameter(&self, selector: u32, from: Option<Word>) -> Evidence {
        let at = from.and_then(small).and_then(|from| from.checked_sub(4));
        let word = at.filter(|at| at % 32 == 0).map(|at| at / 32);
        let words = self.checked.get(&selector);
        let checked = words.zip(word).and_then(|(words, at)| words.get(at));
        checked.copied().unwrap_or(Evidence::UNSEEN)
    }

    /// Whether the second operand of `insn` was made after the first one.
    ///
    /// A literal such as 255 looks like a mask itself. The code that cleans a value brings its own mask, so
    /// that is the newer one, wherever `DUP` and `SWAP` put it.
    fn lower_is_newer(&self, insn: &Instruction) -> bool {
        let made = |depth| match self.maker(insn, depth) {
            Maker::Here(pc) => Some(pc),
            Maker::Before | Maker::Unknown => None,
        };
        made(1) > made(0)
    }

    /// What put the operand of `insn` that is this deep on the stack.
    fn maker(&self, insn: &Instruction, mut depth: usize) -> Maker {
        let end = self.insns.partition_point(|other| other.pc < insn.pc);
        // `depth` is that behind the instruction looked at.
        for other in self.insns[..end].iter().rev().take(MAX_LOOK_BACK) {
            let op = other.opcode;
            // Other blocks run earlier, but which ones is not known here.
            if matches!(op.byte, 0x56 | 0x57 | 0x5b) {
                return Maker::Before;
            }
            if let Some(copied) = op.dup_depth() {
                depth = if depth == 0 {
                    usize::from(copied) - 1
                } else {
                    depth - 1
                };
            } else if let Some((upper, lower)) = other.swapped_depths() {
                if depth == upper {
                    depth = lower;
                } else if depth == lower {
                    depth = upper;
                }
            } else if depth < usize::from(op.outputs) {
                return Maker::Here(other.pc);
            } else {
                depth = depth - usize::from(op.outputs) + usize::from(op.inputs);
            }
        }
        Maker::Unknown
    }

    /// Whether this `RETURN(start, size)` gets both as the older pipeline of solc does it, in
    /// `CompilerUtils::toSizeAfterFreeMemoryPointer`: `start` is the free memory pointer that the block read last, at
    /// `read_at`, and the size is a difference from there, the end of what the encoder wrote.
    fn measures(&self, insn: &Instruction, read_at: Option<usize>) -> bool {
        let (Some(start), Maker::Here(size)) = (read_at.map(Maker::Here), self.maker(insn, 1))
        else {
            return false;
        };
        let size = self.insns.partition_point(|other| other.pc < size);
        let is_difference =
            |size: &Instruction| size.opcode.byte == 0x03 && self.maker(size, 1) == start;
        self.maker(insn, 0) == start && self.insns.get(size).is_some_and(is_difference)
    }

    /// One word that `CODECOPY` reads. solc keeps constants that are used often behind the code.
    fn code_word(&self, from: Value, len: Value) -> Option<Word> {
        let from = from.word().and_then(small)?;
        let bytes = self.code.get(from..from.checked_add(32)?)?;
        let is_word = len.word() == Some(Word::new(32));
        is_word.then(|| Word::from_be_bytes(std::array::from_fn(|i| bytes[i])))
    }
}

/// Whether this runs other code, which can leave data behind that it returned.
pub(super) fn may_return_data(op: u8) -> bool {
    matches!(op, 0xf0..=0xf2 | 0xf4 | 0xf5 | 0xfa)
}

/// Whether `AND(a, b)` rounds a length that is not known to whole words, or takes the remainder.
fn is_rounding(a: Value, b: Value) -> bool {
    let is_mask = |value: Value| {
        value.word().is_some_and(|word| {
            word == Word::new(31) || Word::apply_unary(0x19, word) == Some(Word::new(31))
        })
    };
    (is_mask(a) && b.word().is_none()) || (is_mask(b) && a.word().is_none())
}

/// Where a word on the stack comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Maker {
    /// From the instruction at this PC, which is in the same block.
    Here(usize),
    /// From an earlier block.
    Before,
    /// From too far back to look.
    Unknown,
}

enum Step {
    Next,
    Jump(Value, Value),
    Return(Returned),
    Halt,
}

/// Stands for a word whose type the code does not show.
pub(super) const UNKNOWN: &str = "?";

/// The return types of each selector of `analysis`, as far as `code` shows them.
///
/// `code` is the runtime that `analysis` describes. Selectors whose result is not understood are left
/// out. An empty list means that nothing is returned, and `?` is a word of unknown type.
pub fn return_types(code: &[u8], analysis: &ContractAnalysis) -> BTreeMap<String, Vec<String>> {
    let mut budget = MAX_CONTRACT_WORK;
    return_types_within(code, analysis, &mut budget)
}

fn selectors_of(analysis: &ContractAnalysis) -> impl Iterator<Item = u32> {
    let digits = |f: &crate::selector::FunctionEntry| {
        u32::from_str_radix(f.selector.trim_start_matches("0x"), 16).ok()
    };
    analysis.dispatch.functions.iter().filter_map(digits)
}

/// Functions that `budget` does not cover are left out.
fn return_types_within(
    code: &[u8],
    analysis: &ContractAnalysis,
    budget: &mut usize,
) -> BTreeMap<String, Vec<String>> {
    let mut types = BTreeMap::new();
    let insns = disassemble(code.get(..analysis.exec_len).unwrap_or(code));
    let cfg = ControlFlowGraph::build(&insns);
    let mut program = Program {
        code,
        insns: &insns,
        cfg: &cfg,
        is_solar: false,
        is_solc: compiler_name(analysis) == Some("solc"),
        checked: BTreeMap::new(),
        filled: RefCell::new(Filled::of(&insns).without(selectors_of(analysis))),
    };
    let Some(compiler) = Compiler::detect(analysis, &program) else {
        return vyper::types(code, analysis).map_or(types, |found| found.returns);
    };
    program.is_solar = compiler.is_solar;
    let number = |selector: &str| u32::from_str_radix(selector.trim_start_matches("0x"), 16).ok();
    if compiler.is_solar {
        let parameters = parameter_types(code, analysis).into_iter();
        program.checked = parameters
            .filter_map(|(selector, types)| {
                let words = types.iter().map(|name| evidence_of_checked(name));
                Some((number(&selector)?, words.collect()))
            })
            .collect();
    }
    for function in &analysis.dispatch.functions {
        let Some(selector) = number(&function.selector) else {
            continue;
        };
        let mut observed = program.run(selector, MAX_EXACT_VISITS, budget);
        if observed.is_empty() {
            observed = program.run(selector, 0, budget);
        }
        if let Some(found) = agreed_types(&observed, compiler) {
            types.insert(function.selector.clone(), found);
        }
    }
    types
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyze_bytecode;

    const NOTHING_KNOWN: Compiler = Compiler {
        encoder_cleans: false,
        cleans_elements: false,
        is_solar: false,
    };
    const OLD: Compiler = Compiler {
        encoder_cleans: true,
        ..NOTHING_KNOWN
    };

    /// What only one of two paths shows still counts, whichever of them comes first.
    #[test]
    fn a_doubt_on_one_path_is_a_doubt_about_the_result() {
        let byte = Evidence::cleaned(Cleanup::Uint(8));
        let early = Evidence {
            early: true,
            ..byte
        };
        let copied = Evidence {
            copied: true,
            ..Evidence::NONE
        };
        let checked = Evidence {
            checked: true,
            ..Evidence::NONE
        };
        let mixed = byte.join(Evidence::cleaned(Cleanup::Uint(16)));
        for (certain, name, doubt) in [
            (byte, "uint8", early),
            (byte, "uint8", mixed),
            (byte, "uint8", Evidence::FULL),
            (Evidence::FULL, "uint256", copied),
            (Evidence::FULL, "uint256", checked),
            (Evidence::FULL, "uint256", Evidence::narrow(Word::ONE)),
        ] {
            let of = |evidence: Evidence| evidence.type_name(NOTHING_KNOWN);
            assert_eq!(of(certain).as_deref(), Some(name));
            assert_eq!(of(certain.join(certain)).as_deref(), Some(name));
            assert_eq!(of(certain.join(doubt)), None, "{certain:?} {doubt:?}");
            assert_eq!(of(doubt.join(certain)), None, "{doubt:?} {certain:?}");
        }
    }

    /// A path that returns more behind the end than the zeros of a text shows that there is no text on the others.
    #[test]
    fn what_is_no_text_on_one_path_is_none_on_all() {
        let text = |last: Value| {
            let head = [
                Value::cleaned(Cleanup::Bool),
                Value::number(0x40),
                Value::number(10),
            ];
            let words: Vec<_> = head.into_iter().chain([last]).map(Some).collect();
            returned_words(&words, |_| false)
        };
        let clean = text(Value::cleaned(Cleanup::Bytes(10)));
        let longer = text(Value::FULL);
        assert!(matches!(longer, Returned::NoText(_)));
        let types = |observed: &[&Returned]| {
            let observed: Vec<_> = observed.iter().map(|&r| r.clone()).collect();
            agreed_types(&observed, OLD)
        };
        let names = |names: &[&str]| Some(names.iter().map(|n| n.to_string()).collect::<Vec<_>>());
        assert_eq!(types(&[&clean, &clean]), names(&["bool", "string"]));
        assert_eq!(types(&[&clean, &longer]), None);
        assert_eq!(types(&[&longer, &clean]), None);
        assert_eq!(types(&[&Returned::Text, &longer]), None);
        // An array of ten elements has the same start, but not the same size. That denies nothing.
        let other = Returned::Ambiguous(vec![Evidence::FULL; 12]);
        assert_eq!(types(&[&clean, &other]), names(&["bool", "string"]));
        // Four numbers on another path, two of which happened to be 64 and 10 here.
        let numbers = Returned::Words(vec![Evidence::cleaned(Cleanup::Bool); 4]);
        let found = types(&[&longer, &numbers]).unwrap();
        assert_eq!((found.len(), found[0].as_str()), (4, "bool"));
        assert!(!found.contains(&"string".to_string()));
    }

    /// Both paths have to read the selector, and one that called another contract is enough.
    #[test]
    fn merged_paths_keep_what_makes_them_uncertain() {
        for (one, other) in [(false, true), (true, false), (true, true), (false, false)] {
            let path = |fact| Machine {
                may_be_rounded: fact,
                selected: fact,
                called: fact,
                ..Machine::default()
            };
            let mut merged = path(one);
            merged.join(&path(other));
            assert_eq!(merged.may_be_rounded, one || other);
            assert_eq!(merged.selected, one && other);
            assert_eq!(merged.called, one || other);
        }
    }

    /// The size of a list is a constant and its length times the size of an element.
    #[test]
    fn a_sum_keeps_the_factor_of_what_is_not_known() {
        let filled = RefCell::default();
        let of = |op, a, b| binary(op, a, b, 0, 0, &filled);
        let (number, length) = (Value::number, Value::FULL);
        let start = Value::Pointer {
            region: Region::Fixed,
            at: 0x40,
            exact: true,
            rounded: false,
            factor: 0,
        };
        let factor = |size| {
            let factor = of(0x03, of(0x01, start, size), start).evidence().factor;
            // The same at an address that is a number, as if nothing was allocated before.
            let end = of(0x01, number(0x120), size);
            assert_eq!(of(0x03, end, number(0xe0)).evidence().factor, factor);
            factor
        };
        for (size, expected) in [
            (of(0x1b, number(5), length), 32),
            (of(0x1b, number(6), length), 64),
            (of(0x02, length, number(96)), 96),
            (of(0x01, number(32), of(0x02, number(96), length)), 96),
            // `(2 * length + 1) << 5`
            (
                of(
                    0x1b,
                    number(5),
                    of(0x01, number(1), of(0x1b, number(1), length)),
                ),
                64,
            ),
            // Two lists of different types.
            (
                of(
                    0x01,
                    of(0x1b, number(6), length),
                    of(0x02, number(96), length),
                ),
                32,
            ),
            (of(0x01, of(0x1b, number(6), length), length), 0),
            (length, 0),
            // More than fits.
            (of(0x02, length, number(1 << 16)), 0),
            (of(0x1b, number(15), of(0x1b, number(15), length)), 0),
        ] {
            assert_eq!(factor(size), expected, "{size:?}");
        }
        let (one, two) = (of(0x1b, number(5), length), of(0x1b, number(6), length));
        let end = |size| of(0x01, start, size);
        // An empty list has the size of its length alone.
        assert_eq!(end(two).join(start).evidence().factor, 64);
        assert_eq!(start.join(end(two)).evidence().factor, 64);
        assert_eq!(end(one).join(end(two)).evidence().factor, 0);
    }

    /// `(true, text)` with ten bytes: what any path leaves behind them counts.
    #[test]
    fn a_text_ends_in_zeros_on_both_paths() {
        let letters = |n: usize| {
            let bytes = std::array::from_fn(|i| if i < n { b'a' } else { 0 });
            Value::Const(Word::from_be_bytes(bytes), None)
        };
        let cleaned = Value::cleaned(Cleanup::Bytes(10));
        let is_text = |last: Option<Value>, is_end: bool| {
            let head = [
                Value::cleaned(Cleanup::Bool),
                Value::number(0x40),
                Value::number(10),
            ];
            let words: Vec<_> = head.into_iter().map(Some).chain([last]).collect();
            let found = returned_words(&words, |at| is_end && at == 0x6a);
            matches!(found, Returned::Words(types) if types[1].cleanup == Some(Cleanup::Text))
        };
        for (first, second, expected) in [
            (letters(10), cleaned, true),
            (letters(11), cleaned, false),
            (letters(10), Value::cleaned(Cleanup::Bytes(11)), false),
            (letters(10), Value::FULL, false),
        ] {
            assert_eq!(is_text(Some(first.join(second)), false), expected);
            assert_eq!(is_text(Some(second.join(first)), false), expected);
        }
        // Nothing is known of the last word, but there may be a zero in it.
        assert!(is_text(None, true));
        assert!(!is_text(None, false));

        let region = Region::Allocated(0);
        let at = |at| Value::Pointer {
            region,
            at,
            exact: true,
            rounded: false,
            factor: 0,
        };
        let mut terminated = Memory::default();
        terminated.clobber(at(0x60), Value::number(10));
        assert!(!terminated.is_end(region, 0x6a));
        terminated.store(at(0x6a), Value::number(0));
        // The next text overwrites what is behind the word.
        terminated.store(at(0x80), Value::FULL);
        assert!(terminated.is_end(region, 0x6a) && terminated.is_end(region, 0x7f));
        assert!(!terminated.is_end(region, 0x69));
        let mut joined = terminated.clone();
        joined.join(&Memory::default());
        assert!(!joined.is_end(region, 0x6a));
        joined = terminated.clone();
        joined.join(&terminated);
        assert!(joined.is_end(region, 0x6a));
        for (to, len) in [(at(0x7f), 1), (at(0x40), 0x40), (Value::FULL, 1)] {
            let mut memory = terminated.clone();
            memory.clobber(to, Value::number(len));
            assert!(!memory.is_end(region, 0x6a), "{to:?}");
        }
    }

    /// A word that only one path stored may be anything on the other one.
    #[test]
    fn merged_memory_has_the_words_of_both_paths() {
        let bool = Value::cleaned(Cleanup::Bool);
        let path = |words: &[usize]| {
            let mut memory = Memory::default();
            for &at in words {
                memory.store(Value::number(at), bool);
            }
            memory
        };
        for (one, other) in [([0x80, 0xa0], [0x80, 0xc0]), ([0x80, 0xc0], [0x80, 0xa0])] {
            let mut merged = path(&one);
            merged.join(&path(&other));
            assert_eq!(merged.load(Value::number(0x80)), bool);
            assert_eq!(merged.load(Value::number(0xa0)), Value::FULL);
            assert_eq!(merged.load(Value::number(0xc0)), Value::FULL);
        }
    }

    /// Shifting back is a mask only if every path shifted by as much before.
    #[test]
    fn paths_with_different_shifts_show_no_mask() {
        let filled = RefCell::default();
        let shift =
            |op, bytes: usize, value| binary(op, Value::number(8 * bytes), value, 0, 0, &filled);
        let left = |bytes| shift(0x1b, bytes, Value::FULL).evidence();
        let back = |evidence| shift(0x1c, 12, Value::Unknown(evidence)).evidence().cleanup;
        assert_eq!(back(left(12).join(left(12))), Some(Cleanup::Uint(160)));
        for other in [left(11), left(0), Evidence::narrow(any_bits())] {
            assert_eq!(back(left(12).join(other)), None);
            assert_eq!(back(other.join(left(12))), None);
        }
    }

    /// An encoder that always cleans shows a whole word by not cleaning, unless there is another reason.
    #[test]
    fn a_missing_cleanup_is_a_whole_word_only_without_doubt() {
        let early = Evidence {
            early: true,
            ..Evidence::cleaned(Cleanup::Uint(8))
        };
        let compared = Evidence {
            checked: true,
            ..early
        };
        for (evidence, expected) in [
            (Evidence::NONE, Some("uint256")),
            (early, Some("uint256")),
            (compared, None),
            (Evidence::narrow(Word::ONE), None),
        ] {
            let name = evidence.type_name(OLD);
            assert_eq!(name.as_deref(), expected, "{evidence:?}");
            assert_eq!(evidence.type_name(NOTHING_KNOWN), None, "{evidence:?}");
        }
    }

    /// A constant without a cleanup has to be a value of the type that the other paths show.
    #[test]
    fn a_constant_must_fit_the_type() {
        let bit = |n: u16| Word::apply(0x1b, Word::new(n.into()), Word::ONE).unwrap();
        for (cleanup, name, highest, too_high) in [
            (Cleanup::Bool, "bool", 0, 1),
            (Cleanup::Uint(8), "uint8", 7, 8),
            (Cleanup::Uint(160), "address", 159, 160),
            // The highest bit of an `intN` is its sign.
            (Cleanup::Int(24), "int24", 22, 23),
            // Bytes are aligned to the left, so here a bit can be too low.
            (Cleanup::Bytes(4), "bytes4", 224, 223),
            (Cleanup::Bytes(20), "bytes20", 96, 95),
        ] {
            let with = |n: u16| {
                let constant = Evidence {
                    uncleaned: bit(n),
                    ..Evidence::NONE
                };
                let joined = Evidence::cleaned(cleanup).join(constant);
                joined.type_name(NOTHING_KNOWN)
            };
            assert_eq!(with(highest).as_deref(), Some(name));
            assert_eq!(with(too_high), None, "{name}");
        }
    }

    /// A contract in the manner of solc whose functions all run `body`, which starts at the returned PC.
    fn contract(functions: u32, body: impl Fn(u16) -> Vec<u8>) -> Vec<u8> {
        let mut code = hex::decode("60806040525f3560e01c").unwrap();
        let start = (code.len() + 11 * functions as usize + 3) as u16;
        for i in 0..functions {
            code.extend([0x80, 0x63]);
            code.extend((0x1000 + i).to_be_bytes());
            code.extend([0x14, 0x61]);
            code.extend(start.to_be_bytes());
            code.push(0x57);
        }
        code.extend([0x5f, 0x5f, 0xfd]);
        code.extend(body(start));
        code
    }

    /// `JUMPDEST`, and `return sload(0)`.
    const RETURN_WORD: [u8; 13] = [
        0x5b, 0x60, 0x40, 0x51, 0x5f, 0x54, 0x81, 0x52, 0x60, 0x20, 0x90, 0xf3, 0x00,
    ];

    #[test]
    fn the_budget_covers_all_functions_together() {
        let code = contract(60, |_| RETURN_WORD.to_vec());
        let analysis = analyze_bytecode(&code).0;
        assert_eq!(return_types(&code, &analysis).len(), 60);

        let mut budget = 2_000;
        let found = return_types_within(&code, &analysis, &mut budget);
        assert!((1..60).contains(&found.len()), "{}", found.len());
        assert!(found.values().all(|types| types == &["uint256"]));
    }

    /// Each of the branches leaves one of two addresses on the stack, so no two paths are alike.
    #[test]
    fn one_function_cannot_use_up_the_budget() {
        let code = contract(1, |start| {
            let mut body = Vec::new();
            for _ in 0..16 {
                let this = start + body.len() as u16;
                let (other, next) = (this + 13, this + 21);
                let push = |to: u16| [0x61, (to >> 8) as u8, to as u8];
                // if (timestamp) goto other; push this; goto next;
                body.extend([0x5b, 0x42]);
                body.extend(push(other));
                body.push(0x57);
                body.extend([push(this), push(next)].concat());
                body.push(0x56);
                // other: push other; goto next;
                body.push(0x5b);
                body.extend([push(other), push(next)].concat());
                body.push(0x56);
            }
            body.extend(RETURN_WORD);
            body
        });
        let analysis = analyze_bytecode(&code).0;
        let mut budget = MAX_CONTRACT_WORK;
        return_types_within(&code, &analysis, &mut budget);
        let spent = MAX_CONTRACT_WORK - budget;
        let limits = MAX_FUNCTION_WORK / 2..=2 * MAX_FUNCTION_WORK;
        assert!(limits.contains(&spent), "{spent}");
    }

    /// `JUMPDEST`, a word, `copies` more of it, `body`, and [`RETURN_WORD`].
    fn on_a_deep_stack(copies: usize, body: &[u8]) -> Vec<u8> {
        contract(1, |_| {
            [&[0x5b, 0x34][..], &vec![0x80; copies], body, &RETURN_WORD].concat()
        })
    }

    #[test]
    fn a_path_ends_where_the_stack_overflows() {
        // The selector and the word are below the copies, and returning a word takes three more.
        let most = MAX_STACK - 5;
        for (copies, returns) in [(0, 1), (most, 1), (most + 1, 0), (5_000, 0)] {
            let code = on_a_deep_stack(copies, &[]);
            let analysis = analyze_bytecode(&code).0;
            assert_eq!(analysis.dispatch.functions.len(), 1);
            let found = return_types(&code, &analysis);
            assert_eq!(found.len(), returns, "{copies} copies");
        }
    }

    /// A comparison and a read of the free memory pointer each look at the whole stack.
    #[test]
    fn looking_at_a_deep_stack_costs_extra() {
        // PUSH1 1, DUP2, LT, POP and PUSH1 0x40, MLOAD, POP
        for look in [&[0x60, 1, 0x81, 0x10, 0x50][..], &[0x60, 0x40, 0x51, 0x50]] {
            let spent = |copies| {
                let code = on_a_deep_stack(copies, &look.repeat(1_000));
                let analysis = analyze_bytecode(&code).0;
                let mut budget = MAX_CONTRACT_WORK;
                let found = return_types_within(&code, &analysis, &mut budget);
                assert!(found.values().eq([&["uint256"]]), "{found:?}");
                MAX_CONTRACT_WORK - budget
            };
            let (shallow, deep) = (spent(10), spent(1_000));
            assert!(deep > 3 * shallow, "{shallow}, {deep}");
        }
    }

    /// Words stored at 200 unknown addresses are part of the state that each block starts with.
    #[test]
    fn vague_stores_cost_extra_at_every_block() {
        let spent = |stores: u8| {
            let code = contract(1, |_| {
                // JUMPDEST, PUSH1 0x40, MLOAD, PUSH0, SLOAD, DUP2, ADD: a pointer to somewhere behind
                // the free memory pointer. DUP2, DUP2, SUB: the distance.
                let mut body = vec![
                    0x5b, 0x60, 0x40, 0x51, 0x5f, 0x54, 0x81, 0x01, 0x81, 0x81, 0x03,
                ];
                for i in 0..stores {
                    // DUP1, DUP3, PUSH2 32 * i, ADD, MSTORE
                    body.extend([0x80, 0x82, 0x61, i >> 3, i << 5, 0x01, 0x52]);
                }
                body.extend([0x5b; 500]);
                body.extend(RETURN_WORD);
                body
            });
            let analysis = analyze_bytecode(&code).0;
            assert_eq!(analysis.dispatch.functions.len(), 1);
            let mut budget = MAX_CONTRACT_WORK;
            return_types_within(&code, &analysis, &mut budget);
            MAX_CONTRACT_WORK - budget
        };
        let (few, many) = (spent(1), spent(200));
        assert!(many > 10 * few, "{few}, {many}");
    }
}
