//! Parameter types, read from how the code decodes the calldata.
//!
//! A selector is a hash, so a function whose signature is in no database shows neither how many
//! parameters it has nor their types. The decoder does. solc compares the size of the calldata with
//! that of the parameters, and cuts or checks each value that is narrower than a word:
//! - ABI coder v2 since solc 0.5.8 and Vyper reject a value with unused bits set, so what is not checked uses all bits.
//! - ABI coder v1, and v2 before, clear the unused bits when they load the value. A value that is used as it is uses
//!   all bits, and one that is never used says nothing. They reject no value, so a check is in the source, such as
//!   `require(x == uint160(x))`, and it needs all bits. Coder v1 loads each value once and first, so what assembly does
//!   with the same word of the calldata later says nothing either. It cleans a value before it jumps to the function, so
//!   what is cleaned behind that jump is converted in the source, as in `uint64(x)`, and uses all bits.
//! - solc before 0.4.7 clears them only where they matter: in a number that it makes wider, compares, divides, encodes, or
//!   takes for a key, but not in arithmetic. If a sum gets there and no bit was cleared, its operands use all bits. Up to
//!   0.4.3, solc forgets to clean a value that it stores next to others in a slot. The bits that it clears there for an
//!   address show one.
//!
//! Some lists are copied to memory as they are: all of them by ABI coder v1, and without via-IR also those that an
//! external function passes on to an internal one. solc does not clean what it loads from there. Then the element is
//! followed to where it is used, like a parameter of solc before 0.4.7. A copy of the whole list says nothing.
//! Up to 0.8.31 and without via-IR, solc clears the unused bits in a list that it copies to storage, but checks none of
//! the elements.
//!
//! An offset is recognized by the calldata that is read behind it, and what lies there by the factor
//! between the length and the bytes it stands for: 1 for `bytes`, 32 per word of an array element.
//!
//! An enum, an index, and a number with a limit are all compared with a small number. How the code halts for
//! other numbers tells them apart: with `Panic(0x21)`, or `INVALID` before solc 0.8.0, for an enum.
//!
//! Each function is run from PC 0 with its selector as the only known input. The run follows both
//! sides of every branch that it cannot decide. A path that is not followed only loses evidence: a rule that
//! needs something not to happen does not apply if the run left such a path out.
//!
//! Some types are decoded alike. They get the most common name of their group: `uint256` for `int256`
//! and `bytes32`, `address` for `uint160`, `bytes` for `string`, and a list of words for a struct or
//! an array of constant size among the parameters.
//!
//! Compilers that do not compare the size of the calldata, such as Vyper before 0.3.4, leave no trace of
//! parameters at the end that the function never reads. They are missing from the list, and so are those that it reads
//! behind loops with more rounds than the run has steps for.
//! Before 0.3.0 it checks neither the members of a struct nor a `decimal`, which look like a `uint256` then.

use crate::ContractAnalysis;
use crate::cfa::hash::Seeded;
use crate::cfa::word::{Word, fold_binary, fold_unary, keccak};
use crate::opcode::{OpcodeInfo, decode_first, exchanged};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, Hash, Hasher};

/// Stands for a type that the code does not show, also inside of others: `?[]`.
pub const UNKNOWN_TYPE: &str = "?";

/// Instructions evaluated per function and per contract. One that copies a stack or a range of memory
/// counts as several.
const MAX_FUNCTION_STEPS: usize = 20_000;
const MAX_CONTRACT_STEPS: usize = 1_000_000;
/// For a function that was not done with its first ones, if the others leave as many.
const MAX_LONG_FUNCTION_STEPS: usize = 100_000;
/// Visits of one block with the same return addresses, so that loops end. See [`Pending::late`].
const MAX_VISITS: usize = 12;
const MAX_PENDING: usize = 256;
const MAX_MEMORY_WORDS: usize = 128;
/// Arrays in memory that one path keeps track of, and elements of them that one function stores.
const MAX_COPIED: usize = 16;
const MAX_ELEMENT_STORES: usize = 256;
/// Loads from the calldata that are looked up for one function. No real one has as many.
const MAX_LISTED: usize = 1_024;
/// The selector of `Panic(uint256)`.
const PANIC: [u8; 4] = [0x4e, 0x48, 0x7b, 0x71];
/// The address of the precompile that copies memory.
const IDENTITY: usize = 4;
/// Where solc keeps the address of the free memory.
const FREE_POINTER: usize = 0x40;
/// Where solc keeps a zero since 0.4.22, in front of all that it allocates. A list in memory that the source has not
/// assigned yet begins here, so its length is zero.
const ZERO_SLOT: usize = 0x60;
const MAX_STACK: usize = 1024;
/// Stack items that `DUP16` and `SWAP16` can reach.
const MAX_REACH: usize = 17;
/// Instructions that solc needs at most to revert without data, with a jump to a block that others share.
const MAX_REFUSAL: usize = 12;
/// Stack items that take as long to copy as one instruction.
const ITEMS_PER_STEP: usize = 8;
/// Known words of the calldata that take as long to search as one instruction. Each word that is copied is looked up.
const KNOWN_PER_STEP: usize = 32;
/// Words of calldata that one function is described with.
const MAX_WORDS: usize = 512;
/// solc cannot compile a function with more parameters than fit on the stack; structs and arrays of
/// constant size can take more words.
const MAX_PARAMETER_WORDS: usize = 64;
/// Words of an encoded list that are looked at when a function returns it, logs it, or calls with it.
const MAX_ENCODED: usize = 8;
/// Offsets inside of others that are followed, as in `bytes[][]`.
const MAX_DEPTH: usize = 6;
/// Of the selector in front of the parameters.
const SELECTOR_LEN: i64 = 4;
const ADDRESS_BITS: u16 = 160;

/// How the code cuts a word down to its type, or checks that this changes nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Cleanup {
    Bool,
    Uint(u16),
    Int(u16),
    /// The number of leading bytes that are kept.
    Bytes(u16),
}

impl Cleanup {
    /// The type that `AND` with this word cuts a value down to.
    fn from_mask(mask: &Word) -> Option<Self> {
        if mask.iter().any(|b| !matches!(b, 0x00 | 0xff)) {
            return None;
        }
        let ones = mask.iter().filter(|&&b| b == 0xff).count();
        let len = ones as u16;
        match ones {
            1..32 if mask[32 - ones..].iter().all(|&b| b == 0xff) => Some(Self::Uint(8 * len)),
            1..32 if mask[..ones].iter().all(|&b| b == 0xff) => Some(Self::Bytes(len)),
            _ => None,
        }
    }

    /// The type of which this is the largest number.
    fn from_limit(limit: &Word) -> Option<Self> {
        if *limit == ONE {
            return Some(Self::Uint(1));
        }
        Self::from_mask(limit).filter(|cleanup| matches!(cleanup, Self::Uint(_)))
    }

    fn name(self) -> String {
        match self {
            Self::Bool | Self::Uint(1) => "bool".to_string(),
            Self::Uint(160) => "address".to_string(),
            Self::Uint(bits) => format!("uint{bits}"),
            Self::Int(bits) => format!("int{bits}"),
            Self::Bytes(len) => format!("bytes{len}"),
        }
    }

    fn is_type(self) -> bool {
        match self {
            Self::Bool => true,
            Self::Uint(bits) => bits == 1 || (bits % 8 == 0 && (8..256).contains(&bits)),
            Self::Int(bits) => bits % 8 == 0 && (8..256).contains(&bits),
            Self::Bytes(len) => len < 32,
        }
    }
}

/// Index into [`Calldata::words`].
type WordId = u16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Value {
    Const(Word),
    Unknown,
    /// An unknown number of elements of this many bytes, plus the second.
    Index(u32, i64),
    /// A place in memory behind an array of unknown size.
    Memory(Place),
    /// `CALLDATASIZE` minus this.
    Size(i64),
    /// `CALLDATASIZE` minus a [`Value::Pointer`].
    Room(WordId, i64),
    /// How many elements of this many bytes have room in the calldata, in the data that the word is an offset to.
    Fits(WordId, u32),
    /// Behind the last element of the list that the word is an offset to.
    End(WordId),
    /// A word of the calldata as it was loaded.
    Raw(WordId),
    Cleaned(WordId, Cleanup),
    IsZero(WordId),
    /// Whether a word of the calldata is one of the first few numbers, or whether it is not.
    Member(WordId, Few),
    /// Whether a word of the calldata is above the largest number of this type, which has more than one byte.
    Above(WordId, Cleanup),
    /// A word of the calldata without its lowest bits.
    High(WordId, u16),
    /// A word of the calldata without its highest bits, at the high end.
    Low(WordId, u16),
    /// A word of the calldata without its lowest bits, but with its sign.
    Signed(WordId, u16),
    /// Index into [`Calldata::joined`]: several checks as one condition.
    Joined(u16),
    /// Whether a word is equal to itself without the bits that a type does not have, or the difference. The flag is set if
    /// only releases of Vyper before 0.3.0 compare it like this.
    Compared(WordId, Cleanup, bool),
    /// A word of the calldata, times the second plus the third.
    Linear(WordId, u32, i64),
    /// Calculated from two words of the calldata, or from one if they are the same. None of its bits were cleared since.
    Sum(WordId, WordId),
    /// An unknown word in which the code has cleared the bits of an address, from this one on.
    Cleared(u16),
    /// The same with a word of the calldata in these bits.
    Filled(WordId, u16),
    /// The place in the calldata that the word is an offset to, plus a distance. The distance counts from
    /// where the word that holds the offset to the *surrounding* data points, or from the first parameter.
    /// `repeated` if an unknown number of elements lies in between.
    Pointer {
        word: WordId,
        at: i64,
        repeated: bool,
    },
}

/// The first few numbers, which a word of the calldata was compared with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Few {
    count: u16,
    /// Compared with the last of them, as solc does with an enum, and not with their count.
    is_last: bool,
    /// The word is none of them.
    is_other: bool,
}

impl Few {
    fn inverted(self) -> Self {
        let is_other = !self.is_other;
        Self { is_other, ..self }
    }
}

/// A place in memory. solc puts each array behind the one before, so that all but the first are at an
/// unknown distance from the start. Each unknown distance begins a new region.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Place {
    /// 0 counts from the start of the memory.
    region: u16,
    at: i64,
    /// An unknown number of elements lies in between.
    repeated: bool,
}

/// Elements behind an offset in the calldata that were copied to memory.
#[derive(Debug, Clone, Copy, Hash)]
struct Copied {
    source: WordId,
    /// Where they start in the calldata, counted like [`Value::Pointer`], and in memory.
    from: i64,
    to: Place,
}

impl Copied {
    /// Whether an element can be among the first `end` bytes of the memory. Nobody knows how many there are.
    fn starts_before(&self, end: usize) -> bool {
        self.to.region == 0 && usize::try_from(self.to.at).is_ok_and(|at| at < end)
    }
}

const ZERO: Value = Value::Const([0; 32]);
const ONE: Word = {
    let mut word = [0; 32];
    word[31] = 1;
    word
};
/// Operands of a condition that a decoder checks, of which nothing is left to find out.
const PASSED_CHECK: (Value, Value) = (ZERO, Value::Unknown);

fn number(n: usize) -> Value {
    let mut word = [0; 32];
    word[24..].copy_from_slice(&(n as u64).to_be_bytes());
    Value::Const(word)
}

/// A word that is a small number, or a small negative one.
fn small(word: &Word) -> Option<i64> {
    let sign = word[0];
    if !matches!(sign, 0x00 | 0xff) || word[..28].iter().any(|&b| b != sign) {
        return None;
    }
    let mut bytes = [sign; 8];
    bytes[4..].copy_from_slice(&word[28..]);
    Some(i64::from_be_bytes(bytes))
}

fn offset(word: &Word) -> Option<usize> {
    small(word).and_then(|n| usize::try_from(n).ok())
}

/// A distance times a factor. What is larger than any calldata or memory is no distance, and a function has
/// too few steps to leave the number range by adding up the others.
fn scaled(distance: i64, factor: u32) -> Option<i64> {
    let product = distance.checked_mul(factor.into())?;
    (product.unsigned_abs() <= u32::MAX.into()).then_some(product)
}

/// The largest and the smallest `decimal` of Vyper before 0.3.4: that of an `int128`, with ten decimal places.
fn is_decimal_limit(word: &Word) -> bool {
    const LARGEST: i128 = i128::MAX;
    let mut places = [0; 32];
    places[24..].copy_from_slice(&10_000_000_000_u64.to_be_bytes());
    [LARGEST, i128::MIN].into_iter().any(|limit| {
        let mut wide = [if limit < 0 { 0xff } else { 0 }; 32];
        wide[16..].copy_from_slice(&limit.to_be_bytes());
        fold_binary(0x02, &wide, &places).as_ref() == Some(word)
    })
}

/// `n` if the word is `2**n`.
fn log2(word: &Word) -> Option<u16> {
    let ones: u32 = word.iter().map(|b| b.count_ones()).sum();
    let at = word.iter().position(|&b| b != 0)?;
    (ones == 1).then(|| (8 * (31 - at) as u16) + word[at].trailing_zeros() as u16)
}

/// What code that checks no value shows of a type.
#[derive(Debug, Clone, Copy, Default)]
struct Uses {
    /// The code clears the bits that this type does not have.
    cleaned: Option<Cleanup>,
    /// Cleaned in different ways, or in a way that several types share.
    ambiguous: bool,
    /// Used with all its bits.
    used: bool,
    /// Used with all its bits by [`is_loose`] instructions only, for which old solc does not clean a value.
    used_loosely: bool,
    /// Some of its bits are shifted out, so that they need no cleanup.
    is_shifted: bool,
    /// The code jumps before it has cleaned the value. ABI coder v1 cleans it where it loads it, so what follows is a
    /// conversion in the source.
    is_passed_on: bool,
    /// Code that can be of old solc hashes it as it is, like the key of a mapping. A number that is narrower than a word is
    /// cleaned for that, but not in a getter.
    is_key: bool,
}

impl Uses {
    fn clean(&mut self, cleanup: Cleanup) {
        self.ambiguous |= self.cleaned.is_some_and(|other| other != cleanup);
        self.cleaned = Some(cleanup);
    }

    fn join(mut self, other: Self) -> Self {
        if let Some(cleanup) = other.cleaned {
            self.clean(cleanup);
        }
        self.ambiguous |= other.ambiguous;
        self.used |= other.used;
        self.used_loosely |= other.used_loosely;
        self.is_shifted |= other.is_shifted;
        self.is_passed_on |= other.is_passed_on;
        self.is_key |= other.is_key;
        self
    }

    fn is_used(self) -> bool {
        self.used || self.used_loosely
    }

    /// What the uses say to someone who knows how the compiler cleans.
    fn read(mut self, compiler: Compiler) -> Self {
        self.used |= self.used_loosely && compiler.cleans;
        self.used |= self.is_key && matches!(self.cleaned, Some(Cleanup::Uint(16..)));
        self.used |= self.is_passed_on && compiler.cleans_at_once;
        self.ambiguous |= self.is_shifted && compiler.cleans;
        self
    }

    /// The type that all uses agree with, if it is narrower than a word.
    fn narrow(self) -> Option<Cleanup> {
        self.cleaned.filter(|_| !self.used && !self.ambiguous)
    }
}

/// What the code does with one word of the calldata.
#[derive(Debug, Clone, Copy, Default)]
struct Evidence {
    /// The code rejects a value that is not of this type.
    checked: Option<Cleanup>,
    /// It does so by shifting the bits out that the type has, as only the decoder of Vyper does. In code
    /// from solc, the source looks at a part of a packed word.
    is_shift_check: bool,
    /// It does so after something used all bits, or answers what it rejects. The decoder of solc checks a value first and
    /// reverts without data, so this is a check in the source, as in `require(x == uint8(x), "too large")`.
    is_source_check: bool,
    /// It does so where the decoder of Vyper has done its work.
    is_check_in_body: bool,
    /// The check is that of a release of Vyper before 0.3.0, which leaves all values in the calldata: it uses up the
    /// loaded value, or shifts it with its sign.
    is_left_in_place: bool,
    /// More than one `CALLDATALOAD` loads it.
    is_loaded_again: bool,
    /// The function has jumped before it loads it for the first time, and that address is calculated. ABI coder v1 loads all
    /// values before the first jump, so this is an element of an array of constant size, or a member of a struct.
    is_loaded_late: bool,
    /// The first address in memory that the checked value goes to as it is, which is where Vyper keeps the variable. Not
    /// if the code hashes it there, as it does with the key of a mapping.
    kept_at: Option<usize>,
    /// The code rejects a value above the largest one of this type, in one condition with the size of the
    /// calldata or with other checks. Only the decoder of Solar does so. Without its optimizer, it compares the value
    /// on its own and cuts it off at the same limit afterwards.
    limited: Option<Cleanup>,
    /// The first limit that a value was compared with is the largest one of this type.
    limit: Option<Cleanup>,
    /// By any instruction that loads the word.
    uses: Uses,
    /// By the instruction that has loaded a parameter first.
    first_uses: Uses,
    /// By all instructions that load it from an address that is calculated. The source loads an element of an array of
    /// constant size like this wherever it uses it, so the first load can belong to a conversion. Assembly that reads a
    /// parameter again pushes the address.
    own_uses: Uses,
    /// The code asks first whether it is below a small number, as it does with an enum.
    is_member: bool,
    /// If it is not, the code halts as solc does for a number that is no member of an enum.
    is_enum: bool,
    /// If it is not, the code reverts without data, as a decoder does.
    is_rejected: bool,
    /// It is not known what the code does if it is not.
    is_open: bool,
    /// Used as an amount, which an enum is not.
    is_number: bool,
    /// Compared with a number other than zero, as nobody does with a `bool`.
    is_compared: bool,
    /// The code jumps after it has cleared all bits but the one of a `bool`.
    is_flag: bool,
    /// Compared with a power of two, which is how Vyper checked values before 0.3.4.
    below: Option<Cleanup>,
    /// Compared with the largest or smallest `decimal`, as Vyper checked them before 0.3.4.
    is_decimal: bool,
    /// Vyper before 0.2.16 inverts a negative value, so that the bits above those of its type are zero.
    is_inverted: bool,
    /// Calldata is read at this offset.
    is_offset: bool,
    /// Compared with 2^32 or 2^64, as solc does with offsets and lengths before it uses them.
    is_bounded: bool,
    /// Bytes per unit of the length that the offset points to.
    unit: Option<u32>,
    /// The same, where the product can also be a size in memory.
    unit_in_memory: Option<u32>,
    /// The same, as the distance between what two rounds of a loop over the elements read first.
    unit_of_rounds: Option<u32>,
    /// The elements behind the length are copied as they are, to encode them, and not to a list in memory.
    copied: bool,
    /// Loaded from such a copy.
    is_in_memory: bool,
    /// Loaded from the calldata itself, by a `CALLDATALOAD`.
    is_loaded: bool,
    /// Loaded by a loop over the addresses of the elements, see [`Calldata::walk`]: the instruction that compares them.
    walked_by: Option<usize>,
    /// Stored in memory as it is. A decoder does so with each element of a list.
    is_decoded: bool,
    /// In data behind an offset, and not a parameter itself.
    is_inside: bool,
    /// Bytes behind the length that are copied whatever it is, and the largest length. Vyper has a limit
    /// for each `Bytes[limit]` and copies all of it.
    capacity: Option<u32>,
    max_length: Option<u32>,
    /// How much calldata must follow behind the offset, counted like [`Value::Pointer`].
    room: Option<i64>,
}

impl Evidence {
    fn join(self, other: Self) -> Self {
        let mut out = self;
        out.uses = self.uses.join(other.uses);
        out.first_uses = self.first_uses.join(other.first_uses);
        out.own_uses = self.own_uses.join(other.own_uses);
        out.limited = self.limited.or(other.limited);
        out.limit = self.limit.or(other.limit);
        out.checked = self.checked.or(other.checked);
        out.is_shift_check |= self.checked.is_none() && other.is_shift_check;
        out.is_source_check |= self.checked.is_none() && other.is_source_check;
        out.is_check_in_body |= self.checked.is_none() && other.is_check_in_body;
        out.is_left_in_place |= self.checked.is_none() && other.is_left_in_place;
        out.is_loaded |= other.is_loaded;
        out.is_loaded_again |= other.is_loaded_again;
        out.is_loaded_late |= other.is_loaded_late;
        out.kept_at = self.kept_at.or(other.kept_at);
        out.below = self.below.or(other.below);
        out.is_member |= other.is_member;
        out.is_enum |= other.is_enum;
        out.is_decimal |= other.is_decimal;
        out.is_rejected |= other.is_rejected;
        out.is_open |= other.is_open;
        out.walked_by = self.walked_by.or(other.walked_by);
        out.is_decoded |= other.is_decoded;
        out.is_inside |= other.is_inside;
        out.is_number |= other.is_number;
        out.is_compared |= other.is_compared;
        out.is_flag |= other.is_flag;
        out.is_offset |= other.is_offset;
        out.is_bounded |= other.is_bounded;
        out.room = self.room.or(other.room);
        out
    }

    /// ABI coder v1 clears a narrow value where it loads it. What it leaves as it is has all bits, and the source can
    /// convert it to an enum, with the same check. The elements of a list that is copied are never cleared.
    fn is_loaded_whole(&self, compiler: Compiler) -> bool {
        compiler.cleans_at_once
            && !self.is_in_copy()
            && self.first_uses.read(compiler).narrow().is_none()
    }

    /// Whether the code asks for calldata behind it, as a decoder does with each offset next. A run that ended early may
    /// not have got there, unless it has seen the source calculate with the word.
    fn can_be_offset(&self) -> bool {
        self.room.is_some() || self.is_open && !self.is_number
    }

    /// An element of a list that solc copies to memory or to storage as a whole. A decoder can go over the addresses as
    /// well, but it rejects values, and what it loads goes to memory.
    fn is_in_copy(&self) -> bool {
        self.is_in_memory || self.is_walked()
    }

    fn is_walked(&self) -> bool {
        self.walked_by.is_some() && !self.is_decoded && !self.is_rejected
    }

    fn check(&mut self, cleanup: Cleanup) {
        self.is_source_check |= self.checked.is_none() && self.uses.is_used();
        self.checked.get_or_insert(cleanup);
    }

    fn check_shift(&mut self, cleanup: Cleanup) {
        self.is_shift_check |= self.checked.is_none();
        self.checked.get_or_insert(cleanup);
    }

    /// The source converts a value of the full width, and Vyper checks the result like a parameter of that type.
    /// Its decoder loads a value once and checks it. What needs no check stays in the calldata, and is loaded wherever the
    /// source uses it. Unless the experimental pipeline has ordered the code in its own way, the decoder also keeps what it
    /// has checked in memory, and does all this before anything else.
    fn is_converted(&self, compiler: Compiler) -> bool {
        let is_elsewhere = self.kept_at.is_none() && !self.is_open;
        !self.is_left_in_place
            && (self.is_loaded_again
                || compiler.decodes_first && (self.is_check_in_body || is_elsewhere))
    }

    fn unit(&self) -> Option<u32> {
        let by_limit = || match (self.capacity?, self.max_length?) {
            // One byte, or one word.
            (_, 1) => None,
            (capacity, limit) if capacity.div_ceil(32) == limit.div_ceil(32) => Some(1),
            (capacity, limit) if capacity % limit == 0 => Some(capacity / limit),
            _ => None,
        };
        let by_limit = by_limit().filter(|unit| unit.is_multiple_of(32) || *unit == 1);
        // What the rounds load is in the calldata, while the source can also fill a list of larger elements in memory.
        (self.unit.or(self.unit_of_rounds))
            .or(self.unit_in_memory)
            .or(by_limit)
    }

    /// The type that the decoder of Solar checks.
    fn solar_check(&self) -> Option<Cleanup> {
        // The number of an enum has one byte, and is compared with others.
        let is_byte = self.uses.cleaned == Some(Cleanup::Uint(8));
        let is_enum = is_byte && self.is_member && self.is_rejected;
        // What is behind an offset is checked on its own, wherever it is read, and rejected without any data. The source
        // can do the same only with a limit that is the largest number of a type, and without a text.
        let is_element = self.is_inside && self.is_rejected;
        let checked = (self.checked.or(self.limited))
            .or(self.limit.filter(|_| is_element))
            .or(is_enum.then_some(Cleanup::Uint(8)));
        checked.map(|checked| match checked {
            // An enum with two members is checked like a `bool`.
            Cleanup::Uint(1) if is_byte || self.is_compared => Cleanup::Uint(8),
            checked => checked,
        })
    }

    fn type_name(self, compiler: Compiler) -> String {
        // solc copies a list from the calldata without checking the elements, whatever its ABI coder is. An element that it
        // loads from the calldata itself is checked, also if the source hashes the whole list.
        let is_copied = self.is_in_memory && !self.is_loaded;
        let checks = compiler.checks && !is_copied && !self.is_walked();
        // An index into two elements is checked like a `bool`, but only a number is calculated with.
        let below = (self.below).filter(|&c| !self.is_number || c != Cleanup::Uint(1));
        let by_decoder = match compiler.is_solc {
            true => !self.is_shift_check && !self.is_source_check,
            false => !(compiler.is_vyper() && self.is_converted(compiler)),
        };
        let checked = (self.checked.filter(|_| by_decoder)).or(below.filter(|_| compiler.compares));
        let checked = if compiler.is_solar {
            self.solar_check()
        } else {
            checked
        };
        let cleanup = match checked {
            // The ABI calls it `decimal` or `fixed168x10`, which Solidity cannot declare.
            _ if self.is_decimal && !compiler.is_solc => Some(Cleanup::Int(168)),
            Some(checked) if compiler.checks || compiler.reads_by_hand => Some(checked),
            // An enum, or a limit in the source. Without its optimizer, Solar writes both in the same way.
            _ if self.is_member && self.is_rejected && compiler.has_separate_checks => None,
            // An offset to data that is never read. The length of a new array has the same limit.
            _ if self.is_bounded && compiler.is_solc && self.can_be_offset() => None,
            // An enum, which the ABI calls `uint8`. The source can also convert a `uint256` to one, which no
            // decoder rejects.
            _ if self.is_enum
                && compiler.is_solc
                && (self.is_rejected || !checks && !self.is_loaded_whole(compiler)) =>
            {
                (self.is_rejected || !self.is_number).then_some(Cleanup::Uint(8))
            }
            // A cleanup without a check is a conversion in the source.
            _ if checks => {
                let is_number =
                    self.is_number || compiler.is_solc && !self.is_rejected && !self.is_open;
                // Vyper has no `Panic`, and its decoder compares no value that uses all bits.
                let is_open = self.is_member && compiler.is_solc && !is_number;
                (!is_open).then_some(Cleanup::Uint(256))
            }
            // The source compares the value with its cleaned self, which takes all bits.
            _ if self.checked.is_some()
                && !self.is_shift_check
                && compiler.is_solc
                && compiler.cleans =>
            {
                Some(Cleanup::Uint(256))
            }
            // The decoder has loaded the word first. Assembly that loads it again gets all bits.
            // Other compilers load a parameter wherever they need it, and so does a source without a decoder.
            _ => {
                let first = (self.first_uses.read(compiler).narrow())
                    .filter(|_| compiler.is_solc && !compiler.reads_by_hand);
                let uses = match first {
                    Some(_) if self.is_loaded_late => self.own_uses,
                    Some(_) => self.first_uses,
                    None => self.uses,
                };
                let uses = uses.read(compiler);
                if uses.used {
                    Some(Cleanup::Uint(256))
                } else {
                    uses.narrow()
                }
            }
        };
        // Only conditions depend on it. A number that the source compares with zero gets to the function as it is.
        let is_flag = compiler.is_solc
            && !checks
            && self.is_flag
            && !self.uses.is_passed_on
            && !self.uses.ambiguous;
        let is_bit = |cleanup: &Cleanup| matches!(cleanup, Cleanup::Bool | Cleanup::Uint(1));
        (cleanup.or(is_flag.then_some(Cleanup::Bool)))
            .filter(|cleanup| !compiler.inlines || compiler.checks || !is_bit(cleanup))
            .map_or_else(|| UNKNOWN_TYPE.to_string(), Cleanup::name)
    }
}

#[derive(Debug, Clone, Copy)]
struct Compiler {
    is_solc: bool,
    /// Values that are not of their type are rejected.
    checks: bool,
    /// Otherwise their unused bits are cleared before anything else uses them. solc does so since 0.4.7.
    cleans: bool,
    /// The same instructions that load a value clear them, as in ABI coder v1. The functions of v2 jump in between.
    cleans_at_once: bool,
    /// The optimizer of solc can put a small function in front of the jump to it, since 0.8.2. Then a number that the
    /// source compares with zero is cleared there like a `bool`, and the code of both can be the same.
    inlines: bool,
    /// This is done by comparison with a power of two.
    compares: bool,
    /// The code asks for as much calldata as the parameters take, without what is behind an offset.
    asks_for_heads: bool,
    /// The largest value of a type is a check, if it is where Solar puts it.
    is_solar: bool,
    /// Solar has built the code without its optimizer: each check is a condition of its own.
    has_separate_checks: bool,
    /// The decoder asks for the size of the calldata first, whatever the parameters are. solc does so since 0.5.0.
    asks_for_size: bool,
    /// The function did not ask although the compiler does, so its source reads the calldata on its own.
    reads_by_hand: bool,
    /// Vyper has built the code without its experimental pipeline, which came with 0.4.0. Then parameters are decoded
    /// before anything else, and what was checked goes to memory next.
    decodes_first: bool,
}

impl Compiler {
    /// Nothing else that checks parameters is known.
    fn is_vyper(self) -> bool {
        !self.is_solc && self.checks
    }
}

/// A word of the calldata that the code loads.
#[derive(Debug, Clone, Copy)]
struct Loaded {
    /// The offset that leads to the data it is part of. None for the parameters themselves.
    parent: Option<WordId>,
    at: i64,
    repeated: bool,
    /// The instruction that loads it. Only parameters are told apart by it.
    pc: usize,
    /// The same parameter, as another instruction has loaded it before. That one has the evidence.
    first: Option<WordId>,
    /// The address was pushed right in front of it, and not calculated.
    is_by_hand: bool,
    evidence: Evidence,
}

/// How far a path has come in a function of Vyper, see [`Evidence::is_converted`].
#[derive(Debug, Clone, Copy, Default, Hash)]
struct Progress {
    /// It has done something that no decoder does.
    is_in_body: bool,
    /// The parameter that this path has checked last, if no other path has come in since then.
    last_checked: Option<i64>,
    /// The instruction before was a `PUSH`, or `RETURNDATASIZE` in place of one.
    is_behind_push: bool,
    /// It has loaded a parameter.
    has_loaded: bool,
}

/// The calldata as one function reads it.
#[derive(Debug, Default)]
struct Calldata {
    /// The instruction that runs.
    pc: usize,
    /// Where the path is that it runs on.
    progress: Progress,
    /// The words that this instruction is the first one to check.
    new_checks: Vec<WordId>,
    /// This instruction is a jump of solc that no decoder makes, because neither side [refuses](Runner::may_refuse) a value.
    is_answered: bool,
    /// An instruction has run that solc did not write before 0.4.10: those of later forks, `REVERT`, and
    /// `INVALID`, for which it had jumped to no `JUMPDEST`.
    is_recent: bool,
    /// Several checks were one condition.
    joins_checks: bool,
    /// The contract used up its steps before this function had its share. With a full share, a function
    /// gets past its decoder.
    is_cut_off: bool,
    /// The function used up its steps, so what was not read may be read.
    is_unfinished: bool,
    /// The same, or it did so while it followed the paths that had waited, see [`Pending::late`].
    is_out_of_steps: bool,
    /// The same, or there was no room for some of its paths. What it loads behind them was not seen.
    is_incomplete: bool,
    /// The instructions do not show either how many parameters there are, see [`Listing`].
    has_unknown_end: bool,
    /// The code has found out which function is called, or a path ended at a jump to an unknown place before that. Then
    /// no code of the function was seen.
    is_entered: bool,
    is_lost: bool,
    words: Vec<Loaded>,
    /// Size of the parameters that the decoder asks for.
    size: Option<i64>,
    /// The largest one that a path in code of solc asks for after it has loaded a parameter. The decoder does so before
    /// that, or never before 0.5, so this is the source: `require(msg.data.length >= 68)`. There can be more parameters.
    least_size: i64,
    is_solc: bool,
    /// There is no metadata, so this can be code of solc before 0.4.7, which does not clean what it loads.
    may_be_old: bool,
    /// Where the other room among the parameters begins and ends that the code asks for. ABI coder v2 does so for each
    /// struct and array of constant size that stays in the calldata, and leaves the members to the code that uses them.
    rooms: BTreeSet<(i64, i64)>,
    /// It does so with a signed comparison, as solc's ABI coder v2 does since 0.4.19. Coder v1 never does.
    is_size_signed: bool,
    /// The code compares the size of the calldata, or shifts a parameter, and the first operand is evaluated last, so it
    /// comes right before the instruction. The other flag: it does not.
    is_evaluated_backwards: bool,
    is_reordered: bool,
    /// Elements of arrays in memory that are stored as they are: by which instruction, and where to.
    element_stores: Vec<(usize, WordId, Option<Place>)>,
    /// Where each round of a loop over an array starts to read it.
    rounds: BTreeMap<(WordId, usize), i64>,
    /// How many parameters each instruction has loaded.
    loads: BTreeMap<usize, BTreeSet<WordId>>,
    /// Operands of `OR`, of which some are the unused bits of a word. Vyper 0.5 tests several with one jump.
    joined: Vec<(Value, Value)>,
    /// Words that a loop goes on to by their address, as [`Loaded::parent`] and [`Loaded::at`], and the instruction that
    /// compares it.
    walked: BTreeMap<(Option<WordId>, i64), usize>,
    /// Instructions that have compared a number where no parameter lies. They look at a counter, not at an address.
    counting: BTreeSet<usize>,
}

impl Calldata {
    /// An element that is stored as it is uses all bits, unless the whole array is copied. Then the same
    /// instruction stores the next element behind it, and ABI coder v1 cleans none of them.
    fn use_stored_elements(&mut self) {
        let stores = std::mem::take(&mut self.element_stores);
        for &(pc, word, to) in &stores {
            let element = self.words[usize::from(word)];
            let is_copy = stores.iter().any(|&(other_pc, other, other_to)| {
                let next = self.words[usize::from(other)];
                let distance = next.at - element.at;
                other_pc == pc
                    && next.parent == element.parent
                    && distance != 0
                    && match (to, other_to) {
                        (Some(to), Some(other_to)) => {
                            to.region == other_to.region && other_to.at - to.at == distance
                        }
                        _ => true,
                    }
            });
            if to.is_some_and(|to| !to.repeated) && !is_copy {
                self.record(word, |uses| uses.used = true);
            }
        }
    }

    /// The value as a place in memory.
    fn place(&self, value: Value) -> Option<Place> {
        let (at, repeated) = match value {
            Value::Const(word) => (small(&word).filter(|&at| at >= 0)?, false),
            Value::Index(unit, at) if unit % 32 == 0 => (at, true),
            // An index that is a parameter. The length of an array leads to the end of it.
            Value::Linear(word, times, at) if times % 32 == 0 && self.array_of(word).is_none() => {
                (at, true)
            }
            Value::Memory(place) => return Some(place),
            _ => return None,
        };
        Some(Place {
            region: 0,
            at,
            repeated,
        })
    }

    /// The array and the number, if this compares its length with one, as a loop over it does.
    fn round(&self, a: Value, b: Value) -> Option<(WordId, usize)> {
        match (a, b) {
            (Value::Const(number), Value::Raw(length))
            | (Value::Raw(length), Value::Const(number)) => {
                self.array_of(length).zip(offset(&number))
            }
            _ => None,
        }
    }

    /// A value is loaded from an array in a round of a loop over it.
    fn load_in_round(&mut self, round: (WordId, usize), value: Value) {
        let (array, n) = round;
        let Value::Raw(word) = value else {
            return;
        };
        let Loaded { parent, at, .. } = self.words[usize::from(word)];
        // The length can be read again.
        if parent != Some(array) || at <= self.start(array) {
            return;
        }
        let first = *self.rounds.entry((array, n)).or_insert(at);
        let before = |rounds| {
            let n = n.checked_sub(rounds)?;
            self.rounds.get(&(array, n)).copied()
        };
        let (Some(second), Some(third)) = (before(1), before(2)) else {
            return;
        };
        let unit = first - second;
        // Constant indexes are compared with the length as well, but are rarely as far from each other twice.
        if unit == second - third
            && unit % 32 == 0
            && let Some(unit @ 1..) = u32::try_from(unit).ok()
        {
            self.evidence(array).unit_of_rounds.get_or_insert(unit);
        }
    }

    fn load(&mut self, parent: Option<WordId>, at: i64, repeated: bool) -> Value {
        let pc = self.pc;
        let is_same = |w: &Loaded| (w.parent, w.at, w.repeated) == (parent, at, repeated);
        let first = self.words.iter().position(is_same);
        let known = match first {
            Some(first) if parent.is_none() && self.words[first].pc != pc => {
                let again = self.words.iter().position(|w| is_same(w) && w.pc == pc);
                again.or((self.words.len() >= MAX_WORDS).then_some(first))
            }
            first => first,
        };
        let id = known.unwrap_or(self.words.len());
        if known.is_none() {
            if id >= MAX_WORDS || at < 0 {
                return Value::Unknown;
            }
            self.words.push(Loaded {
                parent,
                at,
                repeated,
                pc,
                first: first.map(|first| first as WordId),
                is_by_hand: false,
                evidence: Evidence {
                    is_inside: parent.is_some(),
                    ..Evidence::default()
                },
            });
        }
        Value::Raw(id as WordId)
    }

    /// The word that was loaded first from the place of this one.
    fn first(&self, word: WordId) -> WordId {
        self.words[usize::from(word)].first.unwrap_or(word)
    }

    /// What is known about the word, whichever instruction has loaded it.
    fn evidence(&mut self, word: WordId) -> &mut Evidence {
        let first = self.first(word);
        &mut self.words[usize::from(first)].evidence
    }

    fn record(&mut self, word: WordId, change: impl Fn(&mut Uses)) {
        let is_first = self.first(word) == word;
        let is_by_hand = self.words[usize::from(word)].is_by_hand;
        let evidence = self.evidence(word);
        change(&mut evidence.uses);
        if !is_by_hand {
            change(&mut evidence.own_uses);
        }
        if is_first {
            change(&mut evidence.first_uses);
        }
    }

    /// An element of an array in memory, as it was loaded.
    fn is_in_memory(&mut self, value: Value) -> bool {
        matches!(value, Value::Raw(word) if self.evidence(word).is_in_memory)
    }

    /// The code hashes a key and the slot of a mapping, or one word. Vyper writes them to the words in front of all
    /// variables, so what is there is no variable.
    fn hash_in_place(&mut self, machine: &Machine, start: Option<usize>, len: Option<usize>) {
        let (Some(start), Some(len @ (0x20 | 0x40))) = (start, len) else {
            return;
        };
        for at in (0..len)
            .step_by(32)
            .filter_map(|word| start.checked_add(word))
        {
            if let Value::Raw(word) = machine.load(at) {
                let evidence = self.evidence(word);
                evidence.kept_at = evidence.kept_at.filter(|&kept| kept != at);
                if self.may_be_old {
                    self.record(word, |uses| uses.is_key = true);
                }
            }
        }
        self.use_sums(machine, Some(start), Some(len));
    }

    /// The words of the calldata that a number was calculated from, if no bit of it was cleared. All releases of solc add up
    /// what they load from a list in memory without cleaning it.
    fn summands(&self, value: Value) -> Option<(WordId, WordId)> {
        let in_memory = |word: WordId| {
            self.words[usize::from(self.first(word))]
                .evidence
                .is_in_memory
        };
        match value {
            Value::Sum(a, b) => Some((a, b)),
            Value::Raw(word) if self.may_be_old || self.is_solc && in_memory(word) => {
                Some((word, word))
            }
            Value::Linear(word, ..)
            | Value::Pointer {
                word,
                repeated: true,
                ..
            } if self.may_be_old => Some((word, word)),
            _ => None,
        }
    }

    /// The result of `ADD`, `SUB`, or `MUL`, of which nothing else is known. A factor such as `2^192` moves a value to another
    /// place in a word, and shifts out the bits that it does not have.
    fn sum(&self, op: u8, a: Value, b: Value) -> Value {
        let is_place = |value| matches!(value, Value::Const(word) if log2(&word).is_some_and(|bits| bits >= 8));
        let is_moved = op == 0x02 && (is_place(a) || is_place(b));
        if is_moved || !matches!(op, 0x01..=0x03) {
            return Value::Unknown;
        }
        match (self.summands(a), self.summands(b)) {
            (Some((first, _)), Some((second, _))) => Value::Sum(first, second),
            (Some((first, second)), None) | (None, Some((first, second))) => {
                Value::Sum(first, second)
            }
            (None, None) => Value::Unknown,
        }
    }

    /// The value goes where solc cleans a number that is narrower than a word. If it was calculated from words of the
    /// calldata, they have all of its bits.
    fn use_sum(&mut self, value: Value) {
        if !matches!(value, Value::Raw(_))
            && let Some((first, second)) = self.summands(value)
        {
            for word in [first, second] {
                self.record(word, |uses| uses.used = true);
            }
        }
    }

    /// The same for what is in the memory there.
    fn use_sums(&mut self, machine: &Machine, start: Option<usize>, len: Option<usize>) {
        if let (true, Some(start), Some(len)) = (self.is_solc, start, len) {
            for (_, stored) in machine.overlapping(start, len.min(32 * MAX_ENCODED)) {
                self.use_sum(stored.value);
            }
        }
    }

    /// How solc before 0.4.7 stores an address next to other variables: `old & ~(2^160 - 1) | x`, and since 0.4.4
    /// `old & ~(2^160 - 1) | x * 2^96 / 2^96`. A number is not told by its width. The optimizer clears several variables at
    /// once, so a `uint64` can go to 128 bits, and a number with a sign is cleaned in the second way as well. Several of
    /// them can also have 160 bits together, so the code has to be done with these before they show an address.
    fn old_storage(&mut self, op: u8, a: Value, b: Value) -> Option<Value> {
        use Value::{Cleared, Filled, Unknown};
        let address = Cleanup::Uint(ADDRESS_BITS);
        match (op, a, b) {
            (0x16, Value::Const(mask), slot @ (Unknown | Filled(..)))
            | (0x16, slot @ (Unknown | Filled(..)), Value::Const(mask)) => {
                self.keep(slot, &mask);
                Some(cleared_address(&mask).map_or(Unknown, Cleared))
            }
            (0x17, slot @ (Unknown | Cleared(_) | Filled(..)), value)
            | (0x17, value, slot @ (Unknown | Cleared(_) | Filled(..))) => {
                let (word, at) = match (slot, value) {
                    (Cleared(0), Value::Raw(word)) => (word, 0),
                    (Cleared(at), Value::Low(word, by)) if by == at => (word, at),
                    // Another variable of the slot. This is no condition, in which several checks are joined.
                    (_, Value::Low(..)) => return Some(Unknown),
                    _ => return None,
                };
                // A newer compiler would have cleaned it before.
                self.use_operand(op, Value::Raw(word));
                Some(Filled(word, at))
            }
            (0x04, Value::Low(word, by), Value::Const(factor))
                if by == 256 - ADDRESS_BITS && log2(&factor) == Some(by) =>
            {
                self.record(word, |uses| uses.clean(address));
                Some(Value::Cleaned(word, address))
            }
            _ => None,
        }
    }

    /// The code goes on with the next variable of the slot, for which it keeps the bits of `mask`, or it stores all of them.
    /// If it clears some bits of an address again, that was none, but several variables.
    fn keep(&mut self, slot: Value, mask: &Word) {
        if let Value::Filled(word, at) = slot {
            let end = 32 - usize::from(at / 8);
            let bytes = &mask[end - usize::from(ADDRESS_BITS / 8)..end];
            if bytes.iter().all(|&byte| byte == 0xff) {
                self.record(word, |uses| uses.clean(Cleanup::Uint(ADDRESS_BITS)));
            }
        }
    }

    /// The path jumps while these values are on the stack, on top of which a decoder leaves the parameters. An element of
    /// a list in memory is not cleaned when it is loaded from there, so that says nothing about it.
    fn pass_on(&mut self, stack: &[Value]) {
        for &value in stack.iter().rev().take(MAX_PARAMETER_WORDS) {
            match value {
                Value::Raw(word) if !self.is_in_memory(value) => {
                    self.record(word, |uses| uses.is_passed_on = true);
                }
                Value::Cleaned(word, Cleanup::Bool) => self.evidence(word).is_flag = true,
                _ => {}
            }
        }
    }

    /// The value is an operand that the EVM takes for an address: it ignores all other bits.
    fn use_address(&mut self, value: Value) {
        if let Value::Raw(word) = value {
            self.record(word, |uses| uses.clean(Cleanup::Uint(160)));
        }
    }

    /// The value is an operand of something that needs all bits of its type.
    fn use_value(&mut self, value: Value) {
        match value {
            Value::Raw(word) => self.record(word, |uses| uses.used = true),
            Value::Cleaned(word, Cleanup::Bool) => {
                self.record(word, |uses| uses.clean(Cleanup::Bool));
            }
            // Not a condition, so it is not known what depends on it.
            Value::Member(word, ..) => self.evidence(word).is_open = true,
            _ => {}
        }
    }

    /// The offset to an array or string, if this is the word in front that holds its length.
    fn array_of(&self, length: WordId) -> Option<WordId> {
        let Loaded { parent, at, .. } = self.words[usize::from(length)];
        parent.filter(|&parent| at == self.start(parent))
    }

    /// Whether this is where the length of an array or string is, and not the first member of a struct.
    fn is_length(&self, word: WordId) -> bool {
        // solc asks for the room that a struct takes before it reads the members.
        (self.array_of(word))
            .is_some_and(|data| self.words[usize::from(data)].evidence.room.is_none())
    }

    /// The code asks for more room behind the offset than a length takes, so a struct is there. Its first member can be an
    /// offset, and the end of an array of constant size behind that looks like the end of a string of this length.
    fn has_members(&self, data: WordId) -> bool {
        let room = self.words[usize::from(data)].evidence.room;
        room.is_some_and(|room| room - self.start(data) > 32)
    }

    fn set_unit(&mut self, length: WordId, unit: u32) {
        if let Some(array) = self.array_of(length)
            && (unit == 1 || unit.is_multiple_of(32))
            && !self.has_members(array)
        {
            self.evidence(array).unit.get_or_insert(unit);
        }
    }

    /// The value as a place in the calldata.
    fn pointer(&self, value: Value) -> Option<(WordId, i64, bool)> {
        match value {
            Value::Raw(word) => Some((word, -SELECTOR_LEN, false)),
            Value::Linear(word, 1, plus) => Some((word, plus - SELECTOR_LEN, false)),
            Value::Pointer { word, at, repeated } => Some((word, at, repeated)),
            _ => None,
        }
        .filter(|&(word, ..)| {
            matches!(value, Value::Pointer { .. }) || self.words[usize::from(word)].parent.is_none()
        })
        // What lies behind an offset is the same, whichever instruction has loaded the offset.
        .map(|(word, at, repeated)| (self.first(word), at, repeated))
    }

    fn load_at(&mut self, address: Value, selector: Word) -> Value {
        let (parent, at, repeated) = match address {
            Value::Const(word) => match offset(&word) {
                Some(0) => return Value::Const(selector),
                Some(at) if at % 32 == SELECTOR_LEN as usize => {
                    (None, at as i64 - SELECTOR_LEN, false)
                }
                _ => return Value::Unknown,
            },
            _ => match self.pointer(address) {
                Some((word, at, repeated)) => (Some(word), at, repeated),
                None => return Value::Unknown,
            },
        };
        if let Some(word) = parent {
            self.evidence(word).is_offset = true;
        } else {
            self.progress.has_loaded = true;
        }
        let value = self.load(parent, at, repeated);
        if let Value::Raw(word) = value
            && let Some(&by) = self.walked.get(&(parent, at))
        {
            self.evidence(word).walked_by = Some(by);
        }
        value
    }

    /// The address of a word is compared with one behind it, where a list ends. Without via-IR, solc copies a list from
    /// the calldata to storage in a loop that does so. Up to 0.8.31, it clears the unused bits of each element and
    /// checks none, although a decoder of ABI coder v2 does. A loop in the source counts the elements, except in
    /// assembly.
    fn walk(&mut self, at: Value, end: Value) {
        let (parent, at, end) = if let (Value::Const(at), Value::Const(end)) = (at, end) {
            // Of constant size, among the parameters.
            let (Some(at), Some(end)) = (small(&at), small(&end)) else {
                return;
            };
            // `i < 100` in a loop that counts from 0 to 99, and so passes the address of the first parameter.
            if at % 32 != SELECTOR_LEN {
                self.counting.insert(self.pc);
            }
            (None, at - SELECTOR_LEN, Some(end - SELECTOR_LEN))
        } else {
            let Some((word, at, _)) = self.pointer(at) else {
                return;
            };
            match (end, self.pointer(end)) {
                (Value::End(list), _) if list == word => (Some(word), at, None),
                // Of constant size, in other data.
                (_, Some((same, end, _))) if same == word => (Some(word), at, Some(end)),
                _ => return,
            }
        };
        let is_before = end.is_none_or(|end| at < end && (end - at) % 32 == 0);
        if is_before && self.walked.len() < MAX_WORDS && !self.counting.contains(&self.pc) {
            self.walked.insert((parent, at), self.pc);
        }
    }

    /// If a loop starts to count at the address of a parameter, only a later round shows that it counts.
    fn forget_counters(&mut self) {
        for word in &mut self.words {
            let by = &mut word.evidence.walked_by;
            *by = by.filter(|by| !self.counting.contains(by));
        }
    }

    fn add(&mut self, a: Value, b: Value) -> Value {
        let plus = |value, n: i64| match value {
            Value::Raw(word) => Value::Linear(word, 1, n),
            Value::Linear(word, times, m) => Value::Linear(word, times, m + n),
            Value::Pointer { word, at, repeated } => Value::Pointer {
                word,
                at: at + n,
                repeated,
            },
            Value::Size(m) => Value::Size(m - n),
            Value::Room(word, at) => Value::Room(word, at - n),
            Value::Index(unit, m) => Value::Index(unit, m + n),
            Value::Memory(place) => Value::Memory(Place {
                at: place.at + n,
                ..place
            }),
            _ => Value::Unknown,
        };
        match (a, b) {
            (Value::Const(word), other) | (other, Value::Const(word)) => {
                return small(&word).map_or(Value::Unknown, |n| plus(other, n));
            }
            _ => {}
        }
        for (a, b) in [(a, b), (b, a)] {
            if let Value::Memory(place) = a {
                let more = match b {
                    Value::Index(_, more) => more,
                    Value::Linear(word, _, more) if self.array_of(word).is_none() => more,
                    Value::Unknown | Value::Sum(..) | Value::Cleared(_) | Value::Filled(..) => 0,
                    _ => return Value::Unknown,
                };
                return Value::Memory(Place {
                    at: place.at + more,
                    repeated: true,
                    ..place
                });
            }
            let Some((word, at, _)) = self.pointer(a) else {
                continue;
            };
            match b {
                Value::Index(_, more) => {
                    let at = at + more;
                    let repeated = true;
                    return Value::Pointer { word, at, repeated };
                }
                Value::Raw(inner) | Value::Linear(inner, ..)
                    if self.words[usize::from(inner)].parent == Some(word) =>
                {
                    let (times, more) = match b {
                        Value::Linear(_, times, more) => (times, more),
                        _ => (1, 0),
                    };
                    if times != 1 {
                        self.set_unit(inner, times);
                        // The elements start behind the length.
                        let is_end = self.array_of(inner) == Some(word)
                            && (at, more) == (self.start(word) + 32, 0);
                        return if is_end {
                            Value::End(word)
                        } else {
                            Value::Unknown
                        };
                    }
                    // Either an offset in the data of `word`, or the length of that data and so its end.
                    return Value::Pointer {
                        word: inner,
                        at: at + more,
                        repeated: false,
                    };
                }
                // An element whose index is a parameter. The length of another list leads to an end.
                Value::Linear(index, times, more)
                    if times > 1 && times % 32 == 0 && self.array_of(index).is_none() =>
                {
                    let (at, repeated) = (at + more, true);
                    return Value::Pointer { word, at, repeated };
                }
                Value::Unknown
                | Value::Sum(..)
                | Value::Cleared(_)
                | Value::Filled(..)
                | Value::End(_)
                | Value::IsZero(_)
                | Value::Member(..)
                | Value::Above(..)
                | Value::High(..) => {
                    let repeated = true;
                    return Value::Pointer { word, at, repeated };
                }
                _ => {}
            }
        }
        Value::Unknown
    }

    fn subtract(&mut self, a: Value, b: Value) -> Value {
        if let Value::Const(word) = b
            && let Some(n) = small(&word)
        {
            let mut negative = [0; 32];
            let sign = if n > 0 { 0xff } else { 0 };
            negative[..24].fill(sign);
            negative[24..].copy_from_slice(&(-n).to_be_bytes());
            return self.add(a, Value::Const(negative));
        }
        match (a, self.pointer(b)) {
            (Value::Size(0), Some((word, at, _))) => Value::Room(word, at),
            _ => Value::Unknown,
        }
    }

    fn times(&mut self, value: Value, factor: &Word) -> Value {
        let Some(factor) = offset(factor).and_then(|n| u32::try_from(n).ok()) else {
            return Value::Unknown;
        };
        // No element has this size, and the product does not depend on the value.
        if factor == 0 {
            return ZERO;
        }
        let (word, times, plus) = match value {
            Value::Raw(word) => (word, 1, 0),
            Value::Linear(word, times, plus) => (word, times, plus),
            Value::Index(unit, plus) => {
                return scaled(plus, factor).map_or(Value::Unknown, |plus| {
                    Value::Index(unit.saturating_mul(factor), plus)
                });
            }
            _ => return Value::Index(factor, 0),
        };
        match (times.checked_mul(factor), scaled(plus, factor)) {
            (Some(times), Some(plus)) => {
                if let Some(array) = self.array_of(word)
                    && times % 32 == 0
                    && !self.has_members(array)
                {
                    let unit = &mut self.evidence(array).unit_in_memory;
                    unit.get_or_insert(times);
                }
                Value::Linear(word, times, plus)
            }
            _ => Value::Unknown,
        }
    }

    /// `a < b`, also if written the other way around. Known if it is about the size of the calldata,
    /// which is taken to be large enough.
    fn compare(&mut self, a: Value, b: Value) -> Value {
        // Both lie in the same data, and a loop over an array of constant size has come to its end. Another round would
        // take what follows for an element. Before the end, both ways are looked at: the run leaves long loops early.
        if let (Some((data, at, false)), Some((same, end, false))) =
            (self.pointer(a), self.pointer(b))
            && data == same
            && at >= end
        {
            return ZERO;
        }
        match (a, b) {
            (Value::Size(less), Value::Const(word)) => {
                if let Some(n) = small(&word) {
                    self.ask_for(less, less + n);
                }
                return ZERO;
            }
            (Value::Const(word), Value::Size(less)) => {
                if let Some(n) = small(&word) {
                    self.ask_for(less, less + n + 1);
                }
                return number(1);
            }
            (Value::Room(word, at), Value::Const(n)) => {
                let room = &mut self.evidence(word).room;
                if let Some(n) = small(&n)
                    && room.is_none()
                {
                    *room = Some(at + n);
                }
                return ZERO;
            }
            // `0 < x >> 112`, as Solar can write `x > type(uint112).max`.
            (ZERO, Value::High(word, bits)) if Cleanup::Uint(bits).is_type() => {
                return Value::Above(word, Cleanup::Uint(bits));
            }
            (Value::Fits(list, size), Value::Raw(length))
                if self.array_of(length) == Some(list) =>
            {
                self.set_unit(length, size);
            }
            // An offset inside of other data is compared with the room for the shortest thing there.
            (Value::Raw(word), Value::Room(outer, at))
                if self.words[usize::from(word)].parent == Some(outer) =>
            {
                self.evidence(word).room.get_or_insert(at + 1);
            }
            (Value::Raw(word), Value::Const(end)) if self.is_length(word) => {
                self.limit_length(word, offset(&end).and_then(|end| end.checked_sub(1)));
            }
            (Value::Raw(word), Value::Const(limit)) => {
                self.bound(word, log2(&limit));
                let below = log2(&limit).map(Cleanup::Uint).filter(|c| c.is_type());
                let evidence = self.evidence(word);
                evidence.below = evidence.below.or(below);
                return self.compare_member(word, offset(&limit), false);
            }
            (Value::Const(limit), Value::Raw(word)) if self.is_length(word) => {
                self.limit_length(word, offset(&limit));
            }
            (Value::Const(limit), Value::Raw(word)) => {
                let end = Cleanup::from_mask(&limit);
                self.bound(
                    word,
                    end.and_then(|c| {
                        if let Cleanup::Uint(n) = c {
                            Some(n)
                        } else {
                            None
                        }
                    }),
                );
                self.bound(word, log2(&limit));
                let largest = Cleanup::from_limit(&limit);
                let evidence = self.evidence(word);
                evidence.limit = evidence.limit.or(largest);
                let count = offset(&limit).and_then(|last| last.checked_add(1));
                return match (self.compare_member(word, count, true), largest) {
                    (Value::Unknown, Some(largest)) => Value::Above(word, largest),
                    (member, _) => member,
                };
            }
            _ => {
                for (end, size) in [(a, b), (b, a)] {
                    // The end of data that starts with its length in bytes.
                    if let (Value::Pointer { word, at, .. }, Value::Size(_)) = (end, size)
                        && at % 32 == 0
                    {
                        self.set_unit(word, 1);
                    }
                }
                self.use_number(a);
                self.use_number(b);
            }
        }
        Value::Unknown
    }

    fn bound(&mut self, word: WordId, bits: Option<u16>) {
        self.evidence(word).is_bounded |= matches!(bits, Some(32 | 64));
    }

    fn limit_length(&mut self, length: WordId, limit: Option<usize>) {
        if let Some(array) = self.array_of(length)
            && let Some(limit @ 1..) = limit.and_then(|limit| u32::try_from(limit).ok())
        {
            self.evidence(array).max_length.get_or_insert(limit);
        }
    }

    /// `word < count`, or `word > count - 1` if `is_last`.
    /// An enum has 2 to 256 members, and its value is checked before it is used.
    fn compare_member(&mut self, word: WordId, count: Option<usize>, is_last: bool) -> Value {
        let evidence = self.evidence(word);
        let count = count.filter(|count| (2..=256).contains(count));
        evidence.is_member |= !evidence.uses.is_used() && count.is_some();
        self.record(word, |uses| uses.used = true);
        count.map_or(Value::Unknown, |count| {
            let few = Few {
                count: count as u16,
                is_last,
                is_other: is_last,
            };
            Value::Member(word, few)
        })
    }

    /// With the largest value of a type, as Vyper did before 0.3.4.
    fn compare_signed(&mut self, a: Value, b: Value) {
        if let (Value::Raw(word), Value::Const(limit)) | (Value::Const(limit), Value::Raw(word)) =
            (a, b)
            && is_decimal_limit(&limit)
        {
            self.evidence(word).is_decimal = true;
        } else if let (Value::Raw(word), Value::Const(limit))
        | (Value::Const(limit), Value::Raw(word)) = (a, b)
            && let Value::Const(one) = number(1)
            && let Some(bits) = fold_binary(0x01, &limit, &one).as_ref().and_then(log2)
            && Cleanup::Int(bits + 1).is_type()
        {
            let below = &mut self.evidence(word).below;
            below.get_or_insert(Cleanup::Int(bits + 1));
        }
    }

    fn use_number(&mut self, value: Value) {
        self.use_value(value);
        if let Value::Raw(word) = value {
            self.evidence(word).is_number = true;
        }
    }

    /// The value is an operand of `op`.
    fn use_operand(&mut self, op: u8, value: Value) {
        let is_number = matches!(op, 0x01..=0x03 | 0x1b);
        match value {
            Value::Raw(word) if is_loose(op) => {
                self.record(word, |uses| uses.used_loosely = true);
                self.evidence(word).is_number |= is_number;
            }
            _ if is_number => self.use_number(value),
            _ => self.use_value(value),
        }
    }

    /// The calldata has to reach from `start` to `end`. An array is only compared with its end, and starts anywhere.
    fn ask_for(&mut self, start: i64, end: i64) {
        let (start, end) = (start - SELECTOR_LEN, end - SELECTOR_LEN);
        if end <= 0 || end % 32 != 0 {
            return;
        }
        // A decoder of solc begins with the size of what is behind the selector. Before that, only the source compares
        // `msg.data.length`, or anything after it has loaded a word.
        let is_source = self.is_solc && (start < 0 || self.progress.has_loaded);
        if self.size.is_none() && is_source {
            self.least_size = self.least_size.max(end);
        } else if self.size.is_none() {
            self.size = Some(end);
        } else if self.rooms.len() < MAX_PARAMETER_WORDS {
            self.rooms.insert((start, end));
        }
    }

    /// The code checks a word. `is_old` if it does so in a way that only releases of Vyper before 0.3.0 have.
    fn begin_check(&mut self, word: WordId, is_old: bool) {
        let word = self.first(word);
        let Loaded {
            parent,
            at,
            evidence,
            ..
        } = self.words[usize::from(word)];
        if parent.is_none() {
            // The decoder of Vyper goes over the parameters from the first to the last one. Those with a default value
            // come before the others, but then all functions that take these others go on at one `JUMPDEST`.
            let progress = &mut self.progress;
            progress.is_in_body |= progress.last_checked.is_some_and(|last| last > at);
            progress.last_checked = Some(at);
        }
        if evidence.checked.is_none() {
            let is_in_body = self.progress.is_in_body;
            let evidence = self.evidence(word);
            evidence.is_check_in_body = is_in_body;
            evidence.is_left_in_place = is_old;
            self.new_checks.push(word);
        }
    }

    /// The code rejects the word unless it has no other bits than those of a type.
    fn check(&mut self, word: WordId, cleanup: Cleanup, is_old: bool) {
        self.begin_check(word, is_old);
        let is_answered = self.is_answered;
        let evidence = self.evidence(word);
        evidence.is_source_check |= evidence.checked.is_none() && is_answered;
        evidence.check(cleanup);
    }

    /// Whether this is a [comparison](Value::Compared) that the code has not jumped on yet.
    fn is_compared(&self, value: Value) -> bool {
        let is_pair = |id: u16| matches!(self.joined[usize::from(id)].0, Value::Compared(..));
        matches!(value, Value::Joined(id) if is_pair(id))
    }

    fn join(&mut self, a: Value, b: Value) -> Value {
        let known = self.joined.iter().position(|&pair| pair == (a, b));
        let id = known.unwrap_or(self.joined.len());
        if known.is_none() {
            if id >= MAX_WORDS {
                return Value::Unknown;
            }
            self.joined.push((a, b));
        }
        Value::Joined(id as u16)
    }

    /// Whether a condition is zero.
    fn is_zero(&mut self, value: Value) -> Value {
        match value {
            Value::Joined(id) => {
                // Each is looked at once, since `x | x` leads to the same operands twice.
                let mut pending = vec![usize::from(id)];
                let mut seen = Vec::new();
                let mut limits = Vec::new();
                let mut has_check = false;
                while let Some(id) = pending.pop() {
                    if let (Value::Compared(word, cleanup, is_old), _) = self.joined[id] {
                        // This stays, so that another path finds it instead of taking more room.
                        self.check(word, cleanup, is_old);
                        continue;
                    }
                    let nothing = (Value::Unknown, Value::Unknown);
                    let (a, b) = std::mem::replace(&mut self.joined[id], nothing);
                    seen.push(id);
                    for value in [a, b] {
                        match value {
                            Value::Joined(id) => pending.push(id.into()),
                            Value::High(..) | Value::Low(..) => {
                                self.is_zero(value);
                                has_check = true;
                            }
                            // Of an enum, or of a type with one byte. `x < 2` rejects the first numbers and is no limit.
                            Value::Member(word, few) if few.is_other => {
                                let bits = if few.count == 2 { 1 } else { 8 };
                                limits.push((word, Cleanup::Uint(bits)));
                            }
                            Value::Above(word, limit) => limits.push((word, limit)),
                            // That the calldata is too short, or a check that was looked at before.
                            ZERO => has_check = true,
                            _ => {}
                        }
                    }
                }
                if has_check {
                    for id in seen {
                        self.joined[id] = PASSED_CHECK;
                    }
                    for (word, limit) in limits {
                        self.evidence(word).limited.get_or_insert(limit);
                    }
                }
                Value::Unknown
            }
            Value::Raw(word) | Value::Cleaned(word, Cleanup::Bool) => Value::IsZero(word),
            Value::IsZero(word) => Value::Cleaned(word, Cleanup::Bool),
            Value::Member(word, few) => Value::Member(word, few.inverted()),
            Value::High(word, bits) => {
                let is_inverted = self.evidence(word).is_inverted;
                self.begin_check(word, is_inverted);
                let evidence = self.evidence(word);
                if Cleanup::Uint(bits).is_type() {
                    evidence.check_shift(Cleanup::Uint(bits));
                } else if evidence.is_inverted && Cleanup::Int(bits + 1).is_type() {
                    evidence.check_shift(Cleanup::Int(bits + 1));
                }
                Value::Unknown
            }
            Value::Low(word, bits) => {
                let cleanup = Cleanup::Bytes(bits / 8);
                self.begin_check(word, false);
                self.evidence(word).check_shift(cleanup);
                Value::Unknown
            }
            Value::Size(_) => ZERO,
            _ => Value::Unknown,
        }
    }

    fn binary(&mut self, op: u8, a: Value, b: Value) -> Value {
        match op {
            0x10 => self.walk(a, b),
            0x11 => self.walk(b, a),
            _ => {}
        }
        if let (Value::Const(x), Value::Const(y)) = (a, b) {
            // This takes hundreds of multiplications, and no type depends on it.
            if op == 0x0a && y[..31].iter().any(|&byte| byte != 0) {
                return Value::Unknown;
            }
            return fold_binary(op, &x, &y)
                .or_else(|| divide_by_power(op, &x, &y))
                .or_else(|| (op == 0x1a).then(|| byte_at(&x, &y)))
                .map_or(Value::Unknown, Value::Const);
        }
        // The decoder of Vyper divides nothing. It compares and shifts parameters, and adds to offsets.
        let is_parameter =
            |v| matches!(v, Value::Raw(word) if self.words[usize::from(word)].parent.is_none());
        self.progress.is_in_body |= matches!(op, 0x04..=0x0a)
            || matches!(op, 0x02 | 0x16) && (is_parameter(a) || is_parameter(b));
        // Solar's decoder asks `(calldatasize() - elements) / size < length`, with a shift where it can.
        let fits = match (op, a, b) {
            (0x04, Value::Room(word, _), Value::Const(size)) => {
                (offset(&size).filter(|&size| size > 0)).map(|size| (word, size))
            }
            (0x1c, Value::Const(by), Value::Room(word, _)) => {
                (offset(&by).filter(|&by| by < 32)).map(|by| (word, 1 << by))
            }
            _ => None,
        };
        if let Some((word, size)) = fits {
            return u32::try_from(size).map_or(Value::Unknown, |size| Value::Fits(word, size));
        }
        let is_shift = matches!(op, 0x1b | 0x1c) && matches!(a, Value::Const(_)) && is_parameter(b);
        self.is_reordered |= is_shift && !self.progress.is_behind_push;
        if self.may_be_old
            && let Some(result) = self.old_storage(op, a, b)
        {
            return result;
        }
        if matches!(op, 0x04..=0x07 | 0x10..=0x14) {
            self.use_sum(a);
            self.use_sum(b);
        }
        if matches!(op, 0x03 | 0x14 | 0x18)
            && let Some(Value::Compared(word, cleanup, is_old)) =
                compared(a, b, |word| self.first(word))
        {
            if self.is_solc {
                // The source can use the result as well: `id ^ uint32(id)` clears the low bits. A decoder jumps on it.
                return self.join(Value::Compared(word, cleanup, is_old), Value::Unknown);
            }
            // Solar joins it with others.
            self.check(word, cleanup, is_old);
            return self.join(PASSED_CHECK.0, PASSED_CHECK.1);
        }
        if matches!(op, 0x10..=0x13) {
            self.is_evaluated_backwards |= matches!((a, b), (Value::Size(_), Value::Const(_)));
            self.is_reordered |= matches!((a, b), (Value::Const(_), Value::Size(_)));
            if matches!(op, 0x12 | 0x13) {
                self.compare_signed(a, b);
            }
            let had_size = self.size.is_some();
            let result = match op {
                0x10 | 0x12 => self.compare(a, b),
                _ => self.compare(b, a),
            };
            if !had_size && self.size.is_some() {
                self.is_size_signed = matches!(op, 0x12 | 0x13);
            }
            return result;
        }
        let (constant, other) = match (a, b) {
            (Value::Const(word), other) | (other, Value::Const(word)) => (Some(word), other),
            _ => (None, Value::Unknown),
        };
        if let (0x14, Some(number), Value::Raw(word)) = (op, constant, other) {
            self.evidence(word).is_compared |= number != [0; 32];
        }
        // Without an offset among the parameters, Vyper 0.3.4 to 0.3.6 accepts no other size. The source can compare
        // `len(msg.data)` as well, but hardly before it does anything else.
        if let (0x18, Some(size), Value::Size(less)) = (op, constant, other)
            && !self.is_solc
            && !self.progress.is_in_body
            && let Some(size) = small(&size)
        {
            self.ask_for(less, less + size);
        }
        // solc does not clean what it loads from memory. The low bits of these results do not depend on
        // the high bits of the operands, so it cleans the result, if at all.
        let is_mask = op == 0x16 && constant.is_some();
        if is_modular(op) && !is_mask && (self.is_in_memory(a) || self.is_in_memory(b)) {
            return self.sum(op, a, b);
        }
        let amount = |word: Word| offset(&word).filter(|n| *n < 256).map(|n| n as u16);
        match (op, constant, other) {
            (0x16, Some(mask), Value::Raw(word)) => {
                let evidence = self.evidence(word);
                if evidence.limit.is_some() && evidence.limit == Cleanup::from_limit(&mask) {
                    evidence.limited = evidence.limited.or(evidence.limit);
                }
                if let Some(cleanup) = Cleanup::from_mask(&mask) {
                    self.record(word, |uses| uses.clean(cleanup));
                    return Value::Cleaned(word, cleanup);
                }
            }
            (0x16, Some(mask), Value::Cleaned(_, cleanup))
                if Cleanup::from_mask(&mask) == Some(cleanup) =>
            {
                return other;
            }
            // The length of a string, rounded up.
            (0x16, Some(mask), Value::Linear(word, 1, _)) if small(&mask) == Some(-32) => {
                self.set_unit(word, 1);
                return Value::Unknown;
            }
            (0x16, Some(_), Value::Index(..)) => return other,
            (0x0b, _, Value::Raw(word)) => {
                if let Value::Const(last) = a
                    && let Some(last @ 0..31) = amount(last)
                {
                    let cleanup = Cleanup::Int(8 * (last + 1));
                    self.record(word, |uses| uses.clean(cleanup));
                    return Value::Cleaned(word, cleanup);
                }
            }
            (0x1b, ..) | (0x02, Some(_), _) => {
                let factor = match a {
                    Value::Const(by) if op == 0x1b => {
                        fold_unary(0x15, &[0; 32]).and_then(|one| fold_binary(op, &by, &one))
                    }
                    _ if op == 0x02 => constant,
                    _ => None,
                };
                // `x << 0` and `x * 1`, as via-IR code writes to the low end of a slot.
                if factor == Some(ONE) {
                    return other;
                }
                if let (Some(bits), Value::Raw(word)) = (factor.as_ref().and_then(log2), other)
                    && bits >= 8
                    // The length of an array times the size of an element. None is this large.
                    && (bits >= 16 || self.array_of(word).is_none())
                {
                    // Bits that are shifted out need no cleanup.
                    self.record(word, |uses| {
                        uses.is_shifted |= bits >= 64;
                        uses.used_loosely |= bits < 64;
                    });
                    return if bits % 8 == 0 {
                        Value::Low(word, bits)
                    } else {
                        Value::Unknown
                    };
                }
                self.use_operand(op, a);
                self.use_operand(op, b);
                let other = if op == 0x1b { b } else { other };
                let product = factor.map_or(Value::Unknown, |factor| self.times(other, &factor));
                return match product {
                    Value::Unknown => self.sum(op, a, b),
                    // Not the size of an element.
                    Value::Index(unit, _) if unit % 32 != 0 && matches!(other, Value::Sum(..)) => {
                        self.sum(op, a, b)
                    }
                    product => product,
                };
            }
            (0x1d, Some(by), Value::Raw(word)) if a == Value::Const(by) => {
                if let Some(bits) = amount(by) {
                    self.record(word, |uses| uses.used = true);
                    return Value::Signed(word, bits);
                }
            }
            (0x1c, ..) | (0x04, ..) => {
                let by = match (a, b) {
                    (Value::Const(by), _) if op == 0x1c => amount(by),
                    (_, Value::Const(by)) if op == 0x04 => log2(&by),
                    _ => None,
                };
                let shifted = if op == 0x1c { b } else { a };
                match (shifted, by) {
                    (Value::Raw(word), Some(bits)) => {
                        // Every type has some of the bits that are left. All types that end within the
                        // last byte are numbers of the full width.
                        self.record(word, |uses| {
                            uses.used |= bits < 8;
                            uses.ambiguous |= bits >= 8;
                        });
                        return Value::High(word, bits);
                    }
                    // Rounding with a division, before there was a mask for it.
                    (Value::Linear(word, 1, plus), Some(5)) if plus % 32 == 31 => {
                        self.set_unit(word, 1);
                        return Value::Unknown;
                    }
                    _ => {}
                }
            }
            (0x01, ..) => {
                self.use_operand(op, a);
                self.use_operand(op, b);
                return match self.add(a, b) {
                    Value::Unknown => self.sum(op, a, b),
                    place => place,
                };
            }
            (0x03, ..) => {
                self.use_operand(op, a);
                self.use_operand(op, b);
                return match self.subtract(a, b) {
                    Value::Unknown => self.sum(op, a, b),
                    place => place,
                };
            }
            // `x | 0` and `x ^ 0`. The zero can also be a check of the size, which matters to conditions.
            (0x17 | 0x18, Some(word), _)
                if word == [0; 32]
                    && !matches!(other, Value::Member(..) | Value::Above(..))
                    && !(op == 0x17 && matches!(other, Value::Joined(_))) =>
            {
                self.joins_checks |=
                    matches!(other, Value::High(..) | Value::Low(..) | Value::Joined(_));
                return other;
            }
            (0x17, ..) => {
                let is_check = |v| {
                    use Value::{Above, High, Joined, Low, Member};
                    matches!(v, High(..) | Low(..) | Joined(_) | Member(..) | Above(..))
                };
                self.use_operand(op, a);
                self.use_operand(op, b);
                let is_checked = is_check(a) || is_check(b);
                self.joins_checks |= is_checked && constant.is_some();
                return if is_checked {
                    self.join(a, b)
                } else {
                    Value::Unknown
                };
            }
            _ => {}
        }
        self.use_operand(op, a);
        self.use_operand(op, b);
        self.sum(op, a, b)
    }

    /// Where the data starts that the word is an offset to, counted as in [`Value::Pointer`].
    fn start(&self, word: WordId) -> i64 {
        let parent = |word: &WordId| self.words[usize::from(*word)].parent;
        // Offsets in an array count from its first element, those in a struct from the struct, which can be an element.
        let around = std::iter::successors(parent(&word), parent).take(MAX_DEPTH);
        let in_arrays =
            around.filter(|&word| self.words[usize::from(word)].evidence.unit().is_some());
        32 * in_arrays.count() as i64
    }

    /// The offset leads to a struct, in code of Vyper: there is no limit for a length, but another offset. A
    /// struct without one has a constant size and is not behind an offset.
    fn is_struct(&self, word: WordId) -> bool {
        let evidence = self.words[usize::from(word)].evidence;
        let mut members = self.words.iter().filter(|w| w.parent == Some(word));
        evidence.max_length.is_none()
            && evidence.unit().is_none()
            && members.any(|member| member.evidence.is_offset)
    }

    /// The members of a struct, by the last one that Vyper reads. It copies all of them.
    fn struct_words(&self, word: WordId) -> i64 {
        let members = self.words.iter().filter(|w| w.parent == Some(word));
        let end = members.map(|w| w.at - self.start(word) + 32).max();
        end.unwrap_or(0) / 32
    }

    /// The least number of words behind an offset, in code of Vyper: a length, or the members of a struct.
    fn least_words(&self, word: WordId, depth: usize) -> usize {
        if !self.is_struct(word) || depth >= MAX_DEPTH {
            return 1;
        }
        let members = (self.words.iter().enumerate())
            .filter(|(_, w)| w.parent == Some(word) && w.evidence.is_offset)
            .map(|(id, _)| self.least_words(id as WordId, depth + 1));
        self.struct_words(word) as usize + members.sum::<usize>()
    }

    /// The type of the words at one place, which can be loaded in several ways.
    fn type_of(&self, words: &[WordId], compiler: Compiler, depth: usize) -> String {
        let evidence = (words.iter())
            .map(|&w| self.words[usize::from(w)].evidence)
            .reduce(Evidence::join);
        let Some(evidence) = evidence else {
            return UNKNOWN_TYPE.to_string();
        };
        if !evidence.is_offset {
            return evidence.type_name(compiler);
        }
        let names = (words.iter()).map(|&word| self.type_behind(word, compiler, depth));
        // The first that is known best.
        names
            .min_by_key(|name| name.matches(UNKNOWN_TYPE).count())
            .unwrap_or_else(|| UNKNOWN_TYPE.to_string())
    }

    /// The type of the data that the word is an offset to.
    fn type_behind(&self, word: WordId, compiler: Compiler, depth: usize) -> String {
        let mut evidence = self.words[usize::from(word)].evidence;
        if evidence.capacity.is_none() {
            // Not of an array with more elements than the limit allows: the run does not end a loop there.
            let words = || self.words.iter().filter(|w| w.parent == Some(word));
            let is_bytes = !words().any(|w| w.evidence.checked.is_some() || w.evidence.is_offset);
            let behind = (words().filter(|w| !w.repeated))
                .filter_map(|w| u32::try_from(w.at - self.start(word)).ok());
            evidence.capacity = behind.max().filter(|&n| n > 0 && is_bytes);
        }
        let unit = evidence.unit();
        if unit == Some(1) {
            return "bytes".to_string();
        }
        let start = self.start(word);
        let head = if unit.is_some() { start + 32 } else { start };
        let len = match (unit, evidence.room) {
            (Some(unit), _) => i64::from(unit),
            // A struct.
            (None, Some(room)) if room - start > 32 && (room - start) % 32 == 0 => room - start,
            (None, None) if compiler.is_vyper() && self.is_struct(word) => {
                32 * self.struct_words(word)
            }
            _ => return UNKNOWN_TYPE.to_string(),
        };
        if depth >= MAX_DEPTH || len / 32 > MAX_PARAMETER_WORDS as i64 {
            return UNKNOWN_TYPE.to_string();
        }
        let mut members = vec![Vec::new(); (len / 32) as usize];
        for (id, loaded) in self.words.iter().enumerate() {
            let at = loaded.at - head;
            if loaded.parent != Some(word) || at < 0 || at % 32 != 0 || at >= len && unit.is_none()
            {
                continue;
            }
            members[(at % len / 32) as usize].push(id as WordId);
        }
        // Only words that use all bits can be encoded without a check.
        if compiler.checks && evidence.copied && members.iter().all(Vec::is_empty) {
            return if len == 32 { "uint256[]" } else { UNKNOWN_TYPE }.to_string();
        }
        let names: Vec<_> = (members.iter())
            .map(|words| self.type_of(words, compiler, depth + 1))
            .collect();
        match (unit, &names[..]) {
            (Some(_), [name]) => format!("{name}[]"),
            (Some(_), names) => format!("({})[]", names.join(",")),
            (None, names) => format!("({})", names.join(",")),
        }
    }

    /// The end of the last parameter that is read.
    fn end(&self) -> i64 {
        let parameters = self.words.iter().filter(|w| w.parent.is_none());
        parameters.map(|w| w.at + 32).max().unwrap_or(0)
    }

    /// The words that the parameters take, if Vyper asks for this many words of calldata. From 0.3.4 to
    /// 0.3.10 this includes what is behind each offset at least.
    fn heads(&self, size: usize, compiler: Compiler) -> Option<usize> {
        if compiler.asks_for_heads {
            return Some(size);
        }
        let offsets: Vec<_> = (self.words.iter().enumerate())
            .filter(|(_, w)| w.parent.is_none() && w.evidence.is_offset)
            .map(|(id, w)| (w.at, self.least_words(id as WordId, 0)))
            .collect();
        let behind = |heads: usize| -> usize {
            let inside = offsets.iter().filter(|(at, _)| *at < 32 * heads as i64);
            inside.map(|(_, words)| words).sum()
        };
        (0..=size.min(MAX_PARAMETER_WORDS)).find(|&heads| heads + behind(heads) == size)
    }

    fn types(&self, mut compiler: Compiler) -> Vec<String> {
        if compiler.asks_for_size && self.size.is_none() {
            // The other functions have a decoder that checks, but that says nothing about this one.
            compiler.reads_by_hand = true;
            compiler.checks = false;
        }
        let size = self.size.unwrap_or(self.end().max(self.least_size));
        let mut count = (size / 32) as usize;
        if !compiler.is_solc && self.size.is_some() {
            let Some(heads) = self.heads(count, compiler) else {
                return vec![UNKNOWN_TYPE.to_string()];
            };
            count = heads;
        }
        // A loop over an array of constant size among the parameters, which the run left before its end.
        let is_cut_loop = self.loads.values().any(|words| words.len() >= MAX_VISITS);
        let is_lost = self.is_lost && !self.is_entered && self.size.is_none();
        let is_unseen = (self.is_cut_off || is_lost) && self.words.is_empty();
        let is_unseen = is_unseen || is_cut_loop && self.size.is_none();
        if count > MAX_PARAMETER_WORDS || is_unseen || self.has_unknown_end {
            return vec![UNKNOWN_TYPE.to_string()];
        }
        let mut words = vec![Vec::new(); count];
        for (id, loaded) in self.words.iter().enumerate() {
            if loaded.parent.is_none()
                && loaded.first.is_none()
                && let Some(words) = words.get_mut((loaded.at / 32) as usize)
            {
                words.push(id as WordId);
            }
        }
        // The decoder of solc loads and checks every value that is narrower than a word, but no member of a struct or an
        // array that stays in the calldata. If one struct is all there is, the optimizer drops the second look at its
        // size, and the code can be the same as for a list of parameters. Solar looks at the size once for all of them, and
        // checks a member where it is used. Vyper checks every word.
        let is_member = |at: usize| {
            let at = 32 * at as i64;
            self.rooms.iter().any(|room| (room.0..room.1).contains(&at))
        };
        let is_offset = |w: &Loaded| w.parent.is_none() && w.evidence.is_offset;
        let is_one_struct = !self.words.iter().any(is_offset)
            && !(self.rooms.iter()).any(|&(start, end)| start > 0 || Some(end) < self.size);
        let is_unread = |at: usize| words.get(at).is_some_and(Vec::is_empty);
        let has_all_bits = |at: usize| {
            is_unread(at)
                && !self.is_unfinished
                && !is_cut_loop
                && compiler.checks
                && !compiler.is_solar
                && (!compiler.is_solc || !is_member(at) && !is_one_struct)
        };
        (words.iter().enumerate())
            .map(|(at, words)| match has_all_bits(at) {
                true => Cleanup::Uint(256).name(),
                false => self.type_of(words, compiler, 0),
            })
            .collect()
    }
}

/// Whether Vyper can write this in front of a check of its decoder: everything but hashes, the storage, logs, and calls.
/// The default value of a parameter can come from the transaction, the block, and the balance and code of an address.
/// Old releases copy it with a call of the identity precompile, see [`IDENTITY`].
fn can_decode(op: u8) -> bool {
    !matches!(
        op,
        0x20 | 0x54 | 0x55 | 0x5c | 0x5d | 0xa0..=0xa4 | 0xf0 | 0xf5
    )
}

/// The low bits of the result do not depend on the high bits of the operands.
fn is_modular(op: u8) -> bool {
    matches!(op, 0x01..=0x03 | 0x16..=0x18 | 0x1b)
}

/// Solc before 0.4.7 leaves the unused bits in the operands. It cleans the result where that matters. It cleans
/// nothing when it stores the key of a mapping in its getter, and in the first releases, when it compares two
/// `bytes4`, takes a byte out of one, or logs a topic. A number that is compared is cleaned in all of them.
fn is_loose(op: u8) -> bool {
    is_modular(op) || matches!(op, 0x14 | 0x1a | 0x52 | 0xa0..=0xa4)
}

/// `EQ`, `SUB`, or `XOR` of a word with its cleaned self. `first` is the first word with the same place in the calldata.
fn compared(a: Value, b: Value, first: impl Fn(WordId) -> WordId) -> Option<Value> {
    [(a, b), (b, a)].into_iter().find_map(|pair| match pair {
        (Value::Raw(word), Value::Cleaned(same, cleanup)) if first(word) == first(same) => {
            Some(Value::Compared(word, cleanup, false))
        }
        // All bits above the sign are equal to it.
        (Value::Signed(word, bits), Value::Signed(same, more))
            if (first(word), bits + 1) == (first(same), more) && Cleanup::Int(more).is_type() =>
        {
            Some(Value::Compared(word, Cleanup::Int(more), true))
        }
        _ => None,
    })
}

/// The first bit of an address, if the mask clears just the bits of one. What fills a slot up to its end can be shorter.
fn cleared_address(mask: &Word) -> Option<u16> {
    let cleared = fold_unary(0x19, mask)?;
    let first = cleared.iter().rev().position(|&byte| byte != 0)?;
    let len = usize::from(ADDRESS_BITS / 8);
    let is_address = |at: usize| (first..first + len).contains(&at);
    let mut bytes = cleared.iter().rev().enumerate();
    (first + len <= 32 && bytes.all(|(at, &byte)| byte == if is_address(at) { 0xff } else { 0 }))
        .then_some(8 * first as u16)
}

/// `DIV` by a power of two, which [`fold_binary`] leaves out for wide numbers.
fn divide_by_power(op: u8, a: &Word, b: &Word) -> Option<Word> {
    let Value::Const(by) = number(log2(b).filter(|_| op == 0x04)?.into()) else {
        return None;
    };
    fold_binary(0x1c, &by, a)
}

/// Whether the value is the selector, at either end of a word. `head` is the first word of the calldata.
fn is_selector(value: Value, head: &Word) -> bool {
    let Value::Const(word) = value else {
        return false;
    };
    word == *head || word[..28] == [0; 28] && word[28..] == head[..4]
}

/// `BYTE`, which [`fold_binary`] leaves out. Solar finds the code of a function in a table of up to 32 bytes.
fn byte_at(at: &Word, word: &Word) -> Word {
    let mut byte = [0; 32];
    byte[31] = offset(at).and_then(|at| word.get(at)).map_or(0, |&b| b);
    byte
}

/// A word in memory, of which the first `len` bytes are left.
#[derive(Debug, Clone, Copy, Hash)]
struct Stored {
    value: Value,
    len: usize,
}

#[derive(Debug, Clone, Hash)]
struct Machine {
    pc: usize,
    stack: Vec<Value>,
    memory: BTreeMap<usize, Stored>,
    copied: Vec<Copied>,
    /// The last region of the memory that this path has reached.
    region: u16,
    /// Something that is not in `memory` was written, so what is missing there need not be zero.
    is_written: bool,
    /// Something was called or created on this path. Until then, there is no return data.
    has_called: bool,
    progress: Progress,
    /// The round that this path is in, of each loop over an array of the calldata.
    rounds: Vec<(WordId, usize)>,
    /// What this side of the last branch knows about the word that it depends on, as in [`Value::Member`].
    decided_by: Option<(WordId, Few)>,
    /// It has jumped since the function was entered.
    has_jumped: bool,
}

impl Machine {
    /// The length of an array was compared with a number. A loop does so with one after the other.
    fn begin_round(&mut self, round: (WordId, usize)) {
        self.rounds.retain(|(array, _)| *array != round.0);
        if self.rounds.len() < MAX_COPIED {
            self.rounds.push(round);
        }
    }

    /// The words in memory of which some bytes are at `start` or up to `len` behind it.
    fn overlapping(&self, start: usize, len: usize) -> impl Iterator<Item = (usize, Stored)> {
        let range = start.saturating_sub(31)..start.saturating_add(len);
        let words = self.memory.range(range).map(|(&at, &stored)| (at, stored));
        words.filter(move |(at, stored)| at + stored.len > start)
    }

    /// Make room for `len` bytes, which the caller stores or sets [`Self::is_written`] for.
    fn forget(&mut self, start: usize, len: usize) {
        for (at, stored) in self.overlapping(start, len).collect::<Vec<_>>() {
            self.memory.remove(&at);
            let kept = start.saturating_sub(at);
            let is_cut_at_end = kept > 0 && at + stored.len <= start.saturating_add(len);
            if is_cut_at_end && matches!(stored.value, Value::Const(_)) {
                let len = kept;
                self.memory.insert(at, Stored { len, ..stored });
            } else if at < start || at + stored.len > start.saturating_add(len) {
                self.is_written = true;
                self.forget_copied(at + stored.len);
            }
        }
    }

    fn load(&self, at: usize) -> Value {
        match self.memory.get(&at) {
            Some(Stored { value, len: 32 }) => return *value,
            // Nothing was written here, but other bytes can still be zero.
            None if self.is_written => return Value::Unknown,
            _ => {}
        }
        // Old versions of Vyper store the first word of the calldata at 28 and load the selector from 0.
        let mut word = [0; 32];
        let mut known = 0;
        for (from, stored) in self.overlapping(at, 32) {
            let Value::Const(bytes) = stored.value else {
                return Value::Unknown;
            };
            for (i, byte) in bytes.iter().enumerate().take(stored.len) {
                if let Some(to) = (from + i).checked_sub(at).filter(|&to| to < 32) {
                    word[to] = *byte;
                    known += 1;
                }
            }
        }
        if known == 0 || known < 32 && self.is_written {
            return Value::Unknown;
        }
        Value::Const(word)
    }

    /// The word of the calldata that was copied to this place, as an element of an array.
    fn load_copied(&self, calldata: &mut Calldata, place: Option<Place>) -> Value {
        let Some(place) = place else {
            return Value::Unknown;
        };
        let array = (self.copied.iter())
            .filter(|c| c.to.region == place.region && c.to.at <= place.at)
            .max_by_key(|c| c.to.at);
        let Some(array) = array else {
            return Value::Unknown;
        };
        let at = array.from + place.at - array.to.at;
        let element = calldata.load(Some(array.source), at, place.repeated);
        if let Value::Raw(word) = element {
            calldata.evidence(word).is_in_memory = true;
        }
        element
    }

    /// Something else is stored in the arrays that were copied to around here. A write to a place that is not known at all
    /// is taken to go to memory of its own, as compilers allocate it.
    fn overwrite_copied(&mut self, place: Option<Place>) {
        if let Some(place) = place
            && (place.region != 0 || place.repeated)
        {
            (self.copied).retain(|c| c.to.region != place.region || c.to.at > place.at);
        }
    }

    /// Store the first `len` bytes of the value.
    fn store(&mut self, at: usize, value: Value, len: usize) {
        if value == Value::Unknown {
            return self.overwrite(at, len);
        }
        self.forget(at, len);
        if self.memory.len() < MAX_MEMORY_WORDS {
            self.memory.insert(at, Stored { value, len });
        } else {
            self.is_written = true;
            self.forget_copied(at.saturating_add(len));
        }
    }

    /// Something that is not known is written here, such as the result of a call. It is only remembered where an array
    /// can be, since what is not in `memory` counts as an element of it.
    fn overwrite(&mut self, start: usize, len: usize) {
        self.forget(start, len);
        self.is_written = true;
        let end = start.saturating_add(len);
        if !self.copied.iter().any(|c| c.starts_before(end)) {
            return;
        }
        if self.memory.len() + len.div_ceil(32) > MAX_MEMORY_WORDS {
            return self.forget_copied(end);
        }
        for at in (0..len).step_by(32) {
            let (value, len) = (Value::Unknown, 32.min(len - at));
            let at = start.saturating_add(at);
            self.memory.insert(at, Stored { value, len });
        }
    }

    /// The same, up to an end that is not known. It can go over everything behind.
    fn overwrite_from(&mut self, start: usize) {
        self.forget(start, usize::MAX);
        self.is_written = true;
        self.forget_copied(usize::MAX);
    }

    /// What was written up to `end` is not in `memory`, so nothing would tell it from the elements of an array.
    fn forget_copied(&mut self, end: usize) {
        self.copied.retain(|c| !c.starts_before(end));
    }

    /// What the code does with a number that is not among those it was compared with. `op` halts.
    fn halt(&self, op: u8, calldata: &mut Calldata) {
        // An index has to be below the length of its array, so `x[1]` rejects lengths among the first few numbers.
        let Some((word, few @ Few { is_other: true, .. })) = self.decided_by else {
            return;
        };
        let evidence = calldata.evidence(word);
        match (op, self.stack.iter().rev().nth(1)) {
            (0xfd, Some(Value::Const(len))) if *len != [0; 32] => {
                let starts_with = |at, bytes: &[u8]| matches!(self.load(at), Value::Const(w) if w.starts_with(bytes));
                let is_panic = starts_with(0, &PANIC) && self.load(PANIC.len()) == number(0x21);
                evidence.is_enum |= is_panic;
            }
            (0xfd, Some(&ZERO)) => evidence.is_rejected = true,
            // Before 0.8.0. An index into an array is compared with the length.
            (0xfe, _) => evidence.is_enum |= few.is_last,
            _ => {}
        }
    }

    /// The return addresses and other constants that are jump targets.
    fn context(&self, targets: &[bool], seed: Seeded) -> u64 {
        let mut hasher = seed.build_hasher();
        for value in &self.stack {
            if let Value::Const(word) = value
                && let Some(at) = offset(word)
                && targets.get(at) == Some(&true)
            {
                at.hash(&mut hasher);
            }
        }
        hasher.finish()
    }

    /// Stands for everything that decides how this path goes on. The walk drops a path whose digest it has seen, so with
    /// a known key, somebody could write a contract that hides a path behind another one.
    fn state(&self, seed: Seeded) -> u64 {
        seed.hash_one(self)
    }

    /// What it takes to copy it or to look at all of it, in instructions. The [`ZERO_SLOT`] is on every path.
    fn cost(&self) -> usize {
        let words = self.memory.len().saturating_sub(1);
        (self.stack.len() + words + self.copied.len()) / ITEMS_PER_STEP
    }
}

/// The paths that are left to follow. Those that lead to code that has not run go first. The exits of one loop would
/// otherwise use up the visits of the next loop, all at its start, and nothing behind it would run.
struct Pending {
    fresh: VecDeque<(Visit, Machine)>,
    others: VecDeque<Machine>,
    /// Those that came to a block after `max_visits` others. They wait until nothing else is left.
    late: VecDeque<Machine>,
    max_visits: usize,
    /// There was no room for a path.
    is_overfull: bool,
}

/// A block and the return addresses that it was reached with.
type Visit = (usize, u64);

impl Pending {
    fn new(first: Machine) -> Self {
        Self {
            fresh: VecDeque::new(),
            others: VecDeque::from([first]),
            late: VecDeque::new(),
            max_visits: MAX_VISITS,
            is_overfull: false,
        }
    }

    fn len(&self) -> usize {
        self.fresh.len() + self.others.len()
    }

    /// Whether only paths are left that were cut before.
    fn is_late(&self) -> bool {
        self.max_visits > MAX_VISITS
    }

    fn postpone(&mut self, machine: Machine) {
        // They come back all at once, and those that they lead to need room, too.
        if self.late.len() < MAX_PENDING / 2 {
            self.late.push_back(machine);
        } else {
            self.is_overfull = true;
        }
    }

    /// Let the paths go on that were cut.
    fn resume(&mut self) {
        self.max_visits *= 2;
        self.others = std::mem::take(&mut self.late);
    }

    fn push(&mut self, visit: Visit, machine: Machine, visits: &HashMap<Visit, usize, Seeded>) {
        if visits.contains_key(&visit) {
            self.others.push_back(machine);
        } else {
            self.fresh.push_back((visit, machine));
        }
    }

    fn pop(&mut self, visits: &HashMap<Visit, usize, Seeded>) -> Option<Machine> {
        while let Some((visit, machine)) = self.fresh.pop_front() {
            if !visits.contains_key(&visit) {
                return Some(machine);
            }
            self.others.push_back(machine);
        }
        self.others.pop_front()
    }
}

struct Runner<'a> {
    code: &'a [u8],
    targets: Vec<bool>,
    steps: usize,
    /// How many of them one function gets.
    share: usize,
    /// The first word that is stored is the free memory pointer of solc.
    sets_free_pointer: bool,
    /// It leaves room for the [`ZERO_SLOT`].
    has_zero_slot: bool,
    is_solar: bool,
}

impl<'a> Runner<'a> {
    fn new(code: &'a [u8]) -> Self {
        let mut targets = vec![false; code.len()];
        let mut pc = 0;
        while pc < code.len() {
            targets[pc] = code[pc] == 0x5b;
            pc += 1 + push_len(code[pc]);
        }
        let free_pointer = first_store(code).filter(|(at, _)| *at == FREE_POINTER);
        Self {
            code,
            targets,
            steps: MAX_CONTRACT_STEPS,
            share: MAX_FUNCTION_STEPS,
            sets_free_pointer: free_pointer.is_some(),
            has_zero_slot: matches!(free_pointer, Some((_, Some(start))) if start > ZERO_SLOT),
            is_solar: false,
        }
    }

    /// Whether labels are as short as their address allows. Vyper pushes two bytes for each.
    fn has_short_labels(&self) -> bool {
        let mut pc = 0;
        while let Some(&op) = self.code.get(pc) {
            if let Some([0x60, to, 0x56 | 0x57]) = self.code.get(pc..pc + 3)
                && self.targets.get(usize::from(*to)) == Some(&true)
            {
                return true;
            }
            pc += 1 + push_len(op);
        }
        false
    }

    /// solc loads all parameters first. Others can load one where the source uses it, as Vyper before 0.3.0 does. That can
    /// be behind many loops.
    fn run(&mut self, selector: [u8; 4], is_solc: bool, may_be_old: bool) -> Calldata {
        let mut head = [0; 32];
        head[..4].copy_from_slice(&selector);
        let mut calldata = Calldata {
            is_solc,
            may_be_old,
            ..Calldata::default()
        };
        let seed = Seeded::default();
        let mut visits: HashMap<Visit, usize, Seeded> = HashMap::default();
        let mut seen: HashSet<u64, Seeded> = HashSet::default();
        let zero = Stored {
            value: ZERO,
            len: 32,
        };
        let has_zero_slot = is_solc && self.has_zero_slot;
        let mut pending = Pending::new(Machine {
            pc: 0,
            stack: Vec::new(),
            memory: has_zero_slot
                .then_some((ZERO_SLOT, zero))
                .into_iter()
                .collect(),
            copied: Vec::new(),
            region: 0,
            is_written: false,
            has_called: false,
            progress: Progress::default(),
            rounds: Vec::new(),
            decided_by: None,
            has_jumped: false,
        });
        let mut is_complete = true;
        let mut steps = self.share.min(self.steps);
        self.steps -= steps;
        let is_full = steps == self.share;
        loop {
            let Some(mut machine) = pending.pop(&visits) else {
                // The size of the parameters shows how many there are.
                let is_done = is_solc || calldata.size.is_some() || pending.late.is_empty();
                if is_done || steps == 0 {
                    break;
                }
                pending.resume();
                continue;
            };
            while steps > 0 && machine.stack.len() <= MAX_STACK {
                steps -= 1;
                if self.targets.get(machine.pc) == Some(&true) {
                    steps = steps.saturating_sub(machine.cost());
                    let state = machine.state(seed);
                    // The same state shows the same again.
                    if seen.contains(&state) {
                        break;
                    }
                    let key = (machine.pc, machine.context(&self.targets, seed));
                    let count = visits.entry(key).or_default();
                    if *count >= pending.max_visits {
                        // What this path would have shown.
                        if let Some((word, Few { is_other: true, .. })) = machine.decided_by {
                            calldata.evidence(word).is_open = true;
                        }
                        pending.postpone(machine);
                        break;
                    }
                    *count += 1;
                    seen.insert(state);
                }
                let words = self.copied_words(&machine);
                steps = steps.saturating_sub(words * (1 + calldata.words.len() / KNOWN_PER_STEP));
                let Some(branch) = self.step_on_path(&mut machine, &mut calldata, head) else {
                    break;
                };
                let has_room = branch.is_none() || pending.len() < MAX_PENDING;
                pending.is_overfull |= !has_room;
                is_complete &= has_room || pending.is_late();
                if let Some(pc) = branch
                    && pending.len() < MAX_PENDING
                {
                    steps = steps.saturating_sub(machine.cost());
                    let mut other = machine.clone();
                    other.pc = pc;
                    other.decided_by =
                        (machine.decided_by).map(|(word, few)| (word, few.inverted()));
                    pending.push((pc, other.context(&self.targets, seed)), other, &visits);
                }
            }
        }
        // Paths that were cut can only add to what the others have shown.
        let is_unfinished = steps == 0 && !pending.is_late();
        if is_unfinished || !is_complete {
            for word in &mut calldata.words {
                word.evidence.is_open = true;
            }
        }
        self.steps += steps;
        calldata.use_stored_elements();
        calldata.forget_counters();
        calldata.is_cut_off = is_unfinished && !is_full;
        calldata.is_unfinished = is_unfinished;
        calldata.is_out_of_steps = steps == 0;
        calldata.is_incomplete = steps == 0 || pending.is_overfull;
        calldata
    }

    /// The words that the next instruction copies, if it is a `CALLDATACOPY` or `CODECOPY`.
    fn copied_words(&self, machine: &Machine) -> usize {
        let is_copy = matches!(self.code.get(machine.pc), Some(0x37 | 0x39));
        let len = machine.stack.iter().rev().nth(2).filter(|_| is_copy);
        match len {
            Some(Value::Const(len)) => {
                offset(len).map_or(0, |len| (len / 32).min(MAX_MEMORY_WORDS))
            }
            _ => 0,
        }
    }

    /// Whether the value on top of the stack only decides the jump that follows: `PUSH target; JUMPI`.
    fn is_jump_condition(&self, pc: usize) -> bool {
        let push = self.code.get(pc).copied().unwrap_or(0);
        matches!(push, 0x5f..=0x7f) && self.code.get(pc + 1 + push_len(push)) == Some(&0x57)
    }

    fn target(&self, value: Value) -> Option<usize> {
        let Value::Const(word) = value else {
            return None;
        };
        offset(&word).filter(|&at| self.targets.get(at) == Some(&true))
    }

    /// Run one instruction, and note how far this path has come.
    /// The word that a `PUSH` at this place puts on the stack.
    fn pushed(&self, pc: usize, op: u8) -> Value {
        let mut word = [0; 32];
        let len = push_len(op);
        for (i, byte) in word[32 - len..].iter_mut().enumerate() {
            *byte = self.code.get(pc + 1 + i).copied().unwrap_or(0);
        }
        Value::Const(word)
    }

    /// Whether the code at this place can be what the decoder of solc does with a value that does not fit its type: it
    /// reverts without data. The optimizer shares that block, and takes the zero from the stack or the memory if it has one
    /// there, so a length that is not known counts as well.
    fn may_refuse(&self, machine: &Machine, mut pc: usize) -> bool {
        let bottom = machine.stack.len().saturating_sub(2 * MAX_REACH);
        let mut stack = machine.stack[bottom..].to_vec();
        for _ in 0..MAX_REFUSAL {
            let Some(info) = self.code.get(pc..).and_then(decode_first) else {
                return false;
            };
            // The top has depth 1.
            let nth = |depth: usize| stack.len().checked_sub(depth);
            let value = match info.byte {
                0x5b => None,
                0x50 => {
                    stack.pop();
                    None
                }
                0x51 => {
                    stack.pop();
                    Some(Value::Unknown)
                }
                0x3d => Some(Value::Unknown),
                op @ 0x5f..=0x7f => Some(self.pushed(pc, op)),
                0x56 => {
                    let Some(target) = stack.pop().and_then(|target| self.target(target)) else {
                        return true;
                    };
                    pc = target;
                    continue;
                }
                0xfd => {
                    let len = nth(2).map_or(Value::Unknown, |at| stack[at]);
                    return !matches!(len, Value::Const(_)) || len == ZERO;
                }
                _ if let Some(depth) = info.dup_depth() => {
                    Some(nth(depth.into()).map_or(Value::Unknown, |at| stack[at]))
                }
                _ if let Some(depths) = swapped_depths(info, self.code.get(pc + 1)) => {
                    let [Some(upper), Some(lower)] =
                        depths.map(|depth| nth(1 + usize::from(depth)))
                    else {
                        return true;
                    };
                    stack.swap(upper, lower);
                    None
                }
                _ => return false,
            };
            stack.extend(value);
            pc += 1 + usize::from(info.immediate_len);
        }
        // A refusal is shorter.
        false
    }

    fn step_on_path(
        &self,
        machine: &mut Machine,
        calldata: &mut Calldata,
        head: Word,
    ) -> Option<Option<usize>> {
        let op = *self.code.get(machine.pc)?;
        // Most instructions only move values on the stack.
        if matches!(op, 0x50 | 0x5f..=0x9f) {
            machine.progress.is_behind_push = matches!(op, 0x5f..=0x7f);
            return self.step(machine, calldata, head);
        }
        calldata.progress = machine.progress;
        calldata.progress.is_in_body |= !can_decode(op);
        let next = self.step(machine, calldata, head);
        while let Some(word) = calldata.new_checks.pop() {
            // What `DUP` and `SWAP` do not reach was not put there for the check.
            let mut top = machine.stack.iter().rev().take(MAX_REACH);
            let is_used_up =
                !top.any(|&v| matches!(v, Value::Raw(copy) if calldata.first(copy) == word));
            calldata.evidence(word).is_left_in_place |= is_used_up;
        }
        let progress = &mut calldata.progress;
        if op == 0x5b {
            progress.last_checked = None;
        }
        progress.is_behind_push = op == 0x3d;
        machine.progress = *progress;
        next
    }

    /// Run one instruction. `None` at the end of the path, and `Some` address if it goes on there too.
    fn step(
        &self,
        machine: &mut Machine,
        calldata: &mut Calldata,
        head: Word,
    ) -> Option<Option<usize>> {
        let pc = machine.pc;
        let info = decode_first(self.code.get(pc..)?)?;
        let op = info.byte;
        calldata.pc = pc;
        calldata.is_recent |= matches!(
            op,
            0x1b..=0x1e
                | 0x3d..=0x3f
                | 0x46..=0x4b
                | 0x5c..=0x5f
                | 0xe6..=0xe8
                | 0xf5
                | 0xfa
                | 0xfd
                | 0xfe
        );
        machine.pc += 1 + usize::from(info.immediate_len);
        let known = |value: Value| match value {
            Value::Const(word) => offset(&word),
            _ => None,
        };
        let result = match op {
            0x5f..=0x7f => self.pushed(pc, op),
            _ if let Some(depth) = info.dup_depth() => {
                let at = machine.stack.len().checked_sub(depth.into())?;
                machine.stack[at]
            }
            _ if let Some(depths) = swapped_depths(info, self.code.get(pc + 1)) => {
                let top = machine.stack.len().checked_sub(1)?;
                let [upper, lower] = depths.map(|depth| top.checked_sub(depth.into()));
                machine.stack.swap(upper?, lower?);
                return Some(None);
            }
            // Vyper before 0.3.0 computes where an internal function returns to.
            0x58 => number(pc),
            0x5b => return Some(None),
            // Dropping a value is no use of it.
            0x50 => {
                machine.stack.pop()?;
                return Some(None);
            }
            0x56 => {
                let target = machine.stack.pop()?;
                calldata.is_lost |= !matches!(target, Value::Const(_));
                machine.pc = self.target(target)?;
                calldata.pass_on(&machine.stack);
                machine.has_jumped |= calldata.is_entered;
                return Some(None);
            }
            0x57 => {
                let target = machine.stack.pop()?;
                let condition = machine.stack.pop()?;
                calldata.is_answered = calldata.is_solc
                    && calldata.is_compared(condition)
                    && !self.may_refuse(machine, machine.pc)
                    && (self.target(target)).is_some_and(|pc| !self.may_refuse(machine, pc));
                calldata.is_zero(condition);
                calldata.is_answered = false;
                // Without a jump, the condition is not met.
                machine.decided_by = match condition {
                    Value::Member(word, few) => Some((word, few.inverted())),
                    _ => None,
                };
                let is_taken = match condition {
                    Value::Const(word) => Some(word != [0; 32]),
                    Value::Size(_) => Some(true),
                    _ => None,
                };
                let target = self.target(target);
                return match is_taken {
                    Some(false) => Some(None),
                    Some(true) => {
                        machine.pc = target?;
                        Some(None)
                    }
                    None => Some(target),
                };
            }
            0x15 | 0x19 => match machine.stack.pop()? {
                Value::Const(word) => fold_unary(op, &word).map_or(Value::Unknown, Value::Const),
                value if op == 0x15 => {
                    calldata.use_sum(value);
                    match calldata.is_compared(value) {
                        true => value,
                        false => calldata.is_zero(value),
                    }
                }
                value => {
                    // `~x` is `x ^ -1`.
                    calldata.use_operand(0x18, value);
                    if let Value::Raw(word) = value {
                        calldata.evidence(word).is_inverted = true;
                    }
                    Value::Unknown
                }
            },
            0x01..=0x07 | 0x0a..=0x0b | 0x10..=0x14 | 0x16..=0x18 | 0x1a..=0x1d => {
                let a = machine.stack.pop()?;
                let b = machine.stack.pop()?;
                if matches!(op, 0x03 | 0x10..=0x14 | 0x18)
                    && let Some(round) = calldata.round(a, b)
                {
                    machine.begin_round(round);
                }
                calldata.is_entered |=
                    matches!(op, 0x03 | 0x14 | 0x18) && a == b && is_selector(a, &head);
                // solc writes `if (a != b)` as a jump on `a - b`, which is no arithmetic.
                let is_condition = op == 0x03 && self.is_jump_condition(machine.pc);
                if is_condition && !matches!((a, b), (Value::Const(_), Value::Const(_))) {
                    let condition = calldata.binary(0x14, a, b);
                    let is_compared = calldata.is_compared(condition);
                    let condition = if is_compared {
                        condition
                    } else {
                        Value::Unknown
                    };
                    machine.stack.push(condition);
                    return Some(None);
                }
                calldata.binary(op, a, b)
            }
            0x20 => {
                let start = machine.stack.pop()?;
                let len = machine.stack.pop()?;
                calldata.hash_in_place(machine, known(start), known(len));
                hash(machine, known(start), known(len))
            }
            0x35 => {
                let address = machine.stack.pop()?;
                let value = calldata.load_at(address, head);
                if let Value::Raw(word) = value {
                    calldata.evidence(word).is_loaded = true;
                }
                if let (Value::Const(_), Value::Raw(word)) = (address, value) {
                    calldata.loads.entry(pc).or_default().insert(word);
                    // A `CALLDATACOPY` says less: Vyper can copy a checked value with those next to it.
                    let is_first = calldata.first(word) == word;
                    calldata.evidence(word).is_loaded_again |= !is_first;
                    let is_by_hand = machine.progress.is_behind_push;
                    calldata.words[usize::from(word)].is_by_hand = is_by_hand;
                    calldata.evidence(word).is_loaded_late |=
                        is_first && machine.has_jumped && !is_by_hand;
                }
                for &round in &machine.rounds {
                    calldata.load_in_round(round, value);
                }
                value
            }
            0x36 => Value::Size(0),
            // Solar checks it in one condition with the size of the calldata and the parameters.
            0x34 => calldata.join(Value::Unknown, Value::Unknown),
            0x38 => number(self.code.len()),
            // Hand-optimized code writes its zeros like this.
            0x3d if !machine.has_called => ZERO,
            0x51 => {
                let address = machine.stack.pop()?;
                let at = known(address);
                // Also if only some of the bytes were.
                let is_stored = at.is_some_and(|at| machine.overlapping(at, 32).next().is_some());
                let stored = at.map_or(Value::Unknown, |at| machine.load(at));
                if let Value::Raw(word) = stored {
                    // A decoder can do so with the length of a list.
                    let is_parameter = calldata.words[usize::from(word)].parent.is_none();
                    calldata.progress.is_in_body |= is_parameter;
                }
                if is_stored || stored != Value::Unknown {
                    stored
                } else {
                    machine.load_copied(calldata, calldata.place(address))
                }
            }
            0x52 => {
                let address = machine.stack.pop()?;
                let mut value = machine.stack.pop()?;
                let place = calldata.place(address);
                match value {
                    Value::Raw(word) if calldata.evidence(word).is_in_memory => {
                        let store = (pc, word, place);
                        let stores = &mut calldata.element_stores;
                        if stores.len() < MAX_ELEMENT_STORES && !stores.contains(&store) {
                            stores.push(store);
                        }
                    }
                    _ => {
                        if let Value::Raw(word) = value {
                            let at = known(address).unwrap_or(usize::MAX);
                            let evidence = calldata.evidence(word);
                            evidence.is_decoded = true;
                            // Vyper copies with the first two words, or hashes there.
                            if at >= 0x40 && evidence.checked.is_some() {
                                evidence.kept_at.get_or_insert(at);
                            }
                        }
                        calldata.use_operand(op, value);
                    }
                }
                machine.overwrite_copied(place);
                if known(address) == Some(FREE_POINTER)
                    && self.sets_free_pointer
                    && !matches!(value, Value::Const(_))
                    && !matches!(value, Value::Memory(place) if !place.repeated)
                {
                    machine.region = machine.region.saturating_add(1);
                    let (region, at, repeated) = (machine.region, 0, false);
                    value = Value::Memory(Place {
                        region,
                        at,
                        repeated,
                    });
                }
                match known(address) {
                    Some(at) => machine.store(at, value, 32),
                    None => machine.is_written = true,
                }
                return Some(None);
            }
            0x37 | 0x39 => {
                let address = machine.stack.pop()?;
                let to = known(address);
                let from = machine.stack.pop()?;
                let len = machine.stack.pop()?;
                let to_place = calldata.place(address);
                // Before the array that is copied here is remembered.
                machine.overwrite_copied(to_place);
                if let (Some(to), None) = (to, known(len)) {
                    machine.overwrite_from(to);
                }
                // solc moves the free memory pointer before it fills a list, and data that it encodes starts there.
                let is_list = to_place.is_some_and(|to| to.region < machine.region);
                if op == 0x37
                    && let Some((source, from)) = copy_calldata(calldata, from, len, is_list)
                    && let Some(to) = to_place.filter(|to| !to.repeated && self.sets_free_pointer)
                    && machine.copied.len() < MAX_COPIED
                {
                    machine.copied.push(Copied { source, from, to });
                }
                // An array of constant size behind one of unknown size. It is a parameter wherever it goes.
                if let (0x37, None, Some(from), Some(len)) = (op, to, known(from), known(len))
                    && self.sets_free_pointer
                    && from % 32 == SELECTOR_LEN as usize
                    && len % 32 == 0
                {
                    for at in (0..len.min(32 * MAX_PARAMETER_WORDS)).step_by(32) {
                        let word = calldata.load_at(number(from.saturating_add(at)), head);
                        if let Value::Raw(word) = word {
                            calldata.evidence(word).is_in_memory = true;
                        }
                    }
                }
                machine.is_written |= to.is_none();
                if let (Some(to), Some(len)) = (to, known(len)) {
                    // Vyper copies the selector to the end of a word.
                    let selector = (op == 0x37 && len == 4 && to % 32 == 28)
                        .then(|| known(from).filter(|&from| from == 0))
                        .flatten()
                        .map(|_| {
                            let mut word = [0; 32];
                            word[28..].copy_from_slice(&head[..4]);
                            (to - 28, Value::Const(word))
                        });
                    machine.forget(to, len);
                    if len > 32 * MAX_MEMORY_WORDS {
                        machine.is_written = true;
                        machine.forget_copied(to.saturating_add(len));
                    }
                    if let Some((at, word)) = selector {
                        machine.store(at, word, 32);
                        return Some(None);
                    }
                    for at in (0..len.min(32 * MAX_MEMORY_WORDS)).step_by(32) {
                        let to = to.saturating_add(at);
                        let Some(from) = known(from).and_then(|from| from.checked_add(at)) else {
                            machine.overwrite(to, len - at);
                            break;
                        };
                        let value = if op == 0x37 && at + 32 <= len {
                            let value = calldata.load_at(number(from), head);
                            // An array of constant size, which ABI coder v1 copies as it is, or a struct that assembly in
                            // the source copies. Vyper checks each word before it copies all of them.
                            if let Value::Raw(word) = value
                                && (self.sets_free_pointer || self.is_solar)
                            {
                                calldata.evidence(word).is_in_memory = true;
                            }
                            value
                        } else if op == 0x39 {
                            let mut word = [0; 32];
                            for (i, byte) in word.iter_mut().enumerate().take(len - at) {
                                *byte = self.code.get(from + i).copied().unwrap_or(0);
                            }
                            Value::Const(word)
                        } else {
                            machine.overwrite(to, len - at);
                            break;
                        };
                        machine.store(to, value, 32.min(len - at));
                    }
                }
                return Some(None);
            }
            0x00 | 0xf3 | 0xfd | 0xfe | 0xff => {
                machine.halt(op, calldata);
                if op == 0xf3 {
                    let mut range = machine.stack.iter().rev().map(|&value| known(value));
                    let (start, len) = (range.next().flatten(), range.next().flatten());
                    calldata.use_sums(machine, start, len);
                }
                return None;
            }
            _ => {
                let (inputs, outputs) = (info.inputs, info.outputs);
                let rest = (machine.stack.len()).checked_sub(usize::from(inputs))?;
                let address = match op {
                    // BALANCE, EXTCODESIZE, EXTCODECOPY, EXTCODEHASH
                    0x31 | 0x3b | 0x3c | 0x3f => Some(0),
                    // CALL, CALLCODE, DELEGATECALL, STATICCALL
                    0xf1 | 0xf2 | 0xf4 | 0xfa => Some(1),
                    _ => None,
                };
                let mut operands = machine.stack.split_off(rest);
                operands.reverse();
                // `SSTORE` stores a whole slot. A log and a call read the memory.
                match op {
                    0x55 => {
                        calldata.keep(operands[1], &[0xff; 32]);
                        calldata.use_sum(operands[1]);
                    }
                    0xa0..=0xa4 => {
                        calldata.use_sums(machine, known(operands[0]), known(operands[1]));
                        (operands[2..].iter()).for_each(|&topic| calldata.use_sum(topic));
                    }
                    0xf1 | 0xf2 | 0xf4 | 0xfa if known(operands[1]) != Some(IDENTITY) => {
                        // CALL and CALLCODE take an amount in front of the place and the length.
                        let at = if matches!(op, 0xf1 | 0xf2) { 3 } else { 2 };
                        calldata.use_sums(machine, known(operands[at]), known(operands[at + 1]));
                    }
                    _ => {}
                }
                for (i, &value) in operands.iter().enumerate() {
                    if address == Some(i) {
                        calldata.use_address(value);
                    } else {
                        calldata.use_operand(op, value);
                    }
                }
                if info.is_terminator {
                    return None;
                }
                machine.has_called |= matches!(op, 0xf0..=0xf2 | 0xf4 | 0xf5 | 0xfa);
                calldata.progress.is_in_body |=
                    address == Some(1) && known(operands[1]) != Some(IDENTITY);
                // What is written here is no longer the word that was stored before.
                let written = match op {
                    // EXTCODECOPY
                    0x3c => Some((operands[1], operands[3])),
                    // RETURNDATACOPY, MCOPY
                    0x3e | 0x5e => Some((operands[0], operands[2])),
                    // MSTORE8
                    0x53 => Some((operands[0], number(1))),
                    // CALL, CALLCODE, DELEGATECALL, STATICCALL
                    0xf1 | 0xf2 => Some((operands[5], operands[6])),
                    0xf4 | 0xfa => Some((operands[4], operands[5])),
                    _ => None,
                };
                if let Some((to, len)) = written {
                    machine.is_written = true;
                    if known(len) != Some(0) {
                        machine.overwrite_copied(calldata.place(to));
                    }
                    match (known(to), known(len)) {
                        (Some(to), Some(len)) => machine.overwrite(to, len),
                        (Some(to), None) => machine.overwrite_from(to),
                        _ => {}
                    }
                }
                machine.stack.extend((0..outputs).map(|_| Value::Unknown));
                return Some(None);
            }
        };
        machine.stack.push(result);
        Some(None)
    }
}

/// The depths of the two values that `SWAP1` to `SWAP16`, `SWAPN`, or `EXCHANGE` swaps. The top has depth 0.
fn swapped_depths(info: OpcodeInfo, operand: Option<&u8>) -> Option<[u8; 2]> {
    if info.byte == 0xe8 && !info.has_invalid_operand() {
        let (upper, lower) = exchanged(operand.copied().unwrap_or(0));
        return Some([upper, lower]);
    }
    info.swap_depth().map(|depth| [0, depth])
}

/// Where the code stores the first word, and the word if it is a small constant.
fn first_store(code: &[u8]) -> Option<(usize, Option<usize>)> {
    // Small constants on the stack, and what is not known.
    let mut stack: Vec<Option<usize>> = Vec::new();
    let mut pc = 0;
    while let Some(&op) = code.get(pc) {
        let len = push_len(op);
        let below = |n: u8| stack.len().checked_sub(usize::from(n) + 1);
        match op {
            0x5f..=0x7f => {
                stack.push(small_number(code.get(pc + 1..=pc + len).unwrap_or(&[])));
            }
            0x80..=0x8f => {
                let at = below(op - 0x80)?;
                stack.push(stack[at]);
            }
            0x90..=0x9f => {
                let (top, at) = (below(0)?, below(op - 0x8f)?);
                stack.swap(top, at);
            }
            // A constant that marks the version of a contract.
            0x50 if stack.pop().is_some() => {}
            0x52 => return stack.pop().flatten().zip(stack.pop()),
            0x01..=0x1d | 0x30..=0x4a => {
                let info = crate::opcode::decode_opcode(op);
                let rest = stack.len().checked_sub(info.inputs.into())?;
                stack.truncate(rest);
                stack.extend((0..info.outputs).map(|_| None));
            }
            _ => return None,
        }
        pc += 1 + len;
    }
    None
}

/// What the instructions show without a run, for code that the run did not get to the end of. Vyper compiles a function to
/// the body of `if (selector == x)`, so it ends where other selectors go on, and no other function begins inside of it.
/// Since 0.3.10 they go on behind several functions, but then the code asks for the size of the parameters.
#[derive(Default)]
struct Listing {
    /// Where the body of an `if` begins, and where the code goes on without it.
    bodies: BTreeMap<usize, usize>,
    /// The instruction behind a jump, and where that leads.
    jumps: BTreeMap<usize, usize>,
    /// The instructions that load a parameter, and where that ends.
    loads: BTreeMap<usize, i64>,
}

impl Listing {
    fn new(code: &[u8]) -> Self {
        let mut listing = Self::default();
        let (mut pc, mut pushed) = (0, None);
        while let Some(&op) = code.get(pc) {
            let next = pc + 1 + push_len(op);
            // The `PUSH` stands right in front of the instruction that uses the word.
            match (op, pushed) {
                (0x35, Some(at)) => listing.loads.extend(parameter_end(at).map(|end| (pc, end))),
                (0x56, Some(to)) => listing.jumps.extend([(next, to)]),
                (0x57, Some(to)) => listing.bodies.extend([(next, to)]),
                _ => {}
            }
            pushed = matches!(op, 0x5f..=0x7f)
                .then(|| code.get(pc + 1..next))
                .flatten()
                .and_then(small_number);
            pc = next;
        }
        listing
    }

    /// The end of the last parameter that a function loads. None if the code does not show where the function ends, or has
    /// too many loads.
    fn last_load(&self, entry: usize, entries: &BTreeSet<usize>) -> Option<i64> {
        let end_of = |begin: usize| self.bodies.get(&begin).copied().filter(|&end| end > begin);
        let end = end_of(entry).filter(|&end| entries.range(entry + 1..end).next().is_none())?;
        // Without its optional arguments, a function sets them and goes on in the body that it shares with the others. That is
        // the body of `if (0)`, which the optimizer turns into a jump over it, and since 0.3.0 the rest of the function with
        // all arguments.
        let shared = self.jumps.get(&end).and_then(|&to| {
            let over = || self.jumps.get(&to).copied();
            let around = || end_of(*entries.range(..to).next_back()?);
            let ends = [end_of(to), over(), around()].into_iter().flatten();
            Some(to..ends.into_iter().find(|&end| end > to)?)
        });
        let parts = [Some(entry..end), shared].into_iter().flatten();
        let loads = parts.flat_map(|part| self.loads.range(part));
        let mut ends = loads.map(|(_, &end)| end);
        let last = ends.by_ref().take(MAX_LISTED).max();
        ends.next().is_none().then(|| last.unwrap_or(0))
    }
}

/// Where the parameter ends that begins at this byte of the calldata, without the selector.
fn parameter_end(at: usize) -> Option<i64> {
    let word = at.checked_sub(SELECTOR_LEN as usize)?;
    let is_parameter = word % 32 == 0 && word < 32 * MAX_PARAMETER_WORDS;
    is_parameter.then(|| word as i64 + 32)
}

/// The number that a `PUSH` has as its operand, if it is small enough to be a place in the code.
fn small_number(bytes: &[u8]) -> Option<usize> {
    (bytes.iter()).try_fold(0_usize, |n, &byte| {
        Some(n.checked_mul(256)? + usize::from(byte))
    })
}

/// Only `PUSH` has an operand that can look like an instruction with one, or like a `JUMPDEST`. So this is enough to
/// step through the code, but not to run it.
fn push_len(op: u8) -> usize {
    usize::from(op.wrapping_sub(0x5f)) * usize::from(matches!(op, 0x60..=0x7f))
}

/// `CALLDATACOPY` of data behind an offset shows what its length counts. If these are the elements of an
/// array, this is the offset, and where the elements start behind it. `is_list` if they become a list in memory.
fn copy_calldata(
    calldata: &mut Calldata,
    from: Value,
    len: Value,
    is_list: bool,
) -> Option<(WordId, i64)> {
    let (source, at, _) = calldata.pointer(from)?;
    let (length, unit) = match len {
        Value::Const(size) => {
            let capacity = offset(&size).and_then(|size| u32::try_from(size).ok()?.checked_sub(32));
            if at == calldata.start(source) {
                calldata.evidence(source).is_offset = true;
                calldata.evidence(source).capacity = capacity.filter(|&n| n > 0);
                calldata.evidence(source).copied = true;
            }
            return None;
        }
        Value::Raw(word) => (word, 1),
        Value::Linear(word, unit, _) => (word, unit),
        _ => return None,
    };
    if calldata.words[usize::from(length)].parent != Some(source) {
        return None;
    }
    calldata.evidence(source).is_offset = true;
    calldata.set_unit(length, unit);
    calldata.evidence(source).copied |= unit > 1 && !is_list;
    (unit > 1).then_some((source, at))
}

fn hash(machine: &Machine, start: Option<usize>, len: Option<usize>) -> Value {
    let (Some(start), Some(len @ (32 | 64))) = (start, len) else {
        return Value::Unknown;
    };
    let mut bytes = Vec::with_capacity(len);
    for at in (0..len).step_by(32) {
        match machine.load(start.saturating_add(at)) {
            Value::Const(word) => bytes.extend_from_slice(&word),
            _ => return Value::Unknown,
        }
    }
    Value::Const(keccak(&[&bytes]))
}

/// The parameter types of each function in `analysis`, by selector. `code` is the runtime that `analysis`
/// describes. [`UNKNOWN_TYPE`] stands for what the code does not show, and an empty list for a function
/// that reads no parameters.
pub fn parameter_types(code: &[u8], analysis: &ContractAnalysis) -> BTreeMap<String, Vec<String>> {
    let mut runner = Runner::new(code);
    let compiler = (analysis.metadata.as_ref()).and_then(|m| m.compiler.as_deref());
    // Without a version, the name is only a guess for metadata that names no compiler, such as that of Solar.
    let version = (analysis.metadata.as_ref()).and_then(|m| m.compiler_version.as_deref());
    let has_version = version.is_some();
    let is_solc = match compiler {
        Some("solc") => has_version || runner.sets_free_pointer,
        Some(_) => false,
        None => runner.sets_free_pointer,
    };
    // solc writes metadata since 0.4.7, the first release that cleans parameters where it loads them.
    let may_be_old = is_solc && analysis.metadata.is_none();
    // The metadata can name Solar. The labels show nothing if no jump leads to the first 256 bytes, which a long dispatcher
    // fills.
    let is_solar = compiler == Some("solar")
        || !is_solc && compiler != Some("vyper") && runner.has_short_labels();
    runner.is_solar = is_solar;
    let selector_of = |name: &str| {
        let digits = name.strip_prefix("0x")?;
        Some(u32::from_str_radix(digits, 16).ok()?.to_be_bytes())
    };
    let mut functions: Vec<_> = (analysis.dispatch.functions.iter())
        .filter_map(|function| {
            let selector = selector_of(&function.selector)?;
            let calldata = runner.run(selector, is_solc, may_be_old);
            Some((function.selector.clone(), calldata))
        })
        .collect();
    let mut compiler = compiler_of(&functions, analysis, is_solc, is_solar);
    // Most functions need a small part of their share. What is left goes to those that were not done and have an open type,
    // or can load more parameters behind the end of the walk. They start again.
    let is_open = |calldata: &Calldata| {
        let is_unknown = |name: &String| name.contains(UNKNOWN_TYPE);
        calldata.is_out_of_steps
            && (!is_solc && calldata.size.is_none()
                || calldata.types(compiler).iter().any(is_unknown))
    };
    let open: Vec<_> = functions.iter().map(|(_, c)| is_open(c)).collect();
    let count = open.iter().filter(|&&is_open| is_open).count();
    runner.share = (runner.steps / count.max(1)).min(MAX_LONG_FUNCTION_STEPS);
    if runner.share > MAX_FUNCTION_STEPS {
        for ((name, calldata), _) in functions.iter_mut().zip(open).filter(|(_, open)| *open) {
            if let Some(selector) = selector_of(name) {
                *calldata = runner.run(selector, is_solc, may_be_old);
            }
        }
        compiler = compiler_of(&functions, analysis, is_solc, is_solar);
    }
    // Vyper asks for the size of the parameters since 0.3.4. Before, it loads one where the source uses it, which can be
    // behind more rounds of a loop than the run has steps for, or more paths than it has room for.
    let asks = functions.iter().any(|(_, c)| c.size.is_some());
    if !is_solc && !asks && functions.iter().any(|(_, c)| c.is_incomplete) {
        let listing = Listing::new(code);
        let places = analysis.dispatch.functions.iter();
        let places: BTreeMap<_, _> = places.map(|f| (f.selector.as_str(), f.entry_pc)).collect();
        let entries = places.values().copied().collect();
        for (name, calldata) in functions.iter_mut().filter(|(_, c)| c.is_incomplete) {
            let entry = places.get(name.as_str());
            match entry.and_then(|&entry| listing.last_load(entry, &entries)) {
                Some(end) => calldata.least_size = calldata.least_size.max(end),
                None => calldata.has_unknown_end = true,
            }
        }
    }
    (functions.iter())
        .map(|(selector, calldata)| (selector.clone(), calldata.types(compiler)))
        .collect()
}

/// What the functions of a contract show together about how its compiler treats parameters.
fn compiler_of(
    functions: &[(String, Calldata)],
    analysis: &ContractAnalysis,
    is_solc: bool,
    is_solar: bool,
) -> Compiler {
    let version = (analysis.metadata.as_ref()).and_then(|m| m.compiler_version.as_deref());
    let has_version = version.is_some();
    let name = (analysis.metadata.as_ref()).and_then(|m| m.compiler.as_deref());
    let always_checks = matches!(name, Some("solar" | "vyper"));
    let count = |test: fn(&Evidence) -> bool| {
        let words = functions.iter().flat_map(|(_, calldata)| &calldata.words);
        words.filter(|word| test(&word.evidence)).count()
    };
    // The source can check a value as well, and convert one that the decoder has checked.
    let checked = if is_solc {
        count(|e| e.checked.is_some() && !e.is_shift_check && !e.is_source_check)
    } else if is_solar {
        count(|e| e.solar_check().is_some())
    } else {
        count(|e| e.checked.is_some())
    };
    // Neither decoder of solc looks at the elements of a list that is copied.
    // Without its optimizer, Solar also cuts off what its decoder has checked before, which says nothing against a check.
    let cleaned = if is_solar {
        count(|e| e.solar_check().is_none() && !e.is_in_copy() && e.uses.cleaned.is_some())
    } else {
        count(|e| e.checked.is_none() && !e.is_in_copy() && e.uses.cleaned.is_some())
    };
    let compares = !is_solc && count(|e| e.below.is_some()) > checked;
    let is_default = has_checking_default(analysis) && (checked > 0 || cleaned == 0);
    // The source of any contract can check and convert values, so how many do is only a guess. solc shows more: only
    // coder v2 rejects a value, since 0.5.8, and a function of it always asks for the size with a sign. The metadata
    // has the version since 0.5.9, and only releases since 0.8.18 can leave the metadata out.
    let has_coder_v2 = (functions.iter()).any(|(_, calldata)| calldata.is_size_signed);
    let is_since_0_5_9 = has_version || analysis.metadata.is_none();
    // The first release that does so is also the first one that writes metadata.
    let cleans =
        !is_solc || analysis.metadata.is_some() || functions.iter().any(|(_, c)| c.is_recent);
    let mut compiler = Compiler {
        is_solc,
        checks: match is_solc {
            true => has_coder_v2 && (is_since_0_5_9 || checked > cleaned),
            // The decoders of Solar and Vyper always check, so what is only cleaned is converted in the source. Short labels
            // alone can be those of another compiler.
            false => always_checks || checked > cleaned || compares || is_default,
        },
        cleans,
        cleans_at_once: is_solc && cleans && !has_coder_v2,
        inlines: is_solc
            && has_checking_default(analysis)
            && !matches!(version, Some("0.8.0" | "0.8.1")),
        compares,
        asks_for_heads: false,
        is_solar,
        has_separate_checks: is_solar
            && checked > 0
            && !functions.iter().any(|(_, calldata)| calldata.joins_checks),
        // The version is in the metadata since 0.5.9.
        asks_for_size: is_solc && has_version,
        reads_by_hand: false,
        decodes_first: false,
    };
    // The normal pipeline evaluates the operands of an instruction from the last to the first one: `36, calldatasize, lt`
    // and `x, 160, shr`. The experimental one orders them in other ways: `calldatasize, 36, gt` or `160, x, swap, shr`.
    let any = |test: fn(&Calldata) -> bool| functions.iter().any(|(_, calldata)| test(calldata));
    compiler.decodes_first =
        compiler.is_vyper() && any(|c| c.is_evaluated_backwards) && !any(|c| c.is_reordered);
    // Vyper since 0.4.0, which does not name itself in the runtime. A parameter shows it that the older versions
    // would not have asked for, or a size that they would not have.
    // Without an offset, both ask for the same, and a function that reads the calldata on its own says nothing about it.
    let is_offset = |w: &Loaded| w.parent.is_none() && w.evidence.is_offset;
    let has_offset = |calldata: &Calldata| calldata.words.iter().any(is_offset);
    let mut with_offsets = functions.iter().filter(|(_, c)| has_offset(c));
    compiler.asks_for_heads = with_offsets.any(|(_, calldata)| {
        let size = calldata.size.map(|size| (size / 32) as usize);
        let heads = size.and_then(|size| calldata.heads(size, compiler));
        heads.map_or(calldata.size == Some(calldata.end()), |heads| {
            calldata.end() > 32 * heads as i64
        })
    });
    compiler
}

/// Whether the compiler checks parameters unless it is told not to: Vyper, and solc since 0.8.0.
fn has_checking_default(analysis: &ContractAnalysis) -> bool {
    let Some(metadata) = &analysis.metadata else {
        return false;
    };
    let is_old = |version: &str| version.starts_with("0.") && !version.starts_with("0.8.");
    match metadata.compiler.as_deref() {
        Some("vyper") => true,
        Some("solc") => (metadata.compiler_version.as_deref()).is_some_and(|v| !is_old(v)),
        _ => false,
    }
}
