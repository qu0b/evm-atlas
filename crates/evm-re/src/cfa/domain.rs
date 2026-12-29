use super::hash::Seeded;
use super::hash_end::HashEnd;
use super::limit::Limit;
use super::values::{HASHED_WORDS, ValueId, Values};
use super::word::{Word, fold_binary};
use crate::cfg::CfgEdge;
use serde::{Deserialize, Serialize};
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::num::NonZeroU32;
use std::ops::{Range as MemoryRange, RangeInclusive};
use std::rc::Rc;

/// solc's nested ABI encoders alone put nine return addresses on the stack.
pub(super) const MAX_CALL_STRING: usize = 12;
const MAX_COARSE_CALL_STRING: usize = 8;
/// Return addresses of a longer chain, in which no call waits twice. Without the optimizer, via-IR code has a function for
/// every conversion and every mask, and more than twelve calls wait where it stores a member of a struct.
const MAX_CALL_CHAIN: usize = 64;
/// A loop that pushes a word per turn enters its blocks in a new context every time.
const MAX_FINE_CONTEXTS_PER_BLOCK: usize = 128;
/// Contracts can have hundreds of functions, which share the blocks that encode their results.
const MAX_FUNCTION_CONTEXTS_PER_BLOCK: usize = 128;
const MAX_KEY_LITERALS: usize = 2;
pub(super) const MAX_MEM_RETS: usize = 4;
/// Known memory words tracked per state (4 KiB). Copy and join cost on diverging states is linear in
/// this, and every selector may explore thousands of states on hostile bytecode.
const MAX_CONST_MEM_ENTRIES: usize = 128;
const MAX_CONST_MEM_OFFSET: u16 = 0x4000;

/// solc leaves the memory below it to hand-written code: two words, the pointer to free memory, and a zero.
const SCRATCH_SPACE: u16 = 0x80;

/// Length in bytes of the longest seed. Solady's have four or eight.
const MAX_SEED: usize = 8;
/// So many bytes of a hash that nobody finds a key for them by trying. Solady's seeds have as many, with the zeros next to
/// them.
const HOPELESS: u8 = 12;
/// Known stack items per state.
pub(super) const MAX_STACK: usize = 128;

/// Abstract value tracked on the operand stack and constant-offset static memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum AbsVal {
    /// Exact 256-bit constant (big-endian 32 bytes). Also carries whether it is a valid JUMPDEST.
    Const([u8; 32]),
    /// Constant that may come from an `immutable`: exact in this deployment, but a constructor parameter at source
    /// level. Usable as a jump target, topic, or offset; never prunes a branch.
    DeployConst([u8; 32]),
    /// Symbolic `CALLVALUE` value (for tracking `CALLVALUE == 0` guards across ops).
    CallValue,
    /// Logical negation `ISZERO(CALLVALUE)` (true iff `msg.value == 0`).
    CallValueIsZero,
    /// Storage address derived by hashing: some slot of the variable declared at a constant slot.
    Region(Region),
    /// Element of an array in place at a slot that is a hash itself, as in an ERC-7201 struct. `Range` does the same for
    /// slots that a compiler numbered.
    Elements(Elements),
    /// Number between two bounds, both inclusive.
    ///
    /// Below 2^128, so it is an index or an amount and not a storage address that was hashed.
    Range(Range),
    /// Word that was loaded from a known slot, such as the length of a list. Only explorations with
    /// `StoredBounds::Checked` know it, on the stack.
    Loaded(Loaded),
    /// One of the numbers in a table that the code contains.
    TableEntry(TableEntry),
    /// Unknown like `Top`, but one of the values was a constant, or it was computed from such a value.
    /// The variable of a loop over slots looks like this, and it is not an index that starts at zero.
    Varying,
    /// Unknown / widened value.
    Top,
}

/// Length in bytes of the longest table of jumps that is followed. Solar's has five per entry.
const MAX_JUMP_TABLE: u128 = 4096;

/// A number of `len` bytes at `first`, or some steps of `stride` behind it, up to `last`. Vyper since 0.3.10 has such a
/// table with the places where its functions begin, and copies the one that the selector chooses to memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct TableEntry {
    first: u32,
    last: u32,
    stride: u32,
    pub(super) len: u8,
}

impl TableEntry {
    /// Where in the code it can be.
    pub(super) fn places(self) -> impl Iterator<Item = usize> {
        (self.first..=self.last)
            .step_by(self.stride as usize)
            .map(|at| at as usize)
    }

    /// The first byte behind the table.
    pub(super) fn end(self) -> usize {
        self.last as usize + usize::from(self.len)
    }
}

/// Unaligned, so that `AbsVal` is hardly larger than a word and its tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(Rust, packed)]
pub(super) struct Number(u128);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct Range {
    low: Number,
    high: Number,
    /// What it is when the index in it is zero: the slot of the array, if it is the address of an element.
    /// For `array[index + 1]`, that is less than `low`.
    start: Number,
    /// It is `start` plus a multiple of this: the size of an element.
    stride: Number,
    origin: Origin,
    /// The slot of the number that it was compared with, if `high` is only assumed because of that. `TOP` if nothing is
    /// assumed, and `VARYING` for several slots or one that is not known.
    trusts: ValueId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct Loaded {
    pub(super) slot: ValueId,
    pub(super) kind: LoadedKind,
}

/// How a number is related to the one that is stored. All of these stay below a limit if that one does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum LoadedKind {
    /// It is that number, or a small one was added.
    Same,
    /// The same, and it is not 0.
    Positive,
    /// A small multiple or a part of it, such as the distance of an element from the first one.
    Scaled,
}

/// The slots that an address can be, to tell whether two accesses may meet. All elements of a mapping count as one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Extent {
    /// What was hashed for it, and how often, see [`Region`].
    hashed: Option<(Layout, u8)>,
    /// As in [`Region`], if it was hashed.
    offset: u32,
    first: Word,
    last: Word,
}

impl Extent {
    /// All elements of the list at `slot`.
    pub(super) fn of_elements(slot: Word) -> Self {
        Self {
            hashed: Some((Layout::Array, 1)),
            offset: UNKNOWN_OFFSET,
            first: slot,
            last: slot,
        }
    }

    /// The first slot, if it was not hashed here.
    pub(super) fn start(&self) -> Option<&Word> {
        self.hashed.is_none().then_some(&self.first)
    }

    /// Whether the bytes that were hashed for this can end with a constant and a part of a key, as those of
    /// `Layout::Seeded` do. The number of a variable is too small for that.
    fn may_be_seeded(&self) -> bool {
        let ends_with_slot = matches!(self.hashed, Some((Layout::Array | Layout::KeyThenSlot, 1)));
        !ends_with_slot || !is_small_number(&self.first)
    }

    pub(super) fn may_meet(&self, other: &Self) -> bool {
        // The optimizer computes the hashes of constants, and then nothing shows which variable it is.
        let is_hash = |extent: &Self| is_like_a_hash(&extent.first);
        match (self.hashed, other.hashed) {
            (None, None) => self.first <= other.last && other.first <= self.last,
            (Some(_), None) => is_hash(other),
            (None, Some(_)) => is_hash(self),
            (Some((layout, depth)), Some((other_layout, other_depth))) => {
                let may_be_as_deep = depth == other_depth || depth == 0 || other_depth == 0;
                let offsets = [self.offset, other.offset];
                let is_same_member = offsets[0] == offsets[1] || offsets.contains(&UNKNOWN_OFFSET);
                let is_same_variable = self.first == other.first && layout == other_layout;
                match (layout, other_layout) {
                    // The bytes around the constant may look like another one.
                    (Layout::Seeded(_), Layout::Seeded(_)) => true,
                    (Layout::Seeded(_), _) => other.may_be_seeded(),
                    (_, Layout::Seeded(_)) => self.may_be_seeded(),
                    _ => is_same_variable && may_be_as_deep && is_same_member,
                }
            }
        }
    }
}

/// Whether the first bytes are not all zeros or ones, as they are in slots that a compiler numbers and in small
/// negative numbers.
fn is_like_a_hash(word: &Word) -> bool {
    word[..8] != [0; 8] && word[..8] != [0xff; 8]
}

/// Whether a compiler may have numbered a variable with it, and nobody would choose it as a seed.
fn is_small_number(word: &Word) -> bool {
    word[..29] == [0; 29]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct Elements {
    /// The address if the index in it is zero.
    first: Word,
    /// How far behind that it can be. None if nothing is known about it.
    reach: Option<Number>,
    /// As in `Range`.
    stride: Number,
    /// As in `Range`.
    trusts: ValueId,
    /// Whether an index or a loop leads from the first slot to the others. If not, they are constants next to each other,
    /// and each may be a variable of its own.
    is_one_array: bool,
}

impl Elements {
    fn limit(self) -> Option<Limit> {
        self.reach.map(|n| Limit::of_number(n.0))
    }

    /// As `AbsVal::join`, if both are close to each other.
    fn join(self, other: Self, is_loop: bool) -> Option<Self> {
        // A loop that goes backwards would find another first slot on every turn.
        let is_in_order = is_loop || self.first <= other.first;
        let (a, b) = if is_in_order {
            (self, other)
        } else {
            (other, self)
        };
        let distance = fold_binary(0x03, &b.first, &a.first)?;
        let (distance, _) = AbsVal::Const(distance).range()?;
        let end = b
            .limit()
            .and_then(|reach| reach.plus(Limit::exact(distance)));
        let reach = a.limit().zip(end);
        let reach = reach.and_then(|(mine, theirs)| mine.join(theirs, is_loop));
        let is_all = |e: Self, end: Option<Limit>| e.is_one_array && end == reach;
        Some(Self {
            first: a.first,
            reach: reach.map(|limit| Number(limit.number())),
            stride: Number(gcd(gcd(a.stride.0, b.stride.0), distance)),
            trusts: both(a.trusts, b.trusts),
            is_one_array: is_loop || is_all(a, a.limit()) || distance == 0 && is_all(b, end),
        })
    }
}

/// The slots of an array in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct InPlace {
    pub(super) first: Word,
    pub(super) last: Word,
    /// The distance of two elements.
    pub(super) stride: u128,
}

/// The greatest common divisor. Every number divides 0.
pub(super) fn gcd(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a
}

/// A number as operand: a [`Range`] or a constant.
#[derive(Clone, Copy)]
struct Bounds {
    low: u128,
    high: Limit,
    start: u128,
    /// 0 for a constant.
    stride: u128,
}

impl Bounds {
    fn is_constant(self) -> bool {
        self.low == self.high.number()
    }
}

/// Why a number is known to be in a range, from the best evidence for an index to the worst.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Origin {
    /// It was compared with the end, and nothing else is known about it. So it counts from zero.
    Checked,
    /// Its upper bits were cleared, as for any narrow integer. It counts from zero too, but need not be an
    /// index unless something is added to it.
    Masked,
    /// It was a constant on some path. The variable of a loop may start anywhere in the range.
    Varying,
}

/// The variable a hashed storage address belongs to, however deeply nested the access is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct Region {
    /// Slot the variable is declared at.
    pub(super) root: Word,
    pub(super) layout: Layout,
    /// Whether the slot could not have been the key instead, because the other word was unknown or
    /// too long for a slot.
    pub(super) shows_order: bool,
    pub(super) position: Position,
    /// How often something was hashed since the slot: an element of a list in a mapping is one deeper than the length
    /// of that list. 0 if that is not known.
    pub(super) depth: u8,
    /// The distance from the hash, which tells the members of a struct apart. `UNKNOWN_OFFSET` if it is not a constant,
    /// or if no one needs it.
    pub(super) offset: u32,
    /// As in `Range`: the slot of the number without which nothing would tell that the address is in this variable.
    pub(super) trusts: ValueId,
}

pub(super) const UNKNOWN_OFFSET: u32 = u32::MAX;

/// Where in its variable a hashed storage address is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Position {
    /// This is the hash itself, and its value if only constants were hashed. The formulas of ERC-7201 and
    /// ERC-1967 go on to compute with it, and then it was no address of an element.
    Start(ValueId),
    /// Something may have been added that has a bound: the offset of a member, or an index that was checked.
    Anywhere,
    /// Something without a known bound may have been added, so the address need not be in the variable at all.
    Unbounded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum Layout {
    /// Solidity dynamic array, `bytes`, or `string`: `keccak256(slot)`.
    Array,
    /// Solidity mapping: `keccak256(key . slot)`.
    KeyThenSlot,
    /// Vyper mapping: `keccak256(slot . key)`.
    SlotThenKey,
    /// Bytes that are not known around a constant, as Solady hashes a key and a seed: `keccak256(key . seed)`. The
    /// constant names the variable.
    Seeded(Seed),
}

/// Which of the bytes that were hashed are known, counted from the end. The caller may choose all others.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Seed {
    /// How many bytes were hashed.
    len: u8,
    /// How many of them are known, and how many follow behind these.
    known: u8,
    behind: u8,
}

/// The operands of a `KECCAK256`.
pub(super) struct HashedRange<'a> {
    pub(super) offset: AbsVal,
    pub(super) len: AbsVal,
    /// Where the range ends, if anything is known about it.
    pub(super) end: Option<HashEnd>,
    /// Whether offset and length are literals of this instruction.
    pub(super) is_literal: &'a dyn Fn() -> bool,
}

/// The word that was stored last ends the hashed range.
const WORD_ENDS: HashEnd = HashEnd::Behind(0x20);

/// In which order a compiler hashes the slot of a mapping and the key of an element.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum HashOrder {
    /// Each hash is read on its own, as Solidity's if both are possible.
    #[default]
    Unknown,
    /// Solidity.
    KeyFirst,
    /// Vyper.
    SlotFirst,
}

/// The orders that the storage accesses of a contract show.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct OrderEvidence {
    key_first: bool,
    slot_first: bool,
    /// Some access has another address, or none that is known, in the other order.
    ambiguous: bool,
    /// Some way went through a table of jumps in the code, as Vyper has one for its functions.
    pub(super) has_table: bool,
    /// Whether a seed names a variable, see `Layout::Seeded`. In Vyper's order the slot is in front of it, where the caller
    /// may have chosen all bytes.
    seeded: bool,
}

impl OrderEvidence {
    /// Only addresses count, because contracts hash a constant next to an unknown word for many other
    /// reasons, such as `keccak256(abi.encode(1, x))`.
    pub(super) fn observe(&mut self, address: AbsVal) {
        let AbsVal::Region(r) = address else {
            return;
        };
        match r.layout {
            Layout::Array => {}
            Layout::Seeded(_) => self.seeded = true,
            _ if !r.shows_order => self.ambiguous = true,
            Layout::KeyThenSlot => self.key_first = true,
            Layout::SlotThenKey => self.slot_first = true,
        }
    }

    /// The order to analyze the contract in again, if that can change anything. One compiler produced
    /// all of it.
    ///
    /// A constant key next to a slot that is not known looks like Vyper, so one mapping in Solidity's order settles
    /// it, and Vyper's order takes unanimity. A hash that fits both, see `hash_region`, settles nothing.
    ///
    /// Vyper has a table of jumps in front of its functions. Behind one, a slot next to an unknown key is enough, because
    /// in Solidity's order the slot is no unknown word. Hand-written code can have such a table and hash like Solidity,
    /// and then an address shows that. If none shows anything, all keys are constants, as in a loop of a few rounds: such
    /// a hash fits both orders, and may leave the one that contains it without an address.
    pub(super) fn conclusion(self) -> Option<HashOrder> {
        if self.has_table && (self.slot_first || !self.key_first) {
            return Some(HashOrder::SlotFirst);
        }
        match (self.key_first, self.slot_first) {
            (true, true) => Some(HashOrder::KeyFirst),
            (false, true) if self.ambiguous || self.seeded => Some(HashOrder::SlotFirst),
            _ => None,
        }
    }
}

/// A persistent storage access whose declared slot is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct StorageAccess {
    pub(crate) slot: Word,
    pub(crate) is_mapping: bool,
    /// Whether it is behind the hash of the slot alone, where the elements of a list are.
    pub(crate) is_element: bool,
    pub(crate) is_write: bool,
    /// If a seed names it, which of the bytes that were hashed first `slot` has.
    pub(crate) seed: Option<Seed>,
    /// That hash was hashed again, as for an element of a mapping in another one.
    pub(crate) is_nested: bool,
}

impl StorageAccess {
    pub(super) fn new(address: AbsVal, is_write: bool) -> Option<Self> {
        let is_element = matches!(address, AbsVal::Region(r) if r.layout == Layout::Array);
        let (slot, is_mapping) = match address {
            AbsVal::Region(r) => {
                let is_mapping = r.layout != Layout::Array;
                (r.root, is_mapping)
            }
            // An element of an array in place.
            AbsVal::Range(r) if r.is_element() => (word_from(r.start.0), false),
            AbsVal::Elements(e) => (e.first, false),
            _ => (address.as_word32()?, false),
        };
        Some(Self {
            slot,
            is_mapping,
            is_element,
            is_write,
            seed: match address {
                AbsVal::Region(Region {
                    layout: Layout::Seeded(seed),
                    ..
                }) => Some(seed),
                _ => None,
            },
            is_nested: matches!(address, AbsVal::Region(r) if r.depth != 1),
        })
    }

    /// Whether both can have the same address if a seed names one of them at least. What was hashed first for them has to
    /// be as long, and no byte that is known in both may differ. An element of a list or of a mapping has the slot of it at
    /// the end. Then the caller can also make all that is hashed from it equal.
    pub(super) fn may_be_hashed_like(&self, other: &Self) -> bool {
        // Behind the first hash, the last 32 bytes are a hash as well. The caller can try keys until it ends with a seed.
        // Bytes in front of these are of the key, so they do not make that harder.
        let is_found = |access: &Self| {
            (access.seed).is_some_and(|seed| {
                seed.len >= 32 && seed.known.min(32_u8.saturating_sub(seed.behind)) < HOPELESS
            })
        };
        let is_tried = |nested: &Self, seeded: &Self| {
            nested.is_nested && nested.is_hashed() && is_found(seeded)
        };
        if is_tried(self, other) || is_tried(other, self) {
            return true;
        }
        // Without a seed, the last 32 bytes are known, and as many of those in front of them as the other one has.
        let shape = |access: &Self, seed: Option<Seed>| {
            let seed = seed.filter(|seed| access.is_hashed() && seed.len >= 32);
            access.seed.or(seed.map(|seed| Seed {
                len: if access.is_element { 32 } else { seed.len },
                known: 32,
                behind: 0,
            }))
        };
        let shapes = (shape(self, other.seed), shape(other, self.seed));
        let (Some(mine), Some(theirs)) = shapes else {
            return false;
        };
        // The distance from the end of what was hashed.
        let byte = |access: &Self, seed: Seed, at: u8| {
            let at = at.checked_sub(seed.behind).filter(|&at| at < seed.known)?;
            Some(access.slot[31 - usize::from(at)])
        };
        let is_same = |at| match (byte(self, mine, at), byte(other, theirs, at)) {
            (Some(mine), Some(theirs)) => mine == theirs,
            _ => true,
        };
        mine.len == theirs.len && (0..mine.len).all(is_same)
    }

    /// Whether the slot is only a part of what was hashed for the address.
    pub(super) fn is_hashed(&self) -> bool {
        self.is_mapping || self.is_element
    }
}

impl AbsVal {
    /// Whether an access to this address may be to any slot, whatever variable it seems to belong to.
    pub(super) fn may_be_any_slot(self) -> bool {
        match self {
            AbsVal::Region(r) => r.position == Position::Unbounded,
            AbsVal::Elements(e) => e.reach.is_none() || !e.is_one_array,
            _ => StorageAccess::new(self, false).is_none(),
        }
    }

    /// The slots that this can be, if they are known.
    pub(super) fn extent(self) -> Option<Extent> {
        let of = |first, last, hashed| Extent {
            hashed,
            offset: UNKNOWN_OFFSET,
            first,
            last,
        };
        match self {
            AbsVal::Region(r) => {
                let hashed = Some((r.layout, r.depth));
                (r.position != Position::Unbounded).then(|| Extent {
                    offset: r.offset,
                    ..of(r.root, r.root, hashed)
                })
            }
            AbsVal::Range(_) | AbsVal::Elements(_) => {
                let slots = self.slots_in_place()?;
                Some(of(slots.first, slots.last, None))
            }
            _ => self.as_word32().map(|slot| of(slot, slot, None)),
        }
    }

    /// The slot whose number has to be small for what is claimed about this, see `Range::trusts`.
    pub(super) fn trusts(self) -> ValueId {
        match self {
            AbsVal::Range(r) => r.trusts,
            AbsVal::Region(r) => r.trusts,
            AbsVal::Elements(e) => e.trusts,
            AbsVal::Loaded(l) => l.slot,
            _ => ValueId::TOP,
        }
    }

    /// The slots that this can be, if it is an element of an array in place.
    pub(super) fn slots_in_place(self) -> Option<InPlace> {
        match self {
            AbsVal::Range(r) if r.is_element() => Some(InPlace {
                first: word_from(r.start.0),
                last: word_from(r.high.0),
                stride: r.stride.0,
            }),
            AbsVal::Elements(e) => Some(InPlace {
                first: e.first,
                last: fold_binary(0x01, &e.first, &word_from(e.reach?.0))?,
                stride: e.stride.0,
            }),
            _ => None,
        }
    }
}

/// What the result of two numbers trusts, if they trust these.
pub(super) fn both(a: ValueId, b: ValueId) -> ValueId {
    match (a, b) {
        _ if a == b => a,
        (ValueId::TOP, other) | (other, ValueId::TOP) => other,
        _ => ValueId::VARYING,
    }
}

impl Range {
    /// What it trusts once it is known not to exceed `limit`.
    fn trusts_below(self, limit: u128) -> ValueId {
        if limit <= self.high.0 {
            ValueId::TOP
        } else {
            self.trusts
        }
    }

    fn limit(self) -> Limit {
        Limit::of_number(self.high.0)
    }

    /// Whether this can be each of the numbers that `other` can be.
    fn covers(self, other: Bounds) -> bool {
        let is_inside = self.start.0 <= other.low && other.high.number() <= self.high.0;
        let distance = other.start.abs_diff(self.start.0);
        is_inside && [distance, other.stride].map(|n| n.is_multiple_of(self.stride.0)) == [true; 2]
    }

    /// Whether this is the address of an element of an array in place, if it is one of storage.
    fn is_element(self) -> bool {
        match self.origin {
            Origin::Checked => true,
            Origin::Masked => self.start.0 > 0,
            Origin::Varying => false,
        }
    }
}

fn word_from(v: u128) -> Word {
    let mut word = [0; 32];
    word[16..].copy_from_slice(&v.to_be_bytes());
    word
}

impl AbsVal {
    pub(super) fn from_u64(v: u64) -> Self {
        let mut b = [0u8; 32];
        b[24..32].copy_from_slice(&v.to_be_bytes());
        AbsVal::Const(b)
    }

    pub(super) fn as_u64(&self) -> Option<u64> {
        let b = self.as_word32()?;
        if b[..24].iter().any(|&x| x != 0) {
            return None;
        }
        let mut tail = [0u8; 8];
        tail.copy_from_slice(&b[24..32]);
        Some(u64::from_be_bytes(tail))
    }

    pub(super) fn as_usize(&self) -> Option<usize> {
        self.as_u64().and_then(|v| usize::try_from(v).ok())
    }

    /// The most precise value covering both operands. In a loop, `other` comes back from a turn, and more of them may
    /// follow: numbers only have a limit then if it holds after any number of turns.
    pub(super) fn join(self, other: Self, is_loop: bool) -> Self {
        if self == other {
            return self;
        }
        match (self.as_word32(), other.as_word32()) {
            (Some(a), Some(b)) if a == b => return AbsVal::DeployConst(a),
            _ => {}
        }
        if let (AbsVal::Region(a), AbsVal::Region(b)) = (self, other)
            && (a.root, a.layout) == (b.root, b.layout)
        {
            let position = match (a.position, b.position) {
                (a, b) if a == b => a,
                (Position::Start(_), Position::Start(_)) => Position::Start(ValueId::TOP),
                (Position::Unbounded, _) | (_, Position::Unbounded) => Position::Unbounded,
                _ => Position::Anywhere,
            };
            return AbsVal::Region(Region {
                shows_order: a.shows_order && b.shows_order,
                position,
                depth: if a.depth == b.depth { a.depth } else { 0 },
                offset: if a.offset == b.offset {
                    a.offset
                } else {
                    UNKNOWN_OFFSET
                },
                trusts: both(a.trusts, b.trusts),
                ..a
            });
        }
        if let (AbsVal::Loaded(a), AbsVal::Loaded(b)) = (self, other)
            && a.slot == b.slot
        {
            let is_scaled = [a.kind, b.kind].contains(&LoadedKind::Scaled);
            let kind = if is_scaled {
                LoadedKind::Scaled
            } else {
                LoadedKind::Same
            };
            return AbsVal::Loaded(Loaded { kind, ..a });
        }
        if let (Some(a), Some(b)) = (self.as_elements(), other.as_elements())
            && let Some(joined) = a.join(b, is_loop)
        {
            return AbsVal::Elements(joined);
        }
        if let (Some(a), Some(b)) = (self.bounds(), other.bounds())
            && let Some(high) = a.high.join(b.high, is_loop)
        {
            let origin = |v: Self| match v {
                AbsVal::Range(r) => r.origin,
                _ => Origin::Varying,
            };
            // Constants that an array covers are elements of it, and no variables of their own.
            let origin = match (self, other) {
                (AbsVal::Range(r), _) if r.origin == Origin::Checked && r.covers(b) => r.origin,
                (_, AbsVal::Range(r)) if r.origin == Origin::Checked && r.covers(a) => r.origin,
                _ => origin(self).max(origin(other)),
            };
            let stride = gcd(gcd(a.stride, b.stride), a.start.abs_diff(b.start));
            return AbsVal::within(a.low.min(b.low), high, a.start.min(b.start), origin)
                .in_steps_of(stride)
                .trusting(both(self.trusts(), other.trusts()));
        }
        let was_constant = |v: Self| v.is_varying() || v.as_word32().is_some();
        if was_constant(self) || was_constant(other) {
            AbsVal::Varying
        } else {
            AbsVal::Top
        }
    }

    /// Whether this is a number that was a constant on some path, or computed from one.
    pub(super) fn is_varying(&self) -> bool {
        match self {
            AbsVal::Varying => true,
            AbsVal::Range(r) => r.origin == Origin::Varying,
            _ => false,
        }
    }

    pub(super) fn is_unknown(&self) -> bool {
        matches!(self, AbsVal::Top | AbsVal::Varying)
    }

    /// The bounds of a number below 2^128.
    pub(super) fn range(&self) -> Option<(u128, u128)> {
        match self {
            AbsVal::Range(r) => Some((r.low.0, r.high.0)),
            _ => {
                let word = self.as_word32()?;
                let v = u128::from_be_bytes(*word.last_chunk()?);
                (word == word_from(v)).then_some((v, v))
            }
        }
    }

    /// Whether this is less than `end`, with `or_equal` also if it may be equal. No limit that is only assumed shows that.
    pub(super) fn is_known_below(self, end: Self, or_equal: bool) -> bool {
        let is_proven = !matches!(self, AbsVal::Range(r) if r.trusts != ValueId::TOP);
        let ranges = self.range().zip(end.range()).filter(|_| is_proven);
        ranges.is_some_and(|((_, high), (low, _))| high < low || or_equal && high == low)
    }

    /// Whether this is a constant that a compiler may have numbered a variable with. A variable behind
    /// a huge array, as in Vyper's gauges, does not fit into 64 bits.
    fn is_declared_slot(&self) -> bool {
        self.as_word32().is_some() && self.range().is_some()
    }

    fn between(low: u128, high: u128, start: u128, origin: Origin) -> Self {
        Self::within(low, Limit::exact(high), start, origin)
    }

    fn within(low: u128, high: Limit, start: u128, origin: Origin) -> Self {
        AbsVal::Range(Range {
            low: Number(low),
            high: Number(high.number()),
            start: Number(start),
            stride: Number(1),
            origin,
            trusts: ValueId::TOP,
        })
    }

    /// The same number, if its bound is assumed because of the number at `slot`.
    fn trusting(self, slot: ValueId) -> Self {
        match self {
            AbsVal::Range(r) => AbsVal::Range(Range { trusts: slot, ..r }),
            _ => self,
        }
    }

    /// The same number when it was compared with the one at `slot`, which is assumed not to exceed `limit`.
    pub(super) fn at_most_stored(self, limit: u128, slot: ValueId) -> Self {
        match self.range() {
            Some((_, high)) if high <= limit => self.at_most(limit).trusting(self.trusts()),
            _ => self.at_most(limit).trusting(slot),
        }
    }

    /// The same number, if it is known to be `start` plus a multiple of `stride`. Of 0, that is one number, and any
    /// other step is right as well.
    fn in_steps_of(self, stride: u128) -> Self {
        match self {
            AbsVal::Range(r) => AbsVal::Range(Range {
                stride: Number(stride.max(1)),
                ..r
            }),
            _ => self,
        }
    }

    /// [`Self::range`], and what the number is when the index in it is zero.
    fn bounds(&self) -> Option<Bounds> {
        let (low, high) = self.range()?;
        let (high, start, stride) = match self {
            AbsVal::Range(r) => (r.limit(), r.start.0, r.stride.0),
            _ => (Limit::exact(high), low, 0),
        };
        Some(Bounds {
            low,
            high,
            start,
            stride,
        })
    }

    /// The same number when it is known not to exceed `limit`.
    pub(super) fn at_most(self, limit: u128) -> Self {
        let (low, high, stride, trusts) = match self {
            AbsVal::Top | AbsVal::Varying | AbsVal::Loaded(_) => (0, limit, 1, ValueId::TOP),
            AbsVal::Range(r) => {
                let stride = gcd(r.stride.0, r.start.0);
                (r.low.0, limit.min(r.high.0), stride, r.trusts_below(limit))
            }
            _ => return self,
        };
        if low <= high {
            let is_varying = self.is_varying();
            let origin = if is_varying {
                Origin::Varying
            } else {
                Origin::Checked
            };
            // An index is compared before the slot is added to it, so it counts from zero from here on.
            AbsVal::between(low, high, 0, origin)
                .in_steps_of(stride)
                .trusting(trusts)
        } else {
            // This branch is never taken.
            self
        }
    }

    /// The variable of a loop when it is known not to exceed `last` on any turn. It counts from where it began, and the
    /// loop goes on until it gets to its end, so this is the index of an array and not one of a few constants. `trusts` is
    /// what `last` trusts.
    pub(super) fn counted_to(self, (last, trusts): (u128, ValueId)) -> Self {
        match self {
            AbsVal::Range(r) if r.low.0 <= last => {
                let (high, trusts) = if last < r.high.0 {
                    (Limit::exact(last), trusts)
                } else if trusts == ValueId::TOP {
                    (r.limit(), r.trusts_below(last))
                } else {
                    (r.limit(), r.trusts)
                };
                AbsVal::Range(Range {
                    high: Number(high.number()),
                    origin: Origin::Checked,
                    trusts,
                    ..r
                })
            }
            _ => self,
        }
    }

    /// The same number, if it is known not to be zero.
    pub(super) fn not_zero(self) -> Self {
        match self {
            AbsVal::Loaded(l) if l.kind == LoadedKind::Same => AbsVal::Loaded(Loaded {
                kind: LoadedKind::Positive,
                ..l
            }),
            AbsVal::Range(r) if r.low.0 == 0 && r.high.0 > 0 => AbsVal::Range(Range {
                low: Number(1),
                ..r
            }),
            _ => self,
        }
    }

    /// Arithmetic on numbers of which at least one is only known to be in a range. `a` is the top of
    /// the stack. Every operation here is monotonic, so the bounds of the operands give the result's.
    pub(super) fn fold_range(op: u8, a: Self, b: Self) -> Option<Self> {
        // A constant changes nothing about where the number comes from.
        let origin = |v: Self| match v {
            AbsVal::Range(r) => r.origin,
            _ => Origin::Checked,
        };
        let origin = origin(a).max(origin(b));
        let trusts = both(a.trusts(), b.trusts());
        let (a, b) = (a.bounds()?, b.bounds()?);
        let power = |n: u128| 1u128.checked_shl(u32::try_from(n).ok()?);
        let apply = |a: u128, b: u128| match op {
            0x01 => a.checked_add(b),
            0x02 => a.checked_mul(b),
            0x04 => a.checked_div(b),
            0x1b => b.checked_mul(power(a)?),
            0x1c => Some(b / power(a)?),
            _ => None,
        };
        let ends = [a.high.number(), b.high.number()];
        let (low, high) = match op {
            0x01 => (apply(a.low, b.low)?, a.high.plus(b.high)?),
            // A larger divisor or shift distance gives a smaller result.
            0x04 => (apply(a.low, ends[1])?, Limit::exact(apply(ends[0], b.low)?)),
            0x1c => (apply(ends[0], b.low)?, Limit::exact(apply(a.low, ends[1])?)),
            _ => (apply(a.low, b.low)?, Limit::exact(apply(ends[0], ends[1])?)),
        };
        // Addresses of elements are an index times a constant and then plus one. Anything else that is
        // computed from an index, such as `1 << index`, is another number that counts from zero.
        let is_linear = match op {
            0x01 => true,
            0x02 => a.is_constant() || b.is_constant(),
            0x04 => b.is_constant(),
            _ => a.is_constant(),
        };
        let result = if is_linear {
            // A step of 1 is always right.
            let divided = |n: Bounds, by: u128| {
                let is_whole = n.start.is_multiple_of(by) && n.stride.is_multiple_of(by);
                if is_whole { n.stride / by } else { 1 }
            };
            let stride = match op {
                0x01 => gcd(a.stride, b.stride),
                0x02 if b.is_constant() => a.stride.checked_mul(b.low).unwrap_or(1),
                0x02 => b.stride.checked_mul(a.low).unwrap_or(1),
                0x04 => divided(a, b.low),
                0x1b => b.stride.checked_mul(power(a.low)?).unwrap_or(1),
                _ => divided(b, power(a.low)?),
            };
            AbsVal::within(low, high, apply(a.start, b.start)?, origin).in_steps_of(stride)
        } else {
            AbsVal::within(low, high, 0, origin.max(Origin::Masked))
        };
        Some(result.trusting(trusts))
    }

    /// The remainder of a division by a known number.
    pub(super) fn remainder(self, divisor: Self) -> Option<Self> {
        let last = divisor.as_word32().and(divisor.range())?.1.checked_sub(1)?;
        let (high, origin, trusts) = match self {
            AbsVal::Top => (last, Origin::Masked, ValueId::TOP),
            AbsVal::Varying => (last, Origin::Varying, ValueId::TOP),
            AbsVal::Range(r) => {
                let origin = r.origin.max(Origin::Masked);
                (last.min(r.high.0), origin, r.trusts_below(last))
            }
            _ => return None,
        };
        Some(AbsVal::between(0, high, 0, origin).trusting(trusts))
    }

    /// `BYTE(index, self)`: one of the bytes of a known word, which compilers use as a small table.
    pub(super) fn byte_at(self, index: Self) -> Option<Self> {
        let word = self.as_word32()?;
        let (AbsVal::Range(r), Some((first, last))) = (index, index.range()) else {
            return None;
        };
        let selected = word
            .iter()
            .zip(0..)
            .filter(|(_, at)| (first..=last).contains(at));
        // Behind the word are zeros.
        let zero = (last > 31).then_some(0);
        let bytes = || {
            selected
                .clone()
                .map(|(&byte, _)| u128::from(byte))
                .chain(zero)
        };
        let origin = r.origin.max(Origin::Masked);
        Some(AbsVal::between(bytes().min()?, bytes().max()?, 0, origin))
    }

    /// The addresses in a table of jumps that this number was computed to choose from. Return addresses
    /// that were joined also form a range, but do not lead to what lies between them.
    pub(super) fn jump_table(&self) -> Option<RangeInclusive<usize>> {
        let AbsVal::Range(r) = self else {
            return None;
        };
        let (low, high) = (r.low.0, r.high.0);
        if r.origin == Origin::Varying || high - low > MAX_JUMP_TABLE {
            return None;
        }
        Some(usize::try_from(low).ok()?..=usize::try_from(high).ok()?)
    }

    /// What a copy of `len` bytes from this address in the code loads, if the address was computed to choose from a table.
    pub(super) fn entry_of_table(self, len: u64) -> Option<TableEntry> {
        let AbsVal::Range(r) = self else {
            return None;
        };
        // A bound that is only assumed could hide where a jump leads.
        let is_known = r.origin != Origin::Varying && r.trusts == ValueId::TOP;
        // An address of the code takes no more than four bytes.
        if !is_known || r.high.0 - r.low.0 > MAX_JUMP_TABLE || !(1..=4).contains(&len) {
            return None;
        }
        // No code is longer than this, and no sum below overflows.
        let place = |n: Number| u32::try_from(n.0).map(u64::from).ok();
        let (low, high) = (place(r.low)?, place(r.high)?);
        let (start, stride) = (place(r.start)?, place(r.stride)?);
        // The lowest number that is a whole number of steps away from `start`.
        let first = low + (start % stride + stride - low % stride) % stride;
        let last = high.checked_sub(first)? / stride * stride + first;
        Some(TableEntry {
            first: first as u32,
            last: last as u32,
            stride: stride as u32,
            len: len as u8,
        })
    }

    /// A number of which `mask` clears some bits.
    pub(super) fn masked(self, mask: Self) -> Option<Self> {
        let limit = mask.as_word32().and(mask.range())?.1;
        let (high, origin, trusts) = match self {
            AbsVal::Top => (limit, Origin::Masked, ValueId::TOP),
            AbsVal::Varying => (limit, Origin::Varying, ValueId::TOP),
            AbsVal::Range(r) => (limit.min(r.high.0), r.origin, r.trusts_below(limit)),
            _ => return None,
        };
        Some(AbsVal::between(0, high, 0, origin).trusting(trusts))
    }

    /// `SHR(distance, self)` of an unknown word: a number of the bits that are left, as after a mask.
    /// `words[uint8(key) / 4]` with a `bytes1 key` is only shifted, never masked.
    pub(super) fn upper_bits(self, distance: Self) -> Option<Self> {
        let distance = u32::try_from(distance.as_word32().and(distance.range())?.1).ok()?;
        let origin = match self {
            AbsVal::Top => Origin::Masked,
            AbsVal::Varying => Origin::Varying,
            _ => return None,
        };
        // Bounds have 128 bits. From 256 on, nothing is left.
        let high = u128::MAX.checked_shr(distance.checked_sub(128)?)?;
        Some(AbsVal::between(0, high, 0, origin))
    }

    /// Sum of an index, or the offset of a member, and a slot that is a hash.
    pub(super) fn fold_element(a: Self, b: Self) -> Option<Self> {
        // `n - 1` is the sum of `n` and a word that starts with ones.
        let base = |v: Self, other: Self| match (v, other) {
            (AbsVal::Elements(_), _) | (_, AbsVal::Range(_)) => v.as_elements(),
            _ => None,
        };
        let (base, offset) = match base(a, b) {
            Some(elements) => (elements, b),
            None => (base(b, a)?, a),
        };
        let reach = base.limit();
        let (by, reach, stride) = match offset {
            AbsVal::Range(r) => {
                let reach = reach.and_then(|reach| reach.plus(r.limit().behind(r.start.0)));
                (word_from(r.start.0), reach, gcd(base.stride.0, r.stride.0))
            }
            _ => (offset.as_word32()?, reach, base.stride.0),
        };
        let first = fold_binary(0x01, &base.first, &by)?;
        let trusts = both(base.trusts, offset.trusts());
        // Code that nobody compiled can add any number, and so go on from a hash to slots that a compiler numbered.
        if let Some((start, _)) = AbsVal::Const(first).range() {
            let last = start.checked_add(reach?.number())?;
            let elements = AbsVal::between(start, last, start, Origin::Checked);
            return Some(elements.in_steps_of(stride).trusting(trusts));
        }
        // Behind the last slot is the first one.
        let ends = first[..16] == [0xff; 16];
        (!ends).then_some(AbsVal::Elements(Elements {
            first,
            reach: reach.map(|limit| Number(limit.number())),
            stride: Number(stride),
            trusts,
            is_one_array: base.is_one_array,
        }))
    }

    /// As the address of an element, if it is one or the slot of an array that is a hash itself.
    fn as_elements(self) -> Option<Elements> {
        match self {
            AbsVal::Elements(e) => Some(e),
            _ => self
                .as_word32()
                .filter(is_like_a_hash)
                .map(|first| Elements {
                    first,
                    reach: Some(Number(0)),
                    stride: Number(0),
                    trusts: ValueId::TOP,
                    is_one_array: true,
                }),
        }
    }

    /// The slot an array in place starts at, if this is the address of one of its elements. An index
    /// alone, with no slot added to it, may be any number that is hashed next to another one.
    fn element_base(self) -> Self {
        match self {
            AbsVal::Range(r) if r.origin != Origin::Varying && r.start.0 > 0 => {
                AbsVal::Const(word_from(r.start.0))
            }
            AbsVal::Elements(e) => AbsVal::Const(e.first),
            _ => self,
        }
    }

    /// Truth value of a `JUMPI` condition when it holds for every deployment of this source.
    pub(super) fn as_branch_cond(&self) -> Option<bool> {
        match self {
            AbsVal::Const(b) => Some(b.iter().any(|&x| x != 0)),
            _ => None,
        }
    }

    pub(super) fn as_word32(&self) -> Option<[u8; 32]> {
        match self {
            AbsVal::Const(b) | AbsVal::DeployConst(b) => Some(*b),
            _ => None,
        }
    }
}

/// How much of the stack tells the contexts of a block apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Precision {
    /// `Fine`, and which external function was called. solc merges equal ends of functions, and then
    /// nothing else tells them apart: `a[key] = 1` and `b[key] = 1` differ in the slot on the stack.
    Function,
    /// Up to `MAX_CALL_STRING` return PCs, or all of a chain in which none occurs twice, their depths, and the depth of
    /// the stack.
    Fine,
    /// Up to `MAX_COARSE_CALL_STRING` return PCs, or all of a chain in which none occurs twice. Recursive functions combine
    /// a few return PCs and depths to more fine contexts with every level, and would use up the whole budget.
    Coarse,
}

/// What tells the contexts of a block apart, as one list of numbers because every state looks up its
/// own: the block, the external function or 0, and then three lists that end with 0 each or, for the last
/// one, with the key.
///
/// 1. The block PC, and whether every path here already enforced `CALLVALUE == 0`. Guarded and
///    unguarded paths are never merged, which would let a guarded path mask an unguarded one.
/// 2. Return addresses on the operand stack, from the top, and then the depth of the stack with
///    address 0. The depth of each is in the upper half, or all ones if the context is `Coarse`.
///
///    Joined stacks are aligned at the top, so what is below is lost unless it is equally deep in both.
///    Vyper 0.2 saves the variables of a caller, one of which is its return PC, in a loop that pushes
///    one word per turn.
/// 3. Return addresses in Vyper's static memory, with their offset in the upper half.
/// 4. Distinguished literals on the operand stack, from the top.
type ContextKey = [u64];

/// Where the external function is in a `ContextKey`.
const KEY_FUNCTION: usize = 1;

/// Memory offsets in ascending order. States share it until they write, so cloning one on a CFG edge
/// is O(1). A flat list keeps the unavoidable copies and joins of hostile, diverging maps a linear scan.
#[derive(Debug, Clone)]
pub(super) struct SlotMap<T>(Rc<[(u16, T)]>);

impl<T: Copy + PartialEq> SlotMap<T> {
    fn new() -> Self {
        Self(Rc::new([]))
    }

    pub(super) fn get(&self, slot: u64) -> Option<T> {
        let found = self.0.binary_search_by_key(&slot, |e| u64::from(e.0));
        Some(self.0[found.ok()?].1)
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (u16, T)> {
        self.0.iter().copied()
    }

    /// The entry with the highest offset below `end`.
    fn last_before(&self, end: u64) -> Option<(u16, T)> {
        let next = self.0.partition_point(|e| u64::from(e.0) < end);
        self.0[..next].last().copied()
    }

    /// Removes the entries at `start..end`, and adds `entry`, which lies there. If there are more than
    /// `limit` then, the last one is forgotten.
    ///
    /// Compilers keep the operands of hashes, the pointer to free memory, and return addresses at low
    /// offsets. Higher ones belong to the heap, and a few large structs there have more words than `limit`.
    fn replace(&mut self, start: u64, end: u64, entry: Option<(u16, T)>, limit: usize) {
        let from = self.0.partition_point(|e| u64::from(e.0) < start);
        let to = self.0.partition_point(|e| u64::from(e.0) < end);
        let is_last = to == self.0.len();
        let entry = entry.filter(|_| self.0.len() - (to - from) < limit || !is_last);
        match (&self.0[from..to], entry) {
            ([], None) => return,
            // Most stores change a word that is known already.
            ([old], Some(new)) if old.0 == new.0 => {
                if old.1 == new.1 {
                    return;
                }
                if let Some(entries) = Rc::get_mut(&mut self.0) {
                    entries[from] = new;
                    return;
                }
            }
            _ => {}
        }
        let (before, after) = (&self.0[..from], &self.0[to..]);
        let entries = before.iter().chain(entry.as_ref()).chain(after);
        self.0 = entries.copied().take(limit).collect();
    }
}

/// A word on the stack, by its depth, or in memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Place {
    Stack(usize),
    Memory(u16),
}

/// Between two blocks: `number` is less than `end`, as numbers without a sign.
///
/// A loop that goes on until its variable is equal to `end` tests nothing else. That this ever happens, and that the
/// variable is no larger before, is only known from the turn before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Below {
    pub(super) number: Place,
    /// Depth on the stack.
    pub(super) end: usize,
}

/// The end of a word in memory, behind bytes that were overwritten.
///
/// Solady hashes a key and a seed in words that overlap: `mstore(0x0c, seed); mstore(0, key); keccak256(0x0c, 0x20)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Remains {
    word: ValueId,
    /// Where the word was stored.
    at: u16,
    /// The bytes of memory that it still fills.
    from: u16,
    to: u16,
}

impl Remains {
    /// What a write to the bytes `start..end` leaves of it.
    fn without(self, start: u64, end: u64) -> Option<Self> {
        let (from, to) = (u64::from(self.from), u64::from(self.to));
        let left = if end <= from || to <= start {
            self
        } else if start <= from {
            let from = u16::try_from(end).ok()?;
            Self { from, ..self }
        } else {
            let to = u16::try_from(start).ok()?;
            Self { to, ..self }
        };
        (left.from < left.to).then_some(left)
    }
}

#[derive(Debug, Clone)]
pub(super) struct AbsState {
    pub(super) stack: Vec<ValueId>,
    /// Known 32-byte memory words by offset; an absent offset is unknown (`Top` is never stored).
    pub(super) const_mem: SlotMap<ValueId>,
    /// Slots in `const_mem` whose value is a valid return-PC `JUMPDEST`, kept in sync on every
    /// write so context-key construction never has to rescan all `const_mem` entries.
    mem_returns: SlotMap<u32>,
    /// The word stored last, if it is a constant or a storage address, also of an element of an array in
    /// place, and nothing else was written to memory since.
    last_store: Option<ValueId>,
    /// Where that is, if known.
    last_store_at: Option<u64>,
    /// What is left of a word in the scratch space. Of two, that of the later store.
    remains: Option<Remains>,
    /// True if all paths reaching this state have already enforced `CALLVALUE == 0`.
    pub(super) callvalue_guarded: bool,
    /// Whether no path to this state has made a call or a creation, so that `RETURNDATASIZE` is 0 (EIP-211).
    pub(super) nothing_returned: bool,
    /// Whether no path to this state has written to memory, so that all of it is 0.
    pub(super) nothing_written: bool,
    /// A constant slot whose number is not 0 on any path to this state, as after `require(list.length > 0)`. Otherwise
    /// `TOP`.
    pub(super) not_zero: ValueId,
    /// What the last turn of a loop has shown about its variable. Only between two blocks.
    pub(super) below: Option<Below>,
    /// PC where the external function that was called starts. None before the dispatcher has found it, and
    /// where functions were joined.
    function: Option<NonZeroU32>,
}

impl AbsState {
    /// Nothing is known, also not whether anything was called before.
    pub(super) fn new() -> Self {
        Self {
            stack: Vec::with_capacity(32),
            const_mem: SlotMap::new(),
            mem_returns: SlotMap::new(),
            last_store: None,
            last_store_at: None,
            remains: None,
            callvalue_guarded: false,
            nothing_returned: false,
            nothing_written: false,
            not_zero: ValueId::TOP,
            below: None,
            function: None,
        }
    }

    /// The path goes on only if no value was sent. Then what `CALLVALUE` has left on the stack is a zero.
    pub(super) fn reject_call_value(&mut self) {
        self.callvalue_guarded = true;
        for value in &mut self.stack {
            if *value == ValueId::CALL_VALUE {
                *value = ValueId::ZERO;
            }
        }
    }

    /// The state in which the contract starts to run.
    pub(super) fn at_start() -> Self {
        Self {
            nothing_returned: true,
            nothing_written: true,
            ..Self::new()
        }
    }

    /// A copy to go on with. Its stack has room to grow, because almost every block pushes something.
    pub(super) fn fork(&self) -> Self {
        let mut stack = Vec::with_capacity(self.stack.len() + 16);
        stack.extend_from_slice(&self.stack);
        Self {
            stack,
            const_mem: self.const_mem.clone(),
            mem_returns: self.mem_returns.clone(),
            ..*self
        }
    }

    /// The dispatcher has found the function that was called. Code that compares selectors later on
    /// looks at other calls.
    pub(super) fn enter_function(&mut self, pc: usize) {
        let entry = || u32::try_from(pc).ok().and_then(NonZeroU32::new);
        self.function = self.function.or_else(entry);
    }

    /// Removes the top of the stack. What is below the known stack is unknown.
    pub(super) fn pop(&mut self) -> ValueId {
        self.stack.pop().unwrap_or(ValueId::TOP)
    }

    /// The word at `place`, `TOP` if it is not known.
    pub(super) fn word_at(&self, place: Place) -> ValueId {
        let word = match place {
            Place::Stack(depth) => {
                let at = self.stack.len().checked_sub(depth + 1);
                at.map(|at| self.stack[at])
            }
            Place::Memory(offset) => self.const_mem.get(offset.into()),
        };
        word.unwrap_or(ValueId::TOP)
    }

    /// Narrow the word at `place`, which is known, to `value`.
    pub(super) fn narrow(&mut self, place: Place, value: ValueId) {
        match place {
            Place::Stack(depth) => {
                let at = self.stack.len().checked_sub(depth + 1);
                if let Some(word) = at.and_then(|at| self.stack.get_mut(at)) {
                    *word = value;
                }
            }
            Place::Memory(offset) => {
                let start = u64::from(offset);
                let word = Some((offset, value));
                (self.const_mem).replace(start, start + 1, word, MAX_CONST_MEM_ENTRIES);
            }
        }
    }

    fn is_below(&self, below: Below, values: &Values) -> bool {
        let word = |place| values.get(self.word_at(place));
        self.below == Some(below)
            || word(below.number).is_known_below(word(Place::Stack(below.end)), false)
    }

    /// Widen `self` to cover `other` as well; returns whether anything was lost. In a loop, `other` comes back from a turn.
    pub(super) fn join_from(&mut self, other: &Self, is_loop: bool, values: &mut Values) -> bool {
        let below = self.below.or(other.below);
        let below = below.filter(|&b| self.is_below(b, values) && other.is_below(b, values));
        // The variable of a loop is below the end on every turn, so that limits it, however many turns follow.
        let last = below.and_then(|below| {
            let end = |state: &Self| values.get(state.word_at(Place::Stack(below.end)));
            let (mine, theirs) = (end(self), end(other));
            let last = mine.range()?.1.max(theirs.range()?.1).checked_sub(1)?;
            Some((below.number, (last, both(mine.trusts(), theirs.trusts()))))
        });
        let mut join = |place: Place, mine: ValueId, theirs: ValueId| {
            let joined = values.join(mine, theirs, is_loop);
            match last.filter(|(number, _)| *number == place) {
                Some((_, last)) => {
                    let number = values.get(joined).counted_to(last);
                    values.id(number)
                }
                None => joined,
            }
        };
        let mut changed = join_stack(&mut self.stack, &other.stack, |depth, mine, theirs| {
            join(Place::Stack(depth), mine, theirs)
        });
        if self.below != below {
            self.below = below;
            changed = true;
        }
        if self.last_store.is_some() && self.last_store != other.last_store {
            self.last_store = None;
            changed = true;
        }
        if self.last_store_at.is_some() && self.last_store_at != other.last_store_at {
            self.last_store_at = None;
            changed = true;
        }
        if self.remains.is_some() && self.remains != other.remains {
            self.remains = None;
            changed = true;
        }
        if self.function.is_some() && self.function != other.function {
            self.function = None;
            changed = true;
        }
        if self.nothing_returned && !other.nothing_returned {
            self.nothing_returned = false;
            changed = true;
        }
        if self.nothing_written && !other.nothing_written {
            self.nothing_written = false;
            changed = true;
        }
        if self.not_zero != ValueId::TOP && self.not_zero != other.not_zero {
            self.not_zero = ValueId::TOP;
            changed = true;
        }
        if self.const_mem.0 == other.const_mem.0 {
            return changed;
        }
        let mut theirs = other.const_mem.0.iter().peekable();
        let mut joined_word = |slot: u16, mine: ValueId| {
            while theirs.next_if(|e| e.0 < slot).is_some() {}
            let theirs = theirs.next_if(|e| e.0 == slot)?.1;
            let word = join(Place::Memory(slot), mine, theirs);
            (!word.is_unknown()).then_some((slot, word))
        };
        let words = self.const_mem.iter();
        let joined: Vec<_> = words
            .filter_map(|(slot, mine)| joined_word(slot, mine))
            .collect();
        if *joined != *self.const_mem.0 {
            self.const_mem = SlotMap(joined.into());
            let returns = self.mem_returns.iter();
            let kept = returns.filter(|e| self.const_mem.get(u64::from(e.0)).is_some());
            self.mem_returns = SlotMap(kept.collect());
            changed = true;
        }
        changed
    }

    /// Forget what is not the same constant in `other`.
    fn keep_common_words(&mut self, other: &Self, values: &Values) {
        let is_common = |a: ValueId, b: ValueId| {
            let word = values.word(a);
            word.is_some() && (a == b || word == values.word(b))
        };
        self.nothing_returned &= other.nothing_returned;
        self.nothing_written &= other.nothing_written;
        self.callvalue_guarded &= other.callvalue_guarded;
        self.below = None;
        self.remains = self.remains.filter(|left| other.remains == Some(*left));
        let extra = self.stack.len().saturating_sub(other.stack.len());
        self.stack.drain(..extra);
        for (mine, theirs) in self.stack.iter_mut().rev().zip(other.stack.iter().rev()) {
            if !is_common(*mine, *theirs) {
                *mine = ValueId::TOP;
            }
        }
        if !Rc::ptr_eq(&self.const_mem.0, &other.const_mem.0) {
            let theirs = |slot: u16| other.const_mem.get(u64::from(slot));
            let words = self.const_mem.iter();
            let kept = words.filter(|&(slot, v)| theirs(slot).is_some_and(|w| is_common(v, w)));
            self.const_mem = SlotMap(kept.collect());
        }
    }

    /// Forget every tracked word overlapping `[offset, offset + len)`. An unknown length reaches
    /// to the end of memory; an unknown offset may alias anything but `private` memory.
    pub(super) fn clobber_memory(
        &mut self,
        offset: AbsVal,
        len: AbsVal,
        private: &MemoryRange<u64>,
    ) {
        self.overwrite(offset, len, None, private);
    }

    /// The same, and then track `word` with its offset and, if it can be one, its return address.
    fn overwrite(
        &mut self,
        offset: AbsVal,
        len: AbsVal,
        word: Option<(u16, ValueId, Option<u32>)>,
        private: &MemoryRange<u64>,
    ) {
        if len.as_u64() == Some(0) {
            return;
        }
        self.nothing_written = false;
        self.last_store = None;
        self.last_store_at = None;
        let limit = MAX_CONST_MEM_ENTRIES;
        let (start, end) = match offset.range() {
            Some((low, high)) => {
                // An offset beyond `u64` cannot alias a tracked slot.
                let Ok(low) = u64::try_from(low) else { return };
                let high = u64::try_from(high).unwrap_or(u64::MAX);
                let end = len.as_u64().map_or(u64::MAX, |l| high.saturating_add(l));
                self.leave_remains(low, end);
                (low.saturating_sub(31), end)
            }
            None if offset.as_word32().is_some() => return,
            None if private.is_empty() => {
                self.remains = None;
                (0, u64::MAX)
            }
            None => {
                self.remains = None;
                // The word at the end is private if all of it is.
                self.const_mem.replace(0, private.start, None, limit);
                self.mem_returns.replace(0, private.start, None, limit);
                let end = private.end.saturating_sub(31);
                (end.max(private.start), u64::MAX)
            }
        };
        let value = word.map(|(slot, value, _)| (slot, value));
        self.const_mem.replace(start, end, value, limit);
        // A word that did not fit is not tracked as a return address either.
        let tracked = word.filter(|w| self.const_mem.get(u64::from(w.0)).is_some());
        let pc = tracked.and_then(|(slot, _, pc)| Some((slot, pc?)));
        self.mem_returns.replace(start, end, pc, limit);
        // Nor is one that had to make room.
        let forgotten = self.const_mem.0.last().map_or(0, |e| u64::from(e.0) + 1);
        self.mem_returns.replace(forgotten, u64::MAX, None, limit);
    }

    /// The bytes of memory that a constant still fills although a part of it was overwritten.
    #[cfg(test)]
    pub(super) fn bytes_left(&self, values: &Values) -> Vec<(usize, u8)> {
        let known = self
            .remains
            .and_then(|left| Some((left, values.word(left.word)?)));
        known.map_or_else(Vec::new, |(left, word)| {
            let bytes = left.from..left.to;
            bytes
                .map(|at| (at.into(), word[usize::from(at - left.at)]))
                .collect()
        })
    }

    /// The bytes `start..end` are about to be overwritten.
    fn leave_remains(&mut self, start: u64, end: u64) {
        let cut = self.const_mem.last_before(end).and_then(|(at, word)| {
            let to = at + 0x20;
            let from = u16::try_from(end).ok()?;
            let is_cut = from < to && at < SCRATCH_SPACE;
            is_cut.then_some(Remains { word, at, from, to })
        });
        let left = self.remains.and_then(|left| left.without(start, end));
        self.remains = cut.or(left);
    }

    /// The hash of a key and the end of a constant word, see [`Remains`]. Another key gives another slot, and the
    /// constant is the same for all of them.
    pub(super) fn hash_with_seed(
        &self,
        hashed: &HashedRange<'_>,
        order: HashOrder,
        values: &Values,
    ) -> Option<Region> {
        // Vyper cannot store words that overlap, and its slots are in front.
        let left = self.remains.filter(|_| order != HashOrder::SlotFirst)?;
        let word = values.word(left.word)?;
        let start = hashed.offset.as_u64()?;
        let end = start.checked_add(hashed.len.as_u64()?)?;
        let (from, to) = (start.max(left.from.into()), end.min(left.to.into()));
        let in_word = |at: u64| usize::try_from(at.checked_sub(left.at.into())?).ok();
        let seed = word.get(in_word(from)?..in_word(to)?)?;
        let first = seed.iter().position(|&byte| byte != 0)?;
        let last = seed.iter().rposition(|&byte| byte != 0)?;
        // An address is longer, so it is one of the keys, and the seed is not known.
        if last - first >= MAX_SEED {
            return None;
        }
        // If the caller chose all of the last 32 bytes, they could be the slot of any mapping.
        if from + first as u64 + 0x20 < end {
            return None;
        }
        let shape = Seed {
            len: u8::try_from(end - start).ok()?,
            known: u8::try_from(seed.len()).ok()?,
            behind: u8::try_from(end - to).ok()?,
        };
        let mut root = [0; 32];
        root[32 - seed.len()..].copy_from_slice(seed);
        (!is_small_number(&root)).then_some(Region {
            root,
            layout: Layout::Seeded(shape),
            shows_order: false,
            position: Position::Start(ValueId::TOP),
            depth: 1,
            offset: UNKNOWN_OFFSET,
            trusts: ValueId::TOP,
        })
    }

    /// The hash of constants. Before 0.6.12, solc computes slots like `keccak256("..")`, which proxies choose by
    /// hand, every time they are used. It never folds the hash of an `abi.encode`, as in ERC-7201.
    pub(super) fn hash_of_constants(
        &self,
        hashed: &HashedRange<'_>,
        values: &mut Values,
    ) -> ValueId {
        // Nobody names a variable by the hash of nothing.
        let len = hashed
            .len
            .as_u64()
            .and_then(|len| usize::try_from(len).ok());
        let Some(len) = len.filter(|len| (1..=0x20 * HASHED_WORDS).contains(len)) else {
            return ValueId::TOP;
        };
        let word_at = |by: usize| {
            let offset = hashed.offset.as_u64()?.checked_add(by as u64)?;
            self.const_mem.get(offset)
        };
        // At an unknown offset, a range starts with the last word if it is as long as what follows its
        // start.
        let last_word = || {
            let end = HashEnd::Behind(len as i64);
            let word = self.last_store.filter(|_| len <= 0x20);
            word.filter(|_| hashed.end == Some(end))
        };
        let mut words = [ValueId::ZERO; HASHED_WORDS];
        for (word, by) in words.iter_mut().zip((0..len).step_by(0x20)) {
            match word_at(by).or_else(last_word) {
                Some(known) if !known.is_unknown() => *word = known,
                _ => return ValueId::TOP,
            }
        }
        values.hash(words, len)
    }

    /// A hash as a storage address. An inner region wins over a constant because
    /// a nested access hashes the outer address where the declared slot would be.
    pub(super) fn hash_region(
        &self,
        hashed: &HashedRange<'_>,
        order: HashOrder,
        values: &Values,
        is_namespaced: impl Fn(&Word) -> bool,
    ) -> Option<Region> {
        let HashedRange { offset, len, .. } = *hashed;
        let at = |by: u64| {
            let word = |offset: u64| self.const_mem.get(offset.checked_add(by)?);
            // At an unknown offset, the last word of the range may be the one stored last.
            let is_last = by.checked_add(0x20) == len.as_u64() && hashed.end == Some(WORD_ENDS);
            let word = offset.as_u64().and_then(word);
            Some(values.get(word.or_else(|| self.last_store.filter(|_| is_last))?))
        };
        let last_store = self.last_store.map(|word| values.get(word));
        let root = |word: Option<AbsVal>, layout: Layout, shows_order: bool| {
            Some(Region {
                root: word?.as_word32()?,
                layout,
                shows_order,
                position: Position::Start(ValueId::TOP),
                depth: 1,
                offset: UNKNOWN_OFFSET,
                trusts: ValueId::TOP,
            })
        };
        // If the slot is an element of an array in place.
        let with_trust = |region: Option<Region>, word: Option<AbsVal>| {
            let trusts = word.map_or(ValueId::TOP, AbsVal::trusts);
            region.map(|region| Region { trusts, ..region })
        };
        // A hash of the address of an element is one deeper.
        let nested = |word: Option<AbsVal>| match word {
            Some(AbsVal::Region(r)) => Some(Region {
                depth: if r.depth == 0 {
                    0
                } else {
                    r.depth.saturating_add(1)
                },
                ..r
            }),
            _ => None,
        };
        let is_slot =
            |w: &AbsVal| w.is_declared_slot() || w.as_word32().is_some_and(|w| is_namespaced(&w));
        let first = at(0);
        match len.as_u64() {
            Some(0x20) => {
                let slot = first.map(AbsVal::element_base);
                nested(first).or_else(|| with_trust(root(slot, Layout::Array, false), first))
            }
            Some(0x40) if order == HashOrder::SlotFirst => nested(first).or_else(|| {
                let slot = first.filter(AbsVal::is_declared_slot);
                root(slot, Layout::SlotThenKey, true)
            }),
            Some(0x40) => {
                let second = at(0x20);
                // Vyper numbers its variables, so a longer constant is a key next to a short one. In
                // Solidity it may be a slot, but then its namespace is in the code.
                let is_short = |word: Option<AbsVal>| word.is_some_and(|w| w.is_declared_slot());
                // Vyper hashes at a fixed address and pushes both operands. `abi.encode` of solc hashes at
                // the pointer to free memory, and can start with a short constant, too: the offset 0x20 of
                // a `string` or an array. If that is empty, only its length follows.
                let may_be_vyper =
                    order == HashOrder::Unknown && is_short(first) && (hashed.is_literal)();
                let is_key = |w: &AbsVal| may_be_vyper && !is_slot(w);
                // The first word may be a slot in Vyper, or the address of an outer mapping there: `m[x][20]` in
                // Solidity and `d[keccak256(_abi_encode(x, 5))]` in Vyper hash the same words.
                let may_be_slot = is_short(first)
                    || nested(first)
                        .is_some_and(|r| r.layout == Layout::SlotThenKey || !r.shows_order);
                nested(second)
                    .filter(|r| r.layout != Layout::SlotThenKey)
                    .map(|r| Region {
                        shows_order: r.shows_order && !may_be_slot,
                        ..r
                    })
                    .or_else(|| nested(first).filter(|r| r.layout == Layout::SlotThenKey))
                    .or_else(|| {
                        let slot = second.map(AbsVal::element_base).filter(|w| !is_key(w));
                        with_trust(root(slot, Layout::KeyThenSlot, !may_be_slot), second)
                    })
                    .or_else(|| {
                        let slot = first.filter(|_| may_be_vyper);
                        root(slot, Layout::SlotThenKey, true)
                    })
            }
            // Several whole words are often the `abi.encode` of a custom address scheme, which stores a length
            // or a pointer afterwards. A key of this length has the slot right behind it, stored last.
            Some(len) if len < 0x20 => None,
            Some(len) if len % 0x20 == 0 && hashed.end != Some(WORD_ENDS) => None,
            // Vyper hashes a string on its own, and then the slot with that hash.
            _ if order == HashOrder::SlotFirst => None,
            // A `string` or `bytes` key has any length, and solc stores the slot last, right behind it.
            length => {
                let end = last_store.and_then(|_| {
                    let (start, at) = (offset.as_u64(), self.last_store_at);
                    let known = || start?.checked_add(length?)?.checked_signed_diff(at?);
                    hashed.end.or_else(|| known().map(HashEnd::Behind))
                });
                // The address of a slot behind a key is no better known than that of the key. The word
                // stored last may be the pointer to free memory as well, which lies in front of it.
                let is_behind = |at| offset.as_u64().is_some_and(|start| start <= at);
                // Nothing has to be known about the start if the word ends the range: after a loop that copies a
                // key of more than two words, the pointer to free memory is no longer known.
                let ends_there = end == Some(WORD_ENDS);
                let may_end_there =
                    end == Some(HashEnd::Difference) && self.last_store_at.is_none_or(is_behind);
                // Solady hashes the slot of a set in front of a shorter seed.
                let is_first = |len: u64| end == Some(HashEnd::Behind(len.cast_signed()));
                if !ends_there && !may_end_there && !length.is_some_and(is_first) {
                    return None;
                }
                let may_be_zero = length.is_some() || ends_there;
                nested(last_store).or_else(|| {
                    // `layout at` and diamonds place variables at any number. Then the word has to end the
                    // hashed range, and it is not the end of a text of whole words.
                    let is_text = |w: &AbsVal| {
                        let printable = |b: &u8| matches!(b, 0x20..0x7f);
                        // The last word of a text ends with zeros.
                        let is_text = |w: Word| {
                            let end = w.iter().rposition(|&b| b != 0).map_or(0, |last| last + 1);
                            w[..end].iter().all(printable)
                        };
                        w.as_word32().is_none_or(is_text)
                    };
                    let slot = last_store.map(AbsVal::element_base);
                    // If the end is not certain, a number between those that compilers count and hashes says
                    // too little. Eight zeros in a row are of a selector, an address, or a short text.
                    let is_hash = |w: &AbsVal| {
                        w.as_word32().is_some_and(|w| {
                            let (parts, _) = w.as_chunks::<8>();
                            parts.iter().all(|part| ![[0; 8], [0xff; 8]].contains(part))
                        })
                    };
                    let is_placed = |w: &AbsVal| (ends_there || is_hash(w)) && !is_text(w);
                    let slot = slot.filter(|w| is_slot(w) || is_placed(w));
                    with_trust(root(slot, Layout::KeyThenSlot, false), last_store)
                        .filter(|r| may_be_zero || r.root != [0; 32])
                })
            }
        }
    }

    /// Whether the word at `offset` is known to be 0 except for its last `len` bytes.
    pub(super) fn is_zero_in_front(&self, offset: u64, len: u8, values: &Values) -> bool {
        let word = || values.word(self.const_mem.get(offset)?);
        let is_zero = |word: Word| word[..32 - usize::from(len)].iter().all(|&b| b == 0);
        self.nothing_written || word().is_some_and(is_zero)
    }

    /// `MSTORE(offset, value)`: forget what the word overlaps, then track it when possible.
    pub(super) fn store_word(
        &mut self,
        offset: AbsVal,
        value: ValueId,
        values: &Values,
        private: &MemoryRange<u64>,
    ) {
        let slot = offset.as_u64().and_then(|o| u16::try_from(o).ok());
        let slot = slot.filter(|&o| o <= MAX_CONST_MEM_OFFSET && !value.is_unknown());
        let word = slot.map(|slot| (slot, value, values.return_pc(value)));
        self.overwrite(offset, AbsVal::from_u64(32), word, private);
        let stored = values.get(value);
        let is_address = matches!(stored, AbsVal::Region(_));
        let is_slot = stored.element_base().as_word32().is_some();
        self.last_store = (is_address || is_slot).then_some(value);
        self.last_store_at = offset.as_u64();
    }
}

/// Widen `stack` to cover `other` as well; returns whether anything was lost. Stacks align at the
/// top, and a dropped bottom item reads back as `Top` through stack underflow. `join` gets the depth of two words.
fn join_stack(
    stack: &mut Vec<ValueId>,
    other: &[ValueId],
    mut join: impl FnMut(usize, ValueId, ValueId) -> ValueId,
) -> bool {
    let extra = stack.len().saturating_sub(other.len());
    stack.drain(..extra);
    let mut changed = extra > 0;
    let words = stack.iter_mut().rev().zip(other.iter().rev());
    for (depth, (mine, theirs)) in words.enumerate() {
        if mine == theirs {
            continue; // As for most values.
        }
        let joined = join(depth, *mine, *theirs);
        changed |= joined != *mine && !mine.is_unknown();
        *mine = joined;
    }
    changed
}

/// Worklist of abstract states, one context key at a time.
///
/// A state already covered by an explored one is skipped. Otherwise the first `precise_visits`
/// states of a context are explored as they are, and later ones widen into the join of everything
/// seen there. No state is dropped without being covered, so code after a loop with a constant
/// bound stays reachable, and the finite lattice height bounds re-exploration.
///
/// Joins wait until no precise state is left and then run in PC order, so arrivals from every
/// predecessor coalesce instead of each one cascading through the rest of the program.
pub(super) struct Frontier {
    pub(super) values: Values,
    precise_visits: usize,
    precise: VecDeque<(usize, AbsState)>,
    /// Contexts whose join waits, with their place in `seen`.
    widened: BTreeMap<Box<ContextKey>, usize>,
    seen: Vec<Seen>,
    /// Where the state of a context is in `seen`.
    places: HashMap<Box<ContextKey>, usize, Seeded>,
    /// Reused for the key of each state, because most contexts exist already.
    key: Vec<u64>,
    /// States that may still be explored before new contexts become `Coarse`.
    fine_budget: usize,
    /// States that may still be explored before new contexts are shared by all functions. Those of
    /// `Precision::Function` that exist by then stay.
    function_budget: usize,
    /// Number of contexts by block PC and precision.
    contexts: HashMap<(usize, Precision), usize, Seeded>,
}

/// What holds whenever a block is entered.
#[derive(Debug, Default)]
pub(crate) struct EntryState {
    /// Constant stack words, bottom to top (`None` is not a constant).
    pub(crate) stack: Vec<Option<Word>>,
    /// Constant 32-byte memory words by offset.
    pub(crate) memory: BTreeMap<u64, Word>,
    /// Whether nothing was called or created before, so that `RETURNDATASIZE` is 0.
    pub(crate) nothing_returned: bool,
    /// Whether no value was sent, so that `CALLVALUE` is 0.
    pub(crate) callvalue_guarded: bool,
}

/// `EntryState` by block PC. There can be 24,000 blocks, each with a full stack, so the words are only written
/// out for the block that is asked for.
pub(crate) struct EntryConstants {
    states: BTreeMap<usize, AbsState>,
    values: Values,
}

impl EntryConstants {
    /// Nothing is known about a block that was not reached.
    pub(crate) fn at(&self, block_pc: usize) -> EntryState {
        let Some(state) = self.states.get(&block_pc) else {
            return EntryState::default();
        };
        let word = |v| self.values.word(v);
        let memory = state.const_mem.iter();
        EntryState {
            stack: state.stack.iter().map(|&v| word(v)).collect(),
            memory: memory
                .filter_map(|(at, v)| Some((u64::from(at), word(v)?)))
                .collect(),
            nothing_returned: state.nothing_returned,
            callvalue_guarded: state.callvalue_guarded,
        }
    }
}

struct Seen {
    block_pc: usize,
    visits: usize,
    /// Join of every state that reached this context.
    joined: AbsState,
    /// Whether `joined` itself (not just the states below it) is explored or queued as precise.
    explored: bool,
    /// Whether it is in `widened`.
    waits: bool,
}

impl Frontier {
    /// For an exploration of up to `max_states`. Fine contexts get a third of them, so that a contract
    /// that has many still gets most of its code explored. States that hold different ones of the
    /// `literals` are never joined.
    pub(super) fn new(
        max_states: usize,
        precise_visits: usize,
        return_pcs: Rc<[u64]>,
        literals: BTreeSet<Word>,
    ) -> Self {
        Self {
            values: Values::new(return_pcs, literals),
            precise_visits,
            precise: VecDeque::new(),
            widened: BTreeMap::new(),
            seen: Vec::new(),
            places: HashMap::default(),
            key: Vec::new(),
            fine_budget: max_states / 3,
            function_budget: 0,
            contexts: HashMap::default(),
        }
    }

    /// Give external functions contexts of their own until `states` were explored, and spare none until then.
    pub(super) fn tell_functions_apart(&mut self, states: usize) {
        self.function_budget = states;
    }

    /// Write the key of the context of `state` to `self.key`. Returns its place in `seen`, or its
    /// precision if it is new.
    ///
    /// Precise contexts that exist keep their states, so every state is covered by the join of its own.
    fn find_context(&mut self, block_pc: usize, state: &AbsState) -> Result<usize, Precision> {
        self.write_key(block_pc, state, Precision::Fine);
        for (precision, limit, function) in [
            (
                Precision::Function,
                MAX_FUNCTION_CONTEXTS_PER_BLOCK,
                state.function,
            ),
            (Precision::Fine, MAX_FINE_CONTEXTS_PER_BLOCK, None),
        ] {
            if precision == Precision::Function && function.is_none() {
                continue;
            }
            // Nothing else differs between the two.
            self.key[KEY_FUNCTION] = function.map_or(0, |pc| pc.get().into());
            if let Some(&place) = self.places.get(self.key.as_slice()) {
                return Ok(place);
            }
            let count = self.contexts.get(&(block_pc, precision));
            let budget = match precision {
                Precision::Function => self.function_budget,
                Precision::Fine | Precision::Coarse => self.fine_budget,
            };
            if budget > 0 && count.is_none_or(|&n| n < limit) {
                return Err(precision);
            }
        }
        self.write_key(block_pc, state, Precision::Coarse);
        let place = self.places.get(self.key.as_slice());
        place.copied().ok_or(Precision::Coarse)
    }

    /// Without the function, see `KEY_FUNCTION`.
    fn write_key(&mut self, block_pc: usize, state: &AbsState, precision: Precision) {
        let (key, values) = (&mut self.key, &self.values);
        key.clear();
        key.push((block_pc as u64) << 1 | u64::from(state.callvalue_guarded));
        key.push(0);

        // One more than the parts say, so that no entry is the 0 that ends a list.
        let entry = |upper: u64, pc: u32| ((upper << 32) | u64::from(pc)) + 1;
        let (limit, is_fine) = match precision {
            Precision::Function | Precision::Fine => (MAX_CALL_STRING, true),
            Precision::Coarse => (MAX_COARSE_CALL_STRING, false),
        };
        // Repeats count: nested calls of one helper must not share a context. The limit bounds recursion. Without one, no call
        // waits twice, so the chain ends by itself. If only a part of it told contexts apart, states with different callers
        // would be joined, and nobody would know where the last call returns to.
        let first = key.len();
        let mut is_whole = true;
        for (depth, &v) in state.stack.iter().rev().enumerate() {
            // Most values are no return address.
            let Some(pc) = values.return_pc(v) else {
                continue;
            };
            let calls = &key[first..];
            if calls.len() >= limit {
                let address = |call: &u64| (call - 1) as u32;
                let is_repeated = |at: usize| {
                    calls[..at]
                        .iter()
                        .any(|call| address(call) == address(&calls[at]))
                };
                let is_recursion = calls.len() == limit && (1..limit).any(is_repeated)
                    || calls.iter().any(|call| address(call) == pc);
                if is_recursion || calls.len() == MAX_CALL_CHAIN {
                    key.truncate(first + limit);
                    is_whole = false;
                    break;
                }
            }
            let depth = if is_fine {
                depth as u64
            } else {
                u32::MAX.into()
            };
            key.push(entry(depth, pc));
        }
        if is_fine && is_whole {
            key.push(entry(state.stack.len() as u64, 0));
        }
        key.push(0);

        let mem_returns = state.mem_returns.iter().take(MAX_MEM_RETS);
        key.extend(mem_returns.map(|(slot, pc)| entry(u64::from(slot), pc)));
        key.push(0);

        if !values.has_literals() {
            return;
        }
        let stack = state.stack.iter().rev();
        let literals = stack.filter_map(|&v| values.literal(v));
        for word in literals.take(MAX_KEY_LITERALS) {
            let (parts, _) = word.as_chunks::<8>();
            key.extend(parts.iter().map(|part| u64::from_be_bytes(*part)));
        }
    }

    /// Enter `block_pc` from the block at `from`.
    pub(super) fn push(&mut self, from: usize, block_pc: usize, state: AbsState) {
        match self.find_context(block_pc, &state) {
            Err(precision) => {
                self.places
                    .insert(self.key.as_slice().into(), self.seen.len());
                self.seen.push(Seen {
                    block_pc,
                    visits: 1,
                    joined: state.clone(),
                    explored: true,
                    waits: false,
                });
                *self.contexts.entry((block_pc, precision)).or_default() += 1;
            }
            Ok(place) => {
                let seen = &mut self.seen[place];
                // Each loop has a jump that does not go forward, so it is enough to look for limits there that last.
                let is_loop = block_pc <= from;
                seen.explored &= !seen.joined.join_from(&state, is_loop, &mut self.values);
                if seen.explored {
                    return;
                }
                seen.visits += 1;
                if seen.visits > self.precise_visits {
                    if !std::mem::replace(&mut seen.waits, true) {
                        self.widened.insert(self.key.as_slice().into(), place);
                    }
                    return;
                }
            }
        }
        self.precise.push_back((block_pc, state));
    }

    /// Enter every block that `edges` of the one at `from` lead to.
    pub(super) fn follow(&mut self, from: usize, edges: &[CfgEdge], state: AbsState) {
        if let Some((last, others)) = edges.split_last() {
            for edge in others {
                self.push(from, edge.target_pc, state.fork());
            }
            self.push(from, last.target_pc, state);
        }
    }

    pub(super) fn pop(&mut self) -> Option<(usize, AbsState)> {
        let is_shared = self.function_budget == 0;
        let budget = if is_shared {
            &mut self.fine_budget
        } else {
            &mut self.function_budget
        };
        *budget = budget.saturating_sub(1);
        if let Some(next) = self.precise.pop_front() {
            return Some(next);
        }
        let (_, place) = self.widened.pop_first()?;
        let seen = &mut self.seen[place];
        seen.explored = true;
        seen.waits = false;
        Some((seen.block_pc, seen.joined.fork()))
    }

    /// Constants every state that reached a block agrees on, over all of its contexts.
    pub(super) fn entry_constants(self) -> EntryConstants {
        let mut states: BTreeMap<usize, AbsState> = BTreeMap::new();
        let values = self.values;
        for seen in self.seen {
            match states.entry(seen.block_pc) {
                Entry::Vacant(slot) => {
                    slot.insert(seen.joined);
                }
                Entry::Occupied(mut slot) => {
                    slot.get_mut().keep_common_words(&seen.joined, &values)
                }
            }
        }
        EntryConstants { states, values }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedLogTopic {
    pub topic0: String,
    pub log_arity: u8,
    pub pc: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CfaResult {
    /// Dynamic `JUMP`/`JUMPI` edges resolved by `RC-CFA`: `from_block_pc -> {target_pc, ...}`.
    pub resolved_dynamic_edges: BTreeMap<usize, BTreeSet<usize>>,
    /// Block PCs where EVERY reaching path from PC 0 has enforced `CALLVALUE == 0`. Paths that were not explored
    /// count, too. There is none if a path can jump to an unknown target without that check.
    pub callvalue_guarded_blocks: BTreeSet<usize>,
    /// Exact `LOG1..LOG4` `topic0` values recovered from `stack[top - 2]` across basic blocks.
    pub resolved_log_topics: Vec<ResolvedLogTopic>,
    /// Number of abstract states explored.
    pub states_explored: usize,
    /// True if the per-contract exploration cap was reached (partial degradation).
    pub hit_state_cap: bool,
}

pub(super) fn is_likely_bitmask(bytes: &[u8; 32]) -> bool {
    let zeros = bytes.iter().filter(|&&b| b == 0x00).count();
    let ffs = bytes.iter().filter(|&&b| b == 0xff).count();
    zeros + ffs >= 28
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entries(map: &SlotMap<u32>) -> Vec<(u16, u32)> {
        map.iter().collect()
    }

    #[test]
    fn a_joined_value_claims_only_what_holds_for_both() {
        let number = AbsVal::from_u64;
        let immutable = |n| AbsVal::DeployConst(number(n).as_word32().unwrap());
        let region = |slot, layout, shows_order| {
            let root = number(slot).as_word32().unwrap();
            AbsVal::Region(Region {
                root,
                layout,
                shows_order,
                position: Position::Start(ValueId::TOP),
                depth: 1,
                offset: UNKNOWN_OFFSET,
                trusts: ValueId::TOP,
            })
        };
        let (map, list) = (Layout::KeyThenSlot, Layout::Array);
        let checked = |limit| AbsVal::Top.at_most(limit);
        let counted = |start, origin| AbsVal::within(start, counted_limit(), start, origin);
        // On two ways that meet, and in a loop.
        for (a, b, ranged, in_loop) in [
            (number(5), number(5), number(5), number(5)),
            (number(5), immutable(5), immutable(5), immutable(5)),
            (
                number(5),
                number(9),
                AbsVal::between(5, 9, 5, Origin::Varying).in_steps_of(4),
                counted(5, Origin::Varying).in_steps_of(4),
            ),
            (
                checked(3),
                checked(8),
                checked(8),
                counted(0, Origin::Checked),
            ),
            (
                checked(3),
                number(8),
                AbsVal::between(0, 8, 0, Origin::Varying),
                counted(0, Origin::Varying),
            ),
            // Too large to count from there.
            (
                checked(3),
                checked(1 << 100),
                checked(1 << 100),
                AbsVal::Top,
            ),
            (
                region(1, map, true),
                region(1, map, false),
                region(1, map, false),
                region(1, map, false),
            ),
            (
                region(1, map, true),
                region(2, map, true),
                AbsVal::Top,
                AbsVal::Top,
            ),
            (
                region(1, map, true),
                region(1, list, true),
                AbsVal::Top,
                AbsVal::Top,
            ),
            (
                region(1, map, true),
                number(1),
                AbsVal::Varying,
                AbsVal::Varying,
            ),
            (AbsVal::Top, number(1), AbsVal::Varying, AbsVal::Varying),
            (
                AbsVal::Top,
                AbsVal::Varying,
                AbsVal::Varying,
                AbsVal::Varying,
            ),
            (AbsVal::Top, AbsVal::CallValue, AbsVal::Top, AbsVal::Top),
        ] {
            for (a, b) in [(a, b), (b, a)] {
                assert_eq!(a.join(b, false), ranged, "{a:?} {b:?}");
                assert_eq!(a.join(b, true), in_loop, "{a:?} {b:?}");
            }
        }
    }

    /// The one that a loop ends with.
    fn counted_limit() -> Limit {
        let joined = Limit::exact(0).join(Limit::exact(1), true);
        joined.expect("a loop may count")
    }

    #[test]
    fn a_joined_address_is_the_hash_only_if_both_are() {
        let [one, two] = [1, 2].map(|n| Values::of_short_push(&[n]).expect("a small number"));
        let start = Position::Start;
        let unknown = start(ValueId::TOP);
        for (a, b, both) in [
            (start(one), start(one), start(one)),
            (start(one), start(two), unknown),
            (start(one), unknown, unknown),
            (start(one), Position::Anywhere, Position::Anywhere),
            (unknown, Position::Anywhere, Position::Anywhere),
            // On one of the ways, the address need not be in the variable.
            (start(one), Position::Unbounded, Position::Unbounded),
            (Position::Anywhere, Position::Unbounded, Position::Unbounded),
        ] {
            let region = |position| {
                AbsVal::Region(Region {
                    root: [7; 32],
                    layout: Layout::KeyThenSlot,
                    shows_order: true,
                    position,
                    depth: 1,
                    offset: UNKNOWN_OFFSET,
                    trusts: ValueId::TOP,
                })
            };
            for (a, b) in [(a, b), (b, a)] {
                for is_loop in [false, true] {
                    let joined = region(a).join(region(b), is_loop);
                    assert_eq!(joined, region(both), "{a:?} {b:?}");
                }
            }
        }
    }

    #[test]
    fn a_range_is_never_upside_down_and_only_an_index_leads_to_an_array() {
        let index = |low, high| AbsVal::between(low, high, 3, Origin::Checked);
        // `x < 5` where `x` is at least 5 cannot hold, so that branch learns nothing.
        for (limit, end) in [(4, 9), (5, 5), (6, 6), (9, 9), (12, 9)] {
            let narrowed = index(5, 9).at_most(limit);
            assert_eq!(narrowed.range(), Some((5, end)), "{limit}");
        }
        // Numbers of two bytes, of which an address in the range chooses one.
        let places = |address: AbsVal, len| {
            let entry = address.entry_of_table(len)?;
            Some((entry.places().collect::<Vec<_>>(), entry.end()))
        };
        let steps = |low, high, start, stride| {
            AbsVal::between(low, high, start, Origin::Masked).in_steps_of(stride)
        };
        assert_eq!(
            places(steps(10, 14, 10, 2), 2),
            Some((vec![10, 12, 14], 16))
        );
        assert_eq!(
            places(steps(10, 15, 10, 2), 2),
            Some((vec![10, 12, 14], 16))
        );
        // The first one is a whole number of steps away from the start, on either side of it.
        assert_eq!(places(steps(11, 20, 3, 5), 4), Some((vec![13, 18], 22)));
        assert_eq!(places(steps(11, 20, 33, 5), 1), Some((vec![13, 18], 19)));
        assert_eq!(places(steps(7, 7, 7, 1), 2), Some((vec![7], 9)));
        assert_eq!(places(steps(7, 7, 6, 5), 2), None);
        // Too long, too large, too many bytes, or only one place.
        assert_eq!(places(steps(0, MAX_JUMP_TABLE + 1, 0, 1), 2), None);
        for len in [0, 5, 32, u64::MAX] {
            assert_eq!(places(steps(10, 14, 10, 2), len), None, "{len}");
        }
        for large in [1 << 32, 1 << 127, u128::MAX - 1, u128::MAX] {
            assert_eq!(places(steps(large, large, large, 1), 2), None, "{large}");
            assert_eq!(places(steps(7, 7, large, 1), 2), None, "{large}");
            assert_eq!(places(steps(7, 7, 7, large), 2), None, "{large}");
        }
        assert_eq!(places(AbsVal::from_u64(7), 2), None);
        // Somebody could store a larger bound, or the number came from a loop.
        assert_eq!(
            places(steps(10, 14, 10, 2).trusting(ValueId::ZERO), 2),
            None
        );
        let varying = AbsVal::between(10, 14, 10, Origin::Varying);
        assert_eq!(places(varying, 2), None);
        // A table of jumps has a limited length, wherever it is in the code.
        let table = |low, high| index(low, high).jump_table();
        assert_eq!(table(0x100, 0x110), Some(0x100..=0x110));
        assert_eq!(table(9000, 9000 + MAX_JUMP_TABLE), Some(9000..=13096));
        assert_eq!(table(9000, 9001 + MAX_JUMP_TABLE), None);
        // The variable of a loop may start anywhere, so it shows neither a table nor where an array starts.
        let slot = AbsVal::from_u64(3);
        let varying = AbsVal::between(5, 9, 3, Origin::Varying);
        assert_eq!(
            (index(5, 9).element_base(), varying.element_base()),
            (slot, varying)
        );
        assert_eq!(varying.jump_table(), None);
        let hash = AbsVal::Const([0x77; 32]);
        // Behind a hash, the slot that it starts at is one of the array.
        for number in [index(5, 9), varying] {
            let element = AbsVal::fold_element(hash, number).expect("an element");
            let slots = element.slots_in_place().expect("a limit");
            assert_eq!((slots.first[31], slots.last[31]), (0x7a, 0x80));
            assert!(!element.may_be_any_slot());
        }
    }

    /// Random operations on indexes and constants, next to every number that they can give.
    #[test]
    fn every_result_is_the_start_and_some_steps() {
        let mut state = 5_u64;
        let mut random = |below: u64| {
            state = state.wrapping_mul(6_364_136_223_846_793_005) + 1;
            (state >> 33) % below
        };
        let number = AbsVal::from_u64;
        let word = |n: u128| word_from(n);
        let hash = [0x77; 32];
        let (mut steps, mut numbered) = (0, 0);
        for _ in 0..20_000 {
            let index = |mask: u64| {
                let claim = AbsVal::Top.masked(number(mask)).expect("a small mask");
                (claim, (0..=u128::from(mask)).collect::<BTreeSet<_>>())
            };
            let (mut claim, mut results) = index([1, 3, 7][random(3) as usize]);
            for _ in 0..1 + random(5) {
                let n = random(7);
                let (other, others) = match random(4) {
                    0 => index([1, 3][random(2) as usize]),
                    _ => (number(n), [n.into()].into()),
                };
                let kind = random(10);
                let apply = |a: u128, b: u128| match kind {
                    0..=2 => a + b,
                    3 | 4 => a * b,
                    5 => a.checked_div(b).unwrap_or(0),
                    6 => a.checked_rem(b).unwrap_or(0),
                    7 => a << b,
                    _ => a >> b,
                };
                let folded = match kind {
                    0..=2 => AbsVal::fold_range(0x01, claim, other),
                    3 | 4 => AbsVal::fold_range(0x02, other, claim),
                    5 => AbsVal::fold_range(0x04, claim, other),
                    6 => claim.remainder(other),
                    7 => AbsVal::fold_range(0x1b, other, claim),
                    8 => AbsVal::fold_range(0x1c, other, claim),
                    _ if n % 2 == 0 => Some(claim.join(other, n % 4 == 0)),
                    _ => Some(claim.at_most(n.into())),
                };
                // No limit may be left in a loop.
                let Some(folded) = folded.filter(|v| !v.is_unknown()) else {
                    break;
                };
                let pairs = results
                    .iter()
                    .flat_map(|&a| others.iter().map(move |&b| (a, b)));
                let next: BTreeSet<u128> = match kind {
                    9 if n % 2 == 0 => results.union(&others).copied().collect(),
                    9 => results.range(..=u128::from(n)).copied().collect(),
                    _ => pairs.map(|(a, b)| apply(a, b)).collect(),
                };
                if next.is_empty() {
                    break;
                }
                (claim, results) = (folded, next);
                let Some(Bounds {
                    low,
                    high,
                    start,
                    stride,
                }) = claim.bounds()
                else {
                    panic!("{claim:?}");
                };
                assert!(start <= low, "{claim:?}");
                for n in &results {
                    let is_in_steps = (n - start).is_multiple_of(stride.max(1));
                    let is_known = (low..=high.number()).contains(n) && is_in_steps;
                    assert!(is_known, "{n} is not in {claim:?}");
                }
                steps += usize::from(stride > 1);
            }
            // The same index into an array at a hash, and what is behind it or in front of it.
            let sub = |a: &Word, b: &Word| fold_binary(0x03, a, b).expect("a word");
            let far = [
                word(9),
                sub(&word(0), &word(9)),
                sub(&word(9), &hash),
                [0x99; 32],
            ];
            let offset = far[random(4) as usize];
            let element = AbsVal::fold_element(AbsVal::Const(hash), claim);
            let moved = element.and_then(|e| AbsVal::fold_element(e, AbsVal::Const(offset)));
            let Some(slots) = moved.and_then(AbsVal::slots_in_place) else {
                continue;
            };
            let reach = AbsVal::Const(sub(&slots.last, &slots.first))
                .range()
                .expect("near")
                .1;
            for &n in &results {
                let slot = [word(n), offset]
                    .iter()
                    .fold(hash, |sum, by| fold_binary(0x01, &sum, by).expect("a word"));
                let behind = AbsVal::Const(sub(&slot, &slots.first))
                    .range()
                    .expect("near")
                    .1;
                assert!(
                    behind <= reach && behind.is_multiple_of(slots.stride),
                    "{slots:?} {n}"
                );
            }
            numbered += usize::from(slots.first[..16] == [0; 16]);
        }
        assert!(steps > 5_000 && numbered > 1_000, "{steps} {numbered}");
    }

    #[test]
    fn elements_of_two_ways_reach_as_far_as_the_farther_one() {
        let elements = |first, reach: Option<u128>, stride| {
            AbsVal::Elements(Elements {
                first: [first; 32],
                reach: reach.map(Number),
                stride: Number(stride),
                trusts: ValueId::TOP,
                is_one_array: true,
            })
        };
        let near = elements(7, Some(8), 4);
        let counted = counted_limit().number();
        for (other, ranged, in_loop) in [
            (near, near, near),
            (
                elements(7, Some(18), 6),
                elements(7, Some(18), 2),
                elements(7, Some(counted), 2),
            ),
            // Too far to count from there.
            (
                elements(7, Some(1 << 100), 4),
                elements(7, Some(1 << 100), 4),
                elements(7, None, 4),
            ),
            (
                elements(7, Some(8), 6),
                elements(7, Some(8), 2),
                elements(7, Some(8), 2),
            ),
            (
                elements(7, None, 4),
                elements(7, None, 4),
                elements(7, None, 4),
            ),
            (elements(8, Some(8), 4), AbsVal::Top, AbsVal::Top),
        ] {
            for (a, b) in [(near, other), (other, near)] {
                assert_eq!(a.join(b, false), ranged, "{other:?}");
                assert_eq!(a.join(b, true), in_loop, "{other:?}");
                assert_eq!(ranged.may_be_any_slot(), ranged.slots_in_place().is_none());
            }
        }
        // Slots next to each other: the first, how far the others are, and whether they are those of one array.
        let slot = |last: u8| {
            let mut word = [7; 32];
            word[31] = last;
            AbsVal::Const(word)
        };
        let known = |value: AbsVal| {
            let slots = value.slots_in_place()?;
            let distance = fold_binary(0x03, &slots.last, &slots.first)?;
            let (reach, _) = AbsVal::Const(distance).range()?;
            Some((
                slots.first[31],
                reach,
                slots.stride,
                !value.may_be_any_slot(),
            ))
        };
        let two = slot(5).join(slot(9), false);
        assert_eq!(known(two), Some((5, 4, 4, false)));
        assert_eq!(slot(9).join(slot(5), false), two);
        assert_eq!(known(two.join(slot(7), false)), Some((5, 4, 2, false)));
        // A loop goes from one to the other. If it goes back, every turn has another first slot.
        let turns = slot(5).join(slot(9), true);
        assert_eq!(known(turns), Some((5, counted, 4, true)));
        assert_eq!(slot(9).join(slot(5), true), AbsVal::Varying);
        // What an array covers is no variable of its own, on whichever way it is found first.
        let array = AbsVal::fold_element(slot(5), AbsVal::Top.at_most(8)).expect("an index");
        for (other, first, reach, is_known) in [
            (slot(7), 5, 8, true),
            (slot(13), 5, 8, true),
            (slot(14), 5, 9, false),
            (slot(4), 4, 9, false),
            (two, 5, 8, true),
        ] {
            for joined in [array.join(other, false), other.join(array, false)] {
                let (at, end, _, is_array) = known(joined).expect("near");
                assert_eq!((at, end, is_array), (first, reach, is_known), "{other:?}");
            }
            assert!(known(turns.join(other, false)).is_some());
        }
        // Behind the last slot is the first one.
        let last = AbsVal::Const([0xff; 32]);
        let to_the_end = AbsVal::fold_element(near, AbsVal::Const([0xf8; 32]));
        assert_eq!(to_the_end, None);
        assert_eq!(AbsVal::fold_element(last, AbsVal::Top.at_most(3)), None);
    }

    /// Everything that a state can know, and the same with one thing changed or forgotten.
    fn states(values: &mut Values) -> (AbsState, Vec<AbsState>) {
        let nowhere = 0..0;
        let mut known = AbsState::at_start();
        known.stack = [1, 2].map(|n| values.id(AbsVal::from_u64(n))).into();
        for (at, n) in [(0x20, 0x30), (0x60, 0x31), (0x100, 7)] {
            let word = values.id(AbsVal::from_u64(n));
            known.store_word(AbsVal::from_u64(at), word, values, &nowhere);
        }
        known.enter_function(0x50);
        assert!(!known.nothing_written);
        known.nothing_written = true;
        let word = values.id(AbsVal::from_u64(8));
        let left = Remains {
            word: values.id(AbsVal::from_u64(9)),
            at: 0x0c,
            from: 0x20,
            to: 0x2c,
        };
        known.remains = Some(left);
        let changes: [&dyn Fn(&mut AbsState); 15] = [
            &|s| s.stack[0] = word,
            &|s| s.stack[1] = ValueId::TOP,
            &|s| s.stack = s.stack[1..].into(),
            &|s| (s.const_mem, s.mem_returns) = (SlotMap::new(), SlotMap::new()),
            &|s| {
                s.const_mem.replace(0x20, 0x40, Some((0x20, word)), 9);
                s.mem_returns.replace(0x20, 0x40, None, 9);
            },
            &|s| s.last_store = Some(word),
            &|s| s.last_store = None,
            &|s| s.remains = Some(Remains { word, ..left }),
            &|s| s.remains = Some(Remains { to: 0x2b, ..left }),
            &|s| s.remains = None,
            &|s| s.last_store_at = Some(0x120),
            &|s| s.last_store_at = None,
            &|s| s.function = NonZeroU32::new(0x51),
            &|s| s.nothing_returned = false,
            &|s| s.nothing_written = false,
        ];
        let changed = changes.map(|change| {
            let mut state = known.clone();
            change(&mut state);
            state
        });
        (known, changed.into())
    }

    #[test]
    fn a_joined_state_knows_only_what_both_know() {
        // 0x30 and 0x31 are return addresses.
        let mut values = Values::new([3 << 48].into(), BTreeSet::new());
        let (known, others) = states(&mut values);
        assert_eq!(known.mem_returns.iter().count(), 2);
        let mut same = known.clone();
        assert!(!same.join_from(&known, true, &mut values));
        for (i, other) in others.iter().enumerate() {
            for (mine, theirs) in [(&known, other), (other, &known)] {
                let mut joined = mine.clone();
                let lost = joined.join_from(theirs, false, &mut values);
                // Another round changes nothing, whichever of the two arrives.
                for state in [mine, theirs] {
                    let mut again = joined.clone();
                    assert!(!again.join_from(state, false, &mut values), "{i}");
                }
                let agree = |known: bool, equal: bool, kept: bool| {
                    assert_eq!(kept, known && equal, "{i}");
                };
                agree(
                    mine.last_store.is_some(),
                    mine.last_store == theirs.last_store,
                    joined.last_store.is_some(),
                );
                agree(
                    mine.last_store_at.is_some(),
                    mine.last_store_at == theirs.last_store_at,
                    joined.last_store_at.is_some(),
                );
                agree(
                    mine.remains.is_some(),
                    mine.remains == theirs.remains,
                    joined.remains.is_some(),
                );
                agree(
                    mine.function.is_some(),
                    mine.function == theirs.function,
                    joined.function.is_some(),
                );
                agree(
                    mine.nothing_returned,
                    theirs.nothing_returned,
                    joined.nothing_returned,
                );
                agree(
                    mine.nothing_written,
                    theirs.nothing_written,
                    joined.nothing_written,
                );
                for (at, word) in mine.const_mem.iter() {
                    let equal = theirs.const_mem.get(at.into()) == Some(word);
                    let kept = joined.const_mem.get(at.into()) == Some(word);
                    assert_eq!(kept, equal, "{i}: {at:#x}");
                }
                for (at, _) in joined.mem_returns.iter() {
                    let word = joined.const_mem.get(at.into()).expect("still known");
                    assert!(!word.is_unknown(), "{i}: {at:#x}");
                }
                // What is lost is all that has to be explored again.
                let knows_less = !std::ptr::eq(mine, &known);
                let forgot = [1, 2, 3, 6, 9, 11, 13, 14].contains(&i);
                assert_eq!(lost, !(knows_less && forgot), "{i}");
            }
        }
    }

    /// Random stores at places that overlap, next to a memory that knows which bytes are still those of a constant.
    #[test]
    fn what_is_left_of_a_constant_is_in_memory() {
        let mut random = 1_u64;
        let mut random = |below: u64| {
            random = random.wrapping_mul(6_364_136_223_846_793_005) + 1;
            (random >> 33) % below
        };
        let nowhere = 0..0;
        let (mut checked, mut cut) = (0, 0);
        for _ in 0..500 {
            let mut values = Values::new([].into(), BTreeSet::new());
            let mut state = AbsState::at_start();
            let mut memory = [Some(0_u8); 0x100];
            for _ in 0..10 {
                let places = [0, 0x0c, 0x14, 0x1c, 0x20, 0x28, 0x34, 0x40, 0x60];
                let at = places[usize::try_from(random(9)).unwrap()];
                let offset = AbsVal::from_u64(at);
                let at = usize::try_from(at).unwrap();
                let first = u8::try_from(random(200)).unwrap();
                let word: Word = std::array::from_fn(|i| first + u8::try_from(i).unwrap());
                let end = match random(6) {
                    0 | 1 => {
                        let word = values.id(AbsVal::Const(word));
                        state.store_word(offset, word, &values, &nowhere);
                        at + 0x20
                    }
                    2 | 3 => {
                        state.store_word(offset, ValueId::TOP, &values, &nowhere);
                        at + 0x20
                    }
                    4 => {
                        state.clobber_memory(offset, AbsVal::from_u64(1), &nowhere);
                        at + 1
                    }
                    _ => {
                        // One byte at one of eight places.
                        let low = u128::try_from(at).unwrap();
                        let offset = AbsVal::between(low, low + 7, low, Origin::Checked);
                        state.clobber_memory(offset, AbsVal::from_u64(1), &nowhere);
                        at + 8
                    }
                };
                memory[at..end].fill(None);
                if state.last_store.is_some() {
                    memory[at..end].copy_from_slice(&word.map(Some));
                }
                let left = state.bytes_left(&values);
                cut += usize::from(!left.is_empty());
                for (at, byte) in left {
                    assert_eq!(memory[at], Some(byte), "{at:#x}");
                    checked += 1;
                }
            }
        }
        assert!(cut > 500 && checked > 5_000, "{cut} {checked}");
    }

    #[test]
    fn low_words_are_kept_when_memory_is_full() {
        let mut random = 1_u64;
        let mut random = |below: u64| {
            random = random.wrapping_mul(6_364_136_223_846_793_005) + 1;
            (random >> 33) % below
        };
        let (mut forgotten, mut returns) = (0, 0);
        for _ in 0..40 {
            // 0x30 and 0x31 are return addresses.
            let mut values = Values::new([3 << 48].into(), BTreeSet::new());
            let mut state = AbsState::new();
            // Every word that was written, without a limit.
            let mut written = BTreeMap::new();
            for _ in 0..600 {
                let at = 0x20 * random(300) + if random(20) == 0 { random(32) } else { 0 };
                written.retain(|&word: &u64, _| word.abs_diff(at) >= 0x20);
                let value = match random(10) {
                    0 => AbsVal::Top,
                    n => AbsVal::from_u64(0x28 + n),
                };
                let id = values.id(value);
                state.store_word(AbsVal::from_u64(at), id, &values, &(0..0));
                if !value.is_unknown() {
                    written.insert(at, id);
                    let lower = written.range(..at).count();
                    let is_known = state.const_mem.get(at) == Some(id);
                    assert!(is_known || lower >= MAX_CONST_MEM_ENTRIES, "{at:#x}");
                }
                let known: Vec<_> = state.const_mem.iter().collect();
                assert!(known.len() <= MAX_CONST_MEM_ENTRIES);
                assert!(known.is_sorted_by_key(|e| e.0));
                for (at, id) in &known {
                    assert_eq!(written.get(&u64::from(*at)), Some(id), "{at:#x}");
                }
                forgotten += usize::from(known.len() < written.len());
                let is_return = |id| matches!(values.get(id).as_u64(), Some(0x30 | 0x31));
                let expected = known.iter().filter(|e| is_return(e.1)).map(|e| e.0);
                let found: Vec<_> = state.mem_returns.iter().map(|e| e.0).collect();
                assert_eq!(found, expected.collect::<Vec<_>>());
                returns += found.len();
            }
        }
        assert!(forgotten > 1_000 && returns > 1_000);
    }

    #[test]
    fn a_block_is_entered_with_the_constants_of_all_contexts() {
        let word = |n: u64| AbsVal::from_u64(n).as_word32().unwrap();
        let number = AbsVal::from_u64;
        // Equal, equal but for this deployment, different, and unknown in one.
        let immutable = AbsVal::DeployConst(word(2));
        let contexts = [
            [number(1), immutable, number(3), number(4)],
            [number(1), number(2), number(5), AbsVal::Top],
        ];
        for order in [[0, 1], [1, 0]] {
            let return_pcs = super::super::values::return_pcs(&BTreeSet::new());
            let mut frontier = Frontier::new(100, 3, return_pcs, BTreeSet::new());
            for i in order {
                let mut state = AbsState::at_start();
                state.callvalue_guarded = i == 1;
                // One stack is deeper, and they are aligned at the top.
                state.stack = vec![ValueId::ZERO; i];
                for (at, value) in (0..).step_by(0x20).zip(contexts[i]) {
                    let id = frontier.values.id(value);
                    state.stack.push(id);
                    state.store_word(number(at), id, &frontier.values, &(0..0));
                }
                frontier.push(0, 1, state);
            }
            let entry = &frontier.entry_constants().at(1);
            assert_eq!(entry.stack, [Some(word(1)), Some(word(2)), None, None]);
            let memory = [(0, word(1)), (0x20, word(2))];
            assert_eq!(entry.memory, BTreeMap::from(memory));
        }
    }

    #[test]
    fn a_block_is_entered_without_a_value_only_if_every_context_says_so() {
        let known = |guarded: &[bool]| {
            let return_pcs = super::super::values::return_pcs(&BTreeSet::new());
            let mut frontier = Frontier::new(100, 3, return_pcs, BTreeSet::new());
            for &guarded in guarded {
                let mut state = AbsState::at_start();
                state.callvalue_guarded = guarded;
                frontier.push(0, 1, state);
            }
            frontier.entry_constants().at(1).callvalue_guarded
        };
        assert!(known(&[true]));
        assert!(known(&[true, true]));
        for guarded in [[true, false], [false, true], [false, false]] {
            assert!(!known(&guarded), "{guarded:?}");
        }
    }

    #[test]
    fn a_block_is_entered_with_no_return_data_only_if_every_context_says_so() {
        let known = |called: &[bool]| {
            let return_pcs = super::super::values::return_pcs(&BTreeSet::new());
            let mut frontier = Frontier::new(100, 3, return_pcs, BTreeSet::new());
            for (i, called) in called.iter().enumerate() {
                let mut state = AbsState::at_start();
                state.nothing_returned = !called;
                // Two contexts.
                state.callvalue_guarded = i % 2 == 1;
                frontier.push(0, 1, state);
            }
            frontier.entry_constants().at(1).nothing_returned
        };
        assert!(known(&[false, false, false]));
        for called in [
            [true, false, false],
            [false, true, false],
            [false, false, true],
        ] {
            assert!(!known(&called), "{called:?}");
        }
    }

    #[test]
    fn a_write_replaces_what_it_overlaps_and_leaves_copies_alone() {
        let mut map = SlotMap::new();
        for slot in [0x40, 0, 0x20] {
            map.replace(slot, slot + 32, Some((slot as u16, 1)), 4);
        }
        assert_eq!(entries(&map), [(0, 1), (0x20, 1), (0x40, 1)]);
        let copy = map.clone();
        // Over the same word, while the list is shared and while it is not.
        map.replace(0x20, 0x40, Some((0x20, 2)), 4);
        map.replace(0x20, 0x40, Some((0x20, 3)), 4);
        assert_eq!(entries(&map), [(0, 1), (0x20, 3), (0x40, 1)]);
        // Over parts of two words.
        map.replace(0x10, 0x30, Some((0x2f, 4)), 4);
        assert_eq!(entries(&map), [(0, 1), (0x2f, 4), (0x40, 1)]);
        map.replace(0, 0x41, None, 4);
        assert_eq!(entries(&map), []);
        assert_eq!(entries(&copy), [(0, 1), (0x20, 1), (0x40, 1)]);
    }

    #[test]
    fn a_full_map_only_adds_words_in_front_of_others() {
        let mut map = SlotMap::new();
        for slot in [0, 0x20, 0x40] {
            map.replace(slot, slot + 32, Some((slot as u16, 1)), 2);
        }
        assert_eq!(entries(&map), [(0, 1), (0x20, 1)]);
        map.replace(0x20, 0x40, Some((0x20, 2)), 2);
        assert_eq!(entries(&map), [(0, 1), (0x20, 2)]);
        // The overlapped word goes even if its successor does not fit.
        map.replace(0x20, 0x40, Some((0x21, 3)), 1);
        assert_eq!(entries(&map), [(0, 1)]);
        map.replace(0x40, 0x60, Some((0x40, 4)), 2);
        map.replace(0x20, 0x40, Some((0x20, 5)), 2);
        assert_eq!(entries(&map), [(0, 1), (0x20, 5)]);
    }
}
