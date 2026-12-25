use super::word::{Word, fold_binary};
use serde::{Deserialize, Serialize};
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::rc::Rc;

/// solc's nested ABI encoders alone put nine return addresses on the stack.
pub(super) const MAX_CALL_STRING: usize = 12;
const MAX_COARSE_CALL_STRING: usize = 8;
/// A loop that pushes a word per turn enters its blocks in a new context every time.
const MAX_FINE_CONTEXTS_PER_BLOCK: usize = 128;
const MAX_KEY_LITERALS: usize = 2;
pub(super) const MAX_MEM_RETS: usize = 4;
/// Known memory words tracked per state (4 KiB). Copy and join cost on diverging states is linear in
/// this, and every selector may explore thousands of states on hostile bytecode.
const MAX_CONST_MEM_ENTRIES: usize = 128;
const MAX_CONST_MEM_OFFSET: u64 = 0x4000;

/// Abstract value tracked on the operand stack and constant-offset static memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum AbsVal {
    /// Exact 256-bit constant (big-endian 32 bytes). Also carries whether it is a valid JUMPDEST.
    Const([u8; 32]),
    /// Constant derived from a solc `immutable`: exact in this deployment, but a constructor
    /// parameter at source level. Usable as a jump target, topic, or offset; never prunes a branch.
    DeployConst([u8; 32]),
    /// Symbolic `CALLVALUE` value (for tracking `CALLVALUE == 0` guards across ops).
    CallValue,
    /// Logical negation `ISZERO(CALLVALUE)` (true iff `msg.value == 0`).
    CallValueIsZero,
    /// Storage address derived by hashing: some slot of the variable declared at a constant slot.
    Region(Region),
    /// Number between two bounds, both inclusive.
    ///
    /// Below 2^128, so it is an index or an amount and not a storage address that was hashed.
    Range(Range),
    /// Unknown like `Top`, but one of the values was a constant, or it was computed from such a value.
    /// The variable of a loop over slots looks like this, and it is not an index that starts at zero.
    Varying,
    /// Unknown / widened value.
    Top,
}

/// Unaligned, so that `AbsVal` is no larger than a word and its tag: states hold hundreds of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(Rust, packed)]
pub(super) struct Number(u128);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct Range {
    low: Number,
    high: Number,
    /// Whether nothing else was known about the number, so that it is an index from zero. The variable
    /// of a loop may start anywhere in the range.
    is_index: bool,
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Layout {
    /// Solidity dynamic array, `bytes`, or `string`: `keccak256(slot)`.
    Array,
    /// Solidity mapping: `keccak256(key . slot)`.
    KeyThenSlot,
    /// Vyper mapping: `keccak256(slot . key)`.
    SlotThenKey,
    /// Array in place at a slot that is a hash itself, as in an ERC-7201 struct: `slot + index`. `Range`
    /// does the same for slots that a compiler numbered.
    InPlace,
}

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
}

impl OrderEvidence {
    /// Only addresses count, because contracts hash a constant next to an unknown word for many other
    /// reasons, such as `keccak256(abi.encode(1, x))`.
    pub(super) fn observe(&mut self, address: AbsVal) {
        let AbsVal::Region(r) = address else {
            return;
        };
        match r.layout {
            Layout::Array | Layout::InPlace => {}
            _ if !r.shows_order => self.ambiguous = true,
            Layout::KeyThenSlot => self.key_first = true,
            Layout::SlotThenKey => self.slot_first = true,
        }
    }

    /// The order to analyze the contract in again, if that can change anything. One compiler produced
    /// all of it.
    ///
    /// A constant key next to a slot that is not known looks like Vyper, but nothing in Vyper looks like
    /// Solidity. So one mapping in Solidity's order settles it, and Vyper's order takes unanimity.
    pub(super) fn conclusion(self) -> Option<HashOrder> {
        match (self.key_first, self.slot_first) {
            (true, true) => Some(HashOrder::KeyFirst),
            (false, true) if self.ambiguous => Some(HashOrder::SlotFirst),
            _ => None,
        }
    }
}

/// A persistent storage access whose declared slot is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct StorageAccess {
    pub(crate) slot: Word,
    pub(crate) is_mapping: bool,
    pub(crate) is_write: bool,
}

impl StorageAccess {
    pub(super) fn new(address: AbsVal, is_write: bool) -> Option<Self> {
        let (slot, is_mapping) = match address {
            AbsVal::Region(r) => {
                let is_mapping = matches!(r.layout, Layout::KeyThenSlot | Layout::SlotThenKey);
                (r.root, is_mapping)
            }
            // An element of an array in place, which starts at the lowest possible address.
            AbsVal::Range(r) if r.is_index => (word_from(r.low.0), false),
            _ => (address.as_word32()?, false),
        };
        Some(Self {
            slot,
            is_mapping,
            is_write,
        })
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

    /// The most precise value covering both operands, among numbers only if they may form a `range`.
    fn join(self, other: Self, range: bool) -> Self {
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
            // They differ in this only.
            let shows_order = false;
            return AbsVal::Region(Region { shows_order, ..a });
        }
        if range && let (Some(a), Some(b)) = (self.range(), other.range()) {
            let is_index = |v: Self| matches!(v, AbsVal::Range(r) if r.is_index);
            let is_index = is_index(self) && is_index(other);
            return AbsVal::between(a.0.min(b.0), a.1.max(b.1), is_index);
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
            AbsVal::Range(r) => !r.is_index,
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

    /// Whether this is a constant that a compiler may have numbered a variable with. A variable behind
    /// a huge array, as in Vyper's gauges, does not fit into 64 bits.
    fn is_declared_slot(&self) -> bool {
        self.as_word32().is_some() && self.range().is_some()
    }

    fn between(low: u128, high: u128, is_index: bool) -> Self {
        let (low, high) = (Number(low), Number(high));
        AbsVal::Range(Range {
            low,
            high,
            is_index,
        })
    }

    /// The same number when it is known not to exceed `limit`.
    pub(super) fn at_most(self, limit: u128) -> Self {
        let (low, high) = match self {
            AbsVal::Top | AbsVal::Varying => (0, limit),
            AbsVal::Range(r) => (r.low.0, limit.min(r.high.0)),
            _ => return self,
        };
        if low <= high {
            AbsVal::between(low, high, !self.is_varying())
        } else {
            // This branch is never taken.
            self
        }
    }

    /// Arithmetic on numbers of which at least one is only known to be in a range. `a` is the top of
    /// the stack. Every operation here is monotonic, so the bounds of the operands give the result's.
    pub(super) fn fold_range(op: u8, a: Self, b: Self) -> Option<Self> {
        let is_index = !a.is_varying() && !b.is_varying();
        let (a, b) = (a.range()?, b.range()?);
        let power = |n: u128| 1u128.checked_shl(u32::try_from(n).ok()?);
        let (low, high) = match op {
            0x01 => (a.0.checked_add(b.0)?, a.1.checked_add(b.1)?),
            0x02 => (a.0.checked_mul(b.0)?, a.1.checked_mul(b.1)?),
            0x1b => (b.0.checked_mul(power(a.0)?)?, b.1.checked_mul(power(a.1)?)?),
            // A larger divisor or shift distance gives a smaller result.
            0x04 => (a.0.checked_div(b.1)?, a.1.checked_div(b.0)?),
            0x1c => (b.0 / power(a.1)?, b.1 / power(a.0)?),
            _ => return None,
        };
        Some(AbsVal::between(low, high, is_index))
    }

    /// Sum of an index, or the offset of a member, and a slot that is a hash.
    pub(super) fn fold_element(a: Self, b: Self) -> Option<Self> {
        // `n - 1` is the sum of `n` and a word that starts with ones.
        let is_hash = |w: &Word| w[..8] != [0; 8] && w[..8] != [0xff; 8];
        let base = |v: Self, other: Self| match v {
            AbsVal::Region(r) if r.layout == Layout::InPlace => Some(r.root),
            _ => v
                .as_word32()
                .filter(|w| is_hash(w) && matches!(other, AbsVal::Range(r) if r.is_index)),
        };
        let (base, offset) = match base(a, b) {
            Some(slot) => (slot, b),
            None => (base(b, a)?, a),
        };
        let offset = match offset {
            AbsVal::Range(r) => word_from(r.low.0),
            _ => offset.as_word32()?,
        };
        Some(AbsVal::Region(Region {
            root: fold_binary(0x01, &base, &offset)?,
            layout: Layout::InPlace,
            shows_order: false,
        }))
    }

    /// The slot an array in place starts at, if this is the address of one of its elements. An index
    /// alone, with no slot added to it, may be any number that is hashed next to another one.
    fn element_base(self) -> Self {
        match self {
            AbsVal::Range(r) if r.is_index && r.low.0 > 0 => AbsVal::Const(word_from(r.low.0)),
            AbsVal::Region(r) if r.layout == Layout::InPlace => AbsVal::Const(r.root),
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Precision {
    /// Up to `MAX_CALL_STRING` return PCs, their depths, and the depth of the stack.
    Fine,
    /// Up to `MAX_COARSE_CALL_STRING` return PCs. Recursive functions combine a few return PCs and
    /// depths to more fine contexts with every level, and would use up the whole budget.
    Coarse,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct CfaContextKey {
    pub(super) block_pc: usize,
    /// Whether every path represented by this state already enforced `CALLVALUE == 0`.
    /// Kept in the key so guarded and unguarded paths to the same block are never merged
    /// (which would otherwise let a guarded path mask an unguarded one and misclassify a block).
    pub(super) callvalue_guarded: bool,
    /// Active return-PC `JUMPDEST` constants currently on the operand stack `(depth, target_pc)`
    /// (top-most first), and then the depth of the stack with target 0. The depth is in the upper half
    /// of each number, because these keys are hashed for every state, and all ones if it is `Coarse`.
    ///
    /// Joined stacks are aligned at the top, so what is below is lost unless it is equally deep in
    /// both. Vyper 0.2 saves the variables of a caller, one of which is its return PC, in a loop that
    /// pushes one word per turn.
    pub(super) call_string: Vec<u64>,
    /// Active return-PC `JUMPDEST` constants stored in Vyper static memory slots `(slot, target_pc)`.
    pub(super) mem_rets: Vec<(u64, usize)>,
    /// Distinguished literals on the operand stack (top-most first).
    literals: Vec<Word>,
}

/// Memory offsets in ascending order, copy-on-write so cloning a state on a CFG edge is O(1).
/// A flat vector keeps the unavoidable copies and joins of hostile, diverging maps a linear scan.
#[derive(Debug, Clone)]
pub(super) struct SlotMap<T>(Rc<Vec<(u64, T)>>);

impl<T: Copy + PartialEq> SlotMap<T> {
    fn new() -> Self {
        Self(Rc::new(Vec::new()))
    }

    pub(super) fn get(&self, slot: u64) -> Option<T> {
        let idx = self.0.binary_search_by_key(&slot, |e| e.0).ok()?;
        Some(self.0[idx].1)
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (u64, T)> {
        self.0.iter().copied()
    }

    fn insert(&mut self, slot: u64, value: T) {
        match self.0.binary_search_by_key(&slot, |e| e.0) {
            Ok(idx) if self.0[idx].1 == value => {}
            Ok(idx) => Rc::make_mut(&mut self.0)[idx].1 = value,
            Err(idx) => {
                // Explored states are kept, so they must not carry spare capacity.
                let mut entries = Vec::with_capacity(self.0.len() + 1);
                entries.extend_from_slice(&self.0[..idx]);
                entries.push((slot, value));
                entries.extend_from_slice(&self.0[idx..]);
                self.0 = Rc::new(entries);
            }
        }
    }

    fn remove_range(&mut self, start: u64, end: u64) {
        let from = self.0.partition_point(|e| e.0 < start);
        let to = self.0.partition_point(|e| e.0 < end);
        if from < to {
            Rc::make_mut(&mut self.0).drain(from..to);
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct AbsState {
    pub(super) stack: Vec<AbsVal>,
    /// Known 32-byte memory words by offset; an absent offset is unknown (`Top` is never stored).
    pub(super) const_mem: SlotMap<AbsVal>,
    /// Slots in `const_mem` whose value is a valid return-PC `JUMPDEST`, kept in sync on every
    /// write so context-key construction never has to rescan all `const_mem` entries.
    mem_returns: SlotMap<usize>,
    /// The word stored last, if it is a constant or a storage address, and nothing else was written to
    /// memory since.
    last_store: Option<AbsVal>,
    /// True if all paths reaching this state have already enforced `CALLVALUE == 0`.
    pub(super) callvalue_guarded: bool,
}

impl AbsState {
    pub(super) fn new() -> Self {
        Self {
            stack: Vec::with_capacity(32),
            const_mem: SlotMap::new(),
            mem_returns: SlotMap::new(),
            last_store: None,
            callvalue_guarded: false,
        }
    }

    /// Widen `self` to cover `other` as well; returns whether anything was lost. Different numbers
    /// become a range, or unknown without `ranges`.
    pub(super) fn join_from(&mut self, other: &Self, ranges: bool) -> bool {
        let mut changed = join_stack(&mut self.stack, &other.stack, ranges);
        if self.last_store.is_some() && self.last_store != other.last_store {
            self.last_store = None;
            changed = true;
        }
        if Rc::ptr_eq(&self.const_mem.0, &other.const_mem.0) {
            return changed;
        }
        let mut theirs = other.const_mem.0.iter().peekable();
        let mut joined_word = |slot: u64, mine: AbsVal| {
            while theirs.next_if(|e| e.0 < slot).is_some() {}
            let word = theirs.next_if(|e| e.0 == slot)?.1.join(mine, ranges);
            (!word.is_unknown()).then_some((slot, word))
        };
        let joined: Vec<_> = self
            .const_mem
            .0
            .iter()
            .filter_map(|&(slot, mine)| joined_word(slot, mine))
            .collect();
        if joined != *self.const_mem.0 {
            self.const_mem = SlotMap(Rc::new(joined));
            let returns = self.mem_returns.0.iter().copied();
            let kept = returns.filter(|e| self.const_mem.get(e.0).is_some());
            self.mem_returns = SlotMap(Rc::new(kept.collect()));
            changed = true;
        }
        changed
    }

    /// Forget every tracked word overlapping `[offset, offset + len)`. An unknown length reaches
    /// to the end of memory; an unknown offset may alias anything.
    pub(super) fn clobber_memory(&mut self, offset: AbsVal, len: AbsVal) {
        if len.as_u64() == Some(0) {
            return;
        }
        self.last_store = None;
        let (start, end) = match offset.range() {
            Some((low, high)) => {
                // An offset beyond `u64` cannot alias a tracked slot.
                let Ok(low) = u64::try_from(low) else { return };
                let high = u64::try_from(high).unwrap_or(u64::MAX);
                let end = len.as_u64().map_or(u64::MAX, |l| high.saturating_add(l));
                (low.saturating_sub(31), end)
            }
            None if offset.as_word32().is_some() => return,
            None => (0, u64::MAX),
        };
        self.const_mem.remove_range(start, end);
        self.mem_returns.remove_range(start, end);
    }

    /// `KECCAK256(offset, len)` as a storage address. An inner region wins over a constant because
    /// a nested access hashes the outer address where the declared slot would be.
    pub(super) fn hash_region(
        &self,
        offset: AbsVal,
        len: AbsVal,
        order: HashOrder,
        is_namespaced: impl Fn(&Word) -> bool,
    ) -> Option<Region> {
        let at = |by: u64| self.const_mem.get(offset.as_u64()?.checked_add(by)?);
        let root = |word: Option<AbsVal>, layout: Layout, shows_order: bool| {
            Some(Region {
                root: word?.as_word32()?,
                layout,
                shows_order,
            })
        };
        let nested = |word: Option<AbsVal>| match word {
            Some(AbsVal::Region(r)) if r.layout != Layout::InPlace => Some(r),
            _ => None,
        };
        let is_slot =
            |w: &AbsVal| w.is_declared_slot() || w.as_word32().is_some_and(|w| is_namespaced(&w));
        let first = at(0);
        match len.as_u64() {
            Some(0x20) => {
                let slot = first.map(AbsVal::element_base);
                nested(first).or_else(|| root(slot, Layout::Array, false))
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
                let may_be_vyper = order == HashOrder::Unknown && is_short(first);
                let is_key = |w: &AbsVal| may_be_vyper && !is_slot(w);
                // A hash that is ambiguous itself may be the address of an outer Vyper mapping.
                let may_be_slot = is_short(first) || nested(first).is_some_and(|r| !r.shows_order);
                nested(second)
                    .filter(|r| r.layout != Layout::SlotThenKey)
                    .or_else(|| nested(first).filter(|r| r.layout == Layout::SlotThenKey))
                    .or_else(|| {
                        let slot = second.map(AbsVal::element_base).filter(|w| !is_key(w));
                        root(slot, Layout::KeyThenSlot, !may_be_slot)
                    })
                    .or_else(|| {
                        let slot = first.filter(|_| may_be_vyper);
                        root(slot, Layout::SlotThenKey, true)
                    })
            }
            // Several whole words are the `abi.encode` of a custom address scheme.
            Some(len) if len < 0x20 || len % 0x20 == 0 => None,
            // Vyper hashes a string on its own, and then the slot with that hash.
            _ if order == HashOrder::SlotFirst => None,
            // A `string` or `bytes` key has any length, and solc stores the slot last, right behind
            // it. A zero may also be what terminates a copied string that is hashed on its own.
            length => nested(self.last_store).or_else(|| {
                let slot = self.last_store.map(AbsVal::element_base).filter(is_slot);
                root(slot, Layout::KeyThenSlot, false)
                    .filter(|r| length.is_some() || r.root != [0; 32])
            }),
        }
    }

    /// `MSTORE(offset, value)`: forget what the word overlaps, then track it when possible.
    pub(super) fn store_word(
        &mut self,
        offset: AbsVal,
        value: AbsVal,
        valid_jumpdests: &BTreeSet<usize>,
    ) {
        self.clobber_memory(offset, AbsVal::from_u64(32));
        let is_address = matches!(value, AbsVal::Region(_));
        self.last_store = (is_address || value.as_word32().is_some()).then_some(value);
        let Some(slot) = offset.as_u64().filter(|&o| o <= MAX_CONST_MEM_OFFSET) else {
            return;
        };
        if value.is_unknown() || self.const_mem.0.len() >= MAX_CONST_MEM_ENTRIES {
            return;
        }
        if let Some(pc) = mem_return_pc(&value, valid_jumpdests) {
            self.mem_returns.insert(slot, pc);
        }
        self.const_mem.insert(slot, value);
    }
}

/// Widen `stack` to cover `other` as well; returns whether anything was lost. Stacks align at the
/// top, and a dropped bottom item reads back as `Top` through stack underflow.
fn join_stack(stack: &mut Vec<AbsVal>, other: &[AbsVal], ranges: bool) -> bool {
    let extra = stack.len().saturating_sub(other.len());
    stack.drain(..extra);
    let mut changed = extra > 0;
    for (mine, theirs) in stack.iter_mut().rev().zip(other.iter().rev()) {
        let joined = mine.join(*theirs, ranges);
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
pub(super) struct Frontier<'a> {
    precise_visits: usize,
    valid_jumpdests: &'a BTreeSet<usize>,
    /// States that hold different ones of these words are never joined.
    literals: BTreeSet<Word>,
    precise: VecDeque<(usize, AbsState)>,
    widened: BTreeSet<CfaContextKey>,
    seen: HashMap<CfaContextKey, Seen>,
    /// States that may still be explored before new contexts become `Coarse`.
    fine_budget: usize,
    /// Number of `Fine` contexts by block PC.
    fine_contexts: HashMap<usize, usize>,
}

/// What holds whenever a block is entered.
#[derive(Debug, Default)]
pub(crate) struct EntryState {
    /// Constant stack words, bottom to top (`None` is not a constant).
    pub(crate) stack: Vec<Option<Word>>,
    /// Constant 32-byte memory words by offset.
    pub(crate) memory: BTreeMap<u64, Word>,
}

/// `EntryState` by block PC.
pub(crate) type EntryConstants = BTreeMap<usize, EntryState>;

struct Seen {
    visits: usize,
    /// Join of every state that reached this context.
    joined: AbsState,
    /// Whether `joined` itself (not just the states below it) is explored or queued as precise.
    explored: bool,
}

impl<'a> Frontier<'a> {
    /// For an exploration of up to `max_states`. Fine contexts get a third of them, so that a contract
    /// that has many still gets most of its code explored.
    pub(super) fn new(
        max_states: usize,
        precise_visits: usize,
        valid_jumpdests: &'a BTreeSet<usize>,
        literals: BTreeSet<Word>,
    ) -> Self {
        Self {
            precise_visits,
            valid_jumpdests,
            literals,
            precise: VecDeque::new(),
            widened: BTreeSet::new(),
            seen: HashMap::new(),
            fine_budget: max_states / 3,
            fine_contexts: HashMap::new(),
        }
    }

    /// The context of `state`. Fine ones that exist keep their states, so every state is covered by the
    /// join of its own context.
    fn context(&self, block_pc: usize, state: &AbsState) -> (CfaContextKey, Precision) {
        let (jumpdests, literals) = (self.valid_jumpdests, &self.literals);
        let key = |precision| {
            let key = build_context_key(block_pc, state, jumpdests, literals, precision);
            (key, precision)
        };
        let fine = key(Precision::Fine);
        let count = self.fine_contexts.get(&block_pc);
        let is_open =
            self.fine_budget > 0 && count.is_none_or(|&n| n < MAX_FINE_CONTEXTS_PER_BLOCK);
        if is_open || self.seen.contains_key(&fine.0) {
            fine
        } else {
            key(Precision::Coarse)
        }
    }

    /// Enter `block_pc` from the block at `from`.
    pub(super) fn push(&mut self, from: usize, block_pc: usize, mut state: AbsState) {
        state.stack.shrink_to_fit();
        let (key, precision) = self.context(block_pc, &state);
        if let Some(seen) = self.seen.get_mut(&key) {
            // A loop could extend a range on every turn. Each one has a jump that does not go forward,
            // so it is enough to give up there.
            let ranges = block_pc > from || seen.visits < self.precise_visits;
            seen.explored &= !seen.joined.join_from(&state, ranges);
            if seen.explored {
                return;
            }
            seen.visits += 1;
            if seen.visits > self.precise_visits {
                self.widened.insert(key);
                return;
            }
        } else {
            let first = Seen {
                visits: 1,
                joined: state.clone(),
                explored: true,
            };
            self.seen.insert(key, first);
            if precision == Precision::Fine {
                *self.fine_contexts.entry(block_pc).or_default() += 1;
            }
        }
        self.precise.push_back((block_pc, state));
    }

    pub(super) fn pop(&mut self) -> Option<(usize, AbsState)> {
        self.fine_budget = self.fine_budget.saturating_sub(1);
        if let Some(next) = self.precise.pop_front() {
            return Some(next);
        }
        let key = self.widened.pop_first()?;
        let seen = self.seen.get_mut(&key)?;
        seen.explored = true;
        Some((key.block_pc, seen.joined.clone()))
    }

    /// Constants every state that reached a block agrees on, over all of its contexts.
    pub(super) fn entry_constants(self) -> EntryConstants {
        let mut states: BTreeMap<usize, AbsState> = BTreeMap::new();
        for (key, seen) in self.seen {
            match states.entry(key.block_pc) {
                Entry::Vacant(slot) => {
                    slot.insert(seen.joined);
                }
                Entry::Occupied(mut slot) => {
                    slot.get_mut().join_from(&seen.joined, false);
                }
            }
        }
        let constants = |state: AbsState| EntryState {
            stack: state.stack.iter().map(AbsVal::as_word32).collect(),
            memory: {
                let words = state.const_mem.iter();
                words
                    .filter_map(|(at, v)| Some((at, v.as_word32()?)))
                    .collect()
            },
        };
        let blocks = states.into_iter();
        blocks.map(|(pc, state)| (pc, constants(state))).collect()
    }
}

/// Returns `Some(pc)` when `val` is a `JUMPDEST` constant that can act as a return PC.
fn mem_return_pc(val: &AbsVal, valid_jumpdests: &BTreeSet<usize>) -> Option<usize> {
    let pc = val.as_usize()?;
    if pc > 0x04 && !matches!(pc, 0x20 | 0x40 | 0x60 | 0x80) && valid_jumpdests.contains(&pc) {
        Some(pc)
    } else {
        None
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
    /// Block PCs where EVERY reaching path from PC 0 has enforced `CALLVALUE == 0`.
    pub callvalue_guarded_blocks: BTreeSet<usize>,
    /// Exact `LOG1..LOG4` `topic0` values recovered from `stack[top - 2]` across basic blocks.
    pub resolved_log_topics: Vec<ResolvedLogTopic>,
    /// Number of abstract states explored.
    pub states_explored: usize,
    /// True if the per-contract exploration cap was reached (partial degradation).
    pub hit_state_cap: bool,
}

fn build_context_key(
    block_pc: usize,
    state: &AbsState,
    valid_jumpdests: &BTreeSet<usize>,
    literals: &BTreeSet<Word>,
    precision: Precision,
) -> CfaContextKey {
    let limit = match precision {
        Precision::Fine => MAX_CALL_STRING,
        Precision::Coarse => MAX_COARSE_CALL_STRING,
    };
    let entry = |depth: usize, pc: usize| {
        let depth = match precision {
            Precision::Fine => depth as u64,
            Precision::Coarse => u64::from(u32::MAX),
        };
        (depth << 32) | pc as u64
    };
    // Collect top-most valid JUMPDEST constants on stack (skipping tiny 0x00/0x20/0x40/0x60/0x80
    // constants that are overwhelmingly memory offsets rather than return continuations). Repeats
    // count: nested calls of one helper must not share a context. The limit bounds recursion.
    let values = state.stack.iter().rev().enumerate();
    let returns =
        values.filter_map(|(depth, v)| Some(entry(depth, mem_return_pc(v, valid_jumpdests)?)));
    let mut call_string = Vec::with_capacity(limit);
    call_string.extend(returns.take(limit));
    if precision == Precision::Fine && call_string.len() < limit {
        call_string.push(entry(state.stack.len(), 0));
    }

    let mut mem_rets = Vec::with_capacity(MAX_MEM_RETS);
    mem_rets.extend(state.mem_returns.0.iter().take(MAX_MEM_RETS));

    let words = state.stack.iter().rev().filter_map(AbsVal::as_word32);
    let literals = words.filter(|w| w[0] != 0 && literals.contains(w));

    CfaContextKey {
        block_pc,
        callvalue_guarded: state.callvalue_guarded,
        call_string,
        mem_rets,
        literals: literals.take(MAX_KEY_LITERALS).collect(),
    }
}

pub(super) fn is_likely_bitmask(bytes: &[u8; 32]) -> bool {
    let zeros = bytes.iter().filter(|&&b| b == 0x00).count();
    let ffs = bytes.iter().filter(|&&b| b == 0xff).count();
    zeros + ffs >= 28
}
