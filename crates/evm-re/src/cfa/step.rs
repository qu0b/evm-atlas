use super::bounds::{BlockTest, Comparison, MAX_STORED_BOUND, StoredBounds};
use super::domain::{
    AbsState, AbsVal, Below, Extent, HashOrder, HashedRange, InPlace, Layout, Loaded, LoadedKind,
    MAX_STACK, OrderEvidence, Position, Region, ResolvedLogTopic, StorageAccess, TableEntry,
    UNKNOWN_OFFSET, both, gcd, is_likely_bitmask,
};
use super::hash::Seeded;
use super::hash_end::{Hashed, hash_ends};
use super::values::{ValueId, Values, return_pcs};
use super::word::{Word, fold_binary, fold_unary, is_namespace, keccak};
use crate::disasm::Instruction;
use std::cell::{OnceCell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::{Bound, Range, RangeInclusive};
use std::rc::Rc;

/// What a whole-contract exploration observes along the way.
#[derive(Default)]
pub(super) struct Facts {
    seen_topics: BTreeSet<(Word, u8)>,
    pub(super) log_topics: Vec<ResolvedLogTopic>,
    /// Addresses of the `LOG`s that were reached with a first topic that is not known, or that have none.
    pub(super) unlisted_logs: BTreeSet<usize>,
    pub(super) storage: BTreeSet<StorageAccess>,
    /// Addresses of the `SSTORE`s that were reached with a slot that is not known.
    pub(super) unknown_writes: BTreeSet<usize>,
    /// The arrays in place whose index has a bound, and the `SSTORE`s to each.
    pub(super) in_place: BTreeMap<InPlace, BTreeSet<usize>>,
    /// Where the numbers are stored that bound the address of a write, such as the length of a list.
    lengths: BTreeSet<Extent>,
    /// Whether it is not known for one of them where it is stored.
    has_unknown_length: bool,
    /// Slots in which a number was stored that may be larger than any length.
    pub(super) large_numbers: BTreeSet<Extent>,
    /// Words loaded from the code: literals that solc keeps behind it.
    pub(super) data_words: BTreeSet<Word>,
    pub(super) hash_order: OrderEvidence,
    /// Where call data behind the selector is read, as far as the place is a constant.
    pub(super) calldata_offsets: BTreeSet<u64>,
    /// Constants that are stored where solc keeps the pointer to free memory.
    pub(super) free_pointers: BTreeSet<u64>,
}

impl Facts {
    /// What several explorations have seen of storage.
    pub(super) fn of_writes(
        storage: BTreeSet<StorageAccess>,
        unknown_writes: BTreeSet<usize>,
        in_place: BTreeMap<InPlace, BTreeSet<usize>>,
    ) -> Self {
        Self {
            storage,
            unknown_writes,
            in_place,
            ..Self::default()
        }
    }

    /// A write goes to a place that is only known if the number at `slot` is small.
    fn trust(&mut self, mut slot: ValueId, values: &Values) {
        while slot != ValueId::TOP {
            let address = values.get(slot);
            let extent = address.extent();
            self.has_unknown_length |= extent.is_none();
            if extent.is_none_or(|extent| !self.lengths.insert(extent)) {
                return;
            }
            // The length of a list in a list is only known if it is where it should be.
            slot = address.trusts();
        }
    }

    /// Whether somebody may have stored a number that is no length where one of `lengths` is.
    ///
    /// If no store that was seen can do that, none can: up to the first one that did, all numbers were small, as every
    /// store was seen with. The constructor may do it, and the code here does not show that.
    pub(super) fn has_broken_length(&self) -> bool {
        if self.large_numbers.is_empty() || self.lengths.is_empty() {
            return self.has_unknown_length && !self.large_numbers.is_empty();
        }
        let lists = self.known_lists();
        let resolved = |extent: &Extent| {
            let list = extent.start().and_then(|start| list_at(&lists, start));
            list.map_or(*extent, Extent::of_elements)
        };
        let lengths: BTreeSet<Extent> = self.lengths.iter().map(resolved).collect();
        let stores: BTreeSet<Extent> = self.large_numbers.iter().map(resolved).collect();
        self.has_unknown_length
            || lengths.len().saturating_mul(stores.len()) > MAX_COMPARED_ARRAYS
            || (stores.iter()).any(|store| lengths.iter().any(|length| length.may_meet(store)))
    }

    /// The slots that are accessed and may be those of lists, by the hash behind which a list has its elements. The
    /// optimizer turns that into a literal.
    fn known_lists(&self) -> BTreeMap<Word, Word> {
        let plain = self.storage.iter().filter(|a| !a.is_mapping);
        plain.map(|a| (keccak(&[&a.slot]), a.slot)).collect()
    }

    /// An `SSTORE` to an array in place may reach the next variables, if its index can be larger than the array. They count
    /// as written then. If nothing says how far it goes, the `SSTORE` counts as one to any slot.
    ///
    /// The members of the structs in an array are arrays that overlap. Their elements are as far apart as the structs
    /// are, so no element of one is an element of another.
    pub(super) fn settle_writes_to_arrays(&mut self) {
        let accessed = || {
            let variables = self.storage.iter().filter(|a| !a.is_mapping);
            variables.map(|a| a.slot)
        };
        // How far apart the elements of a variable are, and 0 for one that is accessed at its slot.
        let mut strides: BTreeMap<Word, BTreeSet<u128>> = BTreeMap::new();
        for slot in accessed() {
            strides.entry(slot).or_default().insert(0);
        }
        for array in self.in_place.keys() {
            strides.entry(array.first).or_default().insert(array.stride);
        }
        // `list[at]` looks like an array in place if the hash is a literal, and `list[0]` like a variable in it. The report
        // shows both as that list.
        let lists = OnceCell::new();
        let list_of = |slot: &Word| list_at(lists.get_or_init(|| self.known_lists()), slot);
        let mut left = MAX_COMPARED_ARRAYS;
        let mut reached = BTreeSet::new();
        let mut is_open = |array: &InPlace| {
            if array.first >= array.last {
                return false;
            }
            let width = fold_binary(0x03, &array.last, &array.first);
            let is_narrow = width.is_some_and(|width| AbsVal::Const(width).as_u64().is_some());
            let list = list_of(&array.first);
            let behind = strides.range((Bound::Excluded(array.first), Bound::Included(array.last)));
            let others = behind.flat_map(|(slot, of)| of.iter().map(move |stride| (slot, stride)));
            let is_met = |&(slot, &stride): &(&Word, &u128)| {
                left = left.saturating_sub(1);
                let distance = fold_binary(0x03, slot, &array.first);
                let distance = distance.and_then(|word| AbsVal::Const(word).range());
                let step = gcd(array.stride, stride);
                let meets = |(n, _): (u128, u128)| n.is_multiple_of(step);
                let is_same_list = || list.is_some() && list_of(slot) == list;
                left == 0 || distance.is_none_or(meets) && !is_same_list()
            };
            let mut met = others.filter(is_met).map(|(slot, _)| *slot);
            if !is_narrow {
                return met.next().is_some();
            }
            reached.extend(met);
            left == 0
        };
        let written = self
            .in_place
            .iter()
            .filter(|(_, writes)| !writes.is_empty());
        let open = written.filter(|(array, _)| is_open(array));
        let open: BTreeSet<usize> = open.flat_map(|(_, writes)| writes).copied().collect();
        self.unknown_writes.extend(open);
        self.storage
            .extend(reached.into_iter().map(|slot| StorageAccess {
                slot,
                is_mapping: false,
                is_element: false,
                is_write: true,
                seed: None,
                is_nested: false,
            }));
    }

    /// The bytes around a seed are chosen by the caller, so a write there may be one to another variable that is hashed, and
    /// the other way around. Then both count as written.
    pub(super) fn settle_writes_with_seeds(&mut self) {
        let seeded: Vec<_> = self.storage.iter().filter(|a| a.seed.is_some()).collect();
        let is_too_much = seeded.len().saturating_mul(self.storage.len()) > MAX_COMPARED_ARRAYS;
        let mut reached = Vec::new();
        for access in &self.storage {
            if is_too_much {
                reached.extend(access.is_hashed().then_some(*access));
                continue;
            }
            for &seeded in &seeded {
                let is_written = seeded.is_write || access.is_write;
                if is_written && seeded.may_be_hashed_like(access) {
                    reached.extend([*access, *seeded]);
                }
            }
        }
        let written = reached.into_iter().map(|access| StorageAccess {
            is_write: true,
            ..access
        });
        self.storage.extend(written);
    }
}

/// The slot of the list that has an element at `address`.
fn list_at(lists: &BTreeMap<Word, Word>, address: &Word) -> Option<Word> {
    let (start, slot) = lists.range::<Word, _>(..=address).next_back()?;
    let distance = fold_binary(0x03, address, start).map(AbsVal::Const)?;
    distance.as_u64().map(|_| *slot)
}

/// Pairs of an array in place that is written and a variable behind its start. Hostile code can have thousands of
/// both, and then the rest of the writes count as if they reached another variable.
const MAX_COMPARED_ARRAYS: usize = 1 << 16;

/// Bytes of call data that are recorded in `Facts`. Heads of arguments are shorter.
const CALLDATA_ARGUMENTS: RangeInclusive<u64> = 4..=4096;

/// A contract, and what is worked out about its code once because many states need it.
pub(super) struct Program<'a> {
    insns: &'a [Instruction],
    code: OnceCell<Vec<u8>>,
    /// Words of the code that end with a zero byte and do not begin with one.
    words_before_zero: OnceCell<HashSet<Word>>,
    hash_ends: OnceCell<BTreeMap<usize, Hashed>>,
    /// By the index of the first instruction of a block.
    tests: RefCell<HashMap<usize, Rc<BlockTest>, Seeded>>,
    hash_order: HashOrder,
    return_pcs: OnceCell<Rc<[u64]>>,
    /// Memory that is assumed to be reached by literal addresses only.
    private_memory: Range<u64>,
    pub(super) stored_bounds: StoredBounds,
}

impl<'a> Program<'a> {
    pub(super) fn new(insns: &'a [Instruction], hash_order: HashOrder) -> Self {
        Self {
            insns,
            code: OnceCell::new(),
            words_before_zero: OnceCell::new(),
            hash_ends: OnceCell::new(),
            tests: RefCell::default(),
            hash_order,
            return_pcs: OnceCell::new(),
            private_memory: 0..0,
            stored_bounds: StoredBounds::Assumed,
        }
    }

    pub(super) fn with_stored_bounds(self, stored_bounds: StoredBounds) -> Self {
        Self {
            stored_bounds,
            ..self
        }
    }

    /// The same contract, if no write to a computed address reaches this memory.
    pub(super) fn assuming_private(self, private_memory: Range<u64>) -> Self {
        Self {
            private_memory,
            ..self
        }
    }

    /// The addresses that can act as return addresses. All explorations of a contract share them.
    pub(super) fn return_pcs(&self, jumpdests: &BTreeSet<usize>) -> Rc<[u64]> {
        Rc::clone(self.return_pcs.get_or_init(|| return_pcs(jumpdests)))
    }

    fn code(&self) -> &[u8] {
        self.code.get_or_init(|| {
            let bytes = self.insns.iter().flat_map(|insn| {
                let opcode = std::iter::once(insn.opcode.byte);
                opcode.chain(insn.immediate.iter().copied())
            });
            let mut code: Vec<u8> = bytes.collect();
            // The disassembler pads a truncated last `PUSH` with zeros. Data behind the code decodes as
            // one too, and its last word is often an ERC-7201 base, so one zero may be real. More of
            // them would claim to know bytes of metadata that was cut off.
            let last_operand = self.insns.last().map_or(&[][..], |insn| &insn.immediate);
            let zeros = last_operand.iter().rev().take_while(|&&b| b == 0).count();
            code.truncate(code.len() - zeros.saturating_sub(1));
            code
        })
    }

    /// The block in `start..end` ends. Keep what was known about two words when it began.
    pub(super) fn leave(
        &self,
        (start, end): (usize, usize),
        state: &mut AbsState,
        exit: &mut Exit,
    ) {
        exit.before = state.below.take();
        state.below = (exit.before).and_then(|below| self.block_test(start, end).carry(below));
    }

    /// What the `JUMPI` at the end of the instructions in `start..end` tests.
    pub(super) fn block_test(&self, start: usize, end: usize) -> Rc<BlockTest> {
        let mut tests = self.tests.borrow_mut();
        let test = tests.entry(start);
        Rc::clone(test.or_insert_with(|| Rc::new(BlockTest::new(&self.insns[start..end]))))
    }

    /// Whether `slot` belongs to a struct at an ERC-7201 namespace that occurs in the code, in a
    /// `PUSH32` or behind it.
    fn is_namespaced(&self, slot: &Word) -> bool {
        let mut base = *slot;
        base[31] = 0;
        // Every function is explored with a `Program` of its own, and hostile code has thousands of them. So
        // look at the code only for a word that can be one, and leave out no more than what is cheap to see.
        let may_be_one = |w: &&Word| w[31] == 0 && w[0] != 0;
        let words = || self.code().array_windows().filter(may_be_one);
        let in_code = || {
            self.words_before_zero
                .get_or_init(|| words().copied().collect())
        };
        is_namespace(&base) && in_code().contains(&base)
    }

    /// Whether the two instructions in front of `pc` push literals, which are the operands at `pc`.
    fn has_literal_operands(&self, pc: usize) -> bool {
        let at = self.insns.partition_point(|insn| insn.pc < pc);
        let operands = at
            .checked_sub(2)
            .and_then(|start| self.insns.get(start..at));
        operands.is_some_and(|two| {
            two.iter()
                .all(|insn| matches!(insn.opcode.byte, 0x5f..=0x7f))
        })
    }

    /// What the block tells about the range hashed at `pc`.
    fn hashed(&self, pc: usize) -> Option<Hashed> {
        let ends = self.hash_ends.get_or_init(|| hash_ends(self.insns));
        ends.get(&pc).copied()
    }

    /// The word a `CODECOPY` of one word loads. solc stores long constants it needs repeatedly behind
    /// the code, and Vyper its immutables, so the value may be specific to this deployment. Bytes past
    /// the analyzed code are unknown, because metadata was cut off there.
    fn data_word(&self, at: AbsVal, len: AbsVal) -> Option<AbsVal> {
        let at = at.as_usize().filter(|_| len.as_u64() == Some(32))?;
        let word = self.code().get(at..at.checked_add(32)?)?;
        word.try_into().ok().map(AbsVal::DeployConst)
    }

    /// What a `CODECOPY` loads from a table in the code, and the address of the word that ends with it.
    fn entry_of_table(&self, to: AbsVal, at: AbsVal, len: AbsVal) -> Option<(u64, TableEntry)> {
        let len = len.as_u64()?;
        let entry = at.entry_of_table(len)?;
        let is_in_code = entry.end() <= self.code().len();
        let word = to.as_u64()?.checked_add(len)?.checked_sub(32)?;
        is_in_code.then_some((word, entry))
    }

    /// The numbers that this one can be.
    pub(super) fn numbers(&self, entry: TableEntry) -> impl Iterator<Item = usize> {
        let code = self.code();
        (entry.places()).map(move |at| {
            let bytes = &code[at..at + usize::from(entry.len)];
            bytes.iter().fold(0, |n, &byte| n << 8 | usize::from(byte))
        })
    }
}

/// Where solc keeps the pointer to free memory.
const FREE_POINTER_SLOT: u64 = 0x40;
/// solc has fixed uses for the memory in front of it, and allocates none of it.
const FIRST_VARIABLE: u16 = 0x80;

/// Memory of variables for which via-IR found no room on the stack, empty in most contracts.
///
/// solc only moves variables there if it knows that inline assembly keeps to memory it allocated
/// (`memoryguard`), and it addresses them by literals. So no write to an address that was computed
/// reaches them. The heap begins behind them.
///
/// Other code can begin like this and write anywhere. So what follows from it may only add findings, and
/// must not decide which code runs.
pub(crate) fn private_memory(insns: &[Instruction]) -> Range<u64> {
    let start = heap_start(insns).unwrap_or(FIRST_VARIABLE);
    FIRST_VARIABLE.into()..start.max(FIRST_VARIABLE).into()
}

/// The constant that solc's dispatcher stores in the free memory pointer.
///
/// The contract must begin with this store and then ask whether the call data has room for a
/// selector, and do nothing else. Without functions there is no such question, and a fallback
/// function begins right there: solc then merges the pointer's first value with what the function
/// allocates, and an index may be added to the address of an array in that memory. Vyper uses `0x40`
/// like any other address, also in its fallback function.
fn heap_start(insns: &[Instruction]) -> Option<u16> {
    #[derive(Clone, Copy, PartialEq)]
    enum Item {
        Literal(Option<u64>),
        CallDataSize,
        /// Whether there are four bytes, or whether there are not.
        HasSelector,
    }
    let literal = |n| Item::Literal(Some(n));
    let mut stack: Vec<Item> = Vec::new();
    let mut start = None;
    for insn in insns {
        let op = insn.opcode.byte;
        match op {
            0x5f..=0x7f => stack.push(Item::Literal(insn.imm_as_u64())),
            _ if let Some(depth) = insn.opcode.dup_depth() => {
                let copied = stack.len().checked_sub(depth.into())?;
                stack.push(stack[copied]);
            }
            _ if let Some((upper, lower)) = insn.swapped_depths() => {
                let top = stack.len().checked_sub(1)?;
                stack.swap(top.checked_sub(upper)?, top.checked_sub(lower)?);
            }
            0x36 => stack.push(Item::CallDataSize),
            0x10 | 0x11 => {
                let (a, b) = (stack.pop()?, stack.pop()?);
                let (less, more) = if op == 0x10 { (a, b) } else { (b, a) };
                let is_short = less == Item::CallDataSize && more == literal(4);
                let is_long = less == literal(3) && more == Item::CallDataSize;
                if !is_short && !is_long {
                    return None;
                }
                stack.push(Item::HasSelector);
            }
            0x15 if stack.last() == Some(&Item::HasSelector) => {}
            0x52 if start.is_none() => {
                let (at, value) = (stack.pop()?, stack.pop()?);
                let Item::Literal(Some(value)) = value else {
                    return None;
                };
                if at != literal(FREE_POINTER_SLOT) {
                    return None;
                }
                start = Some(u16::try_from(value).ok()?);
            }
            0x57 => {
                stack.pop()?;
                return start.filter(|_| stack.pop() == Some(Item::HasSelector));
            }
            _ => return None,
        }
    }
    None
}

/// Whether `RETURNDATASIZE` may change: at calls, and at creations, which return the data of a constructor
/// that reverted.
pub(crate) fn returns_data(op: u8) -> bool {
    matches!(op, 0xf0 | 0xf1 | 0xf2 | 0xf4 | 0xf5 | 0xfa)
}

/// What a block computed to leave it.
#[derive(Default)]
pub(super) struct Exit {
    pub(super) target: Option<AbsVal>,
    pub(super) condition: Option<AbsVal>,
    /// The last `LT` or `GT`.
    pub(super) compared: Option<Comparison>,
    /// Address of the last `SLOAD` and its slot, if that is a constant whose number cannot have changed since. Only with
    /// `StoredBounds::Checked`.
    pub(super) loaded: Option<(usize, ValueId)>,
    /// What was known about two words when the block began.
    pub(super) before: Option<Below>,
}

pub(super) fn step_insn(
    state: &mut AbsState,
    insn: &Instruction,
    program: &Program<'_>,
    values: &mut Values,
    exit: &mut Exit,
    facts: Option<&mut Facts>,
) {
    let b = insn.opcode.byte;
    match b {
        // The constructor writes each `immutable` into a `PUSH32`, and a hash or a short text there looks like a literal.
        // Compilers compute with literals themselves, so a condition that depends on such a word is hardly about one.
        // Only masks and negative numbers meet other constants everywhere, and those begin with ones. An immutable can be the
        // largest number, too, where it means "no limit". `fold` knows where it is -1.
        0x5f..=0x7f => {
            let pushed = Values::of_short_push(&insn.immediate).unwrap_or_else(|| {
                let begins_with_ones = insn.immediate.first() == Some(&0xff);
                let may_be_immutable =
                    b == 0x7f && (!begins_with_ones || insn.immediate[..] == LARGEST);
                let value = match insn.imm_as_word32() {
                    Some(w) if may_be_immutable => AbsVal::DeployConst(w),
                    Some(w) => AbsVal::Const(w),
                    None => AbsVal::Top,
                };
                values.id(value)
            });
            state.stack.push(pushed);
        }
        _ if let Some(depth) = insn.opcode.dup_depth() => {
            let copied = state.stack.len().checked_sub(depth.into());
            let copied = copied.map_or(ValueId::TOP, |at| state.stack[at]);
            state.stack.push(copied);
        }
        _ if let Some((upper, lower)) = insn.swapped_depths() => {
            // Items below the known stack are unknown, and one of them moves up.
            let missing = (lower + 1).saturating_sub(state.stack.len());
            state
                .stack
                .splice(..0, std::iter::repeat_n(ValueId::TOP, missing));
            let top = state.stack.len() - 1;
            state.stack.swap(top - upper, top - lower);
        }
        0x50 => {
            state.pop();
        }
        0x34 => state.stack.push(if state.callvalue_guarded {
            ValueId::ZERO
        } else {
            ValueId::CALL_VALUE
        }),
        // Cheaper than `PUSH1 0`, so compilers and hand-written code use it as a zero.
        0x3d if state.nothing_returned => state.stack.push(ValueId::ZERO),
        0x15 | 0x19 => {
            let result = match values.get(state.pop()) {
                AbsVal::CallValue if b == 0x15 => AbsVal::CallValueIsZero,
                AbsVal::CallValueIsZero if b == 0x15 => AbsVal::CallValue,
                AbsVal::Const(w) => fold_unary(b, &w).map_or(AbsVal::Top, AbsVal::Const),
                AbsVal::DeployConst(w) => {
                    fold_unary(b, &w).map_or(AbsVal::Top, AbsVal::DeployConst)
                }
                _ => AbsVal::Top,
            };
            state.stack.push(values.id(result));
        }
        0x01..=0x04 | 0x06 | 0x0a | 0x10..=0x14 | 0x16..=0x18 | 0x1a..=0x1d => {
            let operands = [state.pop(), state.pop()];
            let [a, c] = operands.map(|v| values.get(v));
            if matches!(b, 0x10 | 0x11) {
                exit.compared = Some(Comparison {
                    pc: insn.pc,
                    operands: [a, c],
                });
            }
            let result = fold_loaded(b, operands, values)
                .or_else(|| fold_hashes(b, operands, values))
                .unwrap_or_else(|| fold(b, forget_load(a), forget_load(c)));
            state.stack.push(values.id(result));
        }
        0x35 => {
            let at = values.get(state.pop()).as_u64();
            if let Some(facts) = facts {
                let argument = at.filter(|at| CALLDATA_ARGUMENTS.contains(at));
                facts.calldata_offsets.extend(argument);
            }
            state.stack.push(ValueId::TOP);
        }
        0x58 => state
            .stack
            .push(values.id(AbsVal::from_u64(insn.pc as u64))),
        0x52 => {
            let off = values.get(state.pop());
            let val = state.pop();
            // Not worth its room in memory.
            let is_loaded = matches!(values.get(val), AbsVal::Loaded(_));
            let val = if is_loaded { ValueId::TOP } else { val };
            if let Some(facts) = facts
                && off.as_u64() == Some(FREE_POINTER_SLOT)
            {
                facts.free_pointers.extend(values.get(val).as_u64());
            }
            state.store_word(off, val, values, &program.private_memory);
        }
        0x53 => {
            let off = values.get(state.pop());
            state.pop();
            state.clobber_memory(off, AbsVal::from_u64(1), &program.private_memory);
        }
        0x51 => {
            let off = values.get(state.pop());
            let word = off.as_u64().and_then(|o| state.const_mem.get(o));
            state.stack.push(word.unwrap_or(ValueId::TOP));
        }
        0x20 => {
            let off = values.get(state.pop());
            let len = values.get(state.pop());
            let is_namespaced = |slot: &Word| program.is_namespaced(slot);
            // Only storage accesses need it, and every function is explored with a `Program` of its own.
            let known = facts.as_ref().and_then(|_| program.hashed(insn.pc));
            let known_len = known.and_then(|known| known.len).map(AbsVal::from_u64);
            let hashed = HashedRange {
                offset: off,
                len: known_len.unwrap_or(len),
                end: known.and_then(|known| known.end),
                is_literal: &|| program.has_literal_operands(insn.pc),
            };
            let constant = state.hash_of_constants(&hashed, values);
            // Whole words are slots and keys.
            let is_string =
                !constant.is_unknown() && hashed.len.as_u64().is_some_and(|n| n % 0x20 != 0);
            let region = if is_string {
                None
            } else {
                let order = program.hash_order;
                let region = state.hash_region(&hashed, order, values, is_namespaced);
                let is_unknown = constant.is_unknown();
                let seeded = || state.hash_with_seed(&hashed, order, values);
                region.or_else(|| seeded().filter(|_| is_unknown))
            };
            let address = region.map_or(constant, |region| {
                let offset = if program.stored_bounds == StoredBounds::Checked {
                    0
                } else {
                    UNKNOWN_OFFSET
                };
                // The hash is no numbered slot, but it may be that of another list.
                if let Some(facts) = facts {
                    facts.trust(region.trusts, values);
                }
                values.id(AbsVal::Region(Region {
                    position: Position::Start(constant),
                    offset,
                    trusts: ValueId::TOP,
                    ..region
                }))
            });
            state.stack.push(address);
        }
        0x54 | 0x55 => {
            let slot_id = state.pop();
            let slot = values.get(slot_id);
            let is_checked = program.stored_bounds == StoredBounds::Checked;
            let extent = slot.extent().filter(|_| is_checked);
            let stored = if b == 0x54 {
                let kind = if state.not_zero == slot_id && slot_id != ValueId::TOP {
                    LoadedKind::Positive
                } else {
                    LoadedKind::Same
                };
                let loaded = AbsVal::Loaded(Loaded {
                    slot: slot_id,
                    kind,
                });
                let loaded = extent.map_or(AbsVal::Top, |_| loaded);
                let is_constant = extent.is_some() && slot.as_word32().is_some();
                exit.loaded = is_constant.then_some((insn.pc, slot_id));
                state.stack.push(values.id(loaded));
                None
            } else {
                let is_other = |slot: Extent| {
                    let tested = values.get(state.not_zero).extent();
                    tested.is_some_and(|tested| !tested.may_meet(&slot))
                };
                if !extent.is_some_and(is_other) {
                    state.not_zero = ValueId::TOP;
                }
                exit.loaded = None;
                Some(values.get(state.pop()))
            };
            if let Some(facts) = facts {
                let is_write = b == 0x55;
                if is_write && slot.may_be_any_slot() {
                    facts.unknown_writes.insert(insn.pc);
                }
                if let Some(stored) = stored.filter(|_| extent.is_some()) {
                    facts.trust(slot.trusts(), values);
                    let is_small = match stored {
                        AbsVal::Loaded(l) => {
                            l.kind != LoadedKind::Scaled && values.get(l.slot).extent() == extent
                        }
                        // One that was only assumed to be small may be as large as another stored number.
                        _ => {
                            stored.trusts() == ValueId::TOP
                                && stored
                                    .range()
                                    .is_some_and(|(_, high)| high < MAX_STORED_BOUND)
                        }
                    };
                    facts.large_numbers.extend(extent.filter(|_| !is_small));
                }
                if let Some(slots) = slot.slots_in_place() {
                    let writes = facts.in_place.entry(slots).or_default();
                    writes.extend(is_write.then_some(insn.pc));
                }
                facts.storage.extend(StorageAccess::new(slot, is_write));
                facts.hash_order.observe(slot);
            }
        }
        0xa0..=0xa4 => {
            let arity = b - 0xa0;
            state.pop();
            state.pop();
            let mut topics = [ValueId::TOP; 4];
            topics[..arity.into()].fill_with(|| state.pop());
            let topic0 = values.word(topics[0]);
            let topic0 = topic0.filter(|w| !is_likely_bitmask(w));
            if let Some(facts) = facts {
                if topic0.is_none() {
                    facts.unlisted_logs.insert(insn.pc);
                }
                if let Some(w) = topic0
                    && facts.seen_topics.insert((w, arity))
                {
                    facts.log_topics.push(ResolvedLogTopic {
                        topic0: format!("0x{}", hex::encode(w)),
                        log_arity: arity,
                        pc: insn.pc,
                    });
                }
            }
        }
        0x56 => exit.target = Some(values.get(state.pop())),
        0x57 => {
            exit.target = Some(values.get(state.pop()));
            exit.condition = Some(values.get(state.pop()));
        }
        _ => {
            // Operand positions (from the top) of the written memory range `(offset, length)`.
            let written = match b {
                0x37 | 0x39 | 0x3e | 0x5e => Some((0, 2)), // *COPY(dst, src, len)
                0x3c => Some((1, 3)),                      // EXTCODECOPY(addr, dst, src, len)
                0xf1 | 0xf2 => Some((5, 6)),               // CALL/CALLCODE(.., out, out_len)
                0xf4 | 0xfa => Some((4, 5)),               // DELEGATECALL/STATICCALL
                _ => None,
            };
            if let Some((offset, len)) = written {
                let arg = |i: usize| {
                    let idx = state.stack.len().checked_sub(i + 1);
                    idx.map_or(AbsVal::Top, |idx| values.get(state.stack[idx]))
                };
                let (offset, source, len) = (arg(offset), arg(1), arg(len));
                let word = (b == 0x39).then(|| program.data_word(source, len));
                match word.flatten() {
                    Some(word) => {
                        if let Some(facts) = facts {
                            facts.data_words.extend(word.as_word32());
                        }
                        let word = values.id(word);
                        state.store_word(offset, word, values, &program.private_memory);
                    }
                    None => {
                        let entry = (b == 0x39)
                            .then(|| program.entry_of_table(offset, source, len))
                            .flatten()
                            .filter(|&(at, entry)| state.is_zero_in_front(at, entry.len, values));
                        match entry {
                            Some((at, entry)) => {
                                let entry = values.id(AbsVal::TableEntry(entry));
                                let at = AbsVal::from_u64(at);
                                state.store_word(at, entry, values, &program.private_memory);
                            }
                            None => state.clobber_memory(offset, len, &program.private_memory),
                        }
                    }
                }
            }
            state.nothing_returned &= !returns_data(b);
            // The other contract may call back.
            if returns_data(b) {
                state.not_zero = ValueId::TOP;
                exit.loaded = None;
            }
            for _ in 0..insn.opcode.inputs {
                state.pop();
            }
            for _ in 0..insn.opcode.outputs {
                state.stack.push(ValueId::TOP);
            }
        }
    }
    if state.stack.len() > MAX_STACK {
        let drop_n = state.stack.len() - MAX_STACK;
        state.stack.drain(0..drop_n);
    }
}

/// Largest number that is added to a length at once, or by which one is multiplied. Then it takes 2^64 calls to make it
/// longer than `MAX_STORED_BOUND`.
const MAX_LENGTH_STEP: u64 = u32::MAX as u64;

/// What the other operations take a loaded word for.
fn forget_load(value: AbsVal) -> AbsVal {
    match value {
        AbsVal::Loaded(_) => AbsVal::Top,
        _ => value,
    }
}

/// What is computed from the length of a list: the next length, or an address in this list. `None` for anything else, also
/// if the result may be below zero.
fn fold_loaded(op: u8, operands: [ValueId; 2], values: &mut Values) -> Option<AbsVal> {
    let [a, c] = operands.map(|v| values.number(v));
    let (length, other, is_first) = match (a, c) {
        (AbsVal::Loaded(length), other) => (length, other, true),
        (other, AbsVal::Loaded(length)) => (length, other, false),
        _ => return None,
    };
    let small = other.as_u64().filter(|n| *n <= MAX_LENGTH_STEP);
    let is_minus_one = other.as_word32() == Some([0xff; 32]);
    let of_kind = |kind| Some(AbsVal::Loaded(Loaded { kind, ..length }));
    let (is_scaled, is_positive) = (
        length.kind == LoadedKind::Scaled,
        length.kind == LoadedKind::Positive,
    );
    match (op, small) {
        (0x01 | 0x03, Some(0)) if op == 0x01 || is_first => of_kind(length.kind),
        (0x01, Some(_)) if is_scaled => of_kind(LoadedKind::Scaled),
        (0x01, Some(_)) => of_kind(LoadedKind::Positive),
        (0x01, None) if is_minus_one && is_positive => of_kind(LoadedKind::Same),
        (0x03, Some(1)) if is_first && is_positive => of_kind(LoadedKind::Same),
        // Several factors could lead anywhere.
        (0x02, Some(_)) if !is_scaled => of_kind(LoadedKind::Scaled),
        // `length / n`, `length >> n`, `length << n`
        (0x04, Some(1..)) if is_first => of_kind(LoadedKind::Scaled),
        (0x1b, Some(0..32)) if !is_first && !is_scaled => of_kind(LoadedKind::Scaled),
        (0x1c, Some(0..256)) if !is_first => of_kind(LoadedKind::Scaled),
        (0x01, None) => element_behind(length, other, values),
        _ => None,
    }
}

/// The address `start + length`, if the elements of the list with this length begin at `start`, or next to it.
fn element_behind(length: Loaded, start: AbsVal, values: &mut Values) -> Option<AbsVal> {
    let slot = values.get(length.slot);
    let position = Position::Anywhere;
    if let AbsVal::Region(start) = start {
        let is_in_list = match slot {
            AbsVal::Region(slot) => {
                let is_deeper = slot.depth > 0 && slot.depth.checked_add(1) == Some(start.depth);
                (slot.root, slot.layout) == (start.root, start.layout) && is_deeper
            }
            _ => {
                let is_list = start.layout == Layout::Array && start.depth == 1;
                is_list && slot.as_word32() == Some(start.root)
            }
        };
        let is_known = is_in_list && start.position != Position::Unbounded;
        return is_known.then_some(AbsVal::Region(Region {
            position,
            offset: UNKNOWN_OFFSET,
            trusts: both(start.trusts, length.slot),
            ..start
        }));
    }
    // The optimizer computes the hash of a slot.
    let (start, root) = (start.as_word32()?, slot.as_word32()?);
    let words = [length.slot, ValueId::ZERO, ValueId::ZERO, ValueId::ZERO];
    let hash = values.hash(words, 0x20);
    let distance = fold_binary(0x03, &start, &values.word(hash)?)?;
    is_distance(&distance).then_some(AbsVal::Region(Region {
        root,
        layout: Layout::Array,
        shows_order: false,
        position,
        depth: 1,
        offset: UNKNOWN_OFFSET,
        trusts: length.slot,
    }))
}

/// Whether this is a small negative number. solc subtracts a constant by adding one.
fn is_negative(value: AbsVal) -> bool {
    value.as_word32().is_some_and(|word| word[..8] == [0xff; 8])
}

/// Whether a member or an element can be this far from the address of its variable. Vyper's gauges have arrays of 10^30
/// words. A number that leads from a hash to a slot of somebody's choice is as long as the hash, and to find a hash that
/// is this close to such a slot takes 2^128 attempts.
fn is_distance(number: &Word) -> bool {
    [[0; 16], [0xff; 16]].contains(&std::array::from_fn(|at| number[at]))
}

/// What a formula computes from the hash of constants, such as the slot of a struct with a namespace. The sum with a
/// small number is the address of an element or a member, and so stays one. Nobody needs the sum of two hashes.
fn fold_hashes(op: u8, operands: [ValueId; 2], values: &Values) -> Option<AbsVal> {
    let is_hash = |v: ValueId| matches!(values.get(v), AbsVal::Region(_));
    let are_hashes = operands.map(is_hash);
    if are_hashes == [false; 2] {
        return None;
    }
    let [a, c] = operands.map(|v| values.number(v));
    let is_offset = |v: AbsVal| v.as_u64().is_some();
    if op == 0x01 && (are_hashes == [true; 2] || is_offset(a) || is_offset(c)) {
        return None;
    }
    a.as_word32().and(c.as_word32()).map(|_| fold(op, a, c))
}

const LARGEST: Word = [0xff; 32];

/// Whether a comparison is false whatever the other operand is: nothing is below the lowest number or above the highest.
fn is_never_true(op: u8, a: &AbsVal, c: &AbsVal) -> bool {
    let (smaller, larger) = match op {
        0x10 | 0x12 => (a, c),
        0x11 | 0x13 => (c, a),
        _ => return false,
    };
    let (mut lowest, mut highest) = ([0; 32], LARGEST);
    if matches!(op, 0x12 | 0x13) {
        (lowest[0], highest[0]) = (0x80, 0x7f);
    }
    matches!(larger, AbsVal::Const(n) if *n == lowest)
        || matches!(smaller, AbsVal::Const(n) if *n == highest)
}

/// Result of a two-operand opcode. `a` is the top of the stack and `c` the second item.
fn fold(op: u8, a: AbsVal, c: AbsVal) -> AbsVal {
    match (&a, &c) {
        _ if is_never_true(op, &a, &c) => AbsVal::Const([0; 32]),
        (AbsVal::CallValue, AbsVal::Const(w)) | (AbsVal::Const(w), AbsVal::CallValue)
            if op == 0x14 && w.iter().all(|&x| x == 0) =>
        {
            AbsVal::CallValueIsZero
        }
        _ if op == 0x01
            && let Some(element) = AbsVal::fold_element(a, c) =>
        {
            element
        }
        // `slot + index` with a slot from 2^255 on. Solar subtracts the negated slot, which is shorter.
        (AbsVal::Range(_), _)
            if op == 0x03
                && let Some(negated) = c.as_word32()
                && let Some(slot) = fold_binary(0x03, &[0; 32], &negated)
                && let Some(element) = AbsVal::fold_element(a, AbsVal::Const(slot)) =>
        {
            element
        }
        (AbsVal::Region(_), AbsVal::Region(_)) => AbsVal::Top,
        (AbsVal::Elements(_), _) | (_, AbsVal::Elements(_)) => AbsVal::Top,
        // A struct member or array element stays within its variable.
        (AbsVal::Region(r), other) | (other, AbsVal::Region(r)) if op == 0x01 => {
            // In front of the variable. `a[index - 1]` adds the index first.
            if is_negative(*other) && matches!(r.position, Position::Start(_)) {
                return AbsVal::Top;
            }
            let is_near = other.as_word32().is_some_and(|number| is_distance(&number));
            let has_bound = is_near || matches!(other, AbsVal::Range(_));
            let position = match r.position {
                Position::Start(_) | Position::Anywhere if has_bound => Position::Anywhere,
                _ => Position::Unbounded,
            };
            let offset = match other.as_u64().map(u32::try_from) {
                Some(Ok(more)) => r.offset.saturating_add(more),
                _ => UNKNOWN_OFFSET,
            };
            AbsVal::Region(Region {
                position,
                offset,
                trusts: both(r.trusts, other.trusts()),
                ..*r
            })
        }
        (AbsVal::Const(x), AbsVal::Const(y)) => {
            fold_binary(op, x, y).map_or(AbsVal::Top, AbsVal::Const)
        }
        // solc adds the largest number to subtract 1, and a search returns it for "not found".
        (AbsVal::Const(x), AbsVal::DeployConst(LARGEST))
        | (AbsVal::DeployConst(LARGEST), AbsVal::Const(x))
            if matches!(op, 0x01 | 0x14) =>
        {
            fold_binary(op, x, &LARGEST).map_or(AbsVal::Top, AbsVal::Const)
        }
        (AbsVal::DeployConst(LARGEST), AbsVal::DeployConst(LARGEST)) if op == 0x14 => {
            AbsVal::from_u64(1)
        }
        _ if op == 0x16
            && let Some(number) = a.masked(c).or_else(|| c.masked(a)) =>
        {
            number
        }
        _ if op == 0x1c
            && let Some(number) = c.upper_bits(a) =>
        {
            number
        }
        _ if op == 0x1a
            && let Some(byte) = c.byte_at(a) =>
        {
            byte
        }
        _ if op == 0x06
            && let Some(number) = a.remainder(c) =>
        {
            number
        }
        _ => match (a.as_word32(), c.as_word32()) {
            (Some(x), Some(y)) => fold_binary(op, &x, &y).map_or(AbsVal::Top, AbsVal::DeployConst),
            _ => AbsVal::fold_range(op, a, c).unwrap_or(if a.is_varying() || c.is_varying() {
                AbsVal::Varying
            } else {
                AbsVal::Top
            }),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::super::domain::Layout;
    use super::*;

    const MAX: Word = [0xff; 32];

    fn word(n: u8) -> Word {
        let mut word = [0; 32];
        word[31] = n;
        word
    }

    #[test]
    fn every_way_to_push_keeps_the_stack_within_its_limit() {
        // PUSH0, PUSH1, PUSH4 with a large number, PUSH5, PUSH32, DUP1, ADDRESS
        let long = format!("7f{}", "11".repeat(32));
        for push in [
            "5f",
            "6001",
            "63ffffffff",
            "640102030405",
            &long,
            "80",
            "30",
        ] {
            let code = hex::decode(push.repeat(MAX_STACK + 9)).unwrap();
            let insns = crate::disasm::disassemble(&code);
            let program = Program::new(&insns, HashOrder::default());
            let mut values = Values::new(return_pcs(&BTreeSet::new()), BTreeSet::new());
            let (mut state, mut exit) = (AbsState::new(), Exit::default());
            for insn in &insns {
                step_insn(&mut state, insn, &program, &mut values, &mut exit, None);
            }
            assert_eq!(state.stack.len(), MAX_STACK, "{push}");
        }
    }

    /// The walk of one function collects no facts, but tells its states apart by the addresses they hash.
    #[test]
    fn hashed_addresses_are_known_whether_or_not_facts_are_collected() {
        // mstore(0, caller()) mstore(0x20, 7) keccak256(0, 0x40); keccak256(0x20, 0x20)
        let code = hex::decode("335f52600760205260405f206020602020").unwrap();
        let insns = crate::disasm::disassemble(&code);
        let program = Program::new(&insns, HashOrder::default());
        for mut facts in [None, Some(Facts::default())] {
            let mut values = Values::new(return_pcs(&BTreeSet::new()), BTreeSet::new());
            let (mut state, mut exit) = (AbsState::at_start(), Exit::default());
            for insn in &insns {
                let facts = facts.as_mut();
                step_insn(&mut state, insn, &program, &mut values, &mut exit, facts);
            }
            let addresses = [state.pop(), state.pop()].map(|id| match values.get(id) {
                AbsVal::Region(r) => Some((r.root, r.layout)),
                _ => None,
            });
            let expected =
                [Layout::Array, Layout::KeyThenSlot].map(|layout| Some((word(7), layout)));
            assert_eq!(addresses, expected);
        }
    }

    /// Words of which some can be ERC-7201 bases and some cannot, in a `PUSH32`, behind the code, and cut off.
    #[test]
    fn places_of_structs_are_found_as_a_plain_search_finds_them() {
        let mut state = 7_u64;
        let mut random = move |below: u64| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            (state >> 33) % below
        };
        let (mut found, mut missed) = (0, 0);
        for _ in 0..400 {
            let words: [Word; 6] = std::array::from_fn(|kind| {
                let mut word: Word = std::array::from_fn(|_| match kind {
                    0..=2 => random(256) as u8,
                    3 => random(5) as u8,
                    _ => 0x61 + random(20) as u8,
                });
                word[0] *= random(4).min(1) as u8;
                let last = random(3).saturating_sub(1) as u8;
                word[if kind == 4 { 20 } else { 31 }..].fill(last);
                word
            });
            let mut code = Vec::new();
            for word in &words[..5] {
                code.extend([0x7f, 0x00, 0x7e][random(3) as usize..].first());
                code.extend(word);
            }
            code.truncate(code.len() - random(40) as usize);
            let insns = crate::disasm::disassemble(&code);
            let program = Program::new(&insns, HashOrder::default());
            for mut slot in words {
                slot[31] = random(3) as u8;
                let is_base = |w: &Word| is_namespace(w) && w[..31] == slot[..31];
                let expected = program.code().array_windows().any(is_base);
                assert_eq!(
                    program.is_namespaced(&slot),
                    expected,
                    "{}",
                    hex::encode(&code)
                );
                *(if expected { &mut found } else { &mut missed }) += 1;
            }
        }
        assert!(found > 200 && missed > 200, "{found} {missed}");
    }

    /// `fold` for a dividend or index `n & mask` or `first + (n & mask)` must cover each result.
    #[test]
    fn remainders_and_bytes_of_words_are_bounded_by_every_result() {
        let masked = |mask: u8| fold(0x16, AbsVal::Top, AbsVal::from_u64(mask.into()));
        let covers = |claim: AbsVal, results: &[u64]| {
            let (low, high) = claim.range().expect("a bounded number");
            let (min, max) = (results.iter().min(), results.iter().max());
            assert!(low <= u128::from(*min.unwrap()) && u128::from(*max.unwrap()) <= high);
            high
        };
        for divisor in 1..40u64 {
            let by = AbsVal::from_u64(divisor);
            let unknown = covers(fold(0x06, AbsVal::Top, by), &[0, divisor - 1]);
            assert_eq!(unknown, u128::from(divisor - 1));
            for mask in [0, 1, 3, 7, 31, 255] {
                let results: Vec<u64> = (0..=u64::from(mask)).map(|n| n % divisor).collect();
                covers(fold(0x06, masked(mask), by), &results);
            }
            // The other way round, the result may be the known number or anything below it.
            assert!(fold(0x06, by, AbsVal::Top).is_unknown());
        }
        assert!(fold(0x06, AbsVal::Top, AbsVal::from_u64(0)).is_unknown());

        let bytes: Word = std::array::from_fn(|i| (i as u8).wrapping_mul(73) ^ 0x5a);
        for first in 0..40u64 {
            for mask in [0, 1, 3, 7] {
                let index = fold(0x01, AbsVal::from_u64(first), masked(mask));
                let byte = |n: u64| bytes.get(n as usize).map_or(0, |&b| u64::from(b));
                let results: Vec<u64> = (first..=first + u64::from(mask)).map(byte).collect();
                let claim = fold(0x1a, index, AbsVal::Const(bytes));
                covers(claim, &results);
                let exact = (
                    *results.iter().min().unwrap(),
                    *results.iter().max().unwrap(),
                );
                assert_eq!(claim.range(), Some((exact.0.into(), exact.1.into())));
            }
        }
        assert!(fold(0x1a, AbsVal::Top, AbsVal::Const(bytes)).is_unknown());
        assert!(fold(0x1a, masked(1), AbsVal::Top).is_unknown());
    }

    #[test]
    fn powers_are_folded_if_their_exponent_is_a_byte() {
        let shift = fold_binary(0x0a, &word(2), &word(160)).expect("a mask for addresses");
        assert_eq!(
            (shift[11], shift.iter().map(|&b| u32::from(b)).sum()),
            (1, 1)
        );
        assert_eq!(fold_binary(0x0a, &MAX, &word(255)), Some(MAX));
        let mut exponent = word(0);
        exponent[30] = 1;
        assert_eq!(fold_binary(0x0a, &word(2), &exponent), None);
        assert_eq!(fold_binary(0x0a, &MAX, &MAX), None);
    }

    #[test]
    fn other_operations_take_words_of_any_size() {
        assert_eq!(fold_binary(0x16, &word(7), &MAX), Some(word(7)));
        assert_eq!(fold_binary(0x03, &word(7), &MAX), Some(word(8)));
    }
}
