//! What a `JUMPI` proves about the values it tested.
//!
//! Compilers check an array index right before they use it (`x; PUSH N; DUP2; LT; PUSH ok; JUMPI`).
//! The check consumes a copy, so what it proves has to be carried over to the other copies.
//! Legacy solc also tests the result of a `try` twice, with the copies one `DUP1` apart.

use super::domain::{AbsState, AbsVal, Below, MAX_STACK, Place};
use super::step::Exit;
use super::values::{ValueId, Values};
use crate::cfg::ControlFlowGraph;
use crate::disasm::Instruction;

const ADD: u8 = 0x01;
const SUB: u8 = 0x03;
const LT: u8 = 0x10;
const GT: u8 = 0x11;
const EQ: u8 = 0x14;
const ISZERO: u8 = 0x15;
const XOR: u8 = 0x18;
const MSTORE: u8 = 0x52;
const SLOAD: u8 = 0x54;
const JUMPI: u8 = 0x57;
const PUSH0: u8 = 0x5f;
const PUSH1: u8 = 0x60;
/// Compilers write a number with as few bytes as it needs, and one of 256 selectors starts with a zero.
const PUSH3: u8 = 0x62;
const PUSH4: u8 = 0x63;
const PUSH32: u8 = 0x7f;

/// Assumed limit of a stored number that another number has to stay below, such as the length of an
/// array. It is more than any length and far from any hash.
pub(super) const MAX_STORED_BOUND: u128 = 1 << 96;

/// What an exploration takes for granted about a stored number that an index was compared with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StoredBounds {
    /// It is at most `MAX_STORED_BOUND`. Nothing keeps record of it.
    Assumed,
    /// The same, and `Facts` tell whether somebody can store a larger one.
    Checked,
    /// Nothing, because somebody can.
    Unknown,
}

/// `LT` or `GT` with its operands, top of the stack first.
#[derive(Debug, Clone, Copy)]
pub(super) struct Comparison {
    pub(super) pc: usize,
    pub(super) operands: [AbsVal; 2],
}

/// Values of one block, named by the instruction that produced them. Items that were on the stack
/// before get the names behind those, from the top down.
#[derive(Debug)]
pub(super) struct Names {
    /// Without the items from before that no instruction has moved yet. They lie below.
    stack: Vec<usize>,
    /// Name of the first item below `stack`.
    next_entry: usize,
}

impl Default for Names {
    fn default() -> Self {
        Self::new(0)
    }
}

impl Names {
    /// For a block of `len` instructions.
    pub(super) fn new(len: usize) -> Self {
        Self {
            stack: Vec::with_capacity(16),
            next_entry: len,
        }
    }

    /// Move the names like `insn` moves the values, and call its result `name`. Returns the names of its
    /// first two operands, or `usize::MAX` where it has none. Copying and swapping have none.
    pub(super) fn apply(&mut self, name: usize, insn: &Instruction) -> [usize; 2] {
        let mut operands = [usize::MAX; 2];
        match (insn.opcode.dup_depth(), insn.swapped_depths()) {
            (Some(depth), _) => {
                let copy = self.at(usize::from(depth) - 1);
                self.stack.push(copy);
            }
            (_, Some((upper, lower))) => {
                self.swap(upper, lower);
            }
            _ => {
                for i in 0..usize::from(insn.opcode.inputs) {
                    let operand = self.pop();
                    if let Some(slot) = operands.get_mut(i) {
                        *slot = operand;
                    }
                }
                if insn.opcode.outputs > 0 {
                    self.stack.push(name);
                }
            }
        }
        operands
    }

    /// Name of the item at `depth`.
    fn at(&self, depth: usize) -> usize {
        let written = self.stack.len();
        match written.checked_sub(depth + 1) {
            Some(at) => self.stack[at],
            None => self.next_entry + (depth - written),
        }
    }

    /// The depths at which `name` lies, as far as values are tracked.
    fn copies(&self, name: usize) -> impl Iterator<Item = usize> {
        let written = self.stack.iter().rev().enumerate();
        let written = written.filter(move |(_, of)| **of == name);
        let copies = written.map(|(depth, _)| depth);
        copies
            .chain(self.untouched(name))
            .take_while(|&depth| depth < MAX_STACK)
    }

    /// The depth of an item from before that no instruction has moved.
    fn untouched(&self, name: usize) -> Option<usize> {
        let below = name.checked_sub(self.next_entry)?;
        Some(self.stack.len() + below)
    }

    fn swap(&mut self, upper: usize, lower: usize) {
        let missing = (lower + 1).saturating_sub(self.stack.len());
        let end = self.next_entry + missing;
        self.stack.splice(..0, (self.next_entry..end).rev());
        self.next_entry = end;
        let top = self.stack.len() - 1;
        self.stack.swap(top - upper, top - lower);
    }

    fn pop(&mut self) -> usize {
        self.stack.pop().unwrap_or_else(|| {
            self.next_entry += 1;
            self.next_entry - 1
        })
    }
}

/// What the `JUMPI` at the end of a block tests, and where on the stack behind it copies are left. It only
/// depends on the instructions, so all states share it.
#[derive(Debug, Default)]
pub(super) struct BlockTest {
    /// The condition, then the operand of the `ISZERO` that computed it, and so on. Those without a copy
    /// are left out.
    conditions: Vec<Condition>,
    /// The innermost condition, if it is an `LT` or `GT`.
    comparison: Option<Compared>,
    /// Where the innermost condition was loaded, if it is a word from storage.
    loaded_at: Option<usize>,
    /// Whether an odd number of `ISZERO` lies between that condition and the first one.
    is_negated: bool,
    /// Whether the jump is taken if two numbers are equal of which one is as long as a selector.
    is_taken_for_selector: Option<bool>,
    turn: Option<Turn>,
    /// The words behind the block.
    names: Names,
    /// Instructions in the block. The names of words from before it begin here.
    len: usize,
}

/// The end of a turn, where a loop adds one to its variable and goes on unless that is the end.
#[derive(Debug)]
struct Turn {
    /// Names of the variable before, and of the end.
    before: usize,
    end: usize,
    /// Depths of the next number behind the jump.
    next: Vec<usize>,
    /// Where it is in memory. Vyper kept the variables of loops there up to 0.3.1.
    kept_at: Option<Address>,
    goes_on_if_taken: bool,
}

/// Where a block has stored a word.
#[derive(Debug, Clone, Copy)]
enum Address {
    Literal(u16),
    /// Depth of the address behind the block.
    Copy(usize),
}

#[derive(Debug)]
struct Condition {
    /// Depths of its copies.
    copies: Vec<usize>,
    /// Whether an odd number of `ISZERO` lies between it and the first one.
    is_negated: bool,
    /// Whether it is 1 if it is not zero.
    is_flag: bool,
}

#[derive(Debug)]
struct Compared {
    pc: usize,
    op: u8,
    /// By operand, top of the stack first.
    copies: [Vec<usize>; 2],
    /// Address and opcode of what computed the operands, if they did not come from another block.
    written_by: [Option<(usize, u8)>; 2],
}

impl BlockTest {
    pub(super) fn new(block: &[Instruction]) -> Self {
        let mut names = Names::new(block.len());
        let mut operands = Vec::with_capacity(block.len());
        for (name, insn) in block.iter().enumerate() {
            operands.push(names.apply(name, insn));
        }
        let last = block.last().zip(operands.last());
        let jump = last.filter(|(insn, _)| insn.opcode.byte == JUMPI);
        let Some((_, &[_, mut condition])) = jump else {
            return Self {
                names,
                len: block.len(),
                ..Self::default()
            };
        };

        let opcode = |name: usize| block.get(name).map(|insn| insn.opcode.byte);
        let mut chain = vec![condition];
        while opcode(condition) == Some(ISZERO) {
            condition = operands[condition][0];
            chain.push(condition);
        }
        // A block can hold thousands of `ISZERO`, so do not search the stack for each. Every one of them
        // comes behind its operand, and only the innermost condition can be from before the block.
        let innermost = chain.len() - 1;
        let mut copies = vec![Vec::new(); chain.len()];
        for (depth, name) in names.stack.iter().rev().take(MAX_STACK).enumerate() {
            if let Ok(at) = chain[..innermost].binary_search_by(|of| name.cmp(of)) {
                copies[at].push(depth);
            }
        }
        copies[innermost].extend(names.copies(condition));
        let mut test = Self {
            is_negated: innermost % 2 == 1,
            ..Self::default()
        };
        for (at, (&of, copies)) in chain.iter().zip(copies).enumerate() {
            if !copies.is_empty() {
                test.conditions.push(Condition {
                    copies,
                    is_negated: at % 2 == 1,
                    is_flag: matches!(opcode(of), Some(LT..=EQ | ISZERO)),
                });
            }
        }
        let copies = |of: usize| names.copies(of).collect();
        if let Some(op @ (LT | GT)) = opcode(condition) {
            test.comparison = Some(Compared {
                pc: block[condition].pc,
                op,
                copies: operands[condition].map(copies),
                written_by: operands[condition]
                    .map(|of| block.get(of).map(|insn| (insn.pc, insn.opcode.byte))),
            });
        }
        if opcode(condition) == Some(SLOAD) {
            test.loaded_at = Some(block[condition].pc);
        }
        let tests_equality = match opcode(condition) {
            Some(EQ) => Some(true),
            // Not zero if the operands differ.
            Some(SUB | XOR) => Some(false),
            _ => None,
        };
        test.turn = tests_equality.and_then(|is_equality| {
            let [a, b] = operands[condition];
            let is_one = |of: usize| {
                let pushed = block.get(of).filter(|insn| insn.opcode.byte == PUSH1);
                pushed.is_some_and(|insn| insn.immediate[..] == [1])
            };
            let find = |next: usize, end: usize| {
                let [x, y] = (opcode(next) == Some(ADD)).then(|| operands[next])?;
                let before = if is_one(x) {
                    y
                } else {
                    Some(x).filter(|_| is_one(y))?
                };
                // Nothing else was stored since.
                let last_write = block.iter().rposition(writes_memory);
                let is_kept =
                    |at: &usize| block[*at].opcode.byte == MSTORE && operands[*at][1] == next;
                let kept_at = last_write.filter(is_kept).and_then(|at| {
                    let address = operands[at][0];
                    match block.get(address).and_then(Instruction::imm_as_word32) {
                        Some(word) => {
                            let offset = u16::try_from(AbsVal::Const(word).as_u64()?);
                            offset.ok().map(Address::Literal)
                        }
                        None => names.copies(address).last().map(Address::Copy),
                    }
                });
                Some(Turn {
                    before,
                    end,
                    next: names.copies(next).collect(),
                    kept_at,
                    goes_on_if_taken: is_equality == test.is_negated,
                })
            };
            find(a, b).or_else(|| find(b, a))
        });
        test.is_taken_for_selector = tests_equality
            .filter(|_| {
                let is_selector = |name| matches!(opcode(name), Some(PUSH3 | PUSH4));
                operands[condition].into_iter().any(is_selector)
            })
            .map(|is_equality| is_equality != test.is_negated);
        test.len = block.len();
        test.names = names;
        test
    }

    /// What is still known behind the block about two words from before it.
    pub(super) fn carry(&self, below: Below) -> Option<Below> {
        let depth = |before: usize| self.names.copies(self.len + before).last();
        let Place::Stack(number) = below.number else {
            return None;
        };
        Some(Below {
            number: Place::Stack(depth(number)?),
            end: depth(below.end)?,
        })
    }

    /// Which side of the jump starts a function, if this is how a dispatcher tests for one: true for the
    /// side that is jumped to.
    pub(super) fn function_side(&self) -> Option<bool> {
        self.is_taken_for_selector
    }
}

impl Turn {
    /// The loop goes on: its variable is not equal to the end. If it was below that a turn before, it still is. Returns
    /// whether this can be.
    fn go_on(
        &self,
        test: &BlockTest,
        state: &mut AbsState,
        exit: &Exit,
        values: &mut Values,
    ) -> bool {
        let Some(end) = test.names.copies(self.end).last() else {
            return true;
        };
        let kept_at = self.kept_at.and_then(|address| match address {
            Address::Literal(offset) => Some(offset),
            Address::Copy(depth) => {
                let offset = values.get(state.word_at(Place::Stack(depth))).as_u64()?;
                offset.try_into().ok()
            }
        });
        let places = self.next.iter().map(|&depth| Place::Stack(depth));
        let places: Vec<_> = places.chain(kept_at.map(Place::Memory)).collect();
        let Some(&number) = places.last() else {
            return true;
        };
        let word = |place| values.get(state.word_at(place));
        let (next, ends_at) = (word(number), word(Place::Stack(end)));
        let entry = |name: usize| name.checked_sub(test.len);
        let was_below = exit.before.is_some_and(|before| {
            let number = entry(self.before).map(Place::Stack);
            number == Some(before.number) && entry(self.end) == Some(before.end)
        });
        if !was_below && !next.is_known_below(ends_at, true) {
            return true;
        }
        if let Some((_, high)) = ends_at.range() {
            let trusts = ends_at.trusts();
            // A way that only an assumption excludes is not gone.
            let is_proven = trusts == ValueId::TOP;
            let Some(last) = high.checked_sub(1) else {
                return !is_proven;
            };
            if is_proven && next.range().is_some_and(|(low, _)| low > last) {
                return false;
            }
            for place in places {
                let value = values.get(state.word_at(place)).counted_to((last, trusts));
                let value = values.id(value);
                state.narrow(place, value);
            }
        }
        state.below = Some(Below { number, end });
        true
    }
}

/// Whether `insn` may change memory.
fn writes_memory(insn: &Instruction) -> bool {
    matches!(
        insn.opcode.byte,
        MSTORE | 0x53 | 0x37 | 0x39 | 0x3c | 0x3e | 0x5e | 0xf1 | 0xf2 | 0xf4 | 0xfa
    )
}

/// Blocks followed to a `REVERT`. solc jumps to a shared helper for a panic, and the helper may start with
/// a block of its own.
const MAX_BLOCKS_TO_REVERT: usize = 4;

/// Whether nothing but a `REVERT` or `INVALID` can come after the start of the block at `pc`, as far as its
/// jumps are literal.
pub(super) fn always_reverts(cfg: &ControlFlowGraph, mut pc: usize) -> bool {
    for _ in 0..MAX_BLOCKS_TO_REVERT {
        let Some(block) = cfg.blocks.get(&pc) else {
            return false;
        };
        match &block.edges[..] {
            [] => return block.ends_with_revert,
            [only] if !block.has_dynamic_jump => pc = only.target_pc,
            _ => return false,
        }
    }
    false
}

/// Narrow every copy of a value that a block tested against zero or found to be below a bound. `state` is
/// the one after the jump, which was `taken` or not, and `exit` what the block has computed for it. `is_required`
/// tells whether the other side of the jump only reverts. Returns whether the jump can go this way.
pub(super) fn assume(
    state: &mut AbsState,
    test: &BlockTest,
    (exit, stored): (&Exit, StoredBounds),
    taken: bool,
    is_required: impl Fn() -> bool,
    values: &mut Values,
) -> bool {
    let turn = test.turn.as_ref();
    if let Some(turn) = turn.filter(|turn| turn.goes_on_if_taken == taken)
        && !turn.go_on(test, state, exit, values)
    {
        return false;
    }
    narrow_compared(state, test, (exit, stored), taken, is_required, values);
    true
}

fn narrow_compared(
    state: &mut AbsState,
    test: &BlockTest,
    (exit, stored): (&Exit, StoredBounds),
    taken: bool,
    is_required: impl Fn() -> bool,
    values: &mut Values,
) {
    let height = state.stack.len();
    let mut narrow = |copies: &[usize], narrowed: &dyn Fn(AbsVal) -> AbsVal| {
        for at in copies
            .iter()
            .filter_map(|depth| height.checked_sub(depth + 1))
        {
            let value = narrowed(values.get(state.stack[at]));
            state.stack[at] = values.id(value);
        }
    };
    for condition in &test.conditions {
        let holds = taken != condition.is_negated;
        // What is not zero is only known if it is a flag.
        let known = (!holds || condition.is_flag).then(|| AbsVal::from_u64(u64::from(holds)));
        narrow(&condition.copies, &|v| match known {
            None => v.not_zero(),
            Some(known) if v.is_unknown() || matches!(v, AbsVal::Loaded(_) | AbsVal::Range(_)) => {
                known
            }
            Some(_) => v,
        });
    }
    let holds = taken != test.is_negated;
    // Before 0.6, solc loads the length once more to make a list shorter.
    let loaded = exit.loaded.filter(|_| holds);
    if let Some((_, slot)) = loaded.filter(|(at, _)| test.loaded_at == Some(*at)) {
        state.not_zero = slot;
    }
    let (Some(test), Some(compared)) = (&test.comparison, &exit.compared) else {
        return;
    };
    if test.pc != compared.pc {
        return;
    }
    // `a < b` holds, or its negation `b <= a`; the same with `a` and `b` swapped for `GT`.
    let (lesser, greater) = if (test.op == LT) == holds {
        (0, 1)
    } else {
        (1, 0)
    };
    let (at, written_by) = test.written_by[greater].unzip();
    let bound = compared.operands[greater];
    let least = compared.operands[lesser].range().map_or(0, |(low, _)| low);
    if holds || least > 0 {
        narrow(&test.copies[greater], &AbsVal::not_zero);
        if let Some((_, slot)) = exit.loaded.filter(|(pc, _)| at == Some(*pc)) {
            state.not_zero = slot;
        }
    }
    let (limit, trusts) = match bound.range() {
        Some((_, high)) => (high, None),
        None if written_by == Some(SLOAD) && stored != StoredBounds::Unknown => {
            let slot = match bound {
                AbsVal::Loaded(l) => l.slot,
                _ if stored == StoredBounds::Checked => ValueId::VARYING,
                _ => ValueId::TOP,
            };
            (MAX_STORED_BOUND, Some(slot))
        }
        None => return,
    };
    // The length of an array is usually part of the check. An end that comes from elsewhere may be that of
    // a loop over slots, such as solc's helper that clears a range of them, and then a number about which
    // nothing is known is no index that starts at zero. But a loop goes on behind its end, and only an
    // index that is out of bounds makes the call fail.
    let is_length = match written_by {
        Some(op) => matches!(op, SLOAD | PUSH0..=PUSH32),
        None => compared.operands[greater].as_word32().is_some() && is_required(),
    };
    if !is_length {
        return;
    }
    let Some(high) = limit.checked_sub(u128::from(holds)) else {
        return;
    };
    narrow(&test.copies[lesser], &|v| match trusts {
        Some(slot) => v.at_most_stored(high, slot),
        None => v.at_most(high),
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disasm::disassemble;

    /// Copies, whether it is negated, and whether it is a flag.
    type Found = Vec<(Vec<usize>, bool, bool)>;

    /// The same by a stack that holds every item from before the block, searched for each question. Also the
    /// copies of what the innermost condition compares, whether it is negated, and whether it is from before.
    fn searched(block: &[Instruction]) -> (Found, Option<[Vec<usize>; 2]>, bool, bool) {
        let mut stack: Vec<usize> = (block.len()..block.len() + 2_000).rev().collect();
        let mut operands = Vec::new();
        for (name, insn) in block.iter().enumerate() {
            let top = stack.len() - 1;
            operands.push([stack[top], stack[top - 1]]);
            match (insn.opcode.byte, insn.opcode.outputs) {
                (op @ 0x80..=0x8f, _) => stack.push(stack[top - usize::from(op - 0x80)]),
                (op @ 0x90..=0x9f, _) => stack.swap(top, top - usize::from(op - 0x8f)),
                (_, outputs) => {
                    stack.truncate(stack.len() - usize::from(insn.opcode.inputs));
                    stack.extend((outputs > 0).then_some(name));
                }
            }
        }
        let copies = |of: usize| {
            let depths = stack.iter().rev().take(MAX_STACK).enumerate();
            depths
                .filter(|(_, name)| **name == of)
                .map(|(depth, _)| depth)
                .collect()
        };
        let mut found = Vec::new();
        let mut of = operands[block.len() - 1][1];
        let mut is_negated = false;
        loop {
            let op = block.get(of).map(|insn| insn.opcode.byte);
            let copies_of: Vec<usize> = copies(of);
            if !copies_of.is_empty() {
                found.push((
                    copies_of,
                    is_negated,
                    matches!(op, Some(LT | GT | EQ | ISZERO)),
                ));
            }
            if op != Some(ISZERO) {
                let compared = matches!(op, Some(LT | GT)).then(|| operands[of].map(copies));
                return (found, compared, is_negated, op.is_none());
            }
            of = operands[of][0];
            is_negated = !is_negated;
        }
    }

    #[test]
    fn copies_of_a_condition_are_where_a_search_finds_them() {
        let mut state = 1_u64;
        let mut random = |below: u64| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            (state >> 33) % below
        };
        let (mut chains, mut comparisons, mut from_before) = (0, 0, 0);
        for _ in 0..10_000 {
            let mut code = Vec::new();
            let mut some = |code: &mut Vec<u8>, count: u64| {
                for _ in 0..count {
                    code.push(match random(9) {
                        0 | 1 => 0x80 + random(16) as u8,
                        2..=4 => 0x90 + random(16) as u8,
                        5 => 0x50,
                        6 => [LT, GT][random(2) as usize],
                        7 => ISZERO,
                        _ => PUSH0,
                    });
                }
                random(4)
            };
            let count = some(&mut code, 0) * 8;
            let mut left = some(&mut code, count);
            while left > 0 {
                code.extend([0x80, ISZERO]);
                left -= 1;
                if some(&mut code, 0) == 0 {
                    some(&mut code, 2);
                }
            }
            code.extend([PUSH0, JUMPI]);
            let block = disassemble(&code);
            let test = BlockTest::new(&block);
            let conditions = test.conditions.iter();
            let found: Found = conditions
                .map(|c| (c.copies.clone(), c.is_negated, c.is_flag))
                .collect();
            let (expected, compared, is_negated, is_from_before) = searched(&block);
            assert_eq!(found, expected, "{}", hex::encode(&code));
            let copies = test.comparison.map(|compared| compared.copies);
            assert_eq!(copies, compared, "{}", hex::encode(&code));
            assert_eq!(test.is_negated, is_negated, "{}", hex::encode(&code));
            chains += usize::from(found.len() > 1);
            comparisons += usize::from(copies.is_some_and(|[a, b]| !a.is_empty() || !b.is_empty()));
            from_before += usize::from(is_from_before && !found.is_empty());
        }
        let seen = [chains, comparisons, from_before];
        assert!(seen.iter().all(|&n| n > 300), "{seen:?}");
    }
}
