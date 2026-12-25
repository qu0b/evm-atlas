//! What a `JUMPI` proves about the values it tested.
//!
//! Compilers check an array index right before they use it (`x; PUSH N; DUP2; LT; PUSH ok; JUMPI`).
//! The check consumes a copy, so what it proves has to be carried over to the other copies.
//! Legacy solc also tests the result of a `try` twice, with the copies one `DUP1` apart.

use super::domain::{AbsState, AbsVal, MAX_STACK};
use super::values::Values;
use crate::cfg::ControlFlowGraph;
use crate::disasm::Instruction;
use std::collections::HashMap;

const SUB: u8 = 0x03;
const LT: u8 = 0x10;
const GT: u8 = 0x11;
const EQ: u8 = 0x14;
const ISZERO: u8 = 0x15;
const XOR: u8 = 0x18;
const SLOAD: u8 = 0x54;
const JUMPI: u8 = 0x57;
const PUSH0: u8 = 0x5f;
/// Compilers write a number with as few bytes as it needs, and one of 256 selectors starts with a zero.
const PUSH3: u8 = 0x62;
const PUSH4: u8 = 0x63;
const PUSH32: u8 = 0x7f;

/// Assumed limit of a stored number that another number has to stay below, such as the length of an
/// array. It is more than any length and far from any hash.
pub(super) const MAX_STORED_BOUND: u128 = 1 << 96;

/// `LT` or `GT` with its operands, top of the stack first.
#[derive(Debug, Clone, Copy)]
pub(super) struct Comparison {
    pub(super) pc: usize,
    pub(super) operands: [AbsVal; 2],
}

/// Values of one block, named by the instruction that produced them. Items that were on the stack
/// before get the names behind those.
pub(super) struct Names {
    stack: Vec<usize>,
    next_entry: usize,
}

impl Names {
    /// For a block of `len` instructions.
    pub(super) fn new(len: usize) -> Self {
        Self {
            stack: Vec::new(),
            next_entry: len,
        }
    }

    /// Move the names like `insn` moves the values, and call its result `name`. Returns the names of its
    /// first two operands, or `usize::MAX` where it has none. Copying and swapping have none.
    pub(super) fn apply(&mut self, name: usize, insn: &Instruction) -> [usize; 2] {
        let mut operands = [usize::MAX; 2];
        match insn.opcode.byte {
            op @ 0x80..=0x8f => {
                let copy = self.at(usize::from(op - 0x80));
                self.stack.push(copy);
            }
            op @ 0x90..=0x9f => {
                let depth = usize::from(op - 0x8f);
                self.at(depth);
                let top = self.stack.len() - 1;
                self.stack.swap(top, top - depth);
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

    /// Name of the item at `depth`, after making sure the stack is known that deep.
    fn at(&mut self, depth: usize) -> usize {
        while self.stack.len() <= depth {
            self.stack.insert(0, self.next_entry);
            self.next_entry += 1;
        }
        self.stack[self.stack.len() - 1 - depth]
    }

    fn pop(&mut self) -> usize {
        let name = self.at(0);
        self.stack.pop();
        name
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
    /// Whether an odd number of `ISZERO` lies between that condition and the first one.
    is_negated: bool,
    /// Whether the jump is taken if two numbers are equal of which one is as long as a selector.
    is_taken_for_selector: Option<bool>,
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
    /// Opcodes that computed the operands, if they did not come from another block.
    written_by: [Option<u8>; 2],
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
        let mut condition = jump.map_or(usize::MAX, |(_, [_, condition])| *condition);

        let opcode = |name: usize| block.get(name).map(|insn| insn.opcode.byte);
        // A block can hold thousands of items and as many `ISZERO`, so do not search the stack for each.
        let mut depths: HashMap<usize, Vec<usize>> = HashMap::new();
        for (depth, name) in names.stack.iter().rev().take(MAX_STACK).enumerate() {
            depths.entry(*name).or_default().push(depth);
        }
        let copies = |of: usize| depths.get(&of).cloned().unwrap_or_default();
        let mut test = Self::default();
        loop {
            let copies = copies(condition);
            if !copies.is_empty() {
                test.conditions.push(Condition {
                    copies,
                    is_negated: test.is_negated,
                    is_flag: matches!(opcode(condition), Some(LT..=EQ | ISZERO)),
                });
            }
            if opcode(condition) != Some(ISZERO) {
                break;
            }
            test.is_negated = !test.is_negated;
            condition = operands[condition][0];
        }
        if let Some(op @ (LT | GT)) = opcode(condition) {
            test.comparison = Some(Compared {
                pc: block[condition].pc,
                op,
                copies: operands[condition].map(copies),
                written_by: operands[condition].map(opcode),
            });
        }
        let tests_equality = match opcode(condition) {
            Some(EQ) => Some(true),
            // Not zero if the operands differ.
            Some(SUB | XOR) => Some(false),
            _ => None,
        };
        test.is_taken_for_selector = tests_equality
            .filter(|_| {
                let is_selector = |name| matches!(opcode(name), Some(PUSH3 | PUSH4));
                operands[condition].into_iter().any(is_selector)
            })
            .map(|is_equality| is_equality != test.is_negated);
        test
    }

    /// Which side of the jump starts a function, if this is how a dispatcher tests for one: true for the
    /// side that is jumped to.
    pub(super) fn function_side(&self) -> Option<bool> {
        self.is_taken_for_selector
    }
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
/// the one after the jump, which was `taken` or not, and `compared` the last comparison. `is_required` tells
/// whether the other side of the jump only reverts.
pub(super) fn assume(
    state: &mut AbsState,
    test: &BlockTest,
    compared: Option<&Comparison>,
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
        if !holds || condition.is_flag {
            let known = AbsVal::from_u64(u64::from(holds));
            narrow(&condition.copies, &|v| {
                if v.is_unknown() { known } else { v }
            });
        }
    }
    let holds = taken != test.is_negated;
    let (Some(test), Some(compared)) = (&test.comparison, compared) else {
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
    let written_by = test.written_by[greater];
    let limit = match compared.operands[greater].range() {
        Some((_, high)) => high,
        None if written_by == Some(SLOAD) => MAX_STORED_BOUND,
        None => return,
    };
    // The length of an array is usually part of the check. An end that comes from elsewhere may be that of
    // a loop over slots, such as solc's helper that clears a range of them, and then a number about which
    // nothing is known is no index that starts at zero. But a loop goes on behind its end, and only an
    // index that is out of bounds makes the call fail.
    let is_shared_constant =
        written_by.is_none() && compared.operands[greater].as_word32().is_some();
    let is_length = matches!(written_by, Some(SLOAD | PUSH0..=PUSH32));
    if !is_length && !(is_shared_constant && is_required()) {
        return;
    }
    let Some(high) = limit.checked_sub(u128::from(holds)) else {
        return;
    };
    narrow(&test.copies[lesser], &|v| v.at_most(high));
}
