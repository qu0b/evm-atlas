//! What a `JUMPI` proves about the values it tested.
//!
//! Compilers check an array index right before they use it (`x; PUSH N; DUP2; LT; PUSH ok; JUMPI`).
//! The check consumes a copy, so what it proves has to be carried over to the other copies.
//! Legacy solc also tests the result of a `try` twice, with the copies one `DUP1` apart.

use super::domain::{AbsState, AbsVal};
use crate::disasm::Instruction;

const LT: u8 = 0x10;
const GT: u8 = 0x11;
const EQ: u8 = 0x14;
const ISZERO: u8 = 0x15;
const SLOAD: u8 = 0x54;
const JUMPI: u8 = 0x57;
const PUSH0: u8 = 0x5f;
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
struct Names {
    stack: Vec<usize>,
    next_entry: usize,
}

impl Names {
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

/// Narrow every copy of a value that `block`, which ends with a `JUMPI`, tested against zero or found to
/// be below a bound. `state` is the one after the jump, which was `taken` or not, and `compared` the last
/// comparison.
pub(super) fn assume(
    state: &mut AbsState,
    block: &[Instruction],
    compared: Option<&Comparison>,
    taken: bool,
) {
    let mut names = Names {
        stack: Vec::new(),
        next_entry: block.len(),
    };
    let mut operands = vec![[usize::MAX; 2]; block.len()];
    let mut condition = usize::MAX;
    for (name, insn) in block.iter().enumerate() {
        match insn.opcode.byte {
            op @ 0x80..=0x8f => {
                let copy = names.at(usize::from(op - 0x80));
                names.stack.push(copy);
            }
            op @ 0x90..=0x9f => {
                let depth = usize::from(op - 0x8f);
                names.at(depth);
                let top = names.stack.len() - 1;
                names.stack.swap(top, top - depth);
            }
            JUMPI => {
                names.pop();
                condition = names.pop();
            }
            _ => {
                for i in 0..usize::from(insn.opcode.inputs) {
                    let operand = names.pop();
                    if let Some(slot) = operands[name].get_mut(i) {
                        *slot = operand;
                    }
                }
                if insn.opcode.outputs > 0 {
                    names.stack.push(name);
                }
            }
        }
    }

    let opcode = |name: usize| block.get(name).map(|insn| insn.opcode.byte);
    let mut holds = taken;
    loop {
        // What is not zero is only known if it is a flag.
        let is_flag = matches!(opcode(condition), Some(LT..=EQ | ISZERO));
        if !holds || is_flag {
            let copies = names.stack.iter().rev().zip(state.stack.iter_mut().rev());
            for (_, value) in copies.filter(|(name, v)| **name == condition && v.is_unknown()) {
                *value = AbsVal::from_u64(u64::from(holds));
            }
        }
        if opcode(condition) != Some(ISZERO) {
            break;
        }
        condition = operands[condition][0];
        holds = !holds;
    }
    let (Some(op @ (LT | GT)), Some(compared)) = (opcode(condition), compared) else {
        return;
    };
    if block[condition].pc != compared.pc {
        return;
    }
    // `a < b` holds, or its negation `b <= a`; the same with `a` and `b` swapped for `GT`.
    let (lesser, greater) = if (op == LT) == holds { (0, 1) } else { (1, 0) };
    let written_by = opcode(operands[condition][greater]);
    let limit = match compared.operands[greater].range() {
        Some((_, high)) => high,
        None if written_by == Some(SLOAD) => MAX_STORED_BOUND,
        None => return,
    };
    // The length of an array is part of the check. An end that comes from elsewhere may be that of a
    // loop over slots, such as solc's helper that clears a range of them, and then a number about which
    // nothing is known is no index that starts at zero.
    if !matches!(written_by, Some(SLOAD | PUSH0..=PUSH32)) {
        return;
    }
    let Some(high) = limit.checked_sub(u128::from(holds)) else {
        return;
    };
    let number = operands[condition][lesser];
    let copies = names.stack.iter().rev().zip(state.stack.iter_mut().rev());
    for (_, value) in copies.filter(|(name, _)| **name == number) {
        *value = value.at_most(high);
    }
}
