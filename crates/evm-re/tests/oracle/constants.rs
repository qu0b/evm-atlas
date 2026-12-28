//! The part of every stack item that the code alone determines.
//!
//! `S + 2 * calldataload(4) + 1` has the constant part `S + 1`: every term that depends on the input
//! counts as zero. For the address of an array element, that is where the array starts.

use super::{Machine, U256, binary};
use std::collections::HashMap;

#[derive(Default)]
pub struct Constants {
    /// Same length as the stack of the machine.
    stack: Vec<U256>,
    /// `(word, constant part)` by the offset it was stored at.
    memory: HashMap<U256, (U256, U256)>,
}

impl Constants {
    /// Constant part of the item at `depth`.
    pub fn peek(&self, depth: usize) -> Option<U256> {
        let idx = self.stack.len().checked_sub(depth + 1)?;
        Some(self.stack[idx])
    }

    /// Execute one instruction of `machine` as well. Returns what the machine does.
    pub fn step(&mut self, machine: &mut Machine<'_>) -> Option<super::Halt> {
        let op = machine.opcode();
        let operand = |depth| machine.peek(depth).unwrap_or_default();
        let operands = [operand(0), operand(1)];
        let part = |depth| self.peek(depth).unwrap_or_default();
        let parts = [part(0), part(1)];
        let halt = machine.step();
        if halt.is_some() {
            return halt;
        }
        let height = machine.stack.len();
        let result = machine.peek(0).unwrap_or_default();
        match op {
            0x80..=0x8f => self
                .stack
                .push(self.stack[height - 1 - usize::from(op - 0x7f)]),
            0x90..=0x9f => self
                .stack
                .swap(height - 1, height - 1 - usize::from(op - 0x8f)),
            0x50
            | 0x52..=0x53
            | 0x55..=0x57
            | 0x5b
            | 0x5d
            | 0x5e
            | 0x37
            | 0x39
            | 0x3c
            | 0x3e
            | 0xa0..=0xa4 => {
                if op == 0x52 {
                    self.memory.insert(operands[0], (operands[1], parts[1]));
                }
                self.stack.truncate(height);
            }
            _ => {
                let part = match op {
                    0x5f..=0x7f => result,
                    // Sums and multiples keep their constant term.
                    0x01 | 0x02 | 0x1b => binary(op, parts[0], parts[1]),
                    0x03..=0x1d if parts == operands => result,
                    // Other writes may have replaced the word.
                    0x51 => match self.memory.get(&operands[0]) {
                        Some((word, part)) if *word == result => *part,
                        _ => U256::ZERO,
                    },
                    _ => U256::ZERO,
                };
                self.stack.truncate(height - 1);
                self.stack.push(part);
            }
        }
        None
    }
}
