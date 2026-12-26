//! Where a hashed range of memory ends, relative to the word that was stored last.
//!
//! solc hashes a `string` or `bytes` key together with the slot of its mapping, which it stores right
//! behind the key: the range ends where that word ends. A string that is hashed on its own may be followed
//! by a stored zero, its terminator, and then the range ends where that word starts. Neither address nor
//! length are known, but their difference is, because all of them are sums of the same few values.
//!
//! solc computes such a length from the address where the last word ends. If it is a literal, somebody wrote a few
//! words and their hash in assembly, and the last one can be anything.

use super::bounds::Names;
use crate::disasm::Instruction;
use std::collections::BTreeMap;

/// An address in memory is the sum of a pointer, a length, and an offset. Hostile code could sum up
/// thousands of values.
const MAX_TERMS: usize = 8;

const ADD: u8 = 0x01;
const SUB: u8 = 0x03;
const NOT: u8 = 0x19;
const KECCAK256: u8 = 0x20;
const MSTORE: u8 = 0x52;
const JUMPDEST: u8 = 0x5b;

/// Sum of a constant and multiples of unknown values, modulo 2^64. No memory address comes near that.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Sum {
    constant: u64,
    /// Factors that are not 0, by the name of their value.
    terms: BTreeMap<usize, u64>,
}

impl Sum {
    fn constant(constant: u64) -> Self {
        Self {
            constant,
            terms: BTreeMap::new(),
        }
    }

    fn value(name: usize) -> Self {
        Self {
            constant: 0,
            terms: BTreeMap::from([(name, 1)]),
        }
    }

    /// `self + factor * other`
    fn plus(mut self, factor: u64, other: &Self) -> Self {
        self.constant = self
            .constant
            .wrapping_add(factor.wrapping_mul(other.constant));
        for (&name, &times) in &other.terms {
            let sum = self.terms.entry(name).or_default();
            *sum = sum.wrapping_add(factor.wrapping_mul(times));
        }
        self.terms.retain(|_, times| *times != 0);
        self
    }
}

/// Bytes from the start of the word stored last to the end of the hashed range, by the PC of the
/// `KECCAK256`. Negative if the range ends before that word. Left out if it is not known, if memory was written in
/// another way since, or if the length is a literal number of whole words.
///
/// Takes time linear in the code size.
pub(super) fn hash_ends(insns: &[Instruction]) -> BTreeMap<usize, i64> {
    const MINUS_ONE: u64 = u64::MAX;
    let mut ends = BTreeMap::new();
    // Code can only be entered at a `JUMPDEST`.
    for block in insns.chunk_by(|_, next| next.opcode.byte != JUMPDEST) {
        let mut names = Names::new(block.len());
        let mut sums: Vec<Sum> = Vec::with_capacity(block.len());
        let mut last_store: Option<Sum> = None;
        for (name, insn) in block.iter().enumerate() {
            let operands = names.apply(name, insn);
            let operand = |i: usize| {
                let name = operands[i];
                sums.get(name).cloned().unwrap_or_else(|| Sum::value(name))
            };
            let result = match insn.opcode.byte {
                0x5f..=0x7f => insn.imm_as_word32().map(|word| {
                    let (_, low) = word.as_rchunks::<8>();
                    Sum::constant(low.last().map_or(0, |low| u64::from_be_bytes(*low)))
                }),
                ADD => Some(operand(0).plus(1, &operand(1))),
                SUB => Some(operand(0).plus(MINUS_ONE, &operand(1))),
                NOT => Some(Sum::constant(MINUS_ONE).plus(MINUS_ONE, &operand(0))),
                _ => None,
            };
            match insn.opcode.byte {
                MSTORE => last_store = Some(operand(0)),
                KECCAK256 => {
                    let end = operand(0).plus(1, &operand(1));
                    let distance = last_store.as_ref().map(|at| end.plus(MINUS_ONE, at));
                    let length = block.get(operands[1]).filter(|by| by.opcode.is_push());
                    let is_literal = length.is_some() && operand(1).constant.is_multiple_of(0x20);
                    let distance = distance.filter(|d| d.terms.is_empty() && !is_literal);
                    if let Some(distance) = distance {
                        ends.insert(insn.pc, distance.constant.cast_signed());
                    }
                }
                op if writes_memory(op) => last_store = None,
                _ => {}
            }
            let result = result.filter(|sum| sum.terms.len() <= MAX_TERMS);
            sums.push(result.unwrap_or_else(|| Sum::value(name)));
        }
    }
    ends
}

fn writes_memory(op: u8) -> bool {
    // MSTORE8, *COPY, EXTCODECOPY, and calls with their output.
    matches!(
        op,
        0x53 | 0x37 | 0x39 | 0x3e | 0x5e | 0x3c | 0xf1 | 0xf2 | 0xf4 | 0xfa
    )
}
