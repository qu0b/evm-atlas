//! Where a hashed range of memory ends, relative to the word that was stored last.
//!
//! solc hashes a `string` or `bytes` key together with the slot of its mapping, which it stores right
//! behind the key: the range ends where that word ends. A string that is hashed on its own may be followed
//! by a stored zero, its terminator, and then the range ends where that word starts. Neither address nor
//! length are known, but their difference is, because all of them are sums of the same few values.
//!
//! solc computes such a length from the address where the last word ends. If it is a literal, somebody wrote a few
//! words and their hash in assembly, and the last one can be anything.
//!
//! via-IR often loads the pointer in one block and hashes in another, and then the distance is not known. Such a
//! length is still a difference of addresses, and nothing in the block speaks against the end. A length of another
//! origin, such as an argument, has nothing to do with the word that happened to be stored last.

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

/// What is known about the end of a hashed range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HashEnd {
    /// Bytes from the start of the word stored last to the end of the range. Negative if the range ends before that
    /// word.
    Behind(i64),
    /// The length is a difference of addresses, and whether the word ends the range depends on values of earlier
    /// blocks only.
    Difference,
}

/// What a block tells about a range that it hashes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Hashed {
    /// The length, if it is the same whatever the addresses are.
    pub(super) len: Option<u64>,
    pub(super) end: Option<HashEnd>,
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

    fn subtracts(&self) -> bool {
        self.terms.values().any(|times| times.cast_signed() < 0)
    }

    /// Whether this length looks like one between two addresses. `distance` lies between the word stored `at` and
    /// the end of the range.
    ///
    /// `(pointer + key length) - pointer + 0x20` leaves the length of the key. It is part of the address of the
    /// word, too, and so not of the distance.
    fn is_difference(&self, at: Option<&Self>, distance: &Self) -> bool {
        let mut names = self.terms.keys();
        let is_key = |name: &usize| {
            at.is_some_and(|at| at.terms.contains_key(name)) && !distance.terms.contains_key(name)
        };
        self.subtracts() || names.any(is_key)
    }
}

/// What each `KECCAK256` hashes, by its PC. The end is left out if nothing is known, if memory was written in another
/// way since, or if the length is a literal number of whole words.
///
/// Takes time linear in the code size.
pub(super) fn hash_ends(insns: &[Instruction]) -> BTreeMap<usize, Hashed> {
    const MINUS_ONE: u64 = u64::MAX;
    let mut ends = BTreeMap::new();
    // Code can only be entered at a `JUMPDEST`.
    for block in insns.chunk_by(|_, next| next.opcode.byte != JUMPDEST) {
        // Few blocks hash anything, and nothing behind the last hash of one matters.
        let Some(last) = (block.iter()).rposition(|insn| insn.opcode.byte == KECCAK256) else {
            continue;
        };
        let block = &block[..=last];
        let mut names = Names::new(block.len());
        let mut sums: Vec<Sum> = Vec::with_capacity(block.len());
        let mut last_store: Option<Sum> = None;
        let is_from_before = |sum: &Sum| sum.terms.keys().all(|&name| name >= block.len());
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
                    let length = operand(1);
                    let is_literal = block.get(operands[1]).is_some_and(|by| by.opcode.is_push())
                        && length.constant.is_multiple_of(0x20);
                    // Without a store in this block, the address of the last one is unknown.
                    let d = match &last_store {
                        Some(at) => end.plus(MINUS_ONE, at),
                        None => end,
                    };
                    let end = if last_store.is_some() && d.terms.is_empty() {
                        Some(HashEnd::Behind(d.constant.cast_signed()))
                    } else {
                        let is_difference = length.is_difference(last_store.as_ref(), &d);
                        // If the start is left over, the length was not measured from there.
                        let start = operand(0);
                        let has_start = d.terms.keys().any(|name| start.terms.contains_key(name));
                        let may_end = is_difference && (!has_start || d.subtracts());
                        (may_end && is_from_before(&d)).then_some(HashEnd::Difference)
                    };
                    let hashed = Hashed {
                        len: length.terms.is_empty().then_some(length.constant),
                        end: end.filter(|_| !is_literal),
                    };
                    ends.insert(insn.pc, hashed);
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
