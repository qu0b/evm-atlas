//! Words that another copy of the contract may have in their place.
//!
//! Compilers push a literal without leading zeros, so a `PUSH32` that begins with one has room for an
//! immutable. One that fills its word looks like a literal, but it can be an immutable too: a hash, or a
//! short text. Another deployment has another word there and may take the other side of a branch, so no
//! condition on such a word may hide one.

use crate::disasm::Instruction;
use crate::selector::word::Word;
use std::collections::HashSet;

/// Words kept per contract. What is computed from an immutable is unknown when there are more.
const MAX_WORDS: usize = 1 << 14;

/// The words that deployment may have written, and those that are computed from them.
#[derive(Debug, Default)]
pub(super) struct Filled(HashSet<Word>);

impl Filled {
    pub(super) fn of(insns: &[Instruction]) -> Self {
        let pushed = insns.iter().filter(|insn| insn.opcode.byte == 0x7f);
        let words = pushed.filter_map(|insn| insn.imm_as_word32().map(Word::from_be_bytes));
        Self(words.filter(|word| fills_word(*word)).collect())
    }

    /// The same words but for the `selectors`, each as `bytes4` and as the negative number that solc adds to compare with
    /// it. Code that tells functions apart by them has them as literals: another copy with others would have other functions.
    pub(super) fn without(mut self, selectors: impl Iterator<Item = u32>) -> Self {
        for selector in selectors
            .filter_map(|selector| Word::apply(0x1b, Word::new(224), Word::new(selector.into())))
        {
            self.0.remove(&selector);
            if let Some(negative) = Word::apply(0x03, Word::ZERO, selector) {
                self.0.remove(&negative);
            }
        }
        self
    }

    pub(super) fn contains(&self, word: Word) -> bool {
        self.0.contains(&word)
    }

    /// Whether `result`, which is computed from `operands`, can be told from the literals of the code. If one
    /// of them may be an immutable, it is kept in mind only if it fills its word as well.
    pub(super) fn keeps(&mut self, operands: &[Word], result: Word) -> bool {
        if !operands.iter().any(|word| self.contains(*word)) {
            // The code computes this word from literals, so it is one, also where a `PUSH32` has it: the
            // `bytes1` constant `0x01` is the same word as `1 << 248`.
            self.0.remove(&result);
            return true;
        }
        let is_kept = fills_word(result) && self.0.len() < MAX_WORDS;
        if is_kept {
            self.0.insert(result);
        }
        is_kept
    }
}

/// Masks and negative numbers begin with ones. They meet other constants in all kinds of code, so they are taken
/// for the literals that they mostly are.
fn fills_word(word: Word) -> bool {
    !matches!(word.to_be_bytes()[0], 0x00 | 0xff)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disasm::disassemble;

    #[test]
    fn a_word_is_an_immutable_by_where_it_comes_from() {
        let word = |first: u8| {
            Word::from_be_bytes(std::array::from_fn(|i| if i == 0 { first } else { 0xa7 }))
        };
        let push = |first: u8| [&[0x7f][..], &word(first).to_be_bytes()].concat();
        let code = [push(0xa7), push(0x00), push(0xff), vec![0x60, 0x01]].concat();
        let mut filled = Filled::of(&disassemble(&code));
        assert!(filled.contains(word(0xa7)));
        assert!(!filled.contains(word(0x00)) && !filled.contains(word(0xff)));
        // `1 << 248`, which begins like one.
        let shifted = Word::apply(0x1b, Word::new(248), Word::ONE).unwrap();
        assert!(filled.keeps(&[Word::new(248), Word::ONE], shifted));
        assert!(!filled.contains(shifted));
        // What is computed from an immutable is one, unless it could be any number.
        let next = Word::apply(0x01, word(0xa7), Word::ONE).unwrap();
        assert!(filled.keeps(&[word(0xa7), Word::ONE], next) && filled.contains(next));
        assert!(!filled.keeps(&[next, Word::new(0xff)], Word::new(0xa8)));
        assert!(!filled.contains(Word::new(0xa8)));
        // The same word pushed as a constant and computed for a mask.
        let mut both = Filled::of(&disassemble(
            &[&[0x7f][..], &shifted.to_be_bytes()].concat(),
        ));
        assert!(both.contains(shifted));
        assert!(both.keeps(&[Word::new(248), Word::ONE], shifted));
        assert!(!both.contains(shifted));
        // More words than are kept say nothing.
        filled.0.extend((0..MAX_WORDS as u128).map(Word::new));
        assert!(!filled.keeps(&[next, Word::ONE], word(0xa8)));
    }
}
