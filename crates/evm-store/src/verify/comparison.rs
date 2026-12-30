//! Where compiled code is not the target yet, for the author of a source.
//!
//! A report says whether both are the same, and else at which byte they start to differ. That byte is
//! mostly a selector or the place of a jump, because all places change if one function gets longer. So
//! here both codes are read side by side, from the start of each function. What both push at the same
//! step is the same constant, or the place of the same block in each of them, and these two places are
//! compared next. No jump has to be resolved for that, and it does not matter in which order a compiler
//! writes the functions. It can also be the place of data behind the code, and then the data counts.
//!
//! This explains a result and decides none: nothing is accepted because of it.

use super::solc::compile_with_source_map;
use super::source_lines::{Near, SourceLine};
use super::{
    CompiledRuntime, Compilers, SubmissionBundle, is_solidity, recompile_any_license,
    validate_envelope,
};
use anyhow::Result;
use evm_re::disasm::{Instruction, disassemble};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::Range;

/// Most differences in a [`CodeComparison`]. If there are more, the settings are wrong, or the source is
/// that of another contract.
const MAX_DIFFERENCES: usize = 100;

/// Most instructions that a [`Difference`] shows of each code.
const MAX_SHOWN: usize = 24;

/// Most characters of what code copies that a [`Difference`] shows.
const MAX_WORDS: usize = 160;

/// How far from a difference its place in the source is looked for, in instructions, if it has none.
const MAX_AROUND: usize = 8;

/// How many instructions in front of a difference it shows, which are the same in both.
const SHOWN_BEFORE: usize = 4;

/// Most instructions to leave out or add to make two pieces of code the same. Pieces with more in between
/// have nothing to do with each other. The search needs memory for the square of it.
const MAX_EDITS: usize = 200;

/// Most comparisons of two instructions, for all functions together. The target can be any code, and one
/// can be made so that each of its pieces is compared with each one of the other.
const MAX_STEPS: usize = 5_000_000;

/// What a piece of code or a difference costs in steps, because it is kept until the end.
const STEPS_TO_KEEP: usize = 20;

/// Most bytes that are compared where code copies a part of itself. A text or a constant is shorter, the
/// code of another contract is not, but the digest in it is another one with each change of the source.
const MAX_COPIED: usize = 4096;

/// If fewer of the instructions of two functions with different selectors are the same, in percent, it is
/// only a guess that they belong together.
const ALIKE: usize = 75;

/// How compiled code differs from the target, function by function.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct CodeComparison {
    /// What the metadata of both says, if that is not the same.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<OtherMetadata>,
    /// Selectors that only the target has.
    pub missing_functions: Vec<String>,
    /// Selectors that only the compiled code has.
    pub extra_functions: Vec<String>,
    /// What these are called in the source, such as `setFee(uint256)`, by selector, if the compiler says so.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub extra_names: BTreeMap<String, String>,
    /// Functions of these two lists that belong together, because their code is alike. Each one has a
    /// partner until one of the lists is used up, so some of them can be [guesses](OtherName::is_guess).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub other_names: Vec<OtherName>,
    /// Functions with the same instructions in both, wherever these are.
    pub same_functions: Vec<String>,
    /// Functions with at least one difference.
    pub different_functions: Vec<String>,
    /// There was too much to compare, so there can be more differences, and functions that are in none of
    /// these lists.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub is_cut_off: bool,
    /// How many instructions of the target were compared, and how many of them are the same. Guesses do not
    /// count.
    pub compared_instructions: usize,
    pub same_instructions: usize,
    /// In the order of the target, but those that only guesses have come last. If one has several functions,
    /// they share the code.
    pub differences: Vec<Difference>,
    /// How many are not in `differences`, because there are too many.
    #[serde(skip_serializing_if = "is_zero")]
    pub more_differences: usize,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// Compilers write behind the code which release they are, and some settings decide what else is there. So the
/// code of all functions can be the same, and the contract still is not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OtherMetadata {
    pub target: Metadata,
    pub compiled: Metadata,
}

/// What metadata says, without the digest of the source.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Metadata {
    /// What it has, such as `ipfs` and `solc`. Nothing if there is no metadata.
    pub keys: Vec<String>,
    /// The release of the compiler, which solc writes since 0.5.9.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compiler_version: Option<String>,
}

impl Metadata {
    pub(super) fn of(runtime: &[u8]) -> Self {
        let Some(found) = evm_re::metadata::parse_metadata(runtime) else {
            return Self::default();
        };
        // Anything can be in a target, so only plain words and numbers are repeated.
        let plain = |text: String| {
            let is_plain = |b: u8| b.is_ascii_alphanumeric() || b"._+-:;".contains(&b);
            let is_plain = text.len() <= 80 && text.bytes().all(is_plain);
            if is_plain { text } else { "?".to_string() }
        };
        Self {
            keys: found.keys.into_iter().map(plain).collect(),
            compiler_version: found.compiler_version.map(plain),
        }
    }
}

/// A function that is called something else in the source, so it has another selector there. Often nobody
/// knows its name, and the author can only see if the rest is right when it is compared all the same.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OtherName {
    /// Its selector in the target.
    pub target: String,
    /// Its selector in the compiled code.
    pub compiled: String,
    /// What it is called in the source, such as `setFee(uint256)`, if the compiler says so.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// Whether all instructions are the same, so only the name is another one. If not, `differences` has
    /// what is not, under the selector of the target.
    pub is_same: bool,
    /// How many of the instructions of both are the same, in percent.
    pub same_percent: usize,
}

impl OtherName {
    /// Whether they have so little in common that they may not belong together. The source can lack a
    /// function of the target, and have one that the target lacks.
    pub fn is_guess(&self) -> bool {
        self.same_percent < ALIKE
    }
}

/// One place where the instructions are not the same.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Difference {
    /// The functions that get there. None if it is what runs in front of them, or the fallback.
    pub functions: Vec<String>,
    pub target_offset: usize,
    pub compiled_offset: usize,
    /// The last instructions in front of it, which are the same. Places are those of the target.
    pub before: Vec<String>,
    /// What the target has. Nothing if the compiled code only has more.
    pub target: Vec<String>,
    /// What the compiled code has instead.
    pub compiled: Vec<String>,
    /// Where that comes from in the sources, if the compiler says so. If the compiled code has nothing
    /// there, it is what is in front of it, or behind it at the start of a function.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceLine>,
}

/// Two instructions at the same step, as positions in the lists of the target and the compiled code.
type Pair = (usize, usize);

/// Whether nothing runs on from an instruction to the one behind it.
pub(crate) fn ends(insn: &Instruction) -> bool {
    let byte = insn.opcode.byte;
    matches!(byte, 0x00 | 0x56 | 0xf3 | 0xfd | 0xfe | 0xff)
}

pub(crate) struct Code {
    pub(crate) insns: Vec<Instruction>,
    /// All of it, but for the metadata of other contracts in it.
    bytes: Vec<u8>,
    /// For each instruction, the position behind the next one that never runs on to the one behind it.
    end: Vec<usize>,
    /// Positions of the instructions that a jump can go to, by offset.
    places: HashMap<usize, usize>,
    /// How many bytes the pushes in front of jumps have. Compilers write all places with as many, so a
    /// shorter push is a number, even if there is a block with that offset by chance.
    widths: BTreeSet<usize>,
    /// Offsets of what is only known when the contract is created.
    open: HashSet<usize>,
}

impl Code {
    pub(crate) fn new(runtime: &[u8], open: impl Iterator<Item = usize>) -> Self {
        let mut bytes = evm_re::split_executable(runtime).0.to_vec();
        let insns = disassemble(&bytes);
        for metadata in evm_re::metadata::find_all_metadata(&bytes) {
            // That of a contract inside of this one. It has a digest, which changes with every comment.
            let end = metadata.offset + metadata.tail_len;
            bytes[metadata.offset..end].fill(0);
        }
        let places = insns.iter().enumerate();
        let places = places.filter(|(_, insn)| insn.opcode.byte == 0x5b);
        let places = places.map(|(at, insn)| (insn.pc, at)).collect();
        let jumps = insns
            .windows(2)
            .filter(|two| two[0].opcode.is_push() && matches!(two[1].opcode.byte, 0x56 | 0x57));
        let widths = jumps.map(|two| two[0].immediate.len()).collect();
        // From the back, so that a run of blocks is read once and not again for each of them.
        let mut end = vec![insns.len(); insns.len()];
        for at in (0..insns.len()).rev() {
            if ends(&insns[at]) {
                end[at] = at + 1;
            } else if let Some(&behind) = end.get(at + 1) {
                end[at] = behind;
            }
        }
        Self {
            insns,
            bytes,
            end,
            places,
            widths,
            open: open.collect(),
        }
    }

    /// Whether an instruction pushes what is only known when the contract is created, and pushes zeros here.
    fn is_open(&self, insn: &Instruction) -> bool {
        self.open.contains(&(insn.pc + 1))
    }

    /// Whether an instruction pushes an immutable of solc, whose value is filled in when the contract is created.
    /// solc leaves 32 bytes for one, and writes a constant with as few as it needs, so none starts with a zero.
    /// Without a zero in front, it can be either.
    fn is_immutable(&self, insn: &Instruction) -> bool {
        // Code can end in the middle of a push, and the rest reads as zeros.
        let is_whole = insn.pc + insn.byte_len() <= self.bytes.len();
        insn.opcode.byte == 0x7f && insn.immediate.first() == Some(&0) && is_whole
    }

    /// The block that the instruction pushes the place of.
    pub(crate) fn place(&self, at: usize) -> Option<usize> {
        let insn = &self.insns[at];
        let offset = usize::try_from(insn.imm_as_u64()?).ok()?;
        let place = self.places.get(&offset)?;
        self.widths
            .contains(&insn.immediate.len())
            .then_some(*place)
    }

    /// What is copied from the code, if the instruction pushes where that starts. Compilers put long texts
    /// and constants behind the code, so their place is another one as soon as any function gets longer.
    pub(crate) fn copied(&self, at: usize) -> Option<&[u8]> {
        let byte = |at: usize| self.insns.get(at).map_or(0, |insn| insn.opcode.byte);
        let number = |at: usize| {
            let insn = self.insns.get(at).filter(|insn| insn.opcode.is_push())?;
            usize::try_from(insn.imm_as_u64()?).ok()
        };
        // CODECOPY takes where to, where from, and how much, so these are pushed from the last one on.
        let size = match (byte(at + 1), byte(at + 2), byte(at + 3)) {
            // A push or DUP says where to. A contract to create has its size twice.
            (0x5f..=0x8f, 0x39, _) => {
                let before = at.checked_sub(1)?;
                before - usize::from(before > 0 && byte(before) == 0x80)
            }
            // For a text, SWAP2 puts them into this order.
            (_, 0x91, 0x39) => at + 1,
            _ => return None,
        };
        let (start, len) = (number(at)?, number(size)?);
        let bytes = self.bytes.get(start..start.checked_add(len)?)?;
        (len <= MAX_COPIED).then_some(bytes)
    }

    pub(crate) fn at_offset(&self, pc: usize) -> Option<usize> {
        self.insns.binary_search_by_key(&pc, |insn| insn.pc).ok()
    }

    /// Instructions with a few of those that run together with them.
    fn around(&self, own: Range<usize>) -> Near {
        let first = own.start.saturating_sub(MAX_AROUND);
        let blocks = first..own.start;
        let start = blocks.rev().find(|&at| ends(&self.insns[at]));
        let end = self.end.get(own.end.saturating_sub(1)).copied();
        let end = end.unwrap_or(own.end).max(own.end);
        Near {
            in_front: start.map_or(first, |at| at + 1)..own.start,
            behind: own.end..end.min(own.end + MAX_AROUND),
            own,
        }
    }

    /// The offset of an instruction, or the end of the code.
    fn offset(&self, at: usize) -> usize {
        let end = |last: &Instruction| last.pc + last.byte_len();
        let insn = self.insns.get(at).map(|insn| insn.pc);
        insn.unwrap_or_else(|| self.insns.last().map_or(0, end))
    }

    fn show(&self, range: Range<usize>) -> Vec<String> {
        let left_out = range.len().saturating_sub(MAX_SHOWN);
        let mut shown: Vec<String> = range
            .take(MAX_SHOWN)
            .map(|at| {
                let insn = &self.insns[at];
                let text = insn.to_string();
                let text = text.split_once(": ").map_or(&text[..], |(_, text)| text);
                match (self.is_open(insn), insn.immediate.len()) {
                    (true, 32) => format!("{} <immutable>", insn.opcode.name),
                    (true, _) => format!("{} <library>", insn.opcode.name),
                    (false, _) => match self.copied(at) {
                        Some(bytes) => format!("{text} {}", in_words(bytes)),
                        None if self.is_immutable(insn) => format!("{text} <immutable>"),
                        None => text.to_string(),
                    },
                }
            })
            .collect();
        if left_out > 0 {
            shown.push(format!("{left_out} more instructions"));
        }
        shown
    }
}

/// Bytes that code copies, as a text if they are one. Anything can be in a target.
fn in_words(bytes: &[u8]) -> String {
    let is_text = |b: &u8| *b == b' ' || b.is_ascii_graphic() || b.is_ascii_whitespace();
    let words = if bytes.iter().all(is_text) {
        format!("\"{}\"", bytes.escape_ascii())
    } else {
        format!("0x{}", hex::encode(bytes))
    };
    match words.len().checked_sub(MAX_WORDS) {
        None | Some(0) => format!("<{words}>"),
        Some(_) => format!("<{}..., {} bytes>", &words[..MAX_WORDS], bytes.len()),
    }
}

/// What one piece of code has in common with one of the other code: two pieces that start at a [`Pair`]
/// and go on to an instruction that ends them.
#[derive(Default)]
struct Piece {
    /// The places that both push, and the ones that both run into.
    next: Vec<Pair>,
    /// What is not the same: where that starts in both.
    differences: Vec<Pair>,
    /// Instructions of the target, and those that are the same.
    compared: usize,
    same: usize,
}

/// A difference, before anybody knows if it is shown.
struct Gap {
    before: Range<usize>,
    target: Range<usize>,
    compiled: Range<usize>,
    functions: Vec<usize>,
}

struct Comparer {
    target: Code,
    compiled: Code,
    pieces: HashMap<Pair, Piece>,
    gaps: BTreeMap<Pair, Gap>,
    steps: usize,
    max_steps: usize,
}

impl Comparer {
    fn is_same(&self, target: usize, compiled: usize) -> bool {
        let (a, b) = (&self.target.insns[target], &self.compiled.insns[compiled]);
        let same_text = a.opcode.byte == b.opcode.byte
            && (a.immediate == b.immediate || self.compiled.is_open(b));
        // Another place can have the same text, and the same place another one.
        let copied = self.target.copied(target);
        if let Some((a, b)) = copied.zip(self.compiled.copied(compiled)) {
            return a == b;
        }
        same_text || self.target.place(target).is_some() && self.compiled.place(compiled).is_some()
    }

    /// Compare what follows two instructions, unless that has been done already.
    fn piece(&mut self, start: Pair) -> &Piece {
        if !self.pieces.contains_key(&start) {
            let piece = self.compare(start);
            self.steps += STEPS_TO_KEEP * (1 + piece.differences.len());
            self.pieces.insert(start, piece);
        }
        &self.pieces[&start]
    }

    fn compare(&mut self, start: Pair) -> Piece {
        let mut piece = Piece::default();
        let ends = (self.target.end[start.0], self.compiled.end[start.1]);
        let mut at = start;
        while at.0 < ends.0 && at.1 < ends.1 && self.is_same(at.0, at.1) {
            self.steps += 1;
            let is_place = self.target.insns[at.0].opcode.byte == 0x5b;
            if is_place && at != start {
                // Others can jump there as well, so what follows is a piece of its own.
                piece.next.push(at);
                return piece;
            }
            self.follow(at, &mut piece);
            at = (at.0 + 1, at.1 + 1);
            piece.same += 1;
            piece.compared += 1;
        }
        if let Some(next) = self.jumps_or_runs_into(at) {
            piece.next.push(next);
            if next.0 != at.0 {
                // The jump of the target.
                piece.compared += 2;
                piece.same += 2;
            }
            return piece;
        }
        piece.compared = ends.0 - start.0;
        if at == ends {
            return piece;
        }
        // Not the same: find the rest of the piece that is, and what is in between.
        let mut last = at;
        for same in self.align(at, ends).into_iter().chain([ends]) {
            if same.0 > last.0 || same.1 > last.1 {
                let from = last.0.saturating_sub(SHOWN_BEFORE).max(start.0);
                self.gaps.entry(last).or_insert(Gap {
                    before: from..last.0,
                    target: last.0..same.0,
                    compiled: last.1..same.1,
                    functions: Vec::new(),
                });
                piece.differences.push(last);
            }
            if same != ends {
                self.follow(same, &mut piece);
                piece.same += 1;
            }
            last = (same.0 + 1, same.1 + 1);
        }
        piece
    }

    /// Where both go on if one of them jumps to a block and the other one runs into a block. That is the same
    /// if the blocks are: of two functions that end with the same code, one has it and the other one jumps
    /// there, and which one depends on the order of their selectors.
    fn jumps_or_runs_into(&self, (target, compiled): Pair) -> Option<Pair> {
        let runs = |code: &Code, at: usize| {
            let insn = code.insns.get(at);
            insn.is_some_and(|insn| insn.opcode.byte == 0x5b)
        };
        let jumps = |code: &Code, at: usize| {
            let jump = code.insns.get(at + 1)?.opcode.byte == 0x56;
            code.place(at).filter(|_| jump)
        };
        if runs(&self.compiled, compiled) {
            Some((jumps(&self.target, target)?, compiled))
        } else if runs(&self.target, target) {
            Some((target, jumps(&self.compiled, compiled)?))
        } else {
            None
        }
    }

    /// If both instructions push a place, what is there has to be the same as well.
    fn follow(&self, (target, compiled): Pair, piece: &mut Piece) {
        let places = (self.target.place(target), self.compiled.place(compiled));
        if let (Some(target), Some(compiled)) = places {
            piece.next.push((target, compiled));
        }
    }

    /// The pairs of instructions that stay if as few as possible are left out or added between `start` and
    /// `ends`, in their order. This is the greedy algorithm of Myers. None if there is too little in common.
    fn align(&mut self, start: Pair, ends: Pair) -> Vec<Pair> {
        let (len_a, len_b) = (ends.0 - start.0, ends.1 - start.1);
        let most = MAX_EDITS.min(len_a + len_b);
        // For each number of edits, how far each diagonal gets in the target. Diagonal `k` is at `k + edits`.
        let mut reached: Vec<Vec<usize>> = Vec::new();
        // Where a diagonal starts, and the one it comes from in the row before: the diagonal below it
        // (leave out one of the target), or above (add one).
        let step = |before: Option<&Vec<usize>>, k: usize| {
            let before = before.map_or(&[][..], Vec::as_slice);
            let below = k.checked_sub(2);
            let below = below.and_then(|k| Some((before.get(k)? + 1, k)));
            let above = before.get(k).map(|&a| (a, k));
            below.max(above).unwrap_or_default()
        };
        let mut found = None;
        'search: for edits in 0..=most {
            let mut row = vec![0; 2 * edits + 1];
            for k in (0..=2 * edits).step_by(2) {
                let (mut a, _) = step(reached.last(), k);
                // `a - b` is `k - edits`.
                let Some(mut b) = (a + edits).checked_sub(k) else {
                    continue;
                };
                while a < len_a && b < len_b && self.is_same(start.0 + a, start.1 + b) {
                    (a, b) = (a + 1, b + 1);
                    self.steps += 1;
                }
                self.steps += 1;
                row[k] = a;
                if a >= len_a && b >= len_b {
                    reached.push(row);
                    found = Some((edits, k));
                    break 'search;
                }
            }
            reached.push(row);
        }
        let Some((mut edits, mut k)) = found else {
            return Vec::new();
        };
        let mut same = Vec::new();
        loop {
            let a = reached[edits][k];
            let before = edits.checked_sub(1).map(|row| &reached[row]);
            let (from, k_before) = step(before, k);
            for a in (from..a).rev() {
                same.push((start.0 + a, start.1 + a + edits - k));
            }
            let Some(row) = edits.checked_sub(1) else {
                break;
            };
            (edits, k) = (row, k_before);
        }
        same.reverse();
        same
    }

    /// The pieces that follow a pair of instructions, and whether these are all. There can be too much to
    /// compare.
    fn walk(&mut self, start: Pair) -> (HashSet<Pair>, bool) {
        let mut seen = HashSet::from([start]);
        let mut open = vec![start];
        while let Some(pair) = open.pop() {
            self.steps += 1;
            if self.steps > self.max_steps {
                return (seen, false);
            }
            let piece = self.piece(pair);
            let next = piece.next.iter().copied();
            open.extend(next.filter(|&pair| seen.insert(pair)));
            let more = piece.next.len() + piece.differences.len();
            self.steps += more;
        }
        (seen, true)
    }

    /// Where the pieces are not the same.
    fn differences(&self, pieces: &HashSet<Pair>) -> BTreeSet<Pair> {
        let pieces = pieces.iter().filter_map(|pair| self.pieces.get(pair));
        pieces
            .flat_map(|piece| &piece.differences)
            .copied()
            .collect()
    }

    /// Note that a function has these differences.
    fn name_gaps(&mut self, differences: &BTreeSet<Pair>, function: Option<usize>) {
        for at in differences {
            if let Some(gap) = self.gaps.get_mut(at) {
                gap.functions.extend(function);
            }
        }
    }

    /// Which functions of two lists are the same ones under other names, as positions in these lists, and how
    /// many of their instructions are the same, in percent. The two that are most alike belong together, then
    /// the most alike of the others, and so on. None if there is too much to compare.
    fn alike(
        &mut self,
        target: &[Option<usize>],
        compiled: &[Option<usize>],
    ) -> Option<Vec<(Pair, usize)>> {
        let (mut names, mut taken) = (BTreeMap::new(), HashSet::new());
        let mut found = Vec::new();
        for (a, &in_target) in target.iter().enumerate() {
            for (b, &in_compiled) in compiled.iter().enumerate() {
                let Some(start) = in_target.zip(in_compiled).filter(|_| !taken.contains(&b)) else {
                    continue;
                };
                let (pieces, is_all) = self.walk(start);
                if !is_all {
                    return None;
                }
                let gaps = self.differences(&pieces);
                if gaps.is_empty() {
                    // Nothing can be more alike.
                    names.insert(a, (b, 100));
                    taken.insert(b);
                    break;
                }
                let same: usize = pieces.iter().map(|pair| self.pieces[pair].same).sum();
                let gaps = gaps.iter().map(|at| &self.gaps[at]);
                let other: usize = gaps.map(|gap| gap.target.len() + gap.compiled.len()).sum();
                // Each instruction that is the same is one of both. The share counts and not the number, or
                // two short functions that have little in common would come before two long ones.
                let all = 2 * same + other;
                let others = other * 1_000_000 / all;
                found.push((others, (a, b), 2 * same * 100 / all));
            }
        }
        found.sort_unstable();
        for (_, (a, b), percent) in found {
            if !names.contains_key(&a) && taken.insert(b) {
                names.insert(a, (b, percent));
            }
        }
        let names = names.into_iter();
        Some(names.map(|(a, (b, percent))| ((a, b), percent)).collect())
    }
}

/// Offsets of the functions of a contract, by selector.
type Functions = BTreeMap<String, usize>;

/// Compare compiled code with the target.
pub fn compare_code(target_runtime: &[u8], compiled: &CompiledRuntime) -> CodeComparison {
    compare_and_locate(target_runtime, compiled, |_| None)
}

/// The same with the lines of the source. `line` says where some instructions of the compiled code come from.
pub(super) fn compare_and_locate(
    target_runtime: &[u8],
    compiled: &CompiledRuntime,
    line: impl Fn(Near) -> Option<SourceLine>,
) -> CodeComparison {
    let functions = |runtime: &[u8]| -> Functions {
        let (analysis, _, _) = evm_re::analyze_bytecode(runtime);
        let functions = analysis.dispatch.functions.into_iter();
        functions.map(|f| (f.selector, f.entry_pc)).collect()
    };
    let functions = (functions(target_runtime), functions(&compiled.runtime));
    let metadata = OtherMetadata {
        target: Metadata::of(target_runtime),
        compiled: Metadata::of(&compiled.runtime),
    };
    CodeComparison {
        metadata: (metadata.target != metadata.compiled).then_some(metadata),
        ..compare_functions(target_runtime, compiled, functions, MAX_STEPS, line)
    }
}

fn compare_functions(
    target_runtime: &[u8],
    compiled: &CompiledRuntime,
    (in_target, in_compiled): (Functions, Functions),
    max_steps: usize,
    line: impl Fn(Near) -> Option<SourceLine>,
) -> CodeComparison {
    let only = |a: &Functions, b: &Functions| {
        let only = a.keys().filter(|selector| !b.contains_key(*selector));
        only.cloned().collect::<Vec<_>>()
    };
    let mut result = CodeComparison {
        missing_functions: only(&in_target, &in_compiled),
        extra_functions: only(&in_compiled, &in_target),
        ..CodeComparison::default()
    };
    let extra = result.extra_functions.iter();
    let names = extra.filter_map(|selector| compiled.signatures.get_key_value(selector));
    result.extra_names = names.map(|(a, b)| (a.clone(), b.clone())).collect();
    let open = compiled.open_ranges.iter().map(|range| range.offset);
    let mut comparer = Comparer {
        target: Code::new(target_runtime, std::iter::empty()),
        compiled: Code::new(&compiled.runtime, open),
        pieces: HashMap::new(),
        gaps: BTreeMap::new(),
        steps: 0,
        max_steps,
    };

    let selectors: Vec<&String> = in_target.keys().collect();
    let number = |selector: &String| selectors.binary_search(&selector).ok();
    // What is counted and shown. Functions that turn out to have nothing in common are not.
    let mut counted: HashSet<Pair> = HashSet::new();
    let mut found: BTreeSet<Pair> = BTreeSet::new();
    for (selector, &target_pc) in &in_target {
        let Some(&compiled_pc) = in_compiled.get(selector) else {
            continue;
        };
        let entry = comparer.target.at_offset(target_pc);
        let entry = entry.zip(comparer.compiled.at_offset(compiled_pc));
        let Some((pieces, true)) = entry.map(|entry| comparer.walk(entry)) else {
            result.is_cut_off = true;
            continue;
        };
        let differences = comparer.differences(&pieces);
        let list = if differences.is_empty() {
            &mut result.same_functions
        } else {
            &mut result.different_functions
        };
        list.push(selector.clone());
        comparer.name_gaps(&differences, number(selector));
        found.extend(differences);
        counted.extend(pieces);
    }
    // What runs first. It lists the functions, so it cannot be the same if they are not.
    let has_code = !comparer.target.insns.is_empty() && !comparer.compiled.insns.is_empty();
    if has_code && result.missing_functions.is_empty() && result.extra_functions.is_empty() {
        let (pieces, is_all) = comparer.walk((0, 0));
        result.is_cut_off |= !is_all;
        if is_all {
            found.extend(comparer.differences(&pieces));
            counted.extend(pieces);
        }
    }
    let entries = |code: &Code, functions: &Functions, selectors: &[String]| -> Vec<_> {
        let entries = selectors.iter().map(|selector| functions[selector]);
        entries.map(|pc| code.at_offset(pc)).collect()
    };
    let missing = entries(&comparer.target, &in_target, &result.missing_functions);
    let extra = entries(&comparer.compiled, &in_compiled, &result.extra_functions);
    let alike = comparer.alike(&missing, &extra);
    result.is_cut_off |= alike.is_none();
    let mut guessed: BTreeSet<Pair> = BTreeSet::new();
    for ((a, b), same_percent) in alike.unwrap_or_default() {
        let Some(start) = missing[a].zip(extra[b]) else {
            continue;
        };
        let (pieces, is_all) = comparer.walk(start);
        if !is_all {
            result.is_cut_off = true;
            break;
        }
        let differences = comparer.differences(&pieces);
        let (target, compiled_as) = (&result.missing_functions[a], &result.extra_functions[b]);
        let other_name = OtherName {
            target: target.clone(),
            compiled: compiled_as.clone(),
            signature: compiled.signatures.get(compiled_as).cloned(),
            is_same: differences.is_empty(),
            same_percent,
        };
        comparer.name_gaps(&differences, number(target));
        if other_name.is_guess() {
            guessed.extend(differences);
        } else {
            found.extend(differences);
            counted.extend(pieces);
        }
        result.other_names.push(other_name);
    }
    guessed.retain(|at| !found.contains(at));
    for piece in counted.iter().filter_map(|pair| comparer.pieces.get(pair)) {
        result.compared_instructions += piece.compared;
        result.same_instructions += piece.same;
    }
    result.more_differences = (found.len() + guessed.len()).saturating_sub(MAX_DIFFERENCES);
    let shown = found.into_iter().chain(guessed).take(MAX_DIFFERENCES);
    let shown = shown.filter_map(|at| comparer.gaps.remove(&at));
    let shown = shown.map(|mut gap| {
        // Those with another name came last.
        gap.functions.sort_unstable();
        let functions = gap.functions.iter();
        let mut near = gap.compiled.clone();
        if near.is_empty() {
            // The instruction in front of it is one that both have, unless this is where a piece starts.
            near.start -= usize::from(!gap.before.is_empty());
            near.end = near.start + 1;
        }
        Difference {
            functions: functions.map(|&f| selectors[f].clone()).collect(),
            target_offset: comparer.target.offset(gap.target.start),
            compiled_offset: comparer.compiled.offset(gap.compiled.start),
            before: comparer.target.show(gap.before),
            target: comparer.target.show(gap.target),
            compiled: comparer.compiled.show(gap.compiled),
            source: line(comparer.compiled.around(near)),
        }
    });
    result.differences = shown.collect();
    result
}

/// Compile the sources once more and compare the code with the target, to show the author of a submission
/// that is no match where it is not.
pub fn compare_submission(
    submission: &SubmissionBundle,
    target_runtime: &[u8],
    compilers: &Compilers,
) -> Result<CodeComparison> {
    validate_envelope(submission, target_runtime)?;
    if is_solidity(submission)
        && let Ok((compiled, Some(map))) =
            compile_with_source_map(submission, compilers.select(submission)?)
    {
        let line = |instructions| map.line(instructions, &submission.sources);
        return Ok(compare_and_locate(target_runtime, &compiled, line));
    }
    let compiled = recompile_any_license(submission, target_runtime, compilers)?;
    Ok(compare_code(target_runtime, &compiled))
}

#[cfg(test)]
#[path = "comparison_tests.rs"]
pub(crate) mod tests;
