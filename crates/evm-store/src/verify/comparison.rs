//! Where compiled code is not the target yet, for the author of a source.
//!
//! A report says whether both are the same, and else at which byte they start to differ. That byte is
//! mostly a selector or the place of a jump, because all places change if one function gets longer. So
//! here both codes are read side by side, from the start of each function. What both push at the same
//! step is the same constant, or the place of the same block in each of them, and these two places are
//! compared next. No jump has to be resolved for that, and it does not matter in which order a compiler
//! writes the functions.
//!
//! This explains a result and decides none: nothing is accepted because of it.

use super::{CompiledRuntime, Compilers, SubmissionBundle, recompile_any_license};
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

/// How compiled code differs from the target, function by function.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct CodeComparison {
    /// Selectors that only the target has.
    pub missing_functions: Vec<String>,
    /// Selectors that only the compiled code has.
    pub extra_functions: Vec<String>,
    /// Functions with the same instructions in both, wherever these are.
    pub same_functions: Vec<String>,
    /// Functions with at least one difference.
    pub different_functions: Vec<String>,
    /// There was too much to compare, so there can be more differences, and functions that are in none of
    /// these lists.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub is_cut_off: bool,
    /// How many instructions of the target were compared, and how many of them are the same.
    pub compared_instructions: usize,
    pub same_instructions: usize,
    /// In the order of the target. If one has several functions, they share the code.
    pub differences: Vec<Difference>,
    /// How many are not in `differences`, because there are too many.
    #[serde(skip_serializing_if = "is_zero")]
    pub more_differences: usize,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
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
}

/// Two instructions at the same step, as positions in the lists of the target and the compiled code.
type Pair = (usize, usize);

struct Code {
    insns: Vec<Instruction>,
    /// Positions of the instructions that a jump can go to, by offset.
    places: HashMap<usize, usize>,
    /// How many bytes the pushes in front of jumps have. Compilers write all places with as many, so a
    /// shorter push is a number, even if there is a block with that offset by chance.
    widths: BTreeSet<usize>,
    /// Offsets of what is only known when the contract is created.
    open: HashSet<usize>,
}

impl Code {
    fn new(runtime: &[u8], open: impl Iterator<Item = usize>) -> Self {
        let insns = disassemble(evm_re::split_executable(runtime).0);
        let places = insns.iter().enumerate();
        let places = places.filter(|(_, insn)| insn.opcode.byte == 0x5b);
        let places = places.map(|(at, insn)| (insn.pc, at)).collect();
        let jumps = insns
            .windows(2)
            .filter(|two| two[0].opcode.is_push() && matches!(two[1].opcode.byte, 0x56 | 0x57));
        let widths = jumps.map(|two| two[0].immediate.len()).collect();
        Self {
            insns,
            places,
            widths,
            open: open.collect(),
        }
    }

    /// The block that the instruction pushes the place of.
    fn place(&self, at: usize) -> Option<usize> {
        let insn = &self.insns[at];
        let offset = usize::try_from(insn.imm_as_u64()?).ok()?;
        let place = self.places.get(&offset)?;
        self.widths
            .contains(&insn.immediate.len())
            .then_some(*place)
    }

    /// The position behind the next instruction that never runs on to the one behind it.
    fn end(&self, at: usize) -> usize {
        let ends = |insn: &Instruction| {
            let byte = insn.opcode.byte;
            matches!(byte, 0x00 | 0x56 | 0xf3 | 0xfd | 0xfe | 0xff)
        };
        let rest = &self.insns[at..];
        at + rest.iter().position(ends).map_or(rest.len(), |end| end + 1)
    }

    fn at_offset(&self, pc: usize) -> Option<usize> {
        self.insns.binary_search_by_key(&pc, |insn| insn.pc).ok()
    }

    /// The offset of an instruction, or the end of the code.
    fn offset(&self, at: usize) -> usize {
        let end = |last: &Instruction| last.pc + last.byte_len();
        let insn = self.insns.get(at).map(|insn| insn.pc);
        insn.unwrap_or_else(|| self.insns.last().map_or(0, end))
    }

    fn show(&self, range: Range<usize>) -> Vec<String> {
        let left_out = range.len().saturating_sub(MAX_SHOWN);
        let shown = self.insns[range].iter().take(MAX_SHOWN);
        let mut shown: Vec<String> = shown
            .map(|insn| {
                let text = insn.to_string();
                let text = text.split_once(": ").map_or(&text[..], |(_, text)| text);
                match (self.open.contains(&(insn.pc + 1)), insn.immediate.len()) {
                    (true, 32) => format!("{} <immutable>", insn.opcode.name),
                    (true, _) => format!("{} <library>", insn.opcode.name),
                    (false, _) => text.to_string(),
                }
            })
            .collect();
        if left_out > 0 {
            shown.push(format!("{left_out} more instructions"));
        }
        shown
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
            && (a.immediate == b.immediate || self.compiled.open.contains(&(b.pc + 1)));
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
        let ends = (self.target.end(start.0), self.compiled.end(start.1));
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

    /// All differences from a pair of instructions on, or none if there is too much to compare.
    fn walk(&mut self, start: Pair) -> Option<BTreeSet<Pair>> {
        let (mut found, mut seen) = (BTreeSet::new(), HashSet::from([start]));
        let mut open = vec![start];
        while let Some(pair) = open.pop() {
            self.steps += 1;
            if self.steps > self.max_steps {
                return None;
            }
            let piece = self.piece(pair);
            found.extend(&piece.differences);
            let next = piece.next.iter().copied();
            open.extend(next.filter(|&pair| seen.insert(pair)));
            let more = piece.next.len() + piece.differences.len();
            self.steps += more;
        }
        Some(found)
    }
}

/// Offsets of the functions of a contract, by selector.
type Functions = BTreeMap<String, usize>;

/// Compare compiled code with the target.
pub fn compare_code(target_runtime: &[u8], compiled: &CompiledRuntime) -> CodeComparison {
    let functions = |runtime: &[u8]| -> Functions {
        let (analysis, _, _) = evm_re::analyze_bytecode(runtime);
        let functions = analysis.dispatch.functions.into_iter();
        functions.map(|f| (f.selector, f.entry_pc)).collect()
    };
    let functions = (functions(target_runtime), functions(&compiled.runtime));
    compare_functions(target_runtime, compiled, functions, MAX_STEPS)
}

fn compare_functions(
    target_runtime: &[u8],
    compiled: &CompiledRuntime,
    (in_target, in_compiled): (Functions, Functions),
    max_steps: usize,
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
    let open = compiled.open_ranges.iter().map(|range| range.offset);
    let mut comparer = Comparer {
        target: Code::new(target_runtime, std::iter::empty()),
        compiled: Code::new(&compiled.runtime, open),
        pieces: HashMap::new(),
        gaps: BTreeMap::new(),
        steps: 0,
        max_steps,
    };

    let mut found: BTreeSet<Pair> = BTreeSet::new();
    let selectors: Vec<&String> = in_target.keys().collect();
    for (number, (selector, &target_pc)) in in_target.iter().enumerate() {
        let Some(&compiled_pc) = in_compiled.get(selector) else {
            continue;
        };
        let entry = comparer.target.at_offset(target_pc);
        let entry = entry.zip(comparer.compiled.at_offset(compiled_pc));
        let list = match entry.and_then(|entry| comparer.walk(entry)) {
            None => {
                result.is_cut_off = true;
                continue;
            }
            Some(differences) if differences.is_empty() => &mut result.same_functions,
            Some(differences) => {
                for at in &differences {
                    if let Some(gap) = comparer.gaps.get_mut(at) {
                        gap.functions.push(number);
                    }
                }
                found.extend(differences);
                &mut result.different_functions
            }
        };
        list.push(selector.clone());
    }
    // What runs first. It lists the functions, so it cannot be the same if they are not.
    let has_code = !comparer.target.insns.is_empty() && !comparer.compiled.insns.is_empty();
    if has_code && result.missing_functions.is_empty() && result.extra_functions.is_empty() {
        match comparer.walk((0, 0)) {
            Some(differences) => found.extend(differences),
            None => result.is_cut_off = true,
        }
    }
    for piece in comparer.pieces.values() {
        result.compared_instructions += piece.compared;
        result.same_instructions += piece.same;
    }
    result.more_differences = found.len().saturating_sub(MAX_DIFFERENCES);
    let shown = found.into_iter().take(MAX_DIFFERENCES);
    let shown = shown.filter_map(|at| comparer.gaps.remove(&at));
    let shown = shown.map(|gap| Difference {
        functions: gap
            .functions
            .iter()
            .map(|&f| selectors[f].clone())
            .collect(),
        target_offset: comparer.target.offset(gap.target.start),
        compiled_offset: comparer.compiled.offset(gap.compiled.start),
        before: comparer.target.show(gap.before),
        target: comparer.target.show(gap.target),
        compiled: comparer.compiled.show(gap.compiled),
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
    let compiled = recompile_any_license(submission, target_runtime, compilers)?;
    Ok(compare_code(target_runtime, &compiled))
}

#[cfg(test)]
#[path = "comparison_tests.rs"]
mod tests;
