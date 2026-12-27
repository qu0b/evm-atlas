//! Revert and Solidity custom-error selector recovery.
//!
//! Compilers rarely build and revert an error in one basic block: arguments go through shared ABI
//! encoders, the final `mload(0x40); SUB; REVERT` tail is deduplicated across errors, and via-IR
//! hoists constants such as `0x40` out of the block. So from every block, a bounded forward trace
//! follows each selector-shaped constant until it is dropped or a `REVERT` returns it.
//!
//! The trace knows exact constants and pointers of the form `symbol + constant`, plus a log of
//! memory accesses. A selector is reported only when the four bytes at the revert offset were last
//! written by one word, and the length is provably at least four. That word is a constant with nothing but
//! zeros after them, or it is unknown except for its first four bytes: `abi.encodeWithSelector` of solc's old
//! code generator writes the arguments first, and then puts the selector into the word before them. A path that
//! may only get its selector later is followed after all others.
//!
//! A comparison is 0 or 1, and hand-written code computes addresses and selectors from that instead of
//! branching: `mstore(shl(2, iszero(to)), 0xea553b3401336cea)` puts one of two errors at the offset
//! that is reverted. What follows from one comparison is tried for both results.
//!
//! Unknown addresses may alias, so an unresolved write in between drops the candidate. Two facts
//! about compiler output are assumed instead of proven: `mload(0x40)` is a heap pointer at or above
//! `0x80` in a contract that stores the start of a heap there, and advancing a pointer by an unknown length
//! does not wrap around. The length may have been computed as a negative number, though: `index - 32` is at least -32,
//! and nothing is known about `0 - index` and `not(index)`, which move a pointer back.

use crate::cfa::{
    ContractFacts, EntryState, Word, fold_binary, fold_unary, is_likely_bitmask, keccak,
    returns_data,
};
use crate::cfg::{BasicBlock, ControlFlowGraph, EdgeKind};
use crate::disasm::Instruction;
use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::rc::Rc;

/// Blocks followed from one starting block.
const MAX_TRACE_BLOCKS: usize = 64;
/// Instructions stepped per contract over all traces.
const MAX_TRACE_INSNS: usize = 500_000;
/// Unknown words in one trace. One instruction can take seven that nothing is known about, and all are kept until
/// the trace ends.
const MAX_TRACE_SYMBOLS: usize = 1 << 19;
/// Remembered memory accesses per path; forgetting the oldest only loses recall.
const MAX_LOG: usize = 48;
const MAX_STACK: usize = 128;
/// Pointer offsets beyond this are not address arithmetic.
const MAX_OFFSET: i64 = 1 << 32;
/// What a hash takes from the budget for each 128 bytes, because it takes that much longer than another instruction.
const HASH_COST: u64 = 64;
const FREE_POINTER_SLOT: u64 = 0x40;
/// solc reserves `[0, 0x80)` for scratch space, the free pointer, and the zero slot. Before 0.4.22 there was no
/// zero slot, and the heap began there.
const RESERVED_MEMORY: u64 = 0x80;
const FIRST_HEAP_START: u64 = 0x60;
/// Old Vyper stores limits of its types in the same place, which are much larger.
const MAX_HEAP_START: u64 = 0xffff;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Val {
    Const(Word),
    /// `symbol + off`.
    Sym {
        id: usize,
        off: i64,
    },
    /// Index of a word that depends on one comparison only.
    Choice(usize),
}

/// The word that a comparison leads to if it is false, and if it is true.
#[derive(Clone, Copy)]
struct Choice {
    test: usize,
    words: [Word; 2],
}

/// An unknown word, bounded from below by `symbol >= root + floor` and `symbol >= min`, both as signed numbers.
#[derive(Clone, Copy)]
struct Symbol {
    root: usize,
    floor: i64,
    min: i64,
    kind: Kind,
    /// The first four bytes of the word, if they are known.
    head: Option<[u8; 4]>,
}

/// What an unknown word is used for, by increasing knowledge.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Word,
    /// Something was stored through it.
    Address,
    /// Derived from `mload(0x40)` in a contract with a heap, so not in front of it.
    Heap,
}

#[derive(Clone, Copy)]
enum Access {
    /// `None` is an unknown value.
    Write(Option<Val>),
    /// A remembered `MLOAD` result, so loading the same address again yields the same symbol.
    Read(Val),
}

#[derive(Clone, Copy)]
struct LogEntry {
    at: Val,
    /// `None` is an unknown length.
    len: Option<u64>,
    access: Access,
}

enum Overlap {
    Disjoint,
    /// The entry contains the whole queried range, starting this many bytes into the entry.
    Covers(u64),
    Unknown,
}

#[derive(Clone)]
struct Path {
    /// Bottom to top. Items below it are unknown and materialize on demand.
    stack: Vec<Val>,
    log: Vec<LogEntry>,
    /// Whether the oldest accesses were forgotten, so that memory known at the start may be stale.
    truncated: bool,
    /// Whether nothing was called or created before, so that `RETURNDATASIZE` is 0.
    nothing_returned: bool,
}

/// Recover the selectors of all errors whose encoding can be followed to a `REVERT`.
pub(super) fn recover_revert_selectors(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    facts: &ContractFacts,
) -> Vec<String> {
    let mut tracer = Tracer {
        insns,
        cfg,
        symbols: Vec::new(),
        choices: Vec::new(),
        tests: 0,
        private_memory: 0..0,
        heap_start: heap_start(facts),
        budget: MAX_TRACE_INSNS,
        late_budget: MAX_TRACE_INSNS,
        selectors: BTreeSet::new(),
        entry_memory: BTreeMap::new(),
        jump_targets: &facts.jump_targets,
        only_mention: only_mentions(insns, cfg),
    };
    for constants in &facts.constants {
        tracer.private_memory = constants.private_memory.clone();
        tracer.budget = MAX_TRACE_INSNS;
        tracer.late_budget = MAX_TRACE_INSNS;
        for &pc in cfg.blocks.keys() {
            let known = constants.at_entry.as_ref();
            tracer.trace(
                pc,
                known.map_or_else(EntryState::default, |known| known.at(pc)),
            );
        }
    }
    let hex_selector = |s: &[u8; 4]| format!("0x{}", hex::encode(s));
    tracer.selectors.iter().map(hex_selector).collect()
}

/// Where the heap begins, if the contract has one: the code has to store a constant that can be the start of it
/// where solc keeps the pointer, `0x60` before 0.4.22 and `0x80` or more since. Vyper has variables there, and
/// what hand-written code has there is zero at first.
///
/// Smaller constants are no evidence against a heap. Hand-written code in Solidity borrows the slot for arguments
/// of a call and puts the pointer back.
fn heap_start(facts: &ContractFacts) -> Option<u64> {
    let mut starts = facts.free_pointers.range(FIRST_HEAP_START..=MAX_HEAP_START);
    starts.next().map(|&start| start.min(RESERVED_MEMORY))
}

/// What is known about the blocks of one trace.
struct Trace {
    start: usize,
    visits: BTreeMap<usize, usize>,
    /// Blocks other than the first one that only run after it did.
    behind_start: BTreeSet<usize>,
}

/// The end of a block: its address, the `(target, condition)` that its final jump consumed, and the path to it.
type BlockEnd = (usize, Option<(Val, Val)>, Path);

struct Tracer<'a> {
    insns: &'a [Instruction],
    cfg: &'a ControlFlowGraph,
    symbols: Vec<Symbol>,
    choices: Vec<Choice>,
    /// Number of comparisons seen.
    tests: usize,
    /// Memory that is assumed to be out of reach of addresses that are no literals.
    private_memory: Range<u64>,
    /// Where the memory begins that `mload(0x40)` points to, or `None` if that is a word like any other.
    heap_start: Option<u64>,
    budget: usize,
    /// The budget for paths that may get a selector later.
    late_budget: usize,
    selectors: BTreeSet<[u8; 4]>,
    /// Memory at the start of the current trace, for example variables that via-IR moved there.
    entry_memory: BTreeMap<u64, Word>,
    /// Where jumps to computed addresses lead over all paths, by block.
    jump_targets: &'a BTreeMap<usize, BTreeSet<usize>>,
    /// The block with the only `PUSH` of the address of a block, if nothing falls through to that block.
    /// `None` if there are several.
    only_mention: BTreeMap<usize, Option<usize>>,
}

fn only_mentions(insns: &[Instruction], cfg: &ControlFlowGraph) -> BTreeMap<usize, Option<usize>> {
    let mut only: BTreeMap<usize, Option<usize>> = BTreeMap::new();
    for (&at, blk) in &cfg.blocks {
        for insn in &insns[blk.insn_start..blk.insn_end] {
            let pushed = insn.imm_as_word32().map(Val::Const);
            let pushed = pushed.and_then(|v| usize::try_from(as_u64(&v)?).ok());
            if let Some(to) = pushed.filter(|pc| cfg.valid_jumpdests.contains(pc)) {
                only.entry(to)
                    .and_modify(|from| *from = None)
                    .or_insert(Some(at));
            }
        }
    }
    // Whoever falls through to a block does not mention it.
    for blk in cfg.blocks.values() {
        for edge in blk.edges.iter().filter(|e| {
            matches!(
                e.kind,
                EdgeKind::Fallthrough | EdgeKind::ConditionalJumpFalse
            )
        }) {
            only.insert(edge.target_pc, None);
        }
    }
    only
}

impl<'a> Tracer<'a> {
    fn trace(&mut self, start: usize, entry: EntryState) {
        self.symbols.clear();
        self.choices.clear();
        self.entry_memory = entry.memory;
        let mut seeded = Vec::with_capacity(entry.stack.len() + 16);
        for word in entry.stack {
            seeded.push(word.map_or_else(|| self.fresh(), Val::Const));
        }
        let first = Path {
            stack: seeded,
            log: Vec::new(),
            truncated: false,
            nothing_returned: entry.nothing_returned,
        };
        let mut trace = Trace {
            start,
            visits: BTreeMap::new(),
            behind_start: BTreeSet::new(),
        };
        let mut later = Vec::new();
        self.follow(&mut trace, vec![(start, Rc::new(first))], Some(&mut later));
        // These have limits of their own, so that they only add errors.
        let ends = later.into_iter();
        let work = ends.flat_map(|end| self.next(&mut trace, end)).collect();
        std::mem::swap(&mut self.budget, &mut self.late_budget);
        self.follow(&mut trace, work, None);
        std::mem::swap(&mut self.budget, &mut self.late_budget);
    }

    /// Follow the paths of `work` as long as they carry a selector. Those that may get one later are added to `later`,
    /// or followed as well if there is no such list.
    fn follow(
        &mut self,
        trace: &mut Trace,
        mut work: Vec<(usize, Rc<Path>)>,
        mut later: Option<&mut Vec<BlockEnd>>,
    ) {
        for _ in 0..MAX_TRACE_BLOCKS {
            let Some((pc, path)) = work.pop() else {
                return;
            };
            let Some(blk) = self.cfg.blocks.get(&pc) else {
                continue;
            };
            let body = &self.insns[blk.insn_start..blk.insn_end];
            let Some(left) = self.budget.checked_sub(body.len()) else {
                return;
            };
            self.budget = left;
            if self.symbols.len() > MAX_TRACE_SYMBOLS {
                return;
            }
            *trace.visits.entry(pc).or_default() += 1;
            let mut path = Rc::unwrap_or_clone(path);
            let branch = body.iter().fold(None, |_, insn| self.step(&mut path, insn));
            if self.carries_selector(&path) {
                work.extend(self.next(trace, (pc, branch, path)));
            } else if self.may_get_selector(&path) {
                match &mut later {
                    Some(later) => later.push((pc, branch, path)),
                    None => work.extend(self.next(trace, (pc, branch, path))),
                }
            }
        }
    }

    /// Where a path goes on, the least visited block last.
    fn next(&self, trace: &mut Trace, (pc, branch, path): BlockEnd) -> Vec<(usize, Rc<Path>)> {
        let is_behind = |pc, known: &BTreeSet<usize>| pc == trace.start || known.contains(&pc);
        let is_behind_start = is_behind(pc, &trace.behind_start);
        let mut next = self.successors(&self.cfg.blocks[&pc], branch, path, is_behind_start);
        for &(to, _) in &next {
            let from = self.only_mention.get(&to).copied().flatten();
            if from.is_some_and(|from| is_behind(from, &trace.behind_start)) {
                trace.behind_start.insert(to);
            }
        }
        // Least visited first, so that copy loops are left after one round and an encoder
        // shared by several arguments of one error can be entered again.
        next.sort_by_key(|(pc, _)| Reverse(trace.visits.get(pc).copied()));
        next
    }

    /// `branch` is the `(target, condition)` consumed by the block's final jump. `is_behind_start` tells
    /// whether `blk` only runs after the block where the trace begins. The successors share one path, because there
    /// may be thousands of them, and few are followed.
    fn successors(
        &self,
        blk: &BasicBlock,
        branch: Option<(Val, Val)>,
        path: Path,
        is_behind_start: bool,
    ) -> Vec<(usize, Rc<Path>)> {
        let Some((target, condition)) = branch else {
            // Only a fallthrough block has edges here.
            let (edges, path) = (blk.edges.iter(), Rc::new(path));
            return edges.map(|e| (e.target_pc, Rc::clone(&path))).collect();
        };
        let known = |word: Word| Some(word != [0; 32]);
        let (if_false, if_true) = match condition {
            Val::Const(w) => (known(w), known(w)),
            Val::Sym { .. } => (None, None),
            Val::Choice(i) => {
                let words = self.choices[i].words;
                (known(words[0]), known(words[1]))
            }
        };
        // What the comparison was on the way to where `taken` leads, if only one result leads there.
        let decided = |mut path: Path, taken: bool| {
            if let Val::Choice(i) = condition
                && if_false != if_true
            {
                self.assume_all(&mut path, self.choices[i].test, if_true == Some(taken));
            }
            Rc::new(path)
        };
        let may_be =
            |taken: bool| if_false.or(Some(taken)) == Some(taken) || if_true == Some(taken);
        let mut next = Vec::with_capacity(2);
        if may_be(false) {
            let mut edges = blk.edges.iter();
            let fallthrough = edges.find(|e| e.kind == EdgeKind::ConditionalJumpFalse);
            next.extend(fallthrough.map(|e| (e.target_pc, decided(path.clone(), false))));
        }
        if may_be(true) {
            if let Val::Const(_) = target {
                let target = as_u64(&target).and_then(|pc| usize::try_from(pc).ok());
                let target = target.filter(|pc| self.cfg.valid_jumpdests.contains(pc));
                next.extend(target.map(|pc| (pc, decided(path, true))));
            } else if is_behind_start && let Some(targets) = self.jump_targets.get(&blk.start_pc) {
                // Several callers share the code, so the return address is unknown, but every target has run the
                // start of the trace. That is not so elsewhere: the end of a function may be shared with
                // functions that never ran this start.
                let path = decided(path, true);
                next.extend(targets.iter().map(|&pc| (pc, Rc::clone(&path))));
            }
        }
        next
    }

    /// Execute one instruction; jumps return their `(target, condition)`.
    fn step(&mut self, path: &mut Path, insn: &Instruction) -> Option<(Val, Val)> {
        let op = insn.opcode.byte;
        match op {
            0x5f..=0x7f => {
                let word = insn
                    .imm_as_word32()
                    .map_or_else(|| self.fresh(), Val::Const);
                path.push(word);
            }
            0x3d if path.nothing_returned => path.push(constant(0)),
            0x80..=0x8f => {
                let top = self.require(path, usize::from(op - 0x80) + 1);
                path.push(path.stack[top - usize::from(op - 0x80)]);
            }
            0x90..=0x9f => {
                let top = self.require(path, usize::from(op - 0x90) + 2);
                path.stack.swap(top, top - usize::from(op - 0x90) - 1);
            }
            0x01 | 0x03 => {
                let (a, b) = (self.pop(path), self.pop(path));
                let value = if op == 0x01 {
                    self.add(a, b)
                } else {
                    self.sub(a, b)
                };
                path.push(value);
            }
            0x20 => {
                let (at, len) = (self.pop(path), self.pop(path));
                let hash = self.hash(path, at, len).map(Val::Const);
                path.push(hash.unwrap_or_else(|| self.fresh()));
            }
            0x51 => {
                let at = self.pop(path);
                let value = self.load(path, at);
                path.push(value);
            }
            0x52 => {
                let (at, value) = (self.pop(path), self.pop(path));
                if let Val::Sym { id, .. } = at {
                    self.symbols[id].kind = self.symbols[id].kind.max(Kind::Address);
                }
                path.record(at, Some(32), Access::Write(Some(value)));
            }
            0x56 => return Some((self.pop(path), constant(1))),
            0x57 => return Some((self.pop(path), self.pop(path))),
            0xfd => {
                let (at, len) = (self.pop(path), self.pop(path));
                self.record_revert(path, at, len);
            }
            _ => {
                let mut args = [constant(0); 7];
                let inputs = usize::from(insn.opcode.inputs);
                for i in 0..inputs {
                    let arg = self.pop(path);
                    if let Some(slot) = args.get_mut(i) {
                        *slot = arg;
                    }
                }
                let written = match op {
                    0x53 => Some((args[0], constant(1))),
                    0x37 | 0x39 | 0x3e | 0x5e => Some((args[0], args[2])),
                    0x3c => Some((args[1], args[3])),
                    0xf1 | 0xf2 => Some((args[5], args[6])),
                    0xf4 | 0xfa => Some((args[4], args[5])),
                    _ => None,
                };
                if let Some((at, len)) = written {
                    path.record(at, as_u64(&len), Access::Write(None));
                }
                path.nothing_returned &= !returns_data(op);
                let folded = match (inputs, args[0], args[1]) {
                    (1, a, _) => self.fold(&[a], |w| fold_unary(op, &w[0])),
                    (2, a, b) => self.fold(&[a, b], |w| fold_binary(op, &w[0], &w[1])),
                    _ => None,
                };
                for _ in 0..insn.opcode.outputs {
                    let value = folded.or_else(|| self.comparison(op));
                    let value = value.unwrap_or_else(|| match op {
                        0x16 | 0x17 => self.combine_heads(op, args[0], args[1]),
                        0x19 => self.negative(),
                        _ => self.fresh(),
                    });
                    path.push(value);
                }
            }
        }
        None
    }

    fn record_revert(&mut self, path: &Path, at: Val, len: Val) {
        // Nobody can pay for the memory of a longer one.
        if !(4..=MAX_OFFSET).contains(&self.min(len)) {
            return;
        }
        let stored = self.lookup(path, at, 4);
        if let Some((Val::Const(word), offset)) = stored {
            self.record_selector(&word, offset, len);
        } else if let Some((value @ Val::Sym { .. }, 0)) = stored {
            let head = self.head(value).filter(|head| *head != [0; 4]);
            self.selectors.extend(head);
        } else if let Some(test) = self.last_test(path, at) {
            for result in [false, true] {
                let at = self.assume(at, test, result);
                let mut path = path.clone();
                self.assume_all(&mut path, test, result);
                if let Some((Val::Const(word), offset)) = self.lookup(&path, at, 4) {
                    self.record_selector(&word, offset, len);
                }
            }
        }
    }

    fn record_selector(&mut self, word: &Word, offset: u64, len: Val) {
        // The rest of what is returned must be empty, or it is some other left-aligned data. What
        // precedes the offset is not returned, nor is what lies behind the end: hand-written code
        // packs two selectors into one word.
        let len = as_u64(&len).and_then(|len| usize::try_from(len).ok());
        let returned = &word[offset as usize..];
        let returned = &returned[..returned.len().min(len.unwrap_or(32))];
        if let Some((selector, after)) = returned.split_first_chunk::<4>()
            && *selector != [0; 4]
            && after.iter().all(|&b| b == 0)
        {
            self.selectors.insert(*selector);
        }
    }

    /// The comparison that decides about the address `at`, or else about the last access that depends on one.
    fn last_test(&self, path: &Path, at: Val) -> Option<usize> {
        let accesses = path.log.iter().rev().flat_map(|entry| match entry.access {
            Access::Write(Some(value)) => [entry.at, value],
            Access::Write(None) | Access::Read(_) => [entry.at; 2],
        });
        let mut values = std::iter::once(at).chain(accesses);
        values.find_map(|v| match v {
            Val::Choice(i) => Some(self.choices[i].test),
            _ => None,
        })
    }

    /// `v` in case the comparison `test` has this `result`.
    fn assume(&self, v: Val, test: usize, result: bool) -> Val {
        match v {
            Val::Choice(i) if self.choices[i].test == test => {
                Val::Const(self.choices[i].words[usize::from(result)])
            }
            _ => v,
        }
    }

    fn assume_all(&self, path: &mut Path, test: usize, result: bool) {
        for value in &mut path.stack {
            *value = self.assume(*value, test, result);
        }
        for entry in &mut path.log {
            entry.at = self.assume(entry.at, test, result);
            if let Access::Write(Some(value)) = &mut entry.access {
                *value = self.assume(*value, test, result);
            }
        }
    }

    /// Result of an operation on constants and on words that depend on the same comparison.
    fn fold(&mut self, args: &[Val], f: impl Fn(&[Word]) -> Option<Word>) -> Option<Val> {
        let test = args.iter().find_map(|v| match v {
            Val::Choice(i) => Some(self.choices[*i].test),
            _ => None,
        });
        let result = |result: bool| {
            let mut words = [[0; 32]; 2];
            for (word, &arg) in words.iter_mut().zip(args) {
                match test.map_or(arg, |test| self.assume(arg, test, result)) {
                    Val::Const(w) => *word = w,
                    Val::Sym { .. } | Val::Choice(_) => return None,
                }
            }
            f(&words)
        };
        let word = result(false)?;
        let Some(test) = test else {
            return Some(Val::Const(word));
        };
        let words = [word, result(true)?];
        Some(self.choice(test, words))
    }

    fn choice(&mut self, test: usize, words: [Word; 2]) -> Val {
        if words[0] == words[1] {
            return Val::Const(words[0]);
        }
        self.choices.push(Choice { test, words });
        Val::Choice(self.choices.len() - 1)
    }

    /// The result of a comparison that involves an unknown word.
    fn comparison(&mut self, op: u8) -> Option<Val> {
        if !matches!(op, 0x10..=0x15) {
            return None;
        }
        self.tests += 1;
        let mut one = [0; 32];
        one[31] = 1;
        Some(self.choice(self.tests, [[0; 32], one]))
    }

    /// The first four bytes of a word, if they are known and not the start of longer constant data.
    fn head(&self, v: Val) -> Option<[u8; 4]> {
        match v {
            Val::Const(word) => {
                let (head, after) = word.split_first_chunk::<4>()?;
                (*head == [0; 4] || after.iter().all(|&b| b == 0)).then_some(*head)
            }
            Val::Sym { id, off: 0 } => self.symbols[id].head,
            // A sum may change all of them.
            Val::Sym { .. } | Val::Choice(_) => None,
        }
    }

    /// `a & b` or `a | b` of words that are not both known.
    fn combine_heads(&mut self, op: u8, a: Val, b: Val) -> Val {
        let head = match (op, self.head(a), self.head(b)) {
            (0x16, Some([0, 0, 0, 0]), _) | (0x16, _, Some([0, 0, 0, 0])) => Some([0; 4]),
            (0x17, Some(a), Some(b)) => Some(std::array::from_fn(|i| a[i] | b[i])),
            _ => None,
        };
        let value = self.fresh();
        if let Some(symbol) = self.symbols.last_mut() {
            symbol.head = head;
        }
        value
    }

    fn fresh(&mut self) -> Val {
        self.root(Kind::Word, 0)
    }

    /// What a negation leaves of an unknown word.
    fn negative(&mut self) -> Val {
        self.root(Kind::Word, i64::MIN)
    }

    fn root(&mut self, kind: Kind, min: i64) -> Val {
        self.symbol(self.symbols.len(), 0, min, kind)
    }

    fn symbol(&mut self, root: usize, floor: i64, min: i64, kind: Kind) -> Val {
        self.symbols.push(Symbol {
            root,
            floor,
            min,
            kind,
            head: None,
        });
        Val::Sym {
            id: self.symbols.len() - 1,
            off: 0,
        }
    }

    /// Materialize missing stack items as unknowns; returns the index of the top.
    fn require(&mut self, path: &mut Path, depth: usize) -> usize {
        while path.stack.len() < depth {
            let unknown = self.fresh();
            path.stack.insert(0, unknown);
        }
        path.stack.len() - 1
    }

    fn pop(&mut self, path: &mut Path) -> Val {
        path.stack.pop().unwrap_or_else(|| self.fresh())
    }

    /// Lower bound of a word as a signed number.
    fn min(&self, v: Val) -> i64 {
        let of_word = |word: &Word| {
            let beyond = if word[0] < 0x80 { i64::MAX } else { i64::MIN };
            as_offset(word).unwrap_or(beyond)
        };
        match v {
            Val::Const(word) => of_word(&word),
            Val::Sym { id, off } => self.symbols[id].min.saturating_add(off),
            Val::Choice(i) => {
                let [a, b] = &self.choices[i].words;
                of_word(a).min(of_word(b))
            }
        }
    }

    /// `(root, floor)` with `v >= root + floor`.
    fn floor(&self, id: usize, off: i64) -> (usize, i64) {
        let s = &self.symbols[id];
        (s.root, s.floor.saturating_add(off))
    }

    fn add(&mut self, a: Val, b: Val) -> Val {
        if let Some(sum) = self.fold(&[a, b], |w| fold_binary(0x01, &w[0], &w[1])) {
            return sum;
        }
        match (self.as_symbol(a), self.as_symbol(b)) {
            (Val::Sym { id, off }, Val::Const(c)) | (Val::Const(c), Val::Sym { id, off }) => {
                self.shift(id, off, as_offset(&c))
            }
            (Val::Sym { id: x, off: dx }, Val::Sym { id: y, off: dy }) => {
                let min = self.min(a).saturating_add(self.min(b));
                // The operand known to be a pointer is the base, the other one an index.
                let (kind_x, kind_y) = (self.symbols[x].kind, self.symbols[y].kind);
                let (id, off, index) = match kind_x.cmp(&kind_y) {
                    Ordering::Greater => (x, dx, b),
                    Ordering::Less => (y, dy, a),
                    Ordering::Equal => return self.root(Kind::Word, min),
                };
                let (root, floor) = self.floor(id, off);
                let floor = floor.saturating_add(self.min(index));
                self.symbol(root, floor, min, kind_x.max(kind_y))
            }
            _ => self.fresh(),
        }
    }

    fn sub(&mut self, a: Val, b: Val) -> Val {
        if let Some(difference) = self.fold(&[a, b], |w| fold_binary(0x03, &w[0], &w[1])) {
            return difference;
        }
        match (self.as_symbol(a), self.as_symbol(b)) {
            (Val::Sym { id, off }, Val::Const(c)) => self.shift(id, off, as_offset(&c).map(|c| -c)),
            (Val::Sym { id: x, off: dx }, Val::Sym { id: y, off: dy }) => {
                let (root, floor) = self.floor(x, dx);
                if x == y && dx >= dy {
                    constant(dx.abs_diff(dy))
                } else if root == y {
                    self.root(Kind::Word, floor.saturating_sub(dy))
                } else {
                    self.fresh()
                }
            }
            (Val::Const(word), _) if word == [0; 32] => self.negative(),
            _ => self.fresh(),
        }
    }

    /// A symbol instead of a word that depends on a comparison.
    fn as_symbol(&mut self, v: Val) -> Val {
        match v {
            Val::Choice(_) => self.root(Kind::Word, self.min(v)),
            _ => v,
        }
    }

    fn shift(&mut self, id: usize, off: i64, by: Option<i64>) -> Val {
        by.and_then(|by| off.checked_add(by))
            .filter(|off| (-MAX_OFFSET..=MAX_OFFSET).contains(off))
            .map_or_else(|| self.fresh(), |off| Val::Sym { id, off })
    }

    fn load(&mut self, path: &mut Path, at: Val) -> Val {
        let free_pointer = self.heap_start.is_some() && as_u64(&at) == Some(FREE_POINTER_SLOT);
        let known = self.lookup(path, at, 32).map(|(value, _)| value);
        let known = known.filter(|value| match *value {
            // A new allocation is measured from its own start, not from the one before.
            Val::Sym { id, .. } if free_pointer => {
                self.symbols[id].kind == Kind::Heap && self.symbols[id].root == id
            }
            _ => true,
        });
        known.unwrap_or_else(|| {
            let kind = if free_pointer { Kind::Heap } else { Kind::Word };
            let value = self.root(kind, 0);
            path.record(at, Some(32), Access::Read(value));
            value
        })
    }

    /// The hash of memory that is known, such as a signature: solc only computes `keccak256("Name(..)")` itself
    /// when it optimizes.
    fn hash(&mut self, path: &Path, at: Val, len: Val) -> Option<Word> {
        let len = as_u64(&len)?;
        let cost = usize::try_from(HASH_COST * (1 + len / 128)).ok()?;
        self.budget = self.budget.checked_sub(cost)?;
        let mut bytes = Vec::new();
        for start in (0..len).step_by(32) {
            let (at, part) = (self.add(at, constant(start)), 32.min(len - start));
            let (Val::Const(word), offset) = self.lookup(path, at, part)? else {
                return None;
            };
            bytes.extend_from_slice(&word[offset as usize..(offset + part) as usize]);
        }
        Some(keccak(&[&bytes]))
    }

    /// The value last stored over all of `[at, at + len)` and the range's offset in it.
    fn lookup(&self, path: &Path, at: Val, len: u64) -> Option<(Val, u64)> {
        for entry in path.log.iter().rev() {
            match (self.overlap(entry, at, len), entry.access) {
                (Overlap::Covers(offset), Access::Write(value)) => {
                    return value.map(|value| (value, offset));
                }
                (Overlap::Covers(offset), Access::Read(value)) => return Some((value, offset)),
                (Overlap::Unknown, Access::Write(_)) => return None,
                (Overlap::Disjoint, _) | (Overlap::Unknown, Access::Read(_)) => {}
            }
        }
        let at = as_u64(&at).filter(|_| !path.truncated)?;
        // The free pointer has to stay a symbol: writes at an unknown distance above a symbol are
        // known to be above it, and nothing is known about them if it is a number.
        let known = self.entry_memory.range(..=at).next_back();
        let (&start, word) = known.filter(|(at, _)| **at != FREE_POINTER_SLOT)?;
        let covered = at.checked_add(len)? <= start.checked_add(32)?;
        covered.then_some((Val::Const(*word), at - start))
    }

    fn overlap(&self, entry: &LogEntry, at: Val, len: u64) -> Overlap {
        let end = |start: i128, len: Option<u64>| len.map(|l| start + i128::from(l));
        let exact = |start: i128, query: i128| {
            let query_end = query + i128::from(len);
            let entry_end = end(start, entry.len);
            if entry_end.is_some_and(|e| e <= query) || query_end <= start {
                Overlap::Disjoint
            } else if start <= query && entry_end.is_some_and(|e| query_end <= e) {
                Overlap::Covers((query - start) as u64)
            } else {
                Overlap::Unknown
            }
        };
        let disjoint_if = |c: bool| {
            if c {
                Overlap::Disjoint
            } else {
                Overlap::Unknown
            }
        };
        match (entry.at, at) {
            (Val::Const(_), Val::Const(_)) => match (as_u64(&entry.at), as_u64(&at)) {
                (Some(start), Some(query)) => exact(start.into(), query.into()),
                // Memory never grows that far: one of the two accesses cannot happen.
                _ => Overlap::Disjoint,
            },
            (Val::Sym { id: x, off: dx }, Val::Sym { id: y, off: dy }) if x == y => {
                exact(dx.into(), dy.into())
            }
            (Val::Sym { id: x, off: dx }, Val::Sym { id: y, off: dy }) => {
                let (entry_root, entry_floor) = self.floor(x, dx);
                let (query_root, query_floor) = self.floor(y, dy);
                disjoint_if(
                    (entry_root == y && entry_floor >= dy.saturating_add_unsigned(len))
                        || (query_root == x
                            && end(dx.into(), entry.len).is_some_and(|e| e <= query_floor.into())),
                )
            }
            (Val::Choice(i), Val::Choice(j)) if i == j => exact(0, 0),
            (Val::Const(_), _) => disjoint_if(self.is_out_of_reach(entry.at, entry.len, at)),
            (_, Val::Const(_)) => disjoint_if(self.is_out_of_reach(at, Some(len), entry.at)),
            (Val::Choice(_), _) | (_, Val::Choice(_)) => Overlap::Unknown,
        }
    }

    fn is_heap(&self, id: usize, off: i64) -> bool {
        self.symbols[id].kind == Kind::Heap && self.floor(id, off).1 >= 0
    }

    /// Whether the memory `[at, at + len)` is out of reach of the address `other`, which is no literal.
    fn is_out_of_reach(&self, at: Val, len: Option<u64>, other: Val) -> bool {
        let Some(start) = as_u64(&at) else {
            return false;
        };
        let end = len.and_then(|len| start.checked_add(len));
        let ends_by = |limit: u64| end.is_some_and(|end| end <= limit);
        let is_heap = matches!(other, Val::Sym { id, off } if self.is_heap(id, off));
        let is_private = start >= self.private_memory.start && ends_by(self.private_memory.end);
        is_private || is_heap && self.heap_start.is_some_and(ends_by)
    }

    /// Whether any value that could still become an error selector is alive on this path.
    fn carries_selector(&self, path: &Path) -> bool {
        let stored = path.log.iter().filter_map(|e| match e.access {
            Access::Write(value) => value,
            Access::Read(_) => None,
        });
        // One left-aligned selector, or up to two right-aligned ones. Values up to 16 bits are
        // offsets, lengths, and code addresses.
        let is_selector = |w: &Word| {
            (w[..4] != [0; 4] && w[4..] == [0; 28]) || (w[24..30] != [0; 6] && w[..24] == [0; 24])
        };
        path.stack.iter().copied().chain(stored).any(|v| match v {
            Val::Const(w) => is_selector(&w),
            Val::Sym { .. } => false,
            Val::Choice(i) => self.choices[i].words.iter().any(is_selector),
        })
    }

    /// Whether a path without a selector may get one later, or has one in a word that holds other data, too.
    fn may_get_selector(&self, path: &Path) -> bool {
        let is_joined = |v: Val| {
            matches!(v, Val::Sym { .. }) && self.head(v).is_some_and(|head| head != [0; 4])
        };
        // solc keeps all of `bytes4(keccak256(..))` and only masks it where it is stored.
        let is_hash = |v: Val| matches!(v, Val::Const(w) if w[0] != 0 && !is_likely_bitmask(&w));
        // The selector may also come after its arguments, which start four bytes into a word.
        let is_argument = |v: Val| match v {
            Val::Sym { id, off } if self.symbols[id].kind == Kind::Heap => {
                self.floor(id, off).1.rem_euclid(32) == 4
            }
            _ => false,
        };
        let mut stack = path.stack.iter().copied();
        stack.any(|v| is_joined(v) || is_hash(v) || is_argument(v))
            || path.log.iter().any(|entry| match entry.access {
                Access::Write(Some(value)) => is_joined(value),
                Access::Write(None) | Access::Read(_) => false,
            })
    }
}

impl Path {
    fn push(&mut self, v: Val) {
        if self.stack.len() >= MAX_STACK {
            self.stack.remove(0);
        }
        self.stack.push(v);
    }

    fn record(&mut self, at: Val, len: Option<u64>, access: Access) {
        if len == Some(0) {
            return;
        }
        if self.log.len() >= MAX_LOG {
            self.log.remove(0);
            self.truncated = true;
        }
        self.log.push(LogEntry { at, len, access });
    }
}

fn constant(v: u64) -> Val {
    let mut word = [0; 32];
    word[24..].copy_from_slice(&v.to_be_bytes());
    Val::Const(word)
}

fn as_u64(v: &Val) -> Option<u64> {
    let Val::Const(word) = v else { return None };
    let (high, low) = word.split_last_chunk::<8>()?;
    high.iter()
        .all(|&b| b == 0)
        .then(|| u64::from_be_bytes(*low))
}

/// A word as a small signed offset (`ADD` with a two's-complement constant moves a pointer back).
fn as_offset(word: &Word) -> Option<i64> {
    let (high, low) = word.split_last_chunk::<8>()?;
    let low = i64::from_be_bytes(*low);
    let sign = if low < 0 { 0xff } else { 0 };
    let small = (-MAX_OFFSET..=MAX_OFFSET).contains(&low);
    (small && high.iter().all(|&b| b == sign)).then_some(low)
}
