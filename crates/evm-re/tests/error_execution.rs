//! Differential test of the trace of custom errors: random programs build an error in memory through pointers that may
//! or may not alias, and an interpreter runs them on many inputs.
//!
//! The programs have one block, so nothing but that block can be meant by a reported selector: every run that reverts
//! has to return it. If the program computes with comparisons, some run has to.

#[expect(dead_code, reason = "programs and constants for `execution_oracle`")]
mod oracle;

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::ir::analyze_symbolic;
use oracle::generate::{Rng, interesting_words};
use oracle::{Halt, Input, Machine, U256};
use std::collections::BTreeSet;

const ADD: u8 = 0x01;
const SUB: u8 = 0x03;
const LT: u8 = 0x10;
const AND: u8 = 0x16;
const OR: u8 = 0x17;
const NOT: u8 = 0x19;
const SHL: u8 = 0x1b;
const KECCAK256: u8 = 0x20;
const CALLDATALOAD: u8 = 0x35;
const CALLDATACOPY: u8 = 0x37;
const MLOAD: u8 = 0x51;
const MSTORE: u8 = 0x52;
const MSTORE8: u8 = 0x53;
const MCOPY: u8 = 0x5e;
const DUP1: u8 = 0x80;
const SWAP1: u8 = 0x90;
const REVERT: u8 = 0xfd;

const RUNS: usize = 24;

/// What is known about a word on the stack when the program is written.
#[derive(Clone, Copy, PartialEq)]
enum Word {
    /// The free pointer, or a place at a constant distance behind it.
    Heap,
    /// An address below 1024 that may be anywhere, also in front of the heap.
    Anywhere,
    /// Less than 256.
    Small,
    /// Between -256 and 255, so a pointer plus this may be in front of the pointer.
    Signed,
}

impl Word {
    fn is_address(self) -> bool {
        matches!(self, Self::Heap | Self::Anywhere)
    }
}

#[derive(Default)]
struct Program {
    code: Vec<u8>,
    /// Bottom to top.
    stack: Vec<Word>,
    /// Whether some value depends on a comparison.
    compares: bool,
}

impl Program {
    fn push(&mut self, value: i64) {
        let mut word = [if value < 0 { 0xff } else { 0 }; 32];
        word[24..].copy_from_slice(&value.to_be_bytes());
        let len = if value < 0 { 32 } else { 2 };
        self.code.push(0x5f + len as u8);
        self.code.extend(&word[32 - len..]);
    }

    fn ops(&mut self, ops: &[u8]) {
        self.code.extend(ops);
    }

    /// Copy the item `at` this index, with `extra` items on top of those that `stack` lists.
    fn copy(&mut self, at: usize, extra: usize) {
        self.code
            .push(DUP1 + (self.stack.len() + extra - 1 - at) as u8);
    }

    fn find(&self, rng: &mut Rng, wanted: impl Fn(Word) -> bool) -> Option<usize> {
        let found = (0..self.stack.len()).filter(|&i| wanted(self.stack[i]));
        let found: Vec<usize> = found.collect();
        (!found.is_empty()).then(|| rng.pick(&found))
    }

    /// Push an address: a literal, or a copy of a pointer plus a constant.
    fn address(&mut self, rng: &mut Rng, extra: usize) {
        let offset = rng.pick(&[0, 0, 0, 1, 4, 0x1c, 0x1f, 0x20, 0x21, 0x24, 0x40, -4, -0x20]);
        match self.find(rng, Word::is_address) {
            Some(at) if rng.below(5) > 0 => {
                self.copy(at, extra);
                if offset != 0 {
                    self.push(offset);
                    self.ops(&[ADD]);
                }
            }
            _ => self.push(rng.pick(&[0, 4, 0x1c, 0x20, 0x40, 0x60, 0x7c, 0x80, 0xa0])),
        }
    }

    /// Push one of four selectors, at the left or right end of its word, a zero, or something else.
    fn value(&mut self, rng: &mut Rng, extra: usize) {
        let selector = [0xaa, 0xbb, 0xcc, rng.below(4) as u8];
        match rng.below(8) {
            0..=3 => {
                self.ops(&[0x7f]);
                self.ops(&selector);
                self.ops(&[0; 28]);
            }
            4 => {
                self.ops(&[0x63]);
                self.ops(&selector);
            }
            5 => self.push(0),
            6 if !self.stack.is_empty() => self.copy(rng.below(self.stack.len()), extra),
            _ => self.ops(&[0x60, 0x60, CALLDATALOAD]),
        }
    }

    /// `mstore(address, (mload(address) & mask) | selector)` puts a selector in front of what is there, as solc does.
    /// `is_error` tells whether the first four bytes are known then. Else the mask may also keep one of them, and the
    /// constant may go on behind them, as text does.
    fn splice(
        &mut self,
        rng: &mut Rng,
        is_error: bool,
        push_address: impl Fn(&mut Self, &mut Rng, usize),
    ) {
        let mut mask = [0xff; 32];
        let cleared = if is_error { &[4, 5][..] } else { &[3, 4, 5] };
        mask[..rng.pick(cleared)].fill(0);
        push_address(self, rng, 0);
        self.ops(&[DUP1, MLOAD, 0x7f]);
        self.ops(&mask);
        self.ops(&[AND, 0x7f, 0xaa, 0xbb, 0xcc, rng.below(4) as u8]);
        let is_text = !is_error && rng.below(4) == 0;
        self.ops(&[if is_text { 0x20 } else { 0 }; 28]);
        self.ops(&[OR, SWAP1, MSTORE]);
    }

    /// `mstore(to, keccak256(from, len) & 0xffffffff00..)`, as in `bytes4(keccak256(bytes(signature)))`.
    fn hash(&mut self, rng: &mut Rng) {
        self.ops(&[0x7f, 0xff, 0xff, 0xff, 0xff]);
        self.ops(&[0; 28]);
        self.push(rng.pick(&[0, 3, 4, 0x1f, 0x20, 0x21, 0x40]));
        self.address(rng, 2);
        self.ops(&[KECCAK256, AND]);
        self.address(rng, 1);
        self.ops(&[MSTORE]);
    }

    /// Push `index - 32`, `0 - index`, or `not(index)` for an unknown byte.
    fn signed(&mut self, rng: &mut Rng) {
        self.push(32 * rng.below(4) as i64);
        self.ops(&[CALLDATALOAD]);
        self.push(0xff);
        self.ops(&[AND]);
        match rng.below(3) {
            0 => {
                self.push(-rng.pick(&[4, 0x20, 0x40]));
                self.ops(&[ADD]);
            }
            1 => {
                self.push(0);
                self.ops(&[SUB]);
            }
            _ => self.ops(&[NOT]),
        }
    }

    fn statement(&mut self, rng: &mut Rng) {
        let may_grow = self.stack.len() < 10;
        match rng.below(28) {
            24..=26 => self.splice(rng, false, |program, rng, extra| {
                program.address(rng, extra)
            }),
            27 => self.hash(rng),
            0..=6 => {
                self.value(rng, 0);
                self.address(rng, 1);
                self.ops(&[MSTORE]);
            }
            7 => {
                self.push(rng.below(256) as i64);
                self.address(rng, 1);
                self.ops(&[MSTORE8]);
            }
            8 => {
                // `calldatacopy(address, 64, len)` or `mcopy(address, 128, len)`
                match self.find(rng, |w| w == Word::Small) {
                    Some(at) if rng.below(2) == 0 => self.copy(at, 0),
                    _ => self.push(rng.pick(&[0, 1, 4, 0x20, 0x21, 0x40])),
                }
                let (from, op) = rng.pick(&[(64, CALLDATACOPY), (128, MCOPY)]);
                self.push(from);
                self.address(rng, 2);
                self.ops(&[op]);
            }
            9 => {
                // The free pointer moves behind something that was allocated.
                if let Some(at) = self.find(rng, |w| w == Word::Heap) {
                    self.copy(at, 0);
                    match self.find(rng, |w| w == Word::Small) {
                        Some(at) if rng.below(2) == 0 => self.copy(at, 1),
                        _ => self.push(rng.pick(&[4, 0x20, 0x24, 0x40])),
                    }
                    self.ops(&[ADD]);
                    self.push(0x40);
                    self.ops(&[MSTORE]);
                }
            }
            10 | 11 if may_grow => {
                self.push(0x40);
                self.ops(&[MLOAD]);
                self.stack.push(Word::Heap);
            }
            12 if may_grow => {
                // `calldataload(32 * i) & mask`
                let (mask, word) = rng.pick(&[(0x3ff, Word::Anywhere), (0xff, Word::Small)]);
                self.push(32 * rng.below(4) as i64);
                self.ops(&[CALLDATALOAD]);
                self.push(mask);
                self.ops(&[AND]);
                self.stack.push(word);
            }
            13..=16 if may_grow => {
                let heap = self.find(rng, |w| w == Word::Heap);
                let Some(index) = self.find(rng, |w| w == Word::Small) else {
                    return;
                };
                // An index, or `(index < 128) << 5`
                self.copy(index, 0);
                if rng.below(3) == 0 {
                    self.push(0x80);
                    self.ops(&[LT]);
                    self.push(5);
                    self.ops(&[SHL]);
                    self.compares = true;
                }
                match heap {
                    Some(heap) => {
                        self.copy(heap, 1);
                        self.ops(&[ADD]);
                        self.stack.push(Word::Heap);
                    }
                    None => self.stack.push(Word::Small),
                }
            }
            17 | 18 if may_grow => {
                self.signed(rng);
                self.stack.push(Word::Signed);
            }
            19..=23 if may_grow => {
                // A pointer that was moved by it, which may be in front of the heap now.
                let heap = self.find(rng, |w| w == Word::Heap);
                let by = self.find(rng, |w| w == Word::Signed);
                if let (Some(heap), Some(by)) = (heap, by) {
                    self.copy(heap, 0);
                    self.copy(by, 1);
                    self.ops(&[ADD]);
                    self.stack.push(Word::Anywhere);
                }
            }
            _ => {}
        }
    }

    /// Store an error, do something else, and `revert(address, len)` with a constant length or the distance to another
    /// pointer. The address is a pointer or a literal, and sometimes not the one of the error.
    fn finish(mut self, rng: &mut Rng) -> (Vec<u8>, bool) {
        let start = self.find(rng, Word::is_address);
        let start = start.filter(|_| rng.below(5) > 0);
        let literal = rng.pick(&[0, 4, 0x20, 0x60, 0x80]);
        let push_start = |program: &mut Self| match start {
            Some(at) => program.copy(at, 1),
            None => program.push(literal),
        };
        if rng.below(4) == 0 {
            self.splice(rng, true, |program, _, extra| match start {
                Some(at) => program.copy(at, extra),
                None => program.push(literal),
            });
        } else {
            self.ops(&[0x7f, 0xaa, 0xbb, 0xcc, rng.below(4) as u8]);
            self.ops(&[0; 28]);
            push_start(&mut self);
            self.ops(&[MSTORE]);
        }
        if let (Some(start), 0) = (start, rng.below(4)) {
            // Behind the error, unless the index is negative.
            self.value(rng, 0);
            self.signed(rng);
            self.copy(start, 2);
            self.push(rng.pick(&[4, 0x20, 0x24, 0x40]));
            self.ops(&[ADD, ADD, MSTORE]);
        }
        for _ in 0..rng.below(5) {
            self.statement(rng);
        }
        let end = self.find(rng, Word::is_address);
        match (start, end) {
            (Some(start), Some(end)) if rng.below(3) == 0 => {
                self.copy(start, 0);
                self.copy(end, 1);
                self.push(rng.pick(&[0, 3, 4, 0x24]));
                self.ops(&[ADD, SUB]);
                push_start(&mut self);
            }
            _ if rng.below(4) > 0 => {
                self.push(rng.pick(&[3, 4, 4, 0x24, 0x44]));
                push_start(&mut self);
            }
            _ => {
                self.push(rng.pick(&[4, 0x24]));
                self.address(rng, 1);
            }
        }
        self.ops(&[REVERT]);
        (self.code, self.compares)
    }
}

/// What a program keeps at address 64.
#[derive(Clone, Copy, PartialEq)]
enum Slot {
    /// The start of a heap, which then moves, so that the trace does not know its address.
    FreePointer,
    /// Any small number, as in Vyper and in hand-written code.
    Variable,
    /// Nothing, so zero until something is stored.
    Unused,
}

/// A program, and whether it computes with comparisons.
fn program(rng: &mut Rng, slot: Slot) -> (Vec<u8>, bool) {
    let mut program = Program::default();
    if slot == Slot::FreePointer {
        program.push(0x80);
        program.push(0x40);
        program.ops(&[MSTORE]);
    }
    if slot != Slot::Unused {
        // mstore(64, start + (calldataload(0) & 511))
        program.push(0x1ff);
        program.ops(&[0x5f, CALLDATALOAD, AND]);
        if slot == Slot::FreePointer {
            program.push(0x80);
            program.ops(&[ADD]);
        }
        program.push(0x40);
        program.ops(&[MSTORE]);
    }
    for _ in 0..3 + rng.below(8) {
        program.statement(rng);
    }
    program.finish(rng)
}

/// First four bytes that a run returned, or nothing if it returned less.
type Returned = Option<[u8; 4]>;

/// What each reverting run returns, and whether it destroyed the free pointer before: contracts keep it at or above
/// 0x80, which the trace relies on if they store the start of a heap there.
fn returned(code: &[u8], rng: &mut Rng) -> Vec<(Returned, bool)> {
    let pool = interesting_words();
    let run = |rng: &mut Rng| {
        // Small distances make pointers meet.
        let word = |rng: &mut Rng| {
            let small = 4 * rng.below(256);
            U256::from(rng.pick(&[0, 0x20, 0x40, 0x7f, 0x80, 0xa0, 0xff, small as u64]))
        };
        let calldata = (0..6).flat_map(|_| word(rng).to_be()).collect();
        let mut input = Input::random(rng, &[], &pool);
        input.calldata = calldata;
        let mut machine = Machine::new(code, &input);
        let mut is_destroyed = false;
        loop {
            let is_free_pointer =
                machine.opcode() == MLOAD && machine.peek(0) == Some(U256::from(0x40));
            match machine.step() {
                None => {
                    is_destroyed |= is_free_pointer && machine.peek(0) < Some(U256::from(0x80));
                }
                Some(Halt::Revert(data)) => {
                    return Some((data.first_chunk().copied(), is_destroyed));
                }
                Some(_) => return None,
            }
        }
    };
    (0..RUNS).filter_map(|_| run(rng)).collect()
}

/// Check one program. Returns whether it reports an error, and whether it misses one that all runs return.
fn check(seed: u64, slot: Slot) -> (bool, bool) {
    let mut rng = Rng(seed);
    let (code, compares) = program(&mut rng, slot);
    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    assert_eq!(cfg.blocks.len(), 1, "seed {seed}");
    let claims = analyze_symbolic(&insns, &cfg).revert_selectors;
    let mut runs = returned(&code, &mut rng);
    if slot != Slot::FreePointer {
        // There is no pointer to destroy.
        runs.iter_mut()
            .for_each(|(_, is_destroyed)| *is_destroyed = false);
    }
    let hex = |s: &[u8; 4]| format!("0x{}", hex::encode(s));
    let sound = runs.iter().filter(|(_, is_destroyed)| !is_destroyed);
    let seen: BTreeSet<Option<String>> = sound.map(|(s, _)| s.as_ref().map(hex)).collect();
    if seen.is_empty() {
        return (false, false);
    }
    for claim in &claims {
        // One result of a comparison may only be possible if the free pointer is destroyed.
        let is_seen = |(s, _): &(Returned, bool)| s.as_ref().map(hex).as_ref() == Some(claim);
        let holds = match compares {
            true => runs.iter().any(is_seen),
            false => seen.len() == 1 && seen.contains(&Some(claim.clone())),
        };
        let code = hex::encode(&code);
        assert!(holds, "seed {seed}: {claims:?}, but {seen:?}\n{code}");
    }
    let is_error = matches!(seen.first(), Some(Some(s)) if s.starts_with("0xaabbcc"));
    let misses = claims.is_empty() && seen.len() == 1 && is_error;
    (!claims.is_empty(), misses)
}

/// How many programs report an error, and how many miss one.
fn check_all(seeds: std::ops::Range<u64>, slot: Slot) -> (u64, u64) {
    const THREADS: usize = 4;
    let programs = seeds.end - seeds.start;
    let count = &|shard: usize| {
        let results = seeds
            .clone()
            .skip(shard)
            .step_by(THREADS)
            .map(|seed| check(seed, slot));
        results.fold((0, 0), |(reported, missed), (is_reported, is_missed)| {
            (
                reported + u64::from(is_reported),
                missed + u64::from(is_missed),
            )
        })
    };
    let (reported, missed) = std::thread::scope(|scope| {
        let shards: Vec<_> = (0..THREADS)
            .map(|shard| scope.spawn(move || count(shard)))
            .collect();
        let shards = shards.into_iter().map(|shard| shard.join().unwrap());
        shards.fold((0, 0), |a, b| (a.0 + b.0, a.1 + b.1))
    });
    println!("{programs} programs, {reported} errors reported, {missed} missed");
    (reported, missed)
}

/// Each rule about memory that overlaps was broken once, and these programs are enough to notice all of them.
#[test]
fn reported_errors_are_what_every_run_returns() {
    let (reported, missed) = check_all(4_000..8_000, Slot::FreePointer);
    // A trace that gives up reports nothing false. It knows 2 of 5 programs, and misses one error in 13.
    assert!(reported * 3 > 4_000, "{reported} of 4000");
    assert!(missed * 9 < reported, "{missed} missed, {reported} found");
}

/// Without a heap, `mload(0x40)` can point to scratch memory, and no run is left out.
#[test]
fn contracts_without_a_heap_have_no_pointer_to_it() {
    for slot in [Slot::Variable, Slot::Unused] {
        let (reported, _) = check_all(4_000..8_000, slot);
        assert!(reported * 5 > 4_000, "{reported} of 4000");
    }
}

/// `ERROR_SEEDS=200000 cargo test --release -p evm-re --test error_execution -- --ignored --nocapture`
#[test]
#[ignore = "takes as long as it is asked to"]
fn more_programs() {
    let seeds = std::env::var("ERROR_SEEDS").map_or(100_000, |n| n.parse().unwrap());
    for slot in [Slot::FreePointer, Slot::Variable, Slot::Unused] {
        check_all(8_000..8_000 + seeds, slot);
    }
}
