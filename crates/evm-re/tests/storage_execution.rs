//! Differential test of the storage layout: random programs build a key and a slot in memory through pointers that may
//! or may not alias, hash some range of it, and access storage there. An interpreter runs them on many inputs and
//! remembers what was hashed.
//!
//! The programs have one access, so whatever is reported has to be the variable that every run accesses.

#[expect(dead_code, reason = "programs and constants for `execution_oracle`")]
mod oracle;

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::ir::analyze_symbolic;
use oracle::generate::{Rng, interesting_words};
use oracle::{Halt, Input, Machine, U256};
use std::collections::{BTreeMap, BTreeSet};

const ADD: u8 = 0x01;
const SUB: u8 = 0x03;
const AND: u8 = 0x16;
const KECCAK256: u8 = 0x20;
const CALLDATALOAD: u8 = 0x35;
const CALLDATACOPY: u8 = 0x37;
const MLOAD: u8 = 0x51;
const MSTORE: u8 = 0x52;
const MSTORE8: u8 = 0x53;
const SLOAD: u8 = 0x54;
const JUMPDEST: u8 = 0x5b;
const MCOPY: u8 = 0x5e;
const DUP1: u8 = 0x80;
const SWAP1: u8 = 0x90;

const RUNS: usize = 16;
/// Slots are multiples of this, so none is an index, a length, or an address in memory, and no element of one array
/// in place belongs to another.
const SLOT: i64 = 0x1000;

/// What is known about a word on the stack when the program is written.
#[derive(Clone, Copy, PartialEq)]
enum Word {
    /// An address in memory.
    Pointer,
    /// Less than 256.
    Small,
    /// A hash, maybe with something small added to it.
    Hash,
}

#[derive(Default)]
struct Program {
    code: Vec<u8>,
    /// Bottom to top.
    stack: Vec<Word>,
    /// Whether the length of the last hash is the distance between two addresses that are not known to be the same.
    is_distance: bool,
    /// Whether that length is a literal, or the distance between addresses that are known to be the same.
    is_exact: bool,
    /// Whether to compute with hashes, as the formulas of ERC-7201 and ERC-1967 do.
    has_formulas: bool,
}

impl Program {
    fn push(&mut self, value: i64) {
        let mut word = [if value < 0 { 0xff } else { 0 }; 32];
        word[24..].copy_from_slice(&value.to_be_bytes());
        let len = match value {
            0..=0xff => 1,
            0x100.. => 2,
            _ => 32,
        };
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

    fn find(&self, rng: &mut Rng, wanted: Word) -> Option<usize> {
        let found = (0..self.stack.len()).filter(|&i| self.stack[i] == wanted);
        let found: Vec<usize> = found.collect();
        (!found.is_empty()).then(|| rng.pick(&found))
    }

    /// Push an address: a literal, or a copy of a pointer plus a constant.
    fn address(&mut self, rng: &mut Rng, extra: usize) {
        let offset = rng.pick(&[0, 0, 0, 0x20, 0x20, 0x20, 0x40, 1, 0x1f, 0x21, -0x20]);
        match self.find(rng, Word::Pointer) {
            Some(at) if rng.below(2) == 0 => {
                self.copy(at, extra);
                if offset != 0 {
                    self.push(offset);
                    self.ops(&[ADD]);
                }
            }
            _ => self.push(rng.pick(&[0, 0, 0, 0x20, 0x20, 0x20, 0x40, 0x80, 1, 0x1f])),
        }
    }

    /// Push what may be hashed: a slot, a slot plus an index, a hash, an argument, or a small number.
    fn value(&mut self, rng: &mut Rng, extra: usize) {
        let slot = SLOT * (1 + rng.below(6) as i64);
        match rng.below(10) {
            0..=3 => self.push(slot),
            4 => {
                if let Some(index) = self.find(rng, Word::Small) {
                    self.copy(index, extra);
                    self.push(slot);
                    self.ops(&[ADD]);
                } else {
                    self.push(slot);
                }
            }
            5 | 6 => match self.find(rng, Word::Hash) {
                Some(hash) => self.copy(hash, extra),
                None => self.push(slot),
            },
            7 => self.push(rng.pick(&[0, 1, 0x20, 0x40, 0x80])),
            _ => {
                self.push(32 * rng.below(3) as i64);
                self.ops(&[CALLDATALOAD]);
            }
        }
    }

    /// Hash a range that begins at an address or, often, ends behind another one.
    fn hash(&mut self, rng: &mut Rng) {
        let start = self.find(rng, Word::Pointer);
        let end = self.find(rng, Word::Pointer);
        self.is_distance = false;
        self.is_exact = true;
        match (start, end) {
            (Some(start), Some(end)) if rng.below(3) == 0 => {
                self.is_distance = start != end;
                self.is_exact = start == end;
                self.copy(start, 0);
                self.copy(end, 1);
                self.push(rng.pick(&[0, 0x20, 0x20, 0x40]));
                self.ops(&[ADD, SUB]);
                self.copy(start, 1);
            }
            _ => {
                match self.find(rng, Word::Small) {
                    Some(at) if rng.below(4) == 0 => {
                        self.is_exact = false;
                        self.copy(at, 0);
                    }
                    _ => self.push(rng.pick(&[0x20, 0x20, 0x40, 0x40, 0x40, 0x60, 0x21, 0x34])),
                }
                self.address(rng, 1);
            }
        }
        self.ops(&[KECCAK256]);
        if self.has_formulas {
            // The slot of a struct in a namespace is `(keccak256(keccak256(..) - 1)) & ~0xff`.
            match rng.below(6) {
                0 | 1 => {
                    self.push(!0xff);
                    self.ops(&[AND]);
                }
                2 => {
                    self.push(-1);
                    self.ops(&[ADD]);
                }
                3 => {
                    self.push(1);
                    self.ops(&[SWAP1, SUB]);
                }
                _ => {}
            }
        }
    }

    fn statement(&mut self, rng: &mut Rng) {
        let may_grow = self.stack.len() < 10;
        match rng.below(16) {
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
                match self.find(rng, Word::Small) {
                    Some(at) if rng.below(2) == 0 => self.copy(at, 0),
                    _ => self.push(rng.pick(&[0, 1, 0x14, 0x20, 0x21, 0x40])),
                }
                let (from, op) = rng.pick(&[(64, CALLDATACOPY), (0, MCOPY)]);
                self.push(from);
                self.address(rng, 2);
                self.ops(&[op]);
            }
            9 if may_grow => {
                self.push(0x40);
                self.ops(&[MLOAD]);
                self.stack.push(Word::Pointer);
            }
            10 | 11 if may_grow => {
                // `calldataload(32 * i) & mask`
                let (mask, word) = rng.pick(&[(0x3ff, Word::Pointer), (0xff, Word::Small)]);
                self.push(32 * rng.below(4) as i64);
                self.ops(&[CALLDATALOAD]);
                self.push(mask);
                self.ops(&[AND]);
                self.stack.push(word);
            }
            12..=14 if may_grow => {
                self.hash(rng);
                self.stack.push(Word::Hash);
            }
            15 if may_grow => {
                let (Some(at), Some(index)) =
                    (self.find(rng, Word::Pointer), self.find(rng, Word::Small))
                else {
                    return;
                };
                self.copy(at, 0);
                self.copy(index, 1);
                self.ops(&[ADD]);
                self.stack.push(Word::Pointer);
            }
            _ => {}
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Shape {
    /// The start of a heap is kept at address 64, as in solc, and not whatever is stored there.
    has_heap: bool,
    /// New blocks begin in between.
    is_split: bool,
    has_formulas: bool,
}

fn program(rng: &mut Rng, shape: Shape) -> Program {
    let Shape {
        has_heap,
        is_split,
        has_formulas,
    } = shape;
    let mut program = Program {
        has_formulas,
        ..Program::default()
    };
    if has_heap {
        // mstore(64, 0x80 + (calldataload(0) & 511))
        program.push(0x1ff);
        program.ops(&[0x5f, CALLDATALOAD, AND]);
        program.push(0x80);
        program.ops(&[ADD]);
        program.push(0x40);
        program.ops(&[MSTORE]);
    }
    for _ in 0..2 + rng.below(8) {
        program.statement(rng);
        if is_split && rng.below(3) == 0 {
            program.ops(&[JUMPDEST]);
        }
    }
    program.hash(rng);
    match program.find(rng, Word::Small) {
        Some(index) if rng.below(4) == 0 => {
            program.copy(index, 1);
            program.ops(&[ADD]);
        }
        _ if rng.below(4) == 0 => {
            program.push(1);
            program.ops(&[ADD]);
        }
        _ => {}
    }
    program.ops(&[SLOAD, 0x00]);
    program
}

/// Words that may be the slot of the variable at `address` by what was hashed, and whether it is a mapping. If there is
/// an index, it is still in the word.
fn variables(address: U256, preimages: &BTreeMap<U256, Vec<u8>>) -> BTreeSet<(U256, bool)> {
    let hash = preimages.range(..=address).next_back();
    let Some((_, input)) = hash.filter(|(hash, _)| is_near(address, **hash)) else {
        return BTreeSet::from([(address, false)]);
    };
    let Some(last) = input.len().checked_sub(32) else {
        return BTreeSet::new();
    };
    let words = [0, last].map(|at| U256::from_be(&input[at..at + 32]));
    let mut out: BTreeSet<_> = words.map(|word| (word, last > 0)).into();
    // The hash may be a constant that is reported as it is.
    out.insert((address, false));
    for word in words {
        // If the word is another hash, that one tells what the variable is.
        let inner = variables(word, preimages);
        out.extend(inner.into_iter().filter(|(slot, _)| *slot != word));
    }
    out
}

/// Whether `word` is `base` plus an index or two.
fn is_near(word: U256, base: U256) -> bool {
    base <= word && word.sub(base) < U256::from(0x400)
}

/// The address that each run accesses, and what it may belong to.
///
/// If the length is not exact, runs in which it is less than a word are left out: the analysis assumes that a range does
/// not begin within the slot. If it is one word, the key of a mapping is empty.
fn accessed(code: &[u8], is_exact: bool, rng: &mut Rng) -> Vec<(U256, BTreeSet<(U256, bool)>)> {
    let pool = interesting_words();
    let run = |rng: &mut Rng| {
        let word = |rng: &mut Rng| {
            // The upper bits make a key, the lower ones a distance. Small distances make pointers meet.
            let small = 4 * rng.below(256) as u64;
            let low = rng.pick(&[0, 0x20, 0x40, 0x7f, 0x80, 0xa0, 0xff, small]);
            U256([low, rng.next(), rng.next(), rng.next()])
        };
        let calldata = (0..6).flat_map(|_| word(rng).to_be()).collect();
        let mut input = Input::random(rng, &[], &pool);
        input.calldata = calldata;
        let mut machine = Machine::new(code, &input);
        loop {
            if machine.opcode() == SLOAD {
                let address = machine.peek(0)?;
                let hash = machine.preimages.range(..=address).next_back();
                if !is_exact && hash.is_some_and(|(_, input)| input.len() < 32) {
                    return None;
                }
                let mut variables = variables(address, &machine.preimages);
                if !is_exact && hash.is_some_and(|(_, input)| input.len() == 32) {
                    let slots: Vec<U256> = variables.iter().map(|v| v.0).collect();
                    variables.extend(slots.into_iter().map(|slot| (slot, true)));
                }
                return Some((address, variables));
            }
            match machine.step() {
                None => {}
                Some(Halt::Success | Halt::Revert(_) | Halt::Exception | Halt::StepLimit) => {
                    return None;
                }
            }
        }
    };
    (0..RUNS).filter_map(|_| run(rng)).collect()
}

#[derive(Default, Clone, Copy)]
struct Count {
    /// Programs that report a variable.
    reported: u64,
    /// Those whose variable is at a slot that was computed.
    computed: u64,
    /// Programs that miss a variable that all runs access.
    missed: u64,
}

impl std::ops::Add for Count {
    type Output = Self;

    fn add(self, other: Self) -> Self {
        Self {
            reported: self.reported + other.reported,
            computed: self.computed + other.computed,
            missed: self.missed + other.missed,
        }
    }
}

/// Check one program.
fn check(seed: u64, shape: Shape) -> Count {
    let mut rng = Rng(seed);
    let program = program(&mut rng, shape);
    let code = program.code;
    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    // Where the addresses are from another block, the analysis assumes that nobody hashes everything between two
    // unrelated ones.
    if shape.is_split && program.is_distance {
        return Count::default();
    }
    let claims = analyze_symbolic(&insns, &cfg).storage_slots;
    let runs = accessed(&code, program.is_exact, &mut rng);
    let Some((_, first)) = runs.first() else {
        return Count::default();
    };
    let accesses = |slot: U256, is_mapping: bool| {
        let is_it = |v: &(U256, bool)| is_near(v.0, slot) && v.1 == is_mapping;
        runs.iter()
            .all(|(_, variables)| variables.iter().any(is_it))
    };
    let holds = claims.iter().all(|claim| {
        let slot = hex::decode(format!("{:0>64}", &claim.slot[2..])).unwrap();
        accesses(U256::from_be(&slot), claim.is_mapping)
    });
    let code = hex::encode(&code);
    assert!(holds, "seed {seed}: {claims:?}, but {first:x?}\n{code}");
    let slots = (1..=6).map(|n| U256::from((n * SLOT) as u64));
    let mut variables = slots.flat_map(|slot| [(slot, false), (slot, true)]);
    let misses = claims.is_empty() && variables.any(|(slot, kind)| accesses(slot, kind));
    Count {
        reported: u64::from(!claims.is_empty()),
        computed: u64::from(claims.iter().any(|claim| claim.slot.len() > 34)),
        missed: u64::from(misses),
    }
}

fn check_all(seeds: std::ops::Range<u64>, shape: Shape) -> Count {
    const THREADS: usize = 4;
    let programs = seeds.end - seeds.start;
    let count = &|shard: usize| {
        let seeds = seeds.clone().skip(shard).step_by(THREADS);
        let results = seeds.map(|seed| check(seed, shape));
        results.fold(Count::default(), |sum, count| sum + count)
    };
    let count = std::thread::scope(|scope| {
        let shards = (0..THREADS).map(|shard| scope.spawn(move || count(shard)));
        let shards: Vec<_> = shards.collect();
        let shards = shards.into_iter().map(|shard| shard.join().unwrap());
        shards.fold(Count::default(), |sum, count| sum + count)
    });
    let Count {
        reported,
        computed,
        missed,
    } = count;
    println!(
        "{programs} programs, {reported} variables reported, {computed} at computed slots, {missed} missed"
    );
    count
}

/// One of 7 programs reports a variable with a heap, and one of 10 without. A trace that gives up reports nothing false.
#[test]
fn reported_variables_are_what_every_run_accesses() {
    for (has_heap, least) in [(true, 500), (false, 340)] {
        let shape = Shape {
            has_heap,
            ..Shape::default()
        };
        let Count { reported, .. } = check_all(0..4_000, shape);
        assert!(reported > least, "{reported} of 4000");
    }
}

#[test]
fn what_one_block_leaves_to_the_next_is_accessed_there() {
    for (has_heap, least) in [(true, 400), (false, 240)] {
        let shape = Shape {
            has_heap,
            is_split: true,
            ..Shape::default()
        };
        let Count { reported, .. } = check_all(0..4_000, shape);
        assert!(reported > least, "{reported} of 4000");
    }
}

#[test]
fn slots_that_are_computed_from_hashes_are_accessed_there() {
    for (has_heap, is_split) in [(true, false), (false, false), (true, true), (false, true)] {
        let shape = Shape {
            has_heap,
            is_split,
            has_formulas: true,
        };
        let Count { computed, .. } = check_all(0..2_000, shape);
        assert!(computed > 0, "{computed} of 2000");
    }
}

/// `STORAGE_SEEDS=200000 cargo test --release -p evm-re --test storage_execution -- --ignored --nocapture`
#[test]
#[ignore = "takes as long as it is asked to"]
fn more_programs() {
    let seeds = std::env::var("STORAGE_SEEDS").map_or(100_000, |n| n.parse().unwrap());
    for (has_heap, is_split) in [(true, false), (false, false), (true, true), (false, true)] {
        for has_formulas in [false, true] {
            let shape = Shape {
                has_heap,
                is_split,
                has_formulas,
            };
            check_all(4_000..4_000 + seeds, shape);
        }
    }
}
