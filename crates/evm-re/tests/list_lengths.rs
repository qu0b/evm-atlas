//! `list[k] = v` stays in the list because of `k < list.length`, and `list.push(v)` because the length is small. Both only
//! hold if nobody can store a number that is no length. Random contracts are called a few times in an interpreter, and
//! compiled ones shorten and resize their lists in the ways that solc allowed.

#[expect(dead_code, reason = "programs and constants for `execution_oracle`")]
mod oracle;

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::ir::{StorageAccessKind, SymbolicSummary, analyze_symbolic};
use oracle::generate::Rng;
use oracle::{Halt, Input, Machine, U256, keccak};
use std::collections::HashMap;

const MATRIX: &str = include_str!("fixtures/list_lengths/matrix.txt");

fn analyze(code: &[u8]) -> SymbolicSummary {
    let insns = disassemble(code);
    analyze_symbolic(&insns, &ControlFlowGraph::build(&insns))
}

fn is_only_read(summary: &SymbolicSummary, slot: u64) -> bool {
    let name = format!("0x{slot:x}");
    let mut slots = summary.storage_slots.iter();
    slots.any(|s| s.slot == name && !s.is_mapping && s.access == StorageAccessKind::Read)
}

const ADD: u8 = 0x01;
const MUL: u8 = 0x02;
const SUB: u8 = 0x03;
const LT: u8 = 0x10;
const GT: u8 = 0x11;
const ISZERO: u8 = 0x15;
const AND: u8 = 0x16;
const NOT: u8 = 0x19;
const SHL: u8 = 0x1b;
const KECCAK256: u8 = 0x20;
const CALLER: u8 = 0x33;
const CALLDATALOAD: u8 = 0x35;
const POP: u8 = 0x50;
const MSTORE: u8 = 0x52;
const SLOAD: u8 = 0x54;
const SSTORE: u8 = 0x55;
const JUMPI: u8 = 0x57;
const GAS: u8 = 0x5a;
const JUMPDEST: u8 = 0x5b;
const PUSH0: u8 = 0x5f;
const PUSH1: u8 = 0x60;
const PUSH2: u8 = 0x61;
const PUSH32: u8 = 0x7f;
const DUP1: u8 = 0x80;
const DUP2: u8 = 0x81;
const SWAP1: u8 = 0x90;
const CALL: u8 = 0xf1;
const REVERT: u8 = 0xfd;

/// `owner` and `limit` are numbers. The lists are at slots 1 and 2, and one per key in a mapping at slot 5.
const OWNER: u8 = 0;
const LIMIT: u8 = 3;
const MAPPING: u8 = 5;

/// Where a number is stored.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Place {
    Slot(u8),
    /// `lists[key]`, where the key is the third argument.
    InMapping,
}

struct Contract {
    code: Vec<u8>,
    /// Whether the optimizer has computed the hashes of slots.
    has_literal_hashes: bool,
    /// Whether every statement is one that keeps lengths small and stays in its list.
    is_honest: bool,
    /// The statements, for a failure.
    source: Vec<String>,
}

impl Contract {
    fn push(&mut self, ops: &[u8]) {
        self.code.extend(ops);
    }

    /// Go on if the word on the stack is not 0, or if it is, and revert otherwise.
    fn require(&mut self, is_not_zero: bool) {
        if !is_not_zero {
            self.push(&[ISZERO]);
        }
        let next = u16::try_from(self.code.len() + 7).unwrap().to_be_bytes();
        self.push(&[
            PUSH2, next[0], next[1], JUMPI, PUSH0, PUSH0, REVERT, JUMPDEST,
        ]);
    }

    fn argument(&mut self, at: u8) {
        self.push(&[PUSH1, 0x20 * (at + 1), CALLDATALOAD]);
    }

    fn slot(&mut self, place: Place) {
        match place {
            Place::Slot(slot) => self.push(&[PUSH1, slot]),
            Place::InMapping => {
                self.argument(2);
                self.push(&[PUSH0, MSTORE, PUSH1, MAPPING, PUSH1, 0x20, MSTORE]);
                self.push(&[PUSH1, 0x40, PUSH0, KECCAK256]);
            }
        }
    }

    fn load(&mut self, place: Place) {
        self.slot(place);
        self.push(&[SLOAD]);
    }

    /// Store the word on the stack.
    fn store(&mut self, place: Place) {
        self.slot(place);
        self.push(&[SSTORE]);
    }

    /// Store the second argument, or 0, behind the start of the list by as much as the word on the stack.
    fn store_element(&mut self, list: Place, is_zero: bool) {
        match list {
            Place::Slot(slot) if self.has_literal_hashes => {
                self.push(&[PUSH32]);
                self.push(&keccak(&U256::from(u64::from(slot)).to_be()).to_be());
            }
            _ => {
                self.slot(list);
                self.push(&[PUSH0, MSTORE, PUSH1, 0x20, PUSH0, KECCAK256]);
            }
        }
        self.push(&[ADD]);
        if is_zero {
            self.push(&[PUSH0]);
        } else {
            self.argument(1);
        }
        self.push(&[SWAP1, SSTORE]);
    }

    /// The first argument, which is smaller than the number at `bound`.
    fn require_below(&mut self, bound: Place) {
        self.argument(0);
        self.push(&[DUP1]);
        self.load(bound);
        self.push(&[GT]);
        self.require(true);
    }

    fn statement(&mut self, rng: &mut Rng) {
        let list = rng.pick(&[Place::Slot(1), Place::Slot(2), Place::InMapping]);
        // Another number now and then, which nothing here keeps small.
        let mut bound = list;
        if rng.below(8) == 0 {
            bound = rng.pick(&[Place::Slot(1), Place::Slot(LIMIT)]);
            self.is_honest &= bound == list;
        }
        let kind = rng.below(16);
        self.source.push(format!("{kind} {list:?} {bound:?}"));
        match kind {
            0..=2 => {
                // list.push(v)
                let writes_first = rng.below(2) == 0;
                self.load(list);
                self.push(&[DUP1]);
                if writes_first {
                    self.store_element(list, false);
                    self.push(&[PUSH1, 1, ADD]);
                    self.store(list);
                } else {
                    self.push(&[PUSH1, 1, ADD]);
                    self.store(list);
                    self.store_element(list, false);
                }
            }
            3..=5 => {
                // list.pop(), which checks the length, and list.length--, which does not
                let check = rng.below(12);
                self.source.push(format!("check {check}"));
                if check == 0 {
                    // Loaded once more behind the check.
                    self.load(list);
                    self.push(&[PUSH0, LT]);
                    self.require(true);
                    // Nothing shows that it is the same element of the mapping.
                    self.is_honest &= list != Place::InMapping;
                }
                self.load(list);
                match check {
                    0 => {}
                    1..=3 => {
                        self.push(&[DUP1]);
                        self.require(true);
                    }
                    4..=6 => {
                        self.push(&[DUP1, ISZERO]);
                        self.require(false);
                    }
                    7..=9 => {
                        self.push(&[DUP1, PUSH0, LT]);
                        self.require(true);
                    }
                    _ => self.is_honest = false,
                }
                if rng.below(2) == 0 {
                    self.push(&[PUSH1, 1, SWAP1, SUB]);
                } else {
                    self.push(&[PUSH0, NOT, ADD]);
                }
                if rng.below(2) == 0 {
                    self.push(&[DUP1]);
                    self.store_element(list, true);
                }
                self.store(list);
            }
            6..=9 => {
                // list[k] = v or list[cursor] = v
                if rng.below(4) == 0 {
                    self.load(Place::Slot(LIMIT));
                } else {
                    self.argument(0);
                }
                if rng.below(2) == 0 {
                    self.push(&[DUP1]);
                    self.load(bound);
                    self.push(&[GT]);
                } else {
                    self.load(bound);
                    self.push(&[DUP2, LT]);
                }
                self.require(true);
                self.store_element(list, false);
            }
            10 => {
                // The second word of the last element of a list of structs.
                self.load(bound);
                self.push(&[PUSH1, 2, MUL, PUSH1, 1, ADD]);
                self.store_element(list, false);
            }
            11 => {
                self.load(list);
                self.push(&[PUSH1, rng.pick(&[1, 2, 0xff]), ADD]);
                self.store(list);
            }
            12 => {
                // list.length = uint8(n)
                self.argument(0);
                self.push(&[PUSH1, 0xff, AND]);
                self.store(list);
            }
            13 => {
                self.argument(0);
                self.store(Place::Slot(LIMIT));
            }
            _ if rng.below(3) > 0 => self.push(&[PUSH1, OWNER, SLOAD, POP]),
            14 => {
                // list.length = n
                self.argument(0);
                self.store(list);
                self.is_honest = false;
            }
            _ => {
                self.load(Place::Slot(LIMIT));
                self.store(list);
                self.is_honest = false;
            }
        }
    }
}

/// `list.length -= 1`, with the length on the stack.
fn shorten(contract: &mut Contract, list: Place) {
    contract.push(&[PUSH1, 1, SWAP1, SUB]);
    contract.store(list);
}

/// `require(list.length > 0)`
fn require_length(contract: &mut Contract, list: Place) {
    contract.load(list);
    contract.push(&[PUSH0, LT]);
    contract.require(true);
}

/// The first element of the list whose slot is the word on the stack after `ops`.
fn store_in_list_behind(contract: &mut Contract, ops: &[u8]) {
    contract.push(ops);
    contract.push(&[PUSH0, MSTORE, PUSH1, 0x20, PUSH0, KECCAK256]);
    contract.argument(1);
    contract.push(&[SWAP1, SSTORE]);
}

/// `lists[k][k] = v` for lists in the list at slot 2, with both checks.
fn store_in_list_of_lists(contract: &mut Contract) {
    let start = keccak(&U256::from(2).to_be()).to_be();
    contract.require_below(Place::Slot(2));
    contract.push(&[PUSH32]);
    contract.push(&start);
    contract.push(&[ADD, DUP1, SLOAD]);
    contract.argument(0);
    // k < length
    contract.push(&[DUP1, SWAP1 + 1, SWAP1, LT]);
    contract.require(true);
    // Below k is the slot of the inner list.
    contract.push(&[SWAP1, PUSH0, MSTORE, PUSH1, 0x20, PUSH0, KECCAK256, ADD]);
    contract.argument(1);
    contract.push(&[SWAP1, SSTORE]);
}

type Statements = fn(&mut Contract);

/// Next to `list[k] = v` behind a check, each of these keeps the length small or does not.
#[test]
fn a_length_stays_small_only_if_every_store_keeps_it_small() {
    const LIST: Place = Place::Slot(1);
    const OTHER: Place = Place::Slot(2);
    let cases: [(&str, bool, Statements); 24] = [
        ("nothing", true, |_| {}),
        ("one more", true, |c| {
            c.load(LIST);
            c.push(&[PUSH1, 1, ADD]);
            c.store(LIST);
        }),
        ("one less", false, |c| {
            c.load(LIST);
            shorten(c, LIST);
        }),
        ("one more and one less", true, |c| {
            c.load(LIST);
            c.push(&[PUSH1, 1, ADD]);
            shorten(c, LIST);
        }),
        ("one less, if there is one", true, |c| {
            c.load(LIST);
            c.push(&[DUP1]);
            c.require(true);
            shorten(c, LIST);
        }),
        ("one less, if there is none", false, |c| {
            c.load(LIST);
            c.push(&[DUP1]);
            c.require(false);
            c.load(LIST);
            shorten(c, LIST);
        }),
        ("two less, if there is one", false, |c| {
            c.load(LIST);
            c.push(&[DUP1]);
            c.require(true);
            c.push(&[PUSH1, 2, SWAP1, SUB]);
            c.store(LIST);
        }),
        ("one less of a length that is loaded again", true, |c| {
            require_length(c, LIST);
            c.load(LIST);
            shorten(c, LIST);
        }),
        ("the same, behind a store to an element", true, |c| {
            require_length(c, LIST);
            c.push(&[PUSH0]);
            c.store_element(LIST, true);
            c.load(LIST);
            shorten(c, LIST);
        }),
        ("the same, behind a check of another list", false, |c| {
            require_length(c, OTHER);
            c.load(LIST);
            shorten(c, LIST);
        }),
        ("the same, twice", false, |c| {
            require_length(c, LIST);
            c.load(LIST);
            shorten(c, LIST);
            c.load(LIST);
            shorten(c, LIST);
        }),
        ("the same, behind a call that may come back", false, |c| {
            require_length(c, LIST);
            c.push(&[PUSH0, PUSH0, PUSH0, PUSH0, PUSH0, CALLER, GAS, CALL, POP]);
            c.load(LIST);
            shorten(c, LIST);
        }),
        ("a check of what the length was", false, |c| {
            c.load(LIST);
            c.push(&[PUSH0]);
            c.store(LIST);
            c.push(&[PUSH0, LT]);
            c.require(true);
            c.load(LIST);
            shorten(c, LIST);
        }),
        ("a check that one more is not zero", false, |c| {
            c.load(LIST);
            c.push(&[PUSH1, 1, ADD, PUSH0, LT]);
            c.require(true);
            c.load(LIST);
            shorten(c, LIST);
        }),
        ("a number that the caller chooses", false, |c| {
            c.argument(0);
            c.store(LIST);
        }),
        ("one of 256 numbers that the caller chooses", true, |c| {
            c.argument(0);
            c.push(&[PUSH1, 0xff, AND]);
            c.store(LIST);
        }),
        ("a number that is below another stored one", false, |c| {
            c.require_below(Place::Slot(LIMIT));
            c.store(LIST);
        }),
        ("the element behind the last one", true, |c| {
            c.load(LIST);
            c.push(&[PUSH1, 2, MUL]);
            c.store_element(LIST, false);
        }),
        ("one that is 2^40 times as far away", false, |c| {
            c.load(LIST);
            c.push(&[PUSH1, 20, SHL, PUSH1, 20, SHL]);
            c.store_element(LIST, false);
        }),
        // Anybody can set it, but it is compared with the length.
        ("an index that is stored", true, |c| {
            c.argument(0);
            c.store(Place::Slot(LIMIT));
            c.load(Place::Slot(LIMIT));
            c.push(&[DUP1]);
            c.load(LIST);
            c.push(&[GT]);
            c.require(true);
            c.store_element(LIST, false);
        }),
        // The slot of a list is computed from an index that `limit` bounds.
        ("a list in an array in place", true, |c| {
            c.require_below(Place::Slot(LIMIT));
            store_in_list_behind(c, &[PUSH1, 7, ADD]);
        }),
        ("the same, but anybody can set the bound", false, |c| {
            c.argument(0);
            c.store(Place::Slot(LIMIT));
            c.require_below(Place::Slot(LIMIT));
            store_in_list_behind(c, &[PUSH1, 7, ADD]);
        }),
        ("a list in a list", true, store_in_list_of_lists),
        (
            "the same, but anybody can set the outer length",
            false,
            |c| {
                c.argument(0);
                c.store(OTHER);
                store_in_list_of_lists(c);
            },
        ),
    ];
    for has_literal_hashes in [false, true] {
        for (what, keeps_it_small, statements) in &cases {
            let mut contract = Contract {
                code: vec![PUSH1, OWNER, SLOAD, POP],
                has_literal_hashes,
                is_honest: *keeps_it_small,
                source: Vec::new(),
            };
            statements(&mut contract);
            contract.require_below(LIST);
            contract.store_element(LIST, false);
            let writes = analyze(&contract.code).unresolved_storage_writes;
            assert_eq!(writes == 0, *keeps_it_small, "{what}: {writes}");
        }
    }
}

/// Each row is `<program> <kind> <compiler/setting> <code>`. In all of them, `f` writes `notes[k]` behind a check of `k`. In
/// the `open` ones, somebody can store a number that is no length, and then `f` reaches `owner` at slot 0.
#[test]
fn compiled_lists_are_left_only_if_their_length_can_be_chosen() {
    let mut seen = [0; 2];
    for row in MATRIX.lines().filter(|row| !row.starts_with('#')) {
        let cols: Vec<&str> = row.split(' ').collect();
        let &[name, kind, build, code] = cols.as_slice() else {
            panic!("four columns in {row}");
        };
        let summary = analyze(&hex::decode(code).unwrap());
        assert!(is_only_read(&summary, OWNER.into()), "{name} {build}");
        let writes = summary.unresolved_storage_writes;
        let is_open = kind == "open";
        assert_eq!(writes > 0, is_open, "{name} {build}: {writes}");
        seen[usize::from(is_open)] += 1;
    }
    assert!(seen[0] >= 40 && seen[1] >= 25, "{seen:?}");
}

/// Codes that are cut off anywhere or have a wrong byte are analyzed without a panic.
#[test]
fn broken_contracts_are_analyzed() {
    let mut rng = Rng(11);
    let mut rows = MATRIX.lines().filter(|row| !row.starts_with('#'));
    let codes = rows.by_ref().step_by(4).map(|row| row.rsplit(' ').next());
    for code in codes.map(|code| hex::decode(code.unwrap()).unwrap()) {
        for _ in 0..30 {
            let mut broken = code[..1 + rng.below(code.len())].to_vec();
            let at = rng.below(broken.len());
            broken[at] = rng.next() as u8;
            evm_re::analyze_bytecode(&broken);
        }
    }
}

const FUNCTIONS: u8 = 4;

/// `FUNCTIONS` functions with one or two statements each, called by number.
fn contract(rng: &mut Rng) -> Contract {
    let mut contract = Contract {
        code: vec![PUSH1, OWNER, SLOAD, POP, PUSH1, LIMIT, SLOAD, POP],
        has_literal_hashes: rng.below(2) == 0,
        is_honest: true,
        source: Vec::new(),
    };
    let mut holes = Vec::new();
    for number in 0..FUNCTIONS {
        contract.push(&[PUSH0, CALLDATALOAD, PUSH1, number, 0x14, PUSH2, 0, 0, JUMPI]);
        holes.push(contract.code.len() - 3);
    }
    contract.push(&[0x00]);
    for hole in holes {
        let start = u16::try_from(contract.code.len()).unwrap().to_be_bytes();
        contract.code[hole..hole + 2].copy_from_slice(&start);
        contract.push(&[JUMPDEST]);
        for _ in 0..1 + rng.below(2) {
            contract.statement(rng);
        }
        contract.push(&[0x00]);
    }
    contract
}

/// Arguments that lead from the start of a list to one of the first slots, and small ones.
fn arguments() -> Vec<U256> {
    let word = |n: u64| U256::from(n);
    let in_mapping = |key| keccak(&[word(key).to_be(), word(MAPPING.into()).to_be()].concat());
    let slots = [word(1), word(2), in_mapping(0), in_mapping(1)];
    let mut words: Vec<U256> = (0..3).map(word).collect();
    words.extend([word(1).neg(), word(300)]);
    for slot in slots {
        let start = keccak(&slot.to_be());
        words.extend((0..4).map(|target| word(target).sub(start)));
    }
    words
}

#[derive(Debug, Default)]
struct Count {
    /// Contracts with honest statements only that write to a list.
    honest: usize,
    /// Those where a run writes a slot that is only `read` in the report, which counts writes.
    counted: usize,
    /// Contracts that are neither.
    other: usize,
}

fn check(seed: u64, count: &mut Count) {
    let mut rng = Rng(seed);
    let contract = contract(&mut rng);
    let summary = analyze(&contract.code);
    let writes = summary.unresolved_storage_writes;
    let what = || {
        let (source, code) = (&contract.source, hex::encode(&contract.code));
        format!(
            "seed {seed}: {source:?}, {:?} {code}",
            summary.storage_slots
        )
    };
    if contract.is_honest {
        assert_eq!(writes, 0, "nothing leaves its list, {}", what());
    }
    let words = arguments();
    let mut is_overwritten = false;
    for _ in 0..12 {
        // A few calls in a row, each with what the ones before have stored.
        let mut storage = HashMap::new();
        for _ in 0..10 {
            let function = U256::from(rng.below(FUNCTIONS.into()) as u64);
            let arguments = [
                rng.pick(&words),
                rng.pick(&words),
                U256::from(rng.below(2) as u64),
            ];
            let calldata = std::iter::once(function).chain(arguments);
            let input = Input {
                calldata: calldata.flat_map(|word| word.to_be()).collect(),
                value: U256::ZERO,
                caller: U256::from(1),
                pool: vec![U256::ZERO],
                seed,
            };
            let mut machine = Machine::new(&contract.code, &input).with_storage(storage.clone());
            let mut written = Vec::new();
            let end = loop {
                if machine.opcode() == SSTORE {
                    written.extend(machine.peek(0));
                }
                if let Some(end) = machine.step() {
                    break end;
                }
            };
            if end == Halt::Success {
                storage = machine.into_storage();
                let mut slots = (0..12).filter(|slot| written.contains(&U256::from(*slot)));
                is_overwritten |= slots.any(|slot| is_only_read(&summary, slot));
            }
        }
    }
    assert!(
        !is_overwritten || writes > 0,
        "nothing tells of the write, {}",
        what()
    );
    assert!(!is_overwritten || !contract.is_honest, "{}", what());
    *(match (contract.is_honest, is_overwritten) {
        (true, _) => &mut count.honest,
        (_, true) => &mut count.counted,
        _ => &mut count.other,
    }) += 1;
}

fn check_all(seeds: std::ops::Range<u64>) -> Count {
    const THREADS: usize = 4;
    let run = &|shard: usize| {
        let mut count = Count::default();
        let seeds = seeds.clone().skip(shard).step_by(THREADS);
        seeds.for_each(|seed| check(seed, &mut count));
        count
    };
    let count = std::thread::scope(|scope| {
        let shards = (0..THREADS).map(|i| scope.spawn(move || run(i)));
        let shards: Vec<_> = shards.collect();
        let counts = shards.into_iter().map(|shard| shard.join().unwrap());
        counts.fold(Count::default(), |sum, count| Count {
            honest: sum.honest + count.honest,
            counted: sum.counted + count.counted,
            other: sum.other + count.other,
        })
    });
    println!("{count:?}");
    count
}

#[test]
fn a_list_is_left_only_if_the_report_says_so() {
    let count = check_all(0..1_500);
    assert!(count.honest > 300 && count.counted > 50, "{count:?}");
}

/// `STORAGE_SEEDS=200000 cargo test --release -p evm-re --test list_lengths -- --ignored --nocapture`
#[test]
#[ignore = "takes as long as it is asked to"]
fn more_contracts() {
    let seeds = std::env::var("STORAGE_SEEDS").map_or(50_000, |n| n.parse().unwrap());
    check_all(1_500..1_500 + seeds);
}
