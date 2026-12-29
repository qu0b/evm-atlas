//! solc copies and clears text and lists in loops over slots. The slot of a turn is that of the turn before plus one, or the
//! first one plus a counter, and not every loop compares it with its end. It stays in its variable all the same, because a
//! turn costs gas. A loop that doubles a distance or adds a word of the caller reaches any slot within a few turns.
//!
//! Random loops run in an interpreter, and every slot that a run writes has to belong to a variable of the report, unless
//! the report counts a write to an unknown slot.

#[expect(dead_code, reason = "programs and constants for `execution_oracle`")]
mod oracle;

use evm_re::analyze_bytecode;
use evm_re::ir::SymbolicSummary;
use oracle::generate::{Rng, interesting_words};
use oracle::{Input, Machine, U256, keccak};

const MATRIX: &str = include_str!("fixtures/loops_over_slots/matrix.txt");

const ADD: u8 = 0x01;
const MUL: u8 = 0x02;
const SUB: u8 = 0x03;
const DIV: u8 = 0x04;
const AND: u8 = 0x16;
const SHL: u8 = 0x1b;
const SHR: u8 = 0x1c;
const KECCAK256: u8 = 0x20;
const CALLDATALOAD: u8 = 0x35;
const POP: u8 = 0x50;
const MSTORE: u8 = 0x52;
const SLOAD: u8 = 0x54;
const SSTORE: u8 = 0x55;
const JUMP: u8 = 0x56;
const JUMPI: u8 = 0x57;
const JUMPDEST: u8 = 0x5b;
const PUSH0: u8 = 0x5f;
const PUSH1: u8 = 0x60;
const PUSH5: u8 = 0x64;
const PUSH32: u8 = 0x7f;
const DUP1: u8 = 0x80;
const DUP2: u8 = 0x81;
const DUP3: u8 = 0x82;
const SWAP1: u8 = 0x90;
const SWAP2: u8 = 0x91;

fn symbolic(code: &[u8]) -> SymbolicSummary {
    analyze_bytecode(code).0.symbolic
}

/// Where the elements of the list at `slot` begin.
fn first_element(slot: u8) -> U256 {
    keccak(&U256::from(u64::from(slot)).to_be())
}

fn push32(code: &mut Vec<u8>, word: U256) {
    code.push(PUSH32);
    code.extend(word.to_be());
}

/// The programs are in the header of the fixture.
#[test]
fn loops_of_solc_stay_in_their_variables() {
    let rows = MATRIX.lines().filter(|row| !row.starts_with('#'));
    let mut seen = std::collections::BTreeMap::new();
    for row in rows {
        let cols: Vec<&str> = row.split(' ').collect();
        let &[name, build, code] = cols.as_slice() else {
            panic!("three columns in {row}");
        };
        let summary = symbolic(&hex::decode(code).unwrap());
        let expected = usize::from(name != "known");
        assert_eq!(
            summary.unresolved_storage_writes, expected,
            "{name} {build}"
        );
        if name == "known" {
            let slots = summary.storage_slots.iter();
            let slots: Vec<_> = slots.map(|s| (s.slot.as_str(), s.is_mapping)).collect();
            let declared = [
                ("0x0", false),
                ("0x1", false),
                ("0x2", false),
                ("0x3", true),
            ];
            assert_eq!(slots, declared, "{build}");
        }
        *seen.entry(name).or_insert(0) += 1;
    }
    assert!(
        seen.len() == 6 && seen.values().all(|&n| n >= 4),
        "{seen:?}"
    );
}

/// A loop without an end that keeps a slot, a distance, and a third number on the stack, from the top down.
struct Loop {
    start: Vec<u8>,
    /// Leaves the slot to store to in front of the three.
    slot: &'static [u8],
    /// Changes the three.
    step: Vec<u8>,
}

impl Loop {
    /// The number of writes to an unknown slot. The contract has a list at slot 1.
    fn unknown_writes(&self) -> usize {
        let mut code = vec![PUSH1, 1, SLOAD, POP];
        code.extend(&self.start);
        let head = code.len() as u8;
        code.push(JUMPDEST);
        code.extend([&[PUSH1, 7], self.slot, &[SSTORE], &self.step].concat());
        code.extend([PUSH1, head, JUMP]);
        symbolic(&code).unresolved_storage_writes
    }
}

#[test]
fn only_small_steps_stay_near_the_start() {
    let start = |slot: U256, distance: &[u8]| {
        let mut code = vec![PUSH1, 1];
        code.extend(distance);
        push32(&mut code, slot);
        code
    };
    let list = || first_element(1);
    let zero = [PUSH0];
    let of_caller = [PUSH1, 4, CALLDATALOAD];
    const MOVED: &[u8] = &[DUP2];
    const SUM: &[u8] = &[DUP3, DUP3, ADD];
    // `slot += n`, and the same with the distance.
    let slot = |by: &[u8]| [by, &[ADD]].concat();
    let distance = |by: &[u8], op: u8| [&[SWAP1], by, &[op, SWAP1]].concat();
    let next = slot(&[PUSH1, 1]);
    let large = |last: u8| [PUSH5, 1, 0, 0, 0, last];
    for (what, first, start_of_distance, slot_of_turn, step, writes) in [
        ("the next slot", list(), &zero[..], MOVED, next.clone(), 0),
        (
            "every third slot",
            list(),
            &zero,
            MOVED,
            slot(&[PUSH1, 3]),
            0,
        ),
        (
            "two steps in a turn",
            list(),
            &zero,
            MOVED,
            [&next[..], &next].concat(),
            0,
        ),
        ("steps of 2^32", list(), &zero, MOVED, slot(&large(0)), 0),
        ("larger steps", list(), &zero, MOVED, slot(&large(1)), 1),
        (
            "a byte of the caller",
            list(),
            &zero,
            MOVED,
            slot(&[PUSH1, 4, CALLDATALOAD, PUSH1, 0xff, AND]),
            0,
        ),
        (
            "a word of the caller",
            list(),
            &zero,
            MOVED,
            slot(&of_caller),
            1,
        ),
        (
            "backwards",
            list(),
            &zero,
            MOVED,
            vec![PUSH1, 1, SWAP1, SUB],
            1,
        ),
        (
            "a counter",
            list(),
            &zero,
            SUM,
            distance(&[PUSH1, 1], ADD),
            0,
        ),
        (
            "a counter with a byte",
            list(),
            &[PUSH1, 4, CALLDATALOAD, PUSH1, 0xff, AND],
            SUM,
            distance(&[PUSH1, 1], ADD),
            0,
        ),
        (
            "a counter with a word",
            list(),
            &of_caller,
            SUM,
            distance(&[PUSH1, 1], ADD),
            1,
        ),
        (
            "a counter with large steps",
            list(),
            &zero,
            SUM,
            distance(&large(1), ADD),
            1,
        ),
        (
            "a distance that doubles",
            list(),
            &[PUSH1, 1],
            SUM,
            distance(&[PUSH1, 2], MUL),
            1,
        ),
        (
            "the same by a shift",
            list(),
            &[PUSH1, 1],
            SUM,
            distance(&[PUSH1, 1], SHL),
            1,
        ),
        (
            "a distance plus itself",
            list(),
            &[PUSH1, 1],
            SUM,
            distance(&[DUP1], ADD),
            1,
        ),
        // `(slot, a, b) := (slot, b, a + b)`
        (
            "the sum of the last two",
            list(),
            &[PUSH1, 1],
            SUM,
            vec![SWAP2, DUP2, ADD, SWAP2, SWAP1, SWAP2, SWAP1],
            1,
        ),
        // Nothing tells that this slot is behind a hash, and the next variable is behind it.
        (
            "numbered slots",
            U256::from(9),
            &zero,
            MOVED,
            next.clone(),
            1,
        ),
        (
            "numbered slots with a counter",
            U256::from(9),
            &zero,
            SUM,
            distance(&[PUSH1, 1], ADD),
            1,
        ),
        // The variable of the loop may be anywhere, so it does not tell what it is multiplied with.
        (
            "half a counter",
            list(),
            &zero,
            SUM,
            [
                distance(&[PUSH1, 1], ADD),
                distance(&[PUSH1, 2, SWAP1], DIV),
            ]
            .concat(),
            0,
        ),
        (
            "one bit less",
            list(),
            &[PUSH1, 0xff],
            SUM,
            distance(&[PUSH1, 1], SHR),
            0,
        ),
    ] {
        let program = Loop {
            start: start(first, start_of_distance),
            slot: slot_of_turn,
            step,
        };
        assert_eq!(program.unknown_writes(), writes, "{what}");
    }
}

/// `msg.value` chooses between constant slots of a struct at a hash, and then one is stored to.
#[test]
fn slots_next_to_each_other_are_not_an_array_without_a_loop() {
    // The base of a struct, with a zero at the end like that of ERC-7201.
    let mut base = first_element(1).to_be();
    base[31] = 0;
    let base = U256::from_be(&base);
    let choice = |slots: u8| {
        let mut code = Vec::new();
        let mut ends = Vec::new();
        for at in 0..slots {
            // if (msg.value == at) goto write, with the slot on the stack
            push32(&mut code, base.add(U256::from(u64::from(at))));
            code.extend([PUSH1, at, 0x34, 0x14, 0x61]);
            ends.push(code.len());
            code.extend([0, 0, JUMPI, POP]);
        }
        code.push(0x00);
        let end = u16::try_from(code.len()).unwrap().to_be_bytes();
        for at in ends {
            code[at..at + 2].copy_from_slice(&end);
        }
        code.extend([JUMPDEST, PUSH1, 7, SWAP1, SSTORE, 0x00]);
        symbolic(&code)
    };
    // The exploration follows a few of them one by one. The report names each of these.
    let few = choice(3);
    assert_eq!(
        (few.unresolved_storage_writes, few.storage_slots.len()),
        (0, 3)
    );
    // It joins the others, and a slot that is not named has to be admitted.
    let many = choice(12);
    assert!(
        many.storage_slots.len() == 12 || many.unresolved_storage_writes == 1,
        "{many:?}"
    );
}

/// A loop without an end over three words on the stack, which stores to a slot that is computed from them on every turn.
fn random_loop(rng: &mut Rng) -> Vec<u8> {
    const VARIABLES: usize = 3;
    // `list.length` of both lists, and two other variables.
    let mut code: Vec<u8> = (0..4).flat_map(|slot| [PUSH1, slot, SLOAD, POP]).collect();
    let word_of_caller = |rng: &mut Rng| [PUSH1, rng.pick(&[4, 0x24]), CALLDATALOAD];
    for _ in 0..VARIABLES {
        match rng.below(8) {
            0..=2 => push32(&mut code, first_element(1 + rng.below(2) as u8)),
            3 => {
                let slot = 1 + rng.below(2) as u8;
                code.extend([PUSH1, slot, PUSH0, MSTORE, PUSH1, 0x20, PUSH0, KECCAK256]);
            }
            4 => {
                code.extend(word_of_caller(rng));
                code.extend([PUSH1, 0xff, AND]);
            }
            _ => code.extend([PUSH1, rng.below(4) as u8]),
        }
    }
    let head = code.len();
    code.push(JUMPDEST);
    let variable = |rng: &mut Rng, above: usize| DUP1 + (above + rng.below(VARIABLES)) as u8;
    // sstore(a, 7) or sstore(a + b, 7)
    code.extend([PUSH1, 7, variable(rng, 1)]);
    if rng.below(2) == 0 {
        code.extend([variable(rng, 2), ADD]);
    }
    code.push(SSTORE);
    for _ in 0..1 + rng.below(3) {
        let changed = rng.below(VARIABLES) as u8;
        code.push(DUP1 + changed);
        match rng.below(16) {
            0 => code.extend([variable(rng, 1), ADD]),
            1 => code.extend(word_of_caller(rng).into_iter().chain([ADD])),
            2 => code.extend(
                word_of_caller(rng)
                    .into_iter()
                    .chain([PUSH1, 0xff, AND, ADD]),
            ),
            3 => code.extend([
                PUSH1,
                rng.pick(&[1, 2, 0xff]),
                rng.pick(&[MUL, SUB, AND, SHL, SHR]),
            ]),
            4 => code.extend([PUSH5, 1, 0, 0, 0, rng.pick(&[0, 1]), ADD]),
            // From an element of a list to a slot that a compiler numbers.
            5 => {
                let back = first_element(1 + rng.below(2) as u8).neg();
                push32(&mut code, back.add(U256::from(rng.below(4) as u64)));
                code.push(ADD);
            }
            _ => code.extend([PUSH1, rng.pick(&[1, 1, 1, 2, 0x20]), ADD]),
        }
        // The new value takes the place of the old one.
        code.extend([SWAP1 + changed, POP]);
    }
    code.extend([PUSH1, head as u8, JUMP]);
    code
}

#[test]
fn no_turn_of_a_random_loop_leaves_the_variables_of_the_report() {
    const STEPS: usize = 6_000;
    let near = U256::from(1).shl(97);
    let pool = interesting_words();
    let (mut known, mut counted) = (0, 0);
    for seed in 0..1_200 {
        let mut rng = Rng(seed);
        let code = random_loop(&mut rng);
        let summary = symbolic(&code);
        let slots = summary.storage_slots.iter().map(|slot| {
            let digits = format!("{:0>64}", slot.slot.trim_start_matches("0x"));
            let word: [u8; 32] = hex::decode(digits).unwrap().try_into().unwrap();
            U256::from_be(&word)
        });
        let slots: Vec<U256> = slots.collect();
        // The slot itself, an element of the list there, or one of an array that starts at a hash or behind the numbered
        // variables.
        let is_listed = |written: U256| {
            slots.iter().any(|&slot| {
                let is_behind = |first: U256| written.sub(first) < near;
                let may_be_array = slot >= U256::from(1).shl(192) || slot == U256::from(3);
                let is_element =
                    is_behind(keccak(&slot.to_be())) || may_be_array && is_behind(slot);
                written == slot || is_element
            })
        };
        let mut far = None;
        for _ in 0..2 {
            let input = Input::random(&mut rng, &[], &pool);
            let mut machine = Machine::new(&code, &input);
            for _ in 0..STEPS {
                if machine.opcode() == SSTORE {
                    let written = machine.peek(0).expect("a slot");
                    far = far.or(Some(written).filter(|&written| !is_listed(written)));
                }
                if machine.step().is_some() {
                    break;
                }
            }
        }
        if summary.unresolved_storage_writes == 0 {
            let code = hex::encode(&code);
            assert_eq!(far, None, "seed {seed}: {slots:x?}\n{code}");
            known += 1;
        } else {
            counted += usize::from(far.is_some());
        }
    }
    assert!(known > 400 && counted > 150, "{known} {counted}");
}

/// Compiled loops that are cut off anywhere or have a wrong byte are analyzed without a panic.
#[test]
fn broken_loops_are_analyzed() {
    let mut rng = Rng(3);
    let rows = MATRIX.lines().filter(|row| !row.starts_with('#'));
    for row in rows.step_by(3) {
        let code = hex::decode(row.rsplit(' ').next().unwrap()).unwrap();
        for _ in 0..25 {
            let mut broken = code[..1 + rng.below(code.len())].to_vec();
            let at = rng.below(broken.len());
            broken[at] = rng.next() as u8;
            analyze_bytecode(&broken);
        }
    }
}
