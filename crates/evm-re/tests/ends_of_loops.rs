//! Vyper copies a text to storage word by word, and the loop goes on until its counter is equal to the number of words. That
//! says nothing about a counter that has passed the end already, so what bounds it is that every turn began below the end. The
//! next variable lies right behind the last word: a loop that goes one slot too far would write it.

use evm_re::analyze_bytecode;
use evm_re::ir::{StorageAccessKind, SymbolicSummary};

const MATRIX: &str = include_str!("fixtures/ends_of_loops/matrix.txt");

fn symbolic(code: &[u8]) -> SymbolicSummary {
    analyze_bytecode(code).0.symbolic
}

fn access(summary: &SymbolicSummary, slot: &str) -> Option<StorageAccessKind> {
    let mut slots = summary.storage_slots.iter();
    let found = slots.find(|s| s.slot == slot && !s.is_mapping)?;
    Some(found.access.clone())
}

#[test]
fn a_text_does_not_reach_the_variable_behind_it() {
    let rows = MATRIX.lines().filter(|row| !row.starts_with('#'));
    let mut count = 0;
    for row in rows {
        let cols: Vec<&str> = row.split(' ').collect();
        let &[release, behind, code] = cols.as_slice() else {
            panic!("three columns in {row}");
        };
        let summary = symbolic(&hex::decode(code).expect("hex"));
        assert_eq!(summary.unresolved_storage_writes, 0, "{release}");
        for slot in behind.split(',') {
            let read = Some(StorageAccessKind::Read);
            assert_eq!(access(&summary, slot), read, "{release} {slot}");
        }
        // The length and the words of the longer text.
        for slot in ["0x0", "0x1", "0x2"] {
            let write = Some(StorageAccessKind::Write);
            assert_eq!(access(&summary, slot), write, "{release} {slot}");
        }
        count += 1;
    }
    assert_eq!(count, 8);
}

const ADD: u8 = 0x01;
const GT: u8 = 0x11;
const ISZERO: u8 = 0x15;
const XOR: u8 = 0x18;
const CALLDATALOAD: u8 = 0x35;
const POP: u8 = 0x50;
const SLOAD: u8 = 0x54;
const SSTORE: u8 = 0x55;
const JUMPI: u8 = 0x57;
const JUMPDEST: u8 = 0x5b;
const PUSH1: u8 = 0x60;
const DUP1: u8 = 0x80;
const DUP2: u8 = 0x81;
const SWAP1: u8 = 0x90;

/// Stores to slot 4 + i for each i from `start` on, until i is equal to an end that the caller chooses. A variable at slot 9
/// is only read.
struct Loop {
    /// No larger end is accepted.
    limit: Option<u8>,
    /// Whether an end of 0 is rejected.
    checks_zero: bool,
    start: u8,
    step: u8,
    /// Between the store and the next turn, with the counter on the stack and the end below it.
    between: &'static [u8],
}

const GOOD: Loop = Loop {
    limit: Some(5),
    checks_zero: true,
    start: 0,
    step: 1,
    between: &[],
};

impl Loop {
    /// How the variable at slot 9 is accessed, and how many writes have a slot that is not known.
    fn report(&self) -> (StorageAccessKind, usize) {
        let code = |exit: u8| {
            let mut code = vec![PUSH1, 9, SLOAD, POP, PUSH1, 4, CALLDATALOAD];
            if let Some(limit) = self.limit {
                code.extend([PUSH1, limit, DUP2, GT, PUSH1, exit, JUMPI]);
            }
            if self.checks_zero {
                code.extend([DUP1, ISZERO, PUSH1, exit, JUMPI]);
            }
            code.extend([PUSH1, self.start]);
            let head = code.len() as u8;
            code.extend([JUMPDEST, PUSH1, 7, DUP2, PUSH1, 4, ADD, SSTORE]);
            code.extend(self.between);
            code.extend([PUSH1, self.step, ADD, DUP2, DUP2, XOR, PUSH1, head, JUMPI]);
            code
        };
        let exit = code(0).len() as u8;
        let mut code = code(exit);
        code.extend([JUMPDEST, 0x00]);
        let summary = symbolic(&code);
        let behind = access(&summary, "0x9").expect("it is read");
        (behind, summary.unresolved_storage_writes)
    }
}

/// Each of these loops can store to slot 9, and differs from the first one in a single thing.
#[test]
fn a_loop_that_may_begin_behind_its_end_has_none() {
    use StorageAccessKind::{Read, ReadWrite};
    assert_eq!(GOOD.report(), (Read, 0));
    // The counter gets to 5, so the last slot is 9.
    let one_more = Loop {
        limit: Some(6),
        ..GOOD
    };
    assert_eq!(one_more.report(), (ReadWrite, 0));
    for (what, bad) in [
        (
            "no limit",
            Loop {
                limit: None,
                ..GOOD
            },
        ),
        (
            "the end may be 0",
            Loop {
                checks_zero: false,
                ..GOOD
            },
        ),
        ("the end may be where it starts", Loop { start: 1, ..GOOD }),
        ("steps over the end", Loop { step: 2, ..GOOD }),
        // SWAP1, 1, ADD, SWAP1
        (
            "the end moves",
            Loop {
                between: &[SWAP1, PUSH1, 1, ADD, SWAP1],
                ..GOOD
            },
        ),
        // The counter is loaded from the caller again: POP, 36, CALLDATALOAD
        (
            "another counter",
            Loop {
                between: &[POP, PUSH1, 0x24, CALLDATALOAD],
                ..GOOD
            },
        ),
    ] {
        let (_, unknown_writes) = bad.report();
        assert!(unknown_writes > 0, "{what}");
    }
    // What does not change the two words does no harm: another block, and both swapped and back.
    for between in [&[JUMPDEST][..], &[SWAP1, SWAP1], &[DUP1, POP]] {
        assert_eq!(Loop { between, ..GOOD }.report(), (Read, 0), "{between:x?}");
    }
}

/// The end is a part of a number that was compared with the word at slot 0, like the length of a list. If a caller can store any
/// number there, the comparison says nothing about the end, and the variable at slot 74 is within reach.
#[test]
fn an_end_below_a_stored_number_is_only_small_if_that_is() {
    const SHR: u8 = 0x1c;
    let report = |can_store: bool| {
        let code = |store: u8, exit: u8| {
            let mut code = vec![PUSH1, 74, SLOAD, POP];
            if can_store {
                code.extend([PUSH1, 0x24, CALLDATALOAD, PUSH1, store, JUMPI]);
            }
            code.extend([PUSH1, 4, CALLDATALOAD, PUSH1, 0, SLOAD, DUP2, GT]);
            code.extend([PUSH1, exit, JUMPI, PUSH1, 90, SHR]);
            code.extend([DUP1, ISZERO, PUSH1, exit, JUMPI, PUSH1, 0]);
            let head = code.len() as u8;
            code.extend([JUMPDEST, PUSH1, 7, DUP2, PUSH1, 4, ADD, SSTORE]);
            code.extend([PUSH1, 1, ADD, DUP2, DUP2, XOR, PUSH1, head, JUMPI]);
            code
        };
        let exit = code(0, 0).len() as u8;
        let mut code = code(exit + 2, exit);
        code.extend([JUMPDEST, 0x00]);
        code.extend([JUMPDEST, PUSH1, 4, CALLDATALOAD, PUSH1, 0, SSTORE, 0x00]);
        let summary = symbolic(&code);
        let behind = access(&summary, "0x4a").expect("it is read");
        (behind, summary.unresolved_storage_writes)
    };
    assert_eq!(report(false), (StorageAccessKind::Read, 0));
    assert_eq!(report(true).1, 1);
}

#[test]
fn cut_off_contracts_do_not_panic() {
    for row in MATRIX.lines().filter(|row| !row.starts_with('#')) {
        let (_, code) = row.rsplit_once(' ').expect("columns");
        let code = hex::decode(code).expect("hex");
        for len in (0..code.len()).step_by(17) {
            symbolic(&code[..len]);
        }
    }
}
