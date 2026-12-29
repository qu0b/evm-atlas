//! Since 0.3.10, Vyper keeps in a table in the code where its functions begin. The dispatcher copies the entry that the
//! selector chooses to the end of an empty word of memory, and jumps there. Whoever does not know the targets has to
//! expect that any code runs with any stack, and then every write to a mapping could go anywhere.

use evm_re::analyze_bytecode;
use evm_re::ir::{StorageAccessKind, SymbolicSummary};

const MATRIX: &str = include_str!("fixtures/tables_of_jumps/matrix.txt");

const STOP: u8 = 0x00;
const ADD: u8 = 0x01;
const MUL: u8 = 0x02;
const MOD: u8 = 0x06;
const AND: u8 = 0x16;
const SHR: u8 = 0x1c;
const SHA3: u8 = 0x20;
const CALLER: u8 = 0x33;
const CALLDATALOAD: u8 = 0x35;
const CODECOPY: u8 = 0x39;
const POP: u8 = 0x50;
const MLOAD: u8 = 0x51;
const MSTORE: u8 = 0x52;
const MSTORE8: u8 = 0x53;
const SLOAD: u8 = 0x54;
const SSTORE: u8 = 0x55;
const JUMP: u8 = 0x56;
const JUMPI: u8 = 0x57;
const JUMPDEST: u8 = 0x5b;
const PUSH0: u8 = 0x5f;
const PUSH1: u8 = 0x60;
const PUSH2: u8 = 0x61;
const PUSH3: u8 = 0x62;
const DUP1: u8 = 0x80;
const DUP2: u8 = 0x81;
const SWAP1: u8 = 0x90;

fn symbolic(code: &[u8]) -> SymbolicSummary {
    analyze_bytecode(code).0.symbolic
}

/// `balances[msg.sender] += 1`, or a write to a slot of the caller's choice. As in `balances[msg.sender] -= amount`, the
/// slot lies on the stack while a condition is tested, so the write is in a block of its own.
fn function(at: usize, is_known: bool) -> Vec<u8> {
    let slot: &[u8] = if is_known {
        &[
            CALLER, PUSH1, 0x20, MSTORE, PUSH1, 5, PUSH0, MSTORE, PUSH1, 0x40, PUSH0, SHA3,
        ]
    } else {
        &[PUSH1, 4, CALLDATALOAD]
    };
    let mut code = vec![JUMPDEST];
    code.extend(slot);
    let [high, low] = (at as u16 + code.len() as u16 + 9).to_be_bytes();
    code.extend([DUP1, SLOAD, DUP1, PUSH2, high, low, JUMPI, STOP, STOP]);
    code.extend([JUMPDEST, PUSH1, 1, ADD, SWAP1, SSTORE, STOP]);
    code
}

/// How a dispatcher finds the entry of a function, and what is wrong with it.
struct Table {
    /// In front of everything else.
    prologue: Vec<u8>,
    /// From the selector on the stack to the index of one of so many entries.
    index: fn(u8) -> Vec<u8>,
    /// Behind the addresses of the three functions.
    more_entries: Vec<u16>,
    /// Behind each entry, without the address of a function that nobody calls.
    gap: usize,
    /// Missing at the end of the code.
    cut: usize,
}

impl Default for Table {
    fn default() -> Self {
        Self {
            prologue: vec![],
            index: |entries| vec![PUSH1, entries, DUP2, MOD],
            more_entries: vec![],
            gap: 0,
            cut: 0,
        }
    }
}

impl Table {
    /// A contract with three functions. The second one writes to a slot that `is_known` or not. A fourth one never runs:
    /// its address lies in the gaps of the table, if there are any.
    fn contract(&self, is_known: bool) -> Vec<u8> {
        let count = 3 + self.more_entries.len();
        let stride = 2 + if self.gap > 0 { self.gap + 2 } else { 0 };
        let dispatcher = |table: usize| {
            let [high, low] = (table as u16).to_be_bytes();
            let mut code = self.prologue.clone();
            code.extend([PUSH0, CALLDATALOAD, PUSH1, 0xe0, SHR, PUSH1, 2, SWAP1]);
            code.extend((self.index)(count as u8));
            code.extend([PUSH1, stride as u8, MUL, PUSH2, high, low, ADD]);
            code.extend([SWAP1, POP, PUSH1, 0x1e, CODECOPY, PUSH0, MLOAD, JUMP]);
            code
        };
        let mut code = dispatcher(0);
        let mut entries = Vec::new();
        for is_known in [true, is_known, true, false] {
            entries.push(code.len() as u16);
            code.extend(function(code.len(), is_known));
        }
        let table = code.len();
        code.splice(..dispatcher(0).len(), dispatcher(table));
        let never_called = entries.pop().expect("four functions");
        for entry in entries.iter().chain(&self.more_entries) {
            code.extend(entry.to_be_bytes());
            if self.gap > 0 {
                code.extend(never_called.to_be_bytes());
                code.resize(code.len() + self.gap, 0xfe);
            }
        }
        code.truncate(code.len() - self.cut);
        code
    }

    /// How many writes have a slot that is not known.
    fn unknown_writes(&self, is_known: bool) -> usize {
        symbolic(&self.contract(is_known)).unresolved_storage_writes
    }
}

#[test]
fn a_function_in_a_table_of_jumps_runs_with_the_stack_of_the_dispatcher() {
    let table = Table::default();
    assert_eq!(table.unknown_writes(true), 0);
    let summary = symbolic(&table.contract(true));
    let slots: Vec<_> = (summary.storage_slots.iter())
        .map(|slot| (&slot.slot[..], slot.is_mapping, slot.access.clone()))
        .collect();
    assert_eq!(slots, [("0x5", true, StorageAccessKind::ReadWrite)]);
    // Every function in the table is looked at.
    assert_eq!(table.unknown_writes(false), 1);
}

#[test]
fn only_what_the_index_can_choose_is_an_entry() {
    let table = |gap, more_entries| Table {
        gap,
        more_entries,
        ..Table::default()
    };
    // The address of a function that writes anywhere lies between the entries, but no index leads there.
    for gap in [1, 3, 5] {
        assert_eq!(table(gap, vec![]).unknown_writes(true), 0, "gap of {gap}");
        assert_eq!(table(gap, vec![]).unknown_writes(false), 1, "gap of {gap}");
    }
    // A jump to anything but a `JUMPDEST` fails, as does one behind the end of the code.
    for more_entries in [vec![0], vec![1], vec![0xffff], vec![0, 1, 2, 3, 0xffff]] {
        let what = format!("{more_entries:?}");
        assert_eq!(
            table(0, more_entries.clone()).unknown_writes(true),
            0,
            "{what}"
        );
        assert_eq!(table(0, more_entries).unknown_writes(false), 1, "{what}");
    }
}

#[test]
fn a_jump_is_only_known_if_the_whole_number_is() {
    let with = |prologue: &[u8]| Table {
        prologue: prologue.to_vec(),
        ..Table::default()
    };
    // The word that the entry ends is empty in front of it: written with zeros, or with a number that the entry covers.
    for prologue in [
        &[][..],
        &[PUSH0, PUSH0, MSTORE],
        &[PUSH2, 0x12, 0x34, PUSH0, MSTORE],
        // Elsewhere.
        &[PUSH0, PUSH0, MSTORE, PUSH1, 1, PUSH1, 0x20, MSTORE8],
    ] {
        assert_eq!(with(prologue).unknown_writes(true), 0, "{prologue:x?}");
    }
    // It is not, or nobody knows. All three writes could go anywhere then.
    for prologue in [
        &[PUSH1, 1, PUSH0, MSTORE8][..],
        &[PUSH3, 1, 0, 0, PUSH0, MSTORE],
        &[CALLER, PUSH0, MSTORE],
        &[PUSH1, 1, PUSH1, 4, CALLDATALOAD, MSTORE8],
        &[PUSH1, 1, PUSH1, 0x20, MSTORE8],
    ] {
        assert_eq!(with(prologue).unknown_writes(true), 3, "{prologue:x?}");
    }
}

#[test]
fn a_table_needs_an_end() {
    // The selector itself, or its last 16 bits, as the index.
    let indexes: [fn(u8) -> Vec<u8>; 2] = [|_| vec![DUP1], |_| vec![PUSH2, 0xff, 0xff, DUP2, AND]];
    for index in indexes {
        let table = Table {
            index,
            ..Table::default()
        };
        // So the function that nobody calls could run as well, and writes anywhere.
        assert_eq!(table.unknown_writes(true), 4, "{:x?}", index(3));
    }
    // Bytes behind the analyzed code are not known, because metadata is cut off there.
    for cut in [1, 2, 3] {
        let table = Table {
            cut,
            ..Table::default()
        };
        assert_eq!(table.unknown_writes(true), 4, "{cut} bytes missing");
    }
}

#[test]
fn compiled_tokens_write_only_to_their_variables() {
    let rows = MATRIX.lines().filter(|row| !row.starts_with('#'));
    let mut count = 0;
    for row in rows {
        let (label, runtime) = row.rsplit_once(' ').expect("label and runtime");
        let summary = symbolic(&hex::decode(runtime).expect("hex"));
        assert_eq!(summary.unresolved_storage_writes, 0, "{label}");
        let slots: Vec<_> = (summary.storage_slots.iter())
            .map(|slot| (&slot.slot[..], slot.is_mapping, slot.access.clone()))
            .collect();
        let expected = [
            ("0x0", false, StorageAccessKind::ReadWrite),
            ("0x1", true, StorageAccessKind::ReadWrite),
            ("0x2", true, StorageAccessKind::ReadWrite),
            ("0x3", false, StorageAccessKind::Read),
        ];
        assert_eq!(slots, expected, "{label}");
        count += 1;
    }
    assert!(count >= 12, "only {count} contracts");
}

#[test]
fn truncated_contracts_do_not_panic() {
    let compiled = MATRIX
        .lines()
        .filter(|row| !row.starts_with('#'))
        .step_by(5);
    let compiled = compiled.map(|row| hex::decode(row.rsplit_once(' ').unwrap().1).unwrap());
    let table = Table {
        gap: 3,
        more_entries: vec![0xffff],
        ..Table::default()
    };
    for code in compiled.chain([table.contract(true)]) {
        for len in (0..code.len()).step_by(7).chain(0..64) {
            symbolic(&code[..len.min(code.len())]);
        }
    }
}
