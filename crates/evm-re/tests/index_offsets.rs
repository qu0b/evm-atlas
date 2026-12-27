//! `array[index + 1]` belongs to the slot of the array, not to the one behind it, although the lowest value
//! of the index is known.
//!
//! Every program is also written with a number that is no index, or with a constant that is part of the
//! address, so a test cannot pass by reporting nothing or by dropping every constant.

use evm_re::analyze_bytecode;
use evm_re::ir::StorageAccessKind;

const ADD: u8 = 0x01;
const MUL: u8 = 0x02;
const DIV: u8 = 0x04;
const LT: u8 = 0x10;
const AND: u8 = 0x16;
const XOR: u8 = 0x18;
const BYTE: u8 = 0x1a;
const SHL: u8 = 0x1b;
const SHR: u8 = 0x1c;
const KECCAK256: u8 = 0x20;
const CALLDATALOAD: u8 = 0x35;
const CALLER: u8 = 0x33;
const CALLDATASIZE: u8 = 0x36;
const POP: u8 = 0x50;
const MSTORE: u8 = 0x52;
const SLOAD: u8 = 0x54;
const JUMP: u8 = 0x56;
const JUMPI: u8 = 0x57;
const JUMPDEST: u8 = 0x5b;
const PUSH1: u8 = 0x60;
const PUSH32: u8 = 0x7f;
const DUP1: u8 = 0x80;
const DUP2: u8 = 0x81;
const SWAP1: u8 = 0x90;
const STOP: u8 = 0x00;

const MATRIX: &str = include_str!("fixtures/index_offsets/matrix.txt");

/// Sorted accesses as `<slot> <r|w|rw>`, with mappings written as `map <slot> ..`.
fn storage(code: &[u8]) -> Vec<String> {
    let slots = analyze_bytecode(code).0.symbolic.storage_slots;
    let slots = slots.into_iter().map(|s| {
        let access = match s.access {
            StorageAccessKind::Read => "r",
            StorageAccessKind::Write => "w",
            StorageAccessKind::ReadWrite => "rw",
        };
        let prefix = if s.is_mapping { "map " } else { "" };
        format!("{prefix}{} {access}", s.slot)
    });
    let mut slots: Vec<String> = slots.collect();
    slots.sort();
    slots
}

#[test]
fn compiled_arrays_are_reported_where_they_are_declared() {
    let mut rows = 0;
    for row in MATRIX.lines().filter(|row| !row.starts_with('#')) {
        let cols: Vec<&str> = row.split(' ').collect();
        let [contract, version, mode, runtime] = cols[..] else {
            panic!("malformed matrix row");
        };
        let expected = match (contract, mode) {
            // Unoptimized via-IR code merges a write into the old word.
            ("IndexOffsetProbe", "via-ir") => &["0x3 r", "0xd rw"][..],
            ("IndexOffsetProbe", _) => &["0x3 r", "0xd w"],
            ("ComputedIndexProbe", _) => &["0x17 r", "0x22 r", "0x3 r", "0xd r"],
            other => panic!("unknown contract {other:?}"),
        };
        let code = hex::decode(runtime).expect("fixture hex");
        assert_eq!(storage(&code), expected, "{contract} {version} {mode}");
        rows += 1;
    }
    assert_eq!(rows, 35);
}

/// `calldataload(4) & 7`
const NARROW: [u8; 6] = [PUSH1, 4, CALLDATALOAD, PUSH1, 7, AND];
const BEHIND_20: [u8; 3] = [PUSH1, 0x20, ADD];

/// `sload(<address>)`, where `address` finds `calldataload(4) & 7` on the stack.
fn direct(address: &[u8]) -> Vec<String> {
    storage(&[&NARROW, address, &[SLOAD, POP, STOP]].concat())
}

/// `x = <index>; if (x < 100) sload(<address>)`, where `index` finds `calldataload(4) & 7` on the stack and
/// `address` finds `x`.
fn checked_code(index: &[u8], address: &[u8]) -> Vec<u8> {
    let mut code = [&NARROW, index, &[PUSH1, 100, DUP2, LT]].concat();
    let ok = u8::try_from(code.len()).unwrap() + 4;
    code.extend([PUSH1, ok, JUMPI, STOP, JUMPDEST]);
    [&code, address, &[SLOAD, POP, STOP]].concat()
}

fn checked(index: &[u8], address: &[u8]) -> Vec<String> {
    storage(&checked_code(index, address))
}

#[test]
fn a_constant_in_front_of_the_check_belongs_to_the_index() {
    for index in [
        &[][..],
        &[PUSH1, 1, ADD],
        &[PUSH1, 1, SWAP1, SHL],                // 1 << x
        &[PUSH1, 90, SWAP1, SHR],               // 90 >> x
        &[PUSH1, 1, ADD, PUSH1, 90, DIV],       // 90 / (x + 1)
        &[PUSH1, 1, ADD, PUSH1, 3, MUL],        // 3 * (x + 1)
        &[PUSH1, 1, ADD, DUP1, MUL],            // (x + 1) * (x + 1)
        &[PUSH1, 9, ADD, PUSH1, 2, SWAP1, DIV], // (x + 9) / 2
    ] {
        assert_eq!(checked(index, &BEHIND_20), ["0x20 r"], "{index:x?}");
    }
}

#[test]
fn a_constant_behind_the_check_belongs_to_the_address() {
    let next = [PUSH1, 1, ADD];
    // The second member of a struct of two slots, and an index that is compared again.
    let member = [&[PUSH1, 2, MUL][..], &BEHIND_20, &next].concat();
    assert_eq!(checked(&next, &member), ["0x21 r"]);
    // Scaled together with the slot: `(x + 0x20) * 2`, `(x + 0x20) / 2`, and `(x + 0x20) >> 1`.
    let with = |tail: &[u8]| checked(&next, &[&BEHIND_20, tail].concat());
    assert_eq!(with(&[PUSH1, 2, MUL]), ["0x40 r"]);
    assert_eq!(with(&[PUSH1, 2, SWAP1, DIV]), ["0x10 r"]);
    assert_eq!(with(&[PUSH1, 1, SHR]), ["0x10 r"]);
    assert_eq!(with(&[PUSH1, 1, SHL]), ["0x40 r"]);
    // Without a check, nothing tells the constants apart, as in optimized via-IR code.
    let both = [&next[..], &BEHIND_20].concat();
    assert_eq!(direct(&both), ["0x21 r"]);
    // A number that is known is no index.
    let known = [&[POP, PUSH1, 1][..], &next].concat();
    assert_eq!(checked(&known, &BEHIND_20), ["0x22 r"]);
}

#[test]
fn a_number_computed_from_an_index_is_no_address() {
    // `sload(90 >> x)` was reported as the slot for the largest `x`, which is 0 here, or 11 for `x & 3`.
    for number in [
        &[PUSH1, 90, SWAP1, SHR][..],
        &[PUSH1, 1, SWAP1, SHL],
        &[PUSH1, 1, ADD, PUSH1, 90, DIV],
        &[PUSH1, 1, ADD, DUP1, MUL],
    ] {
        assert!(direct(number).is_empty(), "{number:x?}");
        // Also behind a check, which shows that `x` is an index, but not that this is an address.
        assert!(checked(&[], number).is_empty(), "{number:x?}");
        // It is an index when a slot is added to it.
        let address = [number, &BEHIND_20].concat();
        assert_eq!(direct(&address), ["0x20 r"], "{number:x?}");
    }
    // So is a byte of a small table, whatever the lowest of its bytes is.
    let mut table = [9; 32];
    table[3] = 4;
    let byte = [&[PUSH32][..], &table, &[SWAP1, BYTE]].concat();
    assert!(direct(&byte).is_empty());
    let address = [&byte[..], &BEHIND_20].concat();
    assert_eq!(direct(&address), ["0x20 r"]);
}

#[test]
fn paths_with_different_slots_claim_no_third_one() {
    // One path per slot: `if (calldatasize == n) sload(slots[n] + (n + 1) * x)`, all with the same `SLOAD`.
    let program = |slots: &[u8]| {
        let mut code = NARROW.to_vec();
        let length = NARROW.len() + slots.len() * 17;
        let end = u8::try_from(length).unwrap();
        for (n, &slot) in (0..).zip(slots) {
            let next = u8::try_from(code.len()).unwrap() + 16;
            code.extend([PUSH1, n, CALLDATASIZE, XOR, PUSH1, next, JUMPI]);
            code.extend([PUSH1, n + 1, MUL, PUSH1, slot, ADD, PUSH1, end, JUMP]);
            code.push(JUMPDEST);
        }
        assert_eq!(code.len(), length);
        // The last one goes on with `x` itself, which is no address.
        code.extend([JUMPDEST, SLOAD, POP, STOP]);
        storage(&code)
    };
    assert_eq!(program(&[0x20]), ["0x20 r"]);
    assert_eq!(program(&[0x20; 9]), ["0x20 r"]);
    // More paths than are told apart.
    let slots = [0x90, 0x30, 0x70, 0x20, 0x50, 0x80, 0x40, 0x60, 0xa0];
    let found = program(&slots);
    assert!(!found.is_empty());
    for slot in found {
        let known = slots.iter().any(|known| slot == format!("{known:#x} r"));
        assert!(known, "{slot}");
    }
}

#[test]
fn arrays_and_mappings_behind_such_an_index_start_at_the_slot() {
    let next = [PUSH1, 1, ADD];
    // An array in a struct at a hashed base (ERC-7201).
    let mut base = [0xc1; 32];
    base[31] = 0;
    let hex_base = format!("0x{}", hex::encode(base));
    let behind_base = [&[PUSH32][..], &base, &[ADD]].concat();
    assert_eq!(checked(&next, &behind_base), [format!("{hex_base} r")]);
    // `mapping(address => uint256)[100]` at 0x20.
    let map = [
        &BEHIND_20[..],
        &[PUSH1, 0x20, MSTORE, CALLER, PUSH1, 0, MSTORE],
        &[PUSH1, 0x40, PUSH1, 0, KECCAK256],
    ]
    .concat();
    assert_eq!(checked(&next, &map), ["map 0x20 r"]);
    // `uint256[][100]` at 0x20.
    let hash = [PUSH1, 0, MSTORE, PUSH1, 0x20, PUSH1, 0, KECCAK256];
    let array = [&BEHIND_20[..], &hash].concat();
    assert_eq!(checked(&next, &array), ["0x20 r"]);
    // The index alone is no slot.
    assert!(checked(&next, &hash).is_empty());
}

#[test]
fn truncated_programs_do_not_panic() {
    let mut programs: Vec<Vec<u8>> = vec![checked_code(&[PUSH1, 1, ADD], &BEHIND_20)];
    for mode in ["0.8.28 optimized", "0.8.28 via-ir "] {
        let row = MATRIX.lines().find(|row| row.contains(mode)).unwrap();
        programs.push(hex::decode(row.rsplit(' ').next().unwrap()).unwrap());
    }
    for code in programs {
        for len in (0..code.len())
            .step_by(17)
            .chain(code.len() - 9..code.len())
        {
            storage(&code[..len]);
        }
    }
}
