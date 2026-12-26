//! Slots of array elements that the code computes in an unusual way: as `index - (-slot)`, or from a
//! number of more than 128 bits.
//!
//! Every rule has a program next to it that only looks alike and must not be read the same way.

use evm_re::analyze_bytecode;
use evm_re::ir::StorageAccessKind;

const ADD: u8 = 0x01;
const SUB: u8 = 0x03;
const DIV: u8 = 0x04;
const MOD: u8 = 0x06;
const AND: u8 = 0x16;
const CALLDATALOAD: u8 = 0x35;
const POP: u8 = 0x50;
const SLOAD: u8 = 0x54;
const SHR: u8 = 0x1c;
const PUSH1: u8 = 0x60;
const PUSH32: u8 = 0x7f;
const SWAP1: u8 = 0x90;
const STOP: u8 = 0x00;

const MATRIX: &str = include_str!("fixtures/computed_slots/matrix.txt");
/// `keccak256("numbers.16") + 1` and `keccak256("numbers.8") + 1`, where `items` starts.
const HIGH: &str = "0xc193da30cc81a4e7127d26a2f317d21e12d64afcf746f7274b18b88364763253";
const LOW: &str = "0x46f81ba93abc1bf7ef634049692a558837dfc90a4e150e90e2f75c3fa5d3e0dd";

/// Sorted accesses as `<slot> <r|w>`. A mapping has no place in these programs.
fn storage(code: &[u8]) -> Vec<String> {
    let slots = analyze_bytecode(code).0.symbolic.storage_slots;
    let slots = slots.into_iter().map(|s| {
        assert!(!s.is_mapping, "{}", s.slot);
        let access = match s.access {
            StorageAccessKind::Read => "r",
            // Some code merges a write into the old word.
            StorageAccessKind::Write | StorageAccessKind::ReadWrite => "w",
        };
        format!("{} {access}", s.slot)
    });
    let mut slots: Vec<String> = slots.collect();
    slots.sort();
    slots
}

#[test]
fn compiled_arrays_are_found_at_computed_slots() {
    let mut rows = 0;
    let mut negated = 0;
    for row in MATRIX.lines().filter(|row| !row.starts_with('#')) {
        let cols: Vec<&str> = row.split(' ').collect();
        let [contract, compiler, mode, runtime] = cols[..] else {
            panic!("malformed matrix row");
        };
        let expected = match contract {
            // `OWNER` is 2^255 + 7: `OWNER % 5 == 0`, and `OWNER / 2^253 == 4`.
            "ImmutableIndex" => ["0x2 w".into(), "0xb r".into()],
            "NamespacedArrays" => [format!("{LOW} w"), format!("{HIGH} r")],
            other => panic!("unknown contract {other:?}"),
        };
        let code = hex::decode(runtime).expect("fixture hex");
        assert_eq!(storage(&code), expected, "{contract} {compiler} {mode}");
        rows += 1;
        negated += usize::from(runtime.contains("3e6c25cf337e5b18"));
    }
    assert_eq!(rows, 34);
    // Without these, no row would need the rule about the subtraction.
    assert_eq!(negated, 4);
}

/// `calldataload(4) & 3`
const INDEX: [u8; 6] = [PUSH1, 4, CALLDATALOAD, PUSH1, 3, AND];

fn word(digits: &str) -> [u8; 32] {
    let mut word = [0; 32];
    hex::decode_to_slice(digits.trim_start_matches("0x"), &mut word).unwrap();
    word
}

/// `sload(<index> - <constant>)`
fn subtracted(constant: [u8; 32]) -> Vec<String> {
    let load = [&INDEX[..], &[SUB, SLOAD, POP, STOP]].concat();
    storage(&[&[PUSH32][..], &constant, &load].concat())
}

#[test]
fn an_index_minus_a_negated_slot_is_an_element() {
    let negated = word("3e6c25cf337e5b18ed82d95d0ce82de1ed29b50308b908d8b4e7477c9b89cdad");
    assert_eq!(subtracted(negated), [format!("{HIGH} r")]);
    // Negated twice, a slot below 2^255 is found as well.
    let minus_low = word("b907e456c543e408109cbfb696d5aa77c82036f5b1eaf16f1d08a3c05a2c1f23");
    assert_eq!(subtracted(minus_low), [format!("{LOW} r")]);
}

#[test]
fn other_differences_are_no_slots() {
    // `index - 5` and `index + 5` as `index - (-5)`: neither constant is a hash.
    let mut small = [0; 32];
    small[31] = 5;
    assert!(subtracted(small).is_empty());
    let mut negative = [0xff; 32];
    negative[31] = 0xfb;
    assert!(subtracted(negative).is_empty());
    // `slot - index` runs downward, so the constant is the end and not the start.
    let high = word(HIGH);
    let program = |tail: &[u8]| storage(&[&INDEX[..], &[PUSH32], &high, tail].concat());
    assert!(program(&[SUB, SLOAD, POP, STOP]).is_empty());
    assert_eq!(program(&[ADD, SLOAD, POP, STOP]), [format!("{HIGH} r")]);
    // An unknown word is no index: `calldataload(4) - (-slot)` may be any slot.
    let unknown = [PUSH1, 4, CALLDATALOAD, SUB, SLOAD, POP, STOP];
    assert!(storage(&[&[PUSH32][..], &high, &unknown].concat()).is_empty());
}

#[test]
fn the_upper_bits_of_a_word_are_an_index() {
    // `sload(slot + (calldataload(4) >> distance))`
    let high = word(HIGH);
    let program = |distance: u8, tail: &[u8]| {
        let index = [PUSH1, 4, CALLDATALOAD, PUSH1, distance, SHR];
        storage(&[&index[..], tail].concat())
    };
    let element = [&[PUSH32][..], &high, &[ADD, SLOAD, POP, STOP]].concat();
    for distance in [128, 224, 248, 250, 255] {
        assert_eq!(program(distance, &element), [format!("{HIGH} r")]);
    }
    // More than 128 bits are left, so the sum may be any slot. The number alone is no slot either.
    for distance in [0, 1, 96, 127] {
        assert!(program(distance, &element).is_empty(), "{distance}");
    }
    assert!(program(250, &[SLOAD, POP, STOP]).is_empty());
}

#[test]
fn quotients_and_remainders_of_large_numbers_are_known() {
    // `sload(x / y)` and `sload(x % y)`
    let fold = |x: &[u8; 32], op: u8, y: u8| {
        let operands = [&[PUSH1, y, PUSH32][..], x].concat();
        storage(&[&operands, &[op, SLOAD, POP, STOP][..]].concat())
    };
    // 2^255 + 7
    let mut large = [0; 32];
    (large[0], large[31]) = (0x80, 7);
    assert_eq!(fold(&large, MOD, 6), ["0x3 r"]);
    let third = format!("0x2{}d", "a".repeat(62));
    assert_eq!(fold(&large, DIV, 3), [format!("{third} r")]);
    // The EVM defines both as zero.
    assert_eq!(fold(&large, MOD, 0), ["0x0 r"]);
    assert_eq!(fold(&large, DIV, 0), ["0x0 r"]);
    // The other way around, the large number is the divisor.
    let swapped = [
        &[PUSH1, 6, PUSH32][..],
        &large,
        &[SWAP1, MOD, SLOAD, POP, STOP],
    ]
    .concat();
    assert_eq!(storage(&swapped), ["0x6 r"]);
}

#[test]
fn truncated_programs_do_not_panic() {
    for row in MATRIX.lines().filter(|row| row.contains("solar-0.3.1 opt")) {
        let code = hex::decode(row.rsplit(' ').next().unwrap()).unwrap();
        for len in 0..code.len() {
            analyze_bytecode(&code[..len]);
        }
    }
}
