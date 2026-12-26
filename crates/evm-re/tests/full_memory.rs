//! Storage slots in functions that write more words to memory than the analysis keeps.

use evm_re::analyze_bytecode;
use evm_re::ir::StorageAccessKind::{self, Read, ReadWrite};

const MATRIX: &str = include_str!("fixtures/full_memory/matrix.txt");

const PUSH1: u8 = 0x60;
const PUSH2: u8 = 0x61;
const CALLDATALOAD: u8 = 0x35;
const MSTORE: u8 = 0x52;

fn storage(code: &[u8]) -> Vec<(String, bool, StorageAccessKind)> {
    let slots = analyze_bytecode(code).0.symbolic.storage_slots;
    let slots = slots.into_iter().map(|s| (s.slot, s.is_mapping, s.access));
    slots.collect()
}

#[test]
fn mappings_are_found_behind_large_structs() {
    let expected = [
        ("0x1".into(), true, Read),
        ("0x3".into(), true, ReadWrite),
        ("0x4".into(), false, ReadWrite),
    ];
    let mut rows = 0;
    for row in MATRIX.lines().filter(|row| !row.starts_with('#')) {
        let cols: Vec<&str> = row.split(' ').collect();
        let [compiler, mode, runtime] = cols[..] else {
            panic!("malformed matrix row");
        };
        let code = hex::decode(runtime).expect("fixture hex");
        assert_eq!(storage(&code), expected, "{compiler} {mode}");
        rows += 1;
    }
    assert_eq!(rows, 27);
}

/// `m[calldataload(4)]` with `m` at slot 9, between code that writes `words` words from 0x80 on, the `last` steps
/// in front of the hash, and `sload`.
fn mapping_behind(words: u16, last: &[u8]) -> Vec<u8> {
    let mut code = Vec::new();
    for word in 0..words {
        let [high, low] = (0x80 + 0x20 * word).to_be_bytes();
        code.extend([PUSH1, 1, PUSH2, high, low, MSTORE]);
    }
    code.extend([PUSH1, 9, PUSH1, 0x20, MSTORE]);
    code.extend([PUSH1, 4, CALLDATALOAD, PUSH1, 0, MSTORE]);
    code.extend(last);
    code.extend([PUSH1, 0x40, PUSH1, 0, 0x20, 0x54, 0x00]);
    code
}

#[test]
fn a_slot_is_known_however_much_memory_is() {
    // Unknown words: behind the hashed range, over the slot, over its last byte, and at an unknown address.
    let elsewhere = [PUSH1, 0x24, CALLDATALOAD, PUSH1, 0x40, MSTORE];
    let over_it = [PUSH1, 0x24, CALLDATALOAD, PUSH1, 0x20, MSTORE];
    let partly = [PUSH1, 0x24, CALLDATALOAD, PUSH1, 0x3f, MSTORE];
    let somewhere = [PUSH1, 1, PUSH1, 0x24, CALLDATALOAD, MSTORE];
    for words in [0, 1, 126, 127, 128, 129, 400] {
        let found = |last: &[u8]| storage(&mapping_behind(words, last));
        let slot = [("0x9".to_string(), true, Read)];
        assert_eq!(found(&[]), slot, "{words}");
        assert_eq!(found(&elsewhere), slot, "{words}");
        // Counterexamples: the slot was there, but may be another word now.
        for last in [over_it, partly] {
            assert_eq!(found(&last), [], "{words}");
        }
        assert_eq!(found(&somewhere), [], "{words}");
    }
}

#[test]
fn truncated_programs_do_not_panic() {
    let code = mapping_behind(130, &[]);
    for len in (0..code.len())
        .step_by(7)
        .chain(code.len() - 40..code.len())
    {
        storage(&code[..len]);
    }
}
