//! An element of a mapping with a constant key has a constant slot, and the optimizer writes that instead of the hash. The
//! report finds the mapping again by hashing the constants of the code as keys. Some of them are in no `PUSH`, because a
//! calculation is shorter: `bytes4(0x01ffc9a7)` is `PUSH4 0x01ffc9a7 PUSH1 224 SHL`.
//!
//! An element that is not found is a variable of its own in the report. It is only read then, although everybody can write
//! it through the mapping.

use evm_re::analyze_bytecode;
use evm_re::ir::StorageAccessKind;

/// `keys.sol` with solc 0.4.24 to 0.8.39.
const MATRIX: &str = include_str!("fixtures/computed_keys/matrix.txt");

/// `keccak256(bytes4(0x01ffc9a7) . 0)`: the key as a word, then slot 0.
const ELEMENT: &str = "67be87c3ff9960ca1e9cfac5cab2ff4747269cf9ed20c9b7306235ac35a491c5";

/// Accesses as `<slot> <r|w|rw>`, with mappings written as `map <slot> ..`.
fn storage(code: &[u8]) -> Vec<String> {
    let slots = analyze_bytecode(code).0.symbolic.storage_slots;
    let slots = slots.iter().map(|s| {
        let access = match s.access {
            StorageAccessKind::Read => "r",
            StorageAccessKind::Write => "w",
            StorageAccessKind::ReadWrite => "rw",
        };
        let prefix = if s.is_mapping { "map " } else { "" };
        format!("{prefix}{} {access}", s.slot)
    });
    slots.collect()
}

fn hex(code: &str) -> Vec<u8> {
    hex::decode(code.replace(' ', "")).expect("hex")
}

/// `balances[calldataload(0)] = 1` for the mapping at slot 0, then `front`, then `sload(ELEMENT)`.
fn reads_an_element(front: &str) -> Vec<u8> {
    hex(&format!(
        "6000 35 6000 52 6000 6020 52 6001 6040 6000 20 55 {front} 7f{ELEMENT} 54 50 00"
    ))
}

#[test]
fn compiled_elements_belong_to_their_mapping_however_the_key_is_written() {
    let mut builds = 0;
    for row in MATRIX.lines().filter(|row| !row.starts_with('#')) {
        let [version, settings, runtime] = row.split(' ').collect::<Vec<_>>()[..] else {
            panic!("fixture row: {row}");
        };
        assert_eq!(
            storage(&hex(runtime)),
            ["map 0x0 rw", "map 0x1 rw", "0x2 r"],
            "{version} {settings}"
        );
        builds += 1;
    }
    assert_eq!(builds, 12);
}

#[test]
fn a_key_is_what_is_stored_where_keys_are_hashed() {
    let own = format!("0x{ELEMENT} r");
    let found = ["map 0x0 rw"].map(String::from);
    let not_found = ["map 0x0 w".to_string(), own];
    for (name, front, expected) in [
        ("a shift", "63 01ffc9a7 60e0 1b 6000 52", &found[..]),
        // solc for Byzantium: 2 ** 224 * 0x01ffc9a7.
        ("a product", "60e0 6002 0a 63 01ffc9a7 02 6000 52", &found),
        // Nothing hashes what is stored elsewhere, and nobody can know a key that is not in the code.
        (
            "stored elsewhere",
            "63 01ffc9a7 60e0 1b 6080 52",
            &not_found,
        ),
        ("another key", "63 01ffc9a8 60e0 1b 6000 52", &not_found),
        ("another shift", "63 01ffc9a7 60d8 1b 6000 52", &not_found),
        ("no key", "", &not_found),
        // A key of the caller says nothing.
        ("an unknown key", "6004 35 60e0 1b 6000 52", &not_found),
    ] {
        assert_eq!(storage(&reads_an_element(front)), expected, "{name}");
    }
}

/// A loop over constants, and codes that end anywhere.
#[test]
fn hostile_and_cut_programs_end() {
    // 2,000 different constants at 0: `mstore(0, n << 8)` for each n.
    let constants: String = (0..2_000)
        .map(|n| format!("61{n:04x} 6008 1b 6000 52 "))
        .collect();
    assert_eq!(storage(&reads_an_element(&constants)).len(), 2);
    let code = reads_an_element("63 01ffc9a7 60e0 1b 6000 52");
    for len in 0..code.len() {
        analyze_bytecode(&code[..len]);
    }
}
