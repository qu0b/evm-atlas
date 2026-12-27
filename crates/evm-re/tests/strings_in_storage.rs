//! Mappings whose key is a string in storage. Up to 0.7.6, solc hashes an empty one on a path of its own, and there only
//! the slot of the mapping is hashed, as for the elements of a list. A list has a length at its slot, a mapping nothing.

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::ir::{StorageAccessKind, analyze_symbolic};
use evm_re::keccak256_hex;

const MATRIX: &str = include_str!("fixtures/strings_in_storage/matrix.txt");

/// Each variable with its access, `map:` in front of mappings, sorted.
fn variables(code: &str) -> Vec<(String, StorageAccessKind)> {
    let insns = disassemble(&hex::decode(code.replace(' ', "")).unwrap());
    let summary = analyze_symbolic(&insns, &ControlFlowGraph::build(&insns));
    let name = |is_mapping| if is_mapping { "map:" } else { "" };
    let slots = summary.storage_slots.into_iter();
    let slots = slots.map(|s| (name(s.is_mapping).to_string() + &s.slot, s.access));
    let mut slots: Vec<_> = slots.collect();
    slots.sort_by(|a, b| (!a.0.starts_with("map:"), &a.0).cmp(&(!b.0.starts_with("map:"), &b.0)));
    slots
}

#[test]
fn a_mapping_with_a_stored_string_as_its_key_is_no_list() {
    let mut rows = 0;
    for row in MATRIX.lines().filter(|row| !row.starts_with('#')) {
        let cols: Vec<&str> = row.split(' ').collect();
        let &[name, expected, build, code] = cols.as_slice() else {
            panic!("four columns in {row}");
        };
        let found: Vec<String> = variables(code).into_iter().map(|v| v.0).collect();
        assert_eq!(found.join(","), expected, "{name} {build}");
        rows += 1;
    }
    assert_eq!(rows, 45);
}

/// `keccak256(key . 7)`, then `keccak256(7)`, then slot 7 itself.
#[test]
fn only_a_mapping_without_a_word_at_its_slot_takes_the_hash_of_it() {
    use StorageAccessKind::{Read, ReadWrite, Write};
    let mapping = "33 5f52 6007 6020 52 60405f20 54 50";
    let hash_of_slot = "6007 5f52 6001 60205f20 55";
    let of = |name: &str, access| (name.to_string(), access);
    let seven: [u8; 32] = std::array::from_fn(|at| if at == 31 { 7 } else { 0 });
    let literal = format!("6001 7f{} 55", &keccak256_hex(&seven)[2..]);
    let cases = [
        // The write to the element with the empty key belongs to the mapping.
        (
            format!("{mapping} {hash_of_slot}"),
            vec![of("map:0x7", ReadWrite)],
        ),
        // In the other order, and with the write on another path.
        (
            format!("{hash_of_slot} {mapping}"),
            vec![of("map:0x7", ReadWrite)],
        ),
        // An optimizer computed the hash in one of two places.
        (
            format!("{mapping} {hash_of_slot} {literal}"),
            vec![of("map:0x7", ReadWrite)],
        ),
        // Without a mapping, it is a list.
        (hash_of_slot.to_string(), vec![of("0x7", Write)]),
        (mapping.to_string(), vec![of("map:0x7", Read)]),
        // The mapping is at slot 7, and the list at slot 8.
        (
            format!("{mapping} {}", hash_of_slot.replace("6007", "6008")),
            vec![of("map:0x7", Read), of("0x8", Write)],
        ),
        // Something reads slot 7 itself, such as the length of a list. Then nothing tells whose element it is.
        (
            format!("{mapping} {hash_of_slot} 6007 54 50"),
            vec![of("map:0x7", Read), of("0x7", ReadWrite)],
        ),
    ];
    for (code, expected) in cases {
        assert_eq!(variables(&format!("{code} 00")), expected, "{code}");
    }
}
