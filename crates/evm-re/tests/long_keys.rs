//! `string` and `bytes` keys of more than two words that the old ABI coder of solc copies in a loop.
//!
//! The exploration gives up the pointer to free memory in that loop, so the address of the key is unknown. The slot
//! still ends the hashed range, which the code behind the loop shows on its own.

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::ir::analyze_symbolic;

const MATRIX: &str = include_str!("fixtures/long_keys/matrix.txt");

#[test]
fn long_keys_are_found_and_encoded_addresses_are_not() {
    let mut rows = 0;
    for row in MATRIX.lines().filter(|row| !row.starts_with('#')) {
        let cols: Vec<&str> = row.split(' ').collect();
        let [contract, version, mode, runtime] = cols[..] else {
            panic!("malformed matrix row");
        };
        let insns = disassemble(&hex::decode(runtime).expect("fixture hex"));
        let slots = analyze_symbolic(&insns, &ControlFlowGraph::build(&insns)).storage_slots;
        let found: Vec<&str> = slots
            .iter()
            .filter(|s| s.is_mapping)
            .map(|s| s.slot.as_str())
            .collect();
        let expected: &[&str] = match contract {
            "LongKeyProbe" => &["0x1", "0x2", "0x3", "0x4"],
            "LongAddressProbe" => &[],
            other => panic!("unknown contract {other}"),
        };
        assert_eq!(found, expected, "{contract} {version} {mode}");
        assert!(slots.iter().any(|s| s.slot == "0x0" && !s.is_mapping));
        rows += 1;
    }
    assert_eq!(rows, 12);
}
