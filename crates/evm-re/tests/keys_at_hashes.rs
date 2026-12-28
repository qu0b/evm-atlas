//! `string` keys of mappings in structs at `keccak256("..")`, where diamonds keep their variables.
//!
//! via-IR copies the key in a function of its own. The block that hashes then knows neither address nor length, only
//! that the length is a difference of addresses. A slot that looks like a hash is accepted all the same.

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::ir::analyze_symbolic;

const MATRIX: &str = include_str!("fixtures/keys_at_hashes/matrix.txt");
/// `keccak256("probe.main")`
const MAIN: &str = "0xa95ce57f54e095e36b757963b12d756ec13ff07d1dca545eadbfbd0802bd2892";

#[test]
fn slots_at_hashes_are_found_and_texts_are_none() {
    let mut rows = 0;
    for row in MATRIX.lines().filter(|row| !row.starts_with('#')) {
        let cols: Vec<&str> = row.split(' ').collect();
        let [contract, version, mode, runtime] = cols[..] else {
            panic!("malformed matrix row");
        };
        let code = hex::decode(runtime).expect("fixture hex");
        let insns = disassemble(&code);
        let slots = analyze_symbolic(&insns, &ControlFlowGraph::build(&insns)).storage_slots;
        let found: Vec<(&str, bool)> = slots
            .iter()
            .map(|s| (s.slot.as_str(), s.is_mapping))
            .collect();
        let (first, last) = MAIN.split_at(MAIN.len() - 1);
        let last = u8::from_str_radix(last, 16).expect("a digit");
        let members = [0, 1, 2].map(|n| format!("{first}{:x}", last + n));
        let expected: Vec<(&str, bool)> = match contract {
            "KeysAtHashProbe" => members.iter().map(|slot| (slot.as_str(), true)).collect(),
            "TextProbe" => Vec::new(),
            other => panic!("unknown contract {other}"),
        };
        assert_eq!(found, expected, "{contract} {version} {mode}");
        for len in (0..code.len()).step_by(7) {
            let insns = disassemble(&code[..len]);
            analyze_symbolic(&insns, &ControlFlowGraph::build(&insns));
        }
        rows += 1;
    }
    assert_eq!(rows, 12);
}
