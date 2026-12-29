//! A `DELEGATECALL` or `CALLCODE` runs the code of another contract on the storage of this one. A variable that only a
//! linked library writes is `access=read` in the skeleton, so the skeleton has to say that others can write it.

use evm_re::analyze_bytecode;
use evm_re::emit::emit_solidity_skeleton_with_code;
use std::collections::BTreeMap;

/// Calls another contract with this opcode, and returns what is in slot 1.
fn skeleton(call: u8) -> String {
    let words = if call == 0xf1 || call == 0xf2 { 5 } else { 4 };
    let mut code = vec![0x5f; words];
    code.push(0x73);
    code.extend([0x11; 20]);
    code.extend([0x5a, call, 0x50]);
    code.extend([0x60, 0x01, 0x54, 0x5f, 0x52, 0x60, 0x20, 0x5f, 0xf3]);
    let analysis = analyze_bytecode(&code).0;
    let none = BTreeMap::new();
    emit_solidity_skeleton_with_code(&code, &analysis, &none, &none)
}

#[test]
fn foreign_code_can_write_a_variable_that_is_only_read_here() {
    // `CALL` and `STATICCALL` run it on the storage of the other contract.
    for (call, is_foreign) in [(0xf1, false), (0xf2, true), (0xf4, true), (0xfa, false)] {
        let source = skeleton(call);
        assert!(
            source.contains("slot=0x1 access=read"),
            "{call:#x}\n{source}"
        );
        let note = "run the code of another contract, such as a library, on this storage: 1. It can write any\n";
        assert_eq!(source.contains(note), is_foreign, "{call:#x}\n{source}");
    }
}
