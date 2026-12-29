//! What a report says about its own gaps, the skeleton says as well: a pass that failed, a limit, or an opcode that the
//! engine does not know.

use evm_re::analyze_bytecode;
use evm_re::emit::emit_solidity_skeleton_with_code;
use std::collections::BTreeMap;

/// Behind an opcode that the engine does not know, there can be anything. The note about it goes on in one line, whatever
/// it says.
#[test]
fn the_notes_of_a_report_are_in_the_skeleton() {
    let none = BTreeMap::new();
    let code = hex::decode("5f35600657fe5b0c5f5ffd").expect("hex");
    let mut analysis = analyze_bytecode(&code).0;
    assert_eq!(analysis.diagnostics.len(), 1);
    let skeleton = emit_solidity_skeleton_with_code(&code, &analysis, &none, &none);
    let notes = |text: &str| text.lines().filter(|line| line.contains("CAUTION")).count();
    assert_eq!(notes(&skeleton), 1, "{skeleton}");
    assert!(skeleton.contains("0x0c at 0x0007"), "{skeleton}");

    analysis.diagnostics[0].message = "two\nlines */ and more".to_string();
    let skeleton = emit_solidity_skeleton_with_code(&code, &analysis, &none, &none);
    assert_eq!(notes(&skeleton), 1);
    let is_comment = |line: &&str| line.starts_with("///") || !line.contains("and more");
    assert!(skeleton.lines().all(|line| is_comment(&line)), "{skeleton}");

    analysis.diagnostics.clear();
    let skeleton = emit_solidity_skeleton_with_code(&code, &analysis, &none, &none);
    assert_eq!(notes(&skeleton), 0);
}
