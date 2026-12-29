//! What a report says about its own gaps, the skeleton says as well: a pass that failed or did not run, or a limit.

use evm_re::analysis::{Diagnostic, DiagnosticKind};
use evm_re::analyze_bytecode;
use evm_re::emit::emit_solidity_skeleton_with_code;
use std::collections::BTreeMap;

/// The skeleton of a contract that stores the first word of the calldata, with these notes in its report.
fn skeleton(diagnostics: Vec<Diagnostic>) -> String {
    let code = hex::decode("5f355f5500").expect("hex");
    let mut analysis = analyze_bytecode(&code).0;
    assert_eq!(
        analysis.diagnostics,
        [],
        "the engine has no note of its own"
    );
    analysis.diagnostics = diagnostics;
    let none = BTreeMap::new();
    emit_solidity_skeleton_with_code(&code, &analysis, &none, &none)
}

fn note(kind: DiagnosticKind, message: &str) -> Diagnostic {
    let (pass, message) = ("symbolic".to_string(), message.to_string());
    Diagnostic {
        pass,
        kind,
        message,
    }
}

fn cautions(skeleton: &str) -> usize {
    let lines = skeleton.lines();
    lines.filter(|line| line.contains("CAUTION")).count()
}

#[test]
fn the_notes_of_a_report_are_in_the_skeleton() {
    let others = cautions(&skeleton(Vec::new()));
    let kinds = || {
        [
            DiagnosticKind::Error,
            DiagnosticKind::ExplorationCap,
            DiagnosticKind::Panic,
            DiagnosticKind::SkippedDependency,
        ]
    };
    for kind in kinds() {
        let source = skeleton(vec![note(kind, "0x0c at 0x0007 is unknown")]);
        let line = "/// @dev CAUTION: 0x0c at 0x0007 is unknown (symbolic)\n";
        assert!(source.contains(line), "{source}");
        assert_eq!(cautions(&source), others + 1, "{source}");
    }
    let all = kinds().map(|kind| {
        let message = format!("{kind:?}");
        note(kind, &message)
    });
    assert_eq!(cautions(&skeleton(all.to_vec())), others + 4);
}

/// Whatever a note says, it stays in its line. A message can hold text of the contract.
#[test]
fn a_note_is_one_comment() {
    for message in [
        "two\nlines and more",
        "two\r\nlines */ and more",
        "\u{2028}and more",
    ] {
        let source = skeleton(vec![note(DiagnosticKind::Panic, message)]);
        let is_comment = |line: &str| line.starts_with("///") || !line.contains("and more");
        assert!(source.lines().all(is_comment), "{source}");
        assert!(!source.contains('\u{2028}'), "{source}");
    }
}
