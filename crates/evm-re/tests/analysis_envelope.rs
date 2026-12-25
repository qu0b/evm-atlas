//! The versioned envelope around a report: what `analyze_bytecode` writes and `from_json` reads.

use evm_re::analysis::{ANALYSIS_VERSION, DiagnosticKind, SchemaError};
use evm_re::{ContractAnalysis, analyze_bytecode, decode_hex_bytecode};
use serde_json::{Value, json};

/// Dispatches `totalSupply()`, which returns a storage slot.
const DISPATCHER: &str =
    "0x366004106026575f3560e01c806318160ddd146019576026565b34156022575f5ffd5b5f54005b5f5ffd";

fn report(code: &[u8]) -> Value {
    serde_json::to_value(analyze_bytecode(code).0).unwrap()
}

/// The report as an engine without the envelope wrote it.
fn without_envelope(mut report: Value) -> Value {
    let fields = report.as_object_mut().unwrap();
    for field in ["analysis_version", "engine", "sections", "diagnostics"] {
        fields.remove(field);
    }
    report
}

#[test]
fn every_truncation_and_changed_byte_gives_a_report_that_reads_back() {
    let code = decode_hex_bytecode(DISPATCHER).unwrap();
    let truncated = (0..=code.len()).map(|len| code[..len].to_vec());
    let changed = (0..code.len()).flat_map(|at| {
        let code = &code;
        (0..=u8::MAX).step_by(17).map(move |byte| {
            let mut code = code.clone();
            code[at] = byte;
            code
        })
    });
    for code in truncated.chain(changed) {
        let written = report(&code);
        assert_eq!(written["analysis_version"], ANALYSIS_VERSION);
        assert_eq!(written.get("diagnostics"), None, "{}", hex::encode(&code));
        let read = ContractAnalysis::from_json(&written.to_string()).unwrap();
        assert_eq!(serde_json::to_value(read).unwrap(), written);
    }
}

#[test]
fn passes_see_no_data_behind_the_code() {
    // The stored contract has a function, a slot, and a static jump. None of it runs.
    let stored = decode_hex_bytecode(DISPATCHER).unwrap();
    let data_contract = report(&[&[0x00], stored.as_slice()].concat());
    let halt = report(&[0x00]);
    for part in ["proxy", "dispatch", "symbolic"] {
        assert_eq!(data_contract[part], halt[part], "{part}");
    }
}

#[test]
fn an_older_report_is_not_attributed_to_this_engine() {
    let current = report(&decode_hex_bytecode(DISPATCHER).unwrap());
    let old = without_envelope(current.clone());
    let read = ContractAnalysis::from_json(&old.to_string()).unwrap();
    assert_eq!(read.engine, None);
    let written = serde_json::to_value(read).unwrap();
    assert_eq!(without_envelope(written.clone()), old);
    // Written again, it still has no stamp, so it is still known to be old.
    assert_eq!(written["engine"], Value::Null);
    let again = ContractAnalysis::from_json(&written.to_string()).unwrap();
    assert_eq!(again.engine, None);
    assert_ne!(current["engine"], Value::Null);
}

#[test]
fn a_report_of_a_later_engine_is_refused() {
    let mut later = report(&[0x00]);
    later["analysis_version"] = json!(ANALYSIS_VERSION + 1);
    // Even if nothing else in it can be understood.
    later["dispatch"] = json!("another form");
    let error = ContractAnalysis::from_json(&later.to_string()).unwrap_err();
    assert!(matches!(error, SchemaError::TooNew { .. }), "{error}");
}

#[test]
fn diagnostic_kinds_keep_their_names() {
    for (kind, name) in [
        (DiagnosticKind::Error, "error"),
        (DiagnosticKind::ExplorationCap, "exploration_cap"),
        (DiagnosticKind::Panic, "panic"),
        (DiagnosticKind::SkippedDependency, "skipped_dependency"),
    ] {
        assert_eq!(serde_json::to_value(kind).unwrap(), name);
        assert_eq!(
            serde_json::from_value::<DiagnosticKind>(json!(name)).unwrap(),
            kind
        );
    }
}
