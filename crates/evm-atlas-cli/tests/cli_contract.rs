//! Runs the real `evm-atlas` binary and checks it against the NDJSON contract v1.

#[allow(dead_code)]
#[path = "../src/api/v1.rs"]
mod v1;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use v1::{ErrorCode, Mutability, Record};

/// Dispatches `totalSupply()` (0x18160ddd) to a body with a CALLVALUE guard and an SLOAD.
const TOTAL_SUPPLY: &str =
    "0x366004106026575f3560e01c806318160ddd146019576026565b34156022575f5ffd5b5f54005b5f5ffd";

fn engine(args: &[&str], stdin: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_evm-atlas"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn evm-atlas");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

/// Runs an NDJSON command and returns its records after checking the framing: every line
/// round-trips through `Record`, the stream starts with a v1 header and ends with a summary
/// whose `exit_code` is the process exit code.
fn ndjson(args: &[&str], stdin: &str, expected_exit: i32) -> Vec<Record> {
    let out = engine(args, stdin);
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(
        out.status.code(),
        Some(expected_exit),
        "args {args:?}\nstdout:\n{stdout}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let records: Vec<Record> = stdout
        .lines()
        .map(|line| {
            let raw: serde_json::Value = serde_json::from_str(line).unwrap();
            let record: Record = serde_json::from_str(line)
                .unwrap_or_else(|e| panic!("line does not parse as a Record ({e}): {line}"));
            assert_eq!(serde_json::to_value(&record).unwrap(), raw, "round trip");
            record
        })
        .collect();
    match records.first() {
        Some(Record::Header(h)) => {
            assert_eq!(h.contract, "evm-atlas.cli");
            assert_eq!(h.contract_version, 1);
        }
        other => panic!("first record is not a header: {other:?}"),
    }
    match records.last() {
        Some(Record::Summary(s)) => assert_eq!(i32::from(s.exit_code), expected_exit),
        other => panic!("last record is not a summary: {other:?}"),
    }
    records
}

fn errors(records: &[Record]) -> Vec<&v1::Error> {
    records
        .iter()
        .filter_map(|r| match r {
            Record::Error(e) => Some(e),
            _ => None,
        })
        .collect()
}

fn contracts(records: &[Record]) -> Vec<&v1::Contract> {
    records
        .iter()
        .filter_map(|r| match r {
            Record::Contract(c) => Some(c.as_ref()),
            _ => None,
        })
        .collect()
}

fn summary(records: &[Record]) -> &v1::Summary {
    match records.last() {
        Some(Record::Summary(s)) => s,
        _ => unreachable!("checked by ndjson()"),
    }
}

#[test]
fn version_handshake() {
    let records = ndjson(&["version", "--format", "ndjson"], "", 0);
    assert_eq!(records.len(), 3);
    let Record::Version(version) = &records[1] else {
        panic!("expected a version record: {:?}", records[1]);
    };
    assert_eq!(version.contract, "evm-atlas.cli");
    assert_eq!(version.contract_version, 1);
    assert_eq!(version.engine_version, env!("CARGO_PKG_VERSION"));
}

#[test]
fn analyze_recovers_view_selector() {
    let records = ndjson(&["analyze", "--format", "ndjson", TOTAL_SUPPLY], "", 0);
    let contracts = contracts(&records);
    assert_eq!(contracts.len(), 1);
    let c = contracts[0];
    assert_eq!(c.index, 0);
    assert_eq!(c.raw_len, 42);
    assert_eq!(c.functions.len(), 1);
    assert_eq!(c.functions[0].selector, "0x18160ddd");
    assert_eq!(c.functions[0].mutability, Mutability::View);
    assert_eq!(c.proxy.kind, "none");
    assert!(c.skeleton.is_none() && c.disasm.is_none() && c.analysis.is_none());
    let s = summary(&records);
    assert_eq!((s.items, s.ok, s.errors), (1, 1, 0));
}

#[test]
fn invalid_hex_is_an_item_error() {
    let records = ndjson(&["analyze", "--format", "ndjson", "0x60zz"], "", 3);
    let errors = errors(&records);
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0].index, Some(0));
    assert_eq!(errors[0].code, ErrorCode::InvalidHex);
    let s = summary(&records);
    assert_eq!((s.items, s.ok, s.errors), (1, 0, 1));
}

#[test]
fn at_path_errors_distinguish_io_from_bad_hex() {
    let dir = std::env::temp_dir().join(format!("evm-atlas-at-path-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let bad_hex = dir.join("bad.hex");
    std::fs::write(&bad_hex, "0xzz").unwrap();
    let cases = [
        // Exists but cannot be read as a file.
        (format!("@{}", dir.display()), ErrorCode::Io),
        (
            format!("@{}", dir.join("missing.hex").display()),
            ErrorCode::Io,
        ),
        (format!("@{}", bad_hex.display()), ErrorCode::InvalidHex),
    ];
    let codes: Vec<_> = cases
        .iter()
        .map(|(arg, _)| errors(&ndjson(&["analyze", "--format", "ndjson", arg], "", 3))[0].code)
        .collect();
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(codes, cases.map(|(_, code)| code));
}

#[test]
fn input_stream_keeps_going_after_item_errors() {
    let stdin = format!("{TOTAL_SUPPLY}\n\n  not-hex  \n0x00\n");
    let records = ndjson(
        &[
            "analyze",
            "--format=ndjson",
            "--input",
            "-",
            "--include",
            "skeleton,disasm,analysis",
        ],
        &stdin,
        3,
    );
    let contracts = contracts(&records);
    assert_eq!(
        contracts.iter().map(|c| c.index).collect::<Vec<_>>(),
        [0, 2]
    );
    let first = contracts[0];
    assert!(first.skeleton.as_deref().unwrap().contains("0x18160ddd"));
    assert_eq!(first.disasm.as_ref().unwrap().len(), 32);
    assert_eq!(
        first.analysis.as_ref().unwrap()["codehash"],
        first.codehash.as_str()
    );
    let errors = errors(&records);
    assert_eq!(errors.len(), 1);
    assert_eq!(
        (errors[0].index, errors[0].code),
        (Some(1), ErrorCode::InvalidHex)
    );
    let s = summary(&records);
    assert_eq!((s.items, s.ok, s.errors), (3, 2, 1));
}

#[test]
fn unreadable_input_is_fatal() {
    let records = ndjson(
        &["analyze", "--format", "ndjson", "--input", "/nonexistent/x"],
        "",
        1,
    );
    let errors = errors(&records);
    assert_eq!((errors[0].index, errors[0].code), (None, ErrorCode::Io));
}

#[test]
fn bad_flags_exit_2() {
    let records = ndjson(&["analyze", "--format", "ndjson", "--bogus", "0x00"], "", 2);
    assert_eq!(errors(&records)[0].code, ErrorCode::Usage);
    assert_eq!(
        engine(&["analyze", "--bogus", "0x00"], "").status.code(),
        Some(2)
    );
    assert_eq!(
        engine(&["analyze", "--format", "xml", "0x00"], "")
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        engine(&["analyze", "--include", "disasm", "0x00"], "")
            .status
            .code(),
        Some(2)
    );
}

#[test]
fn unsupported_contract_version_is_refused() {
    let records = ndjson(
        &["--contract-version", "2", "version", "--format", "ndjson"],
        "",
        4,
    );
    assert_eq!(
        errors(&records)[0].code,
        ErrorCode::UnsupportedContractVersion
    );
    // Clients pass the flag before the subcommand; after it works too.
    ndjson(
        &["--contract-version", "1", "version", "--format", "ndjson"],
        "",
        0,
    );
    ndjson(
        &[
            "--contract-version",
            "1",
            "analyze",
            "--format",
            "ndjson",
            TOTAL_SUPPLY,
        ],
        "",
        0,
    );
    ndjson(
        &["version", "--format", "ndjson", "--contract-version", "1"],
        "",
        0,
    );
}

#[test]
fn human_analyze_output_is_unchanged() {
    let out = engine(&["analyze", TOTAL_SUPPLY], "");
    assert_eq!(out.status.code(), Some(0));
    let bytes = evm_re::decode_hex_bytecode(TOTAL_SUPPLY).unwrap();
    let expected = serde_json::to_string_pretty(&evm_re::analyze_bytecode(&bytes).0).unwrap();
    assert_eq!(String::from_utf8(out.stdout).unwrap(), expected + "\n");
}

fn schemas_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas")
}

#[test]
fn committed_schema_matches_dtos() {
    let committed = std::fs::read_to_string(schemas_dir().join(v1::SCHEMA_FILE)).unwrap();
    assert_eq!(
        committed,
        v1::schema_json(),
        "regenerate with `cargo run -p evm-atlas-cli -- schema --write schemas`"
    );
    let dir = schemas_dir();
    let out = engine(&["schema", "--check", dir.to_str().unwrap()], "");
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn schema_check_fails_on_drift() {
    let dir = std::env::temp_dir().join(format!("evm-atlas-schema-drift-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(v1::SCHEMA_FILE);
    let drifted = v1::schema_json().replace("\"contract_version\"", "\"contract_ver\"");
    assert_ne!(drifted, v1::schema_json());
    std::fs::write(&path, drifted).unwrap();
    let dir_arg = dir.to_str().unwrap();
    let drift = engine(&["schema", "--check", dir_arg], "");

    let write = engine(&["schema", "--write", dir_arg], "");
    let fixed = engine(&["schema", "--check", dir_arg], "");
    std::fs::remove_dir_all(&dir).unwrap();

    assert_eq!(drift.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&drift.stderr).contains("out of date"));
    assert_eq!(write.status.code(), Some(0));
    assert_eq!(fixed.status.code(), Some(0));
}
