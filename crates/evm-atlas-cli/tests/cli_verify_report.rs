//! What `verify-submission` says about the parts of a contract that it did not compare. Somebody who
//! reads "exact match" must not take the constructor for proven, or miss an odd value that was masked.
#![cfg(unix)]

use evm_store::verify::keccak256_hex;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;

/// `PUSH20 <immutable> POP STOP`, and solc's metadata with the digest of the source.
fn code(immutable: u8, digest: u8) -> Vec<u8> {
    [
        &[0x73][..],
        &[immutable; 20],
        &[0x50, 0x00],
        b"\xa2\x64ipfs\x58\x22\x12\x20",
        &[digest; 32],
        b"\x64solc\x43\x00\x08\x1c\x00\x33",
    ]
    .concat()
}

struct Bench {
    dir: PathBuf,
    solc: PathBuf,
}

impl Bench {
    /// With a compiler that makes `code(0, digest)` of everything.
    fn new(digest: u8) -> Self {
        let name = format!("evm-atlas-verify-report-{digest}-{}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        fs::create_dir_all(&dir).unwrap();
        let metadata = json!({"compiler": {"version": "0.8.28+commit.7893614a"}}).to_string();
        let output = json!({"contracts": {"C.sol": {"C": {"metadata": metadata, "evm": {
            "deployedBytecode": {
                "object": hex::encode(code(0, digest)),
                "immutableReferences": {"42": [{"start": 1, "length": 20}]},
            }
        }}}}});
        fs::write(dir.join("output.json"), output.to_string()).unwrap();
        let solc = dir.join("solc");
        let path = dir.join("output.json");
        let script = format!("#!/bin/sh\ncat > /dev/null\ncat '{}'\n", path.display());
        fs::write(&solc, script).unwrap();
        fs::set_permissions(&solc, fs::Permissions::from_mode(0o755)).unwrap();
        Self { dir, solc }
    }

    fn verify(&self, target: &[u8], compiled: Option<&[u8]>, json: bool) -> (bool, String) {
        let bundle = json!({
            "schema_version": 1, "codehash": keccak256_hex(target), "submitter": "alice",
            "license": "MIT", "language": "solidity", "compiler": "vyper, audited",
            "compiler_version": "0.8.28", "contract_name": "C",
            "sources": {"C.sol": "// SPDX-License-Identifier: MIT\ncontract C {}"},
            "compiled_runtime_hex": compiled.map(hex::encode).unwrap_or_default(),
        });
        let path = self.dir.join("bundle.json");
        fs::write(&path, bundle.to_string()).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_evm-atlas"));
        command.args(["verify-submission", "--submission"]);
        command
            .arg(&path)
            .args(["--bytecode", &hex::encode(target)]);
        if compiled.is_none() {
            command.arg("--solc").arg(&self.solc);
        }
        if json {
            command.arg("--json");
            command.arg("--record-out").arg(self.record());
        }
        let output = command.output().unwrap();
        let text = String::from_utf8(output.stdout).unwrap();
        (output.status.success(), text)
    }

    /// Where the record of a report in JSON goes.
    fn record(&self) -> PathBuf {
        self.dir.join("record.ndjson")
    }

    /// The lines of the text report about what was left out.
    fn left_out(&self, target: &[u8], compiled: Option<&[u8]>) -> (bool, Vec<String>) {
        let (accepted, text) = self.verify(target, compiled, false);
        let lines = text.lines().filter(|line| line.starts_with("not_"));
        (accepted, lines.map(str::to_owned).collect())
    }
}

const CONSTRUCTOR: &str =
    "not_checked: the constructor, because the runtime code does not show what it did";
const TEXT: &str = "not_checked: names, comments, and imports without effect on the code, because no \
                    digest in the code confirms them";

#[test]
fn a_report_lists_what_was_not_compared() {
    let bench = Bench::new(0xcc);
    let immutable = |byte: &str| format!("not_compared: immutable_42 = 0x{}", byte.repeat(20));
    let digest = |byte: &str| {
        let value = byte.repeat(32);
        format!("not_compared: digest of the source at offset 33 = 0x{value}")
    };

    // What the source says about the owner is not in the code that is compared, however exact it is.
    let exact = bench.left_out(&code(0, 0xcc), None);
    assert_eq!(exact, (true, vec![CONSTRUCTOR.into()]));
    let same_source = bench.left_out(&code(0xaa, 0xcc), None);
    let expected = vec![immutable("aa"), CONSTRUCTOR.into()];
    assert_eq!(same_source, (true, expected));
    let other_comment = bench.left_out(&code(0xaa, 0xbb), None);
    let expected = vec![
        immutable("aa"),
        digest("bb"),
        CONSTRUCTOR.into(),
        TEXT.into(),
    ];
    assert_eq!(other_comment, (true, expected));

    let (_, report) = bench.verify(&code(0xaa, 0xbb), None, true);
    let report: Value = serde_json::from_str(&report).unwrap();
    assert_eq!(report["tier"], "bytecode_exec_match");
    let unknown = json!(["constructor", "names_and_comments"]);
    assert_eq!(report["not_checked"], unknown);
    // Of all this, only the record is published.
    let record: Value = serde_json::from_slice(&fs::read(bench.record()).unwrap()).unwrap();
    assert_eq!(record["not_checked"], unknown);
    // The version is that of the compiler that ran, so the name must be, too.
    assert_eq!(record["compiler"], "solc");
    assert_eq!(record["compiler_version"], "0.8.28+commit.7893614a");
    let digests = BTreeMap::from([("33", format!("0x{}", "bb".repeat(32)))]);
    assert_eq!(report["source_digests"], json!(digests));
    fs::remove_dir_all(&bench.dir).unwrap();
}

#[test]
fn without_a_compiler_the_sources_are_not_checked() {
    let bench = Bench::new(0xcd);
    let target = code(0xaa, 0xbb);
    let (accepted, lines) = bench.left_out(&target, Some(&target));
    let sources = "not_checked: the sources, because no compiler ran";
    assert_eq!((accepted, lines), (true, vec![sources.to_owned()]));
    // The record of such a report names no compiler either.
    assert!(bench.verify(&target, Some(&target), true).0);
    let record: Value = serde_json::from_slice(&fs::read(bench.record()).unwrap()).unwrap();
    assert_eq!(record["not_checked"], json!(["sources"]));
    assert_eq!(
        (record.get("compiler"), record.get("compiler_version")),
        (None, None)
    );

    // A rejected submission has no tier that could say too much.
    let mut other = target.clone();
    other[22] = 0x01;
    assert_eq!(bench.left_out(&other, Some(&target)), (false, vec![]));
    assert_eq!(bench.left_out(&other, None), (false, vec![]));
    fs::remove_dir_all(&bench.dir).unwrap();
}
