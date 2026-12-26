//! A submission can have files that have nothing to do with the contract, and no compiler minds. Whoever
//! opens the published sources could take one of them for the source of the contract.
#![cfg(unix)]

use evm_store::verify::keccak256_hex;
use serde_json::{Map, Value, json};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

#[test]
fn files_that_the_contract_does_not_use_are_named_and_not_in_the_record() {
    let dir = std::env::temp_dir().join(format!("evm-atlas-unused-files-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let (code, metadata) = (
        [0x60, 0x01, 0x50, 0x00],
        json!({"compiler": {"version": "0.8.28+commit.7893614a"}, "sources": {"C.sol": {}}}),
    );
    let output = json!({"contracts": {"C.sol": {"C": {
        "metadata": metadata.to_string(),
        "evm": {"deployedBytecode": {"object": hex::encode(code)}},
    }}}});
    fs::write(dir.join("output.json"), output.to_string()).unwrap();
    let solc = dir.join("solc");
    let output = dir.join("output.json");
    let script = format!("#!/bin/sh\ncat > /dev/null\ncat '{}'\n", output.display());
    fs::write(&solc, script).unwrap();
    fs::set_permissions(&solc, fs::Permissions::from_mode(0o755)).unwrap();

    // The lines about files, and the digest of what would be published.
    let verify = |unused: usize| {
        let mut sources = Map::from_iter([("C.sol".to_string(), json!("contract C {}"))]);
        for i in 0..unused {
            sources.insert(
                format!("src/{i:02}.sol"),
                json!("contract C { /* no owner */ }"),
            );
        }
        let bundle = json!({
            "schema_version": 1, "codehash": keccak256_hex(&code), "submitter": "alice",
            "license": "MIT", "language": "solidity", "compiler": "solc",
            "compiler_version": "0.8.28", "contract_name": "C.sol:C", "sources": sources,
        });
        let path = |end: &str| dir.join(format!("{unused}.{end}"));
        fs::write(path("json"), bundle.to_string()).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_evm-atlas"))
            .args(["verify-submission", "--bytecode", &hex::encode(code)])
            .arg("--submission")
            .arg(path("json"))
            .arg("--solc")
            .arg(&solc)
            .arg("--record-out")
            .arg(path("record"))
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        let lines = text
            .lines()
            .filter_map(|line| line.strip_prefix("not_used: "));
        let record: Value = serde_json::from_slice(&fs::read(path("record")).unwrap()).unwrap();
        (
            lines.map(str::to_owned).collect::<Vec<_>>(),
            record["artifact_sha256"].as_str().unwrap().to_owned(),
        )
    };
    let (none, published) = verify(0);
    assert_eq!(none, Vec::<String>::new());
    let names = |n: usize| (0..n).map(|i| format!("src/{i:02}.sol"));
    assert_eq!(verify(10), (names(10).collect(), published.clone()));
    let mut expected = Vec::from_iter(names(10));
    expected.push("2 more files".into());
    assert_eq!(verify(12), (expected, published));
    fs::remove_dir_all(&dir).unwrap();
}
