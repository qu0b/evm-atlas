//! `verify-submission` reads files that others wrote, and its errors quote them. A terminal must not
//! obey what they contain, or a bundle could clear the screen and print its own verdict.
#![cfg(unix)]

use evm_store::verify::keccak256_hex;
use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

const HOSTILE: &str = "\u{1b}[2J\u{9b}Hverify-submission: ACCEPTED";
const SHOWN: &str = "[2J\u{fffd}Hverify-submission: ACCEPTED";

#[test]
fn a_bundle_cannot_control_the_terminal() {
    let dir = std::env::temp_dir().join(format!("evm-atlas-untrusted-text-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    // Like the real one, it quotes the line with the error.
    let solc = dir.join("solc");
    let output = json!({"errors": [{"severity": "error", "formattedMessage": format!("2 | x // {HOSTILE}")}]});
    fs::write(dir.join("output.json"), output.to_string()).unwrap();
    let script = format!(
        "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'Version: 0.8.28+commit.7893614a'; exit; fi\n\
         cat > /dev/null\ncat '{}'\n",
        dir.join("output.json").display()
    );
    fs::write(&solc, script).unwrap();
    fs::set_permissions(&solc, fs::Permissions::from_mode(0o755)).unwrap();

    let code = [0x60, 0x80, 0x60, 0x40, 0x52, 0x00];
    let bundle = json!({
        "schema_version": 1, "codehash": keccak256_hex(&code), "submitter": "mallory",
        "license": "MIT", "language": "solidity", "compiler": "solc", "compiler_version": "0.8.28",
        "sources": {"C.sol": "// SPDX-License-Identifier: MIT\ncontract C {}"}, "contract_name": "C",
    });
    let hostile_name = format!("{HOSTILE}.sol");
    let changes: [(&str, Value, &str); 6] = [
        ("submitter", json!("mallory"), SHOWN), // unchanged, the compiler quotes the source
        ("codehash", json!(HOSTILE), "\\u{1b}[2j\\u{9b}h"),
        ("license", json!(HOSTILE), "license has control"),
        (
            "compiler_version",
            json!(HOSTILE),
            "compiler_version has control",
        ),
        ("sources", json!({ hostile_name: "" }), "\\u{1b}[2J\\u{9b}H"),
        (
            "sources",
            json!({"C.sol": format!("// SPDX-License-Identifier: GPL{HOSTILE}")}),
            "[2J",
        ),
    ];
    for (field, value, shown) in changes {
        let mut bundle = bundle.clone();
        bundle[field] = value;
        let path = dir.join("bundle.json");
        fs::write(&path, bundle.to_string()).unwrap();
        for format in [None, Some("--json")] {
            let output = Command::new(env!("CARGO_BIN_EXE_evm-atlas"))
                .args(["verify-submission", "--submission"])
                .arg(&path)
                .args(["--bytecode", &hex::encode(code), "--solc"])
                .arg(&solc)
                .args(format)
                .output()
                .unwrap();
            let text = String::from_utf8([output.stdout, output.stderr].concat()).unwrap();
            assert!(!output.status.success(), "{field}: {text}");
            assert!(text.contains(shown), "{field}: {text:?}");
            let obeyed = |c: char| c.is_control() && c != '\n';
            assert!(!text.contains(obeyed), "{field}: {text:?}");
            // Nor can it start a line of its own.
            assert!(!text.contains("\nverify-submission: ACCEPTED"), "{text:?}");
        }
    }
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn promote_says_why_without_letting_a_file_name_speak() {
    let dir = std::env::temp_dir().join(format!("evm-atlas-untrusted-name-{}", std::process::id()));
    let staged = dir.join("staging/indexed");
    fs::create_dir_all(&staged).unwrap();
    let promote = || {
        let output = Command::new(env!("CARGO_BIN_EXE_evm-atlas"))
            .args(["dataset", "promote"])
            .arg("--staging")
            .arg(dir.join("staging"))
            .arg("--segments")
            .arg(dir.join("segments"))
            .arg("--index")
            .arg(dir.join("index"))
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    assert!(!promote().contains("not accepted"));

    let name = format!("a{HOSTILE}\n  segments: promoted=1 rejected=0.ndjson");
    fs::write(staged.join(name), "{\"chain_id\": \"\u{1b}[2J\"}\n").unwrap();
    fs::write(staged.join("b.ndjson"), "{}\n").unwrap();
    let text = promote();
    let line = |start: &str| {
        let lines = text.lines().filter(|line| line.starts_with(start));
        lines.collect::<Vec<_>>()
    };
    assert_eq!(
        line("  segments: "),
        ["  segments: promoted=0 rejected=2 not_checked=0"]
    );
    let [why] = line("  not accepted: 2")[..] else {
        panic!("{text:?}");
    };
    assert!(why.contains("invalid staged segment"), "{why:?}");
    assert!(why.contains("invalid IndexedContractRef"), "{why:?}");
    assert!(
        !text.contains(|c: char| c.is_control() && c != '\n'),
        "{text:?}"
    );
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_name_does_not_start_a_line_of_the_error_either() {
    let dir =
        std::env::temp_dir().join(format!("evm-atlas-untrusted-error-{}", std::process::id()));
    fs::create_dir_all(dir.join("staging/bundles")).unwrap();
    // Without a compiler and a catalog, nobody can check this one.
    let bundle = json!({
        "schema_version": 1, "codehash": "00", "submitter": "a", "license": "MIT",
        "language": "solidity", "compiler": "solc", "compiler_version": "0.8.28", "sources": {},
    });
    let name = format!("a{HOSTILE}\nAll files were checked.\n.json");
    fs::write(dir.join("staging/bundles").join(name), bundle.to_string()).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_evm-atlas"))
        .args(["dataset", "promote"])
        .arg("--staging")
        .arg(dir.join("staging"))
        .arg("--segments")
        .arg(dir.join("segments"))
        .arg("--index")
        .arg(dir.join("index"))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("All files were checked."), "{error:?}");
    let error = error.strip_suffix('\n').unwrap();
    assert!(!error.contains(char::is_control), "{error:?}");
    fs::remove_dir_all(&dir).unwrap();
}
