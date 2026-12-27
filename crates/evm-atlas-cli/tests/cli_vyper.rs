//! `verify-submission --vyper` and `dataset promote --vyper` with a stand-in compiler.
#![cfg(unix)]

use evm_store::AtlasStore;
use evm_store::dataset::PromotionSummary;
use evm_store::verify::{VerificationReport, VerificationTier, keccak256_hex};
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// `totalSupply()` that reads the immutable behind the code.
const RUNTIME: &str = "5f3560e01c6318160ddd146013575f5ffd5b60205f601e5f3960205ff300";
const OWNER: &str = "0000000000000000000000001111111111111111111111111111111111111111";

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("evm-atlas-cli-vyper-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn write(&self, file: &str, content: &str) -> String {
        let path = self.0.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, content).unwrap();
        path.display().to_string()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fake_vyper() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../evm-store/tests/fixtures/fake-vyper.py")
}

fn target() -> Vec<u8> {
    hex::decode(format!("{RUNTIME}{OWNER}")).unwrap()
}

/// The stand-in prints the source, so the source is the output of the compiler.
fn bundle() -> String {
    let output = json!({
        "compiler": "vyper-0.4.3",
        "contracts": {"Token.vy": {"Token": {
            "evm": {"deployedBytecode": {"object": format!("0x{RUNTIME}")}},
            "ir": {"deploy": [0, {}, 32]},
        }}},
    });
    json!({
        "schema_version": 1, "codehash": keccak256_hex(&target()), "submitter": "alice",
        "license": "MIT", "language": "vyper", "compiler": "vyper",
        "compiler_version": "0.4.3+commit.bff19ea2",
        "sources": {"Token.vy": output.to_string()},
    })
    .to_string()
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_evm-atlas"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn verify_submission_recompiles_vyper() {
    let dir = TempDir::new("verify");
    let submission = dir.write("token.json", &bundle());
    let target = hex::encode(target());
    let vyper = fake_vyper();
    let verify = |options: &[&str]| {
        let mut args = vec!["verify-submission", "--submission", &submission];
        args.extend(["--bytecode", &target, "--json"]);
        args.extend(options);
        run(&args)
    };

    let out = verify(&["--vyper", vyper.to_str().unwrap()]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(stderr.is_empty(), "{stderr}");
    let report: VerificationReport = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report.tier, Some(VerificationTier::BytecodeExecMatch));
    assert_eq!(report.recompiled_with.as_deref(), Some("0.4.3"));
    assert_eq!(report.immutable_values["immutable_0"], format!("0x{OWNER}"));

    let out = verify(&["--solc", "solc"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("needs --vyper"));
}

#[test]
fn promote_recompiles_vyper() {
    let dir = TempDir::new("promote");
    dir.write("staging/bundles/token.json", &bundle());
    let db = dir.0.join("atlas.db");
    AtlasStore::open(&db)
        .unwrap()
        .upsert_bytecode(&target(), None, None, "rpc", None)
        .unwrap();
    let promote = |option: &str, compiler: &Path| {
        let path = |name: &str| dir.0.join(name).display().to_string();
        let out = run(&[
            "dataset",
            "promote",
            "--staging",
            &path("staging"),
            "--segments",
            &path("segments"),
            "--index",
            &path("index"),
            "--db",
            db.to_str().unwrap(),
            option,
            compiler.to_str().unwrap(),
            "--json",
        ]);
        let summary: PromotionSummary = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(
            out.status.success(),
            summary.bundles_not_checked == 0,
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        summary
    };

    let summary = promote("--solc", &fake_vyper().with_file_name("fake-solc.py"));
    assert_eq!((summary.bundles_accepted, summary.bundles_rejected), (0, 0));
    assert_eq!(summary.bundles_not_checked, 1);
    let reason = &summary.not_checked_details[0].reason;
    assert!(reason.contains("no --vyper"), "{reason}");

    let summary = promote("--vyper", &fake_vyper());
    assert_eq!((summary.bundles_accepted, summary.bundles_rejected), (1, 0));
}

#[test]
fn a_record_names_only_a_compiler_that_ran_and_starts_a_line_of_its_own() {
    let dir = TempDir::new("record");
    let target = hex::encode(target());
    let mut offline: serde_json::Value = serde_json::from_str(&bundle()).unwrap();
    offline["compiled_runtime_hex"] = json!(target);
    let submission = dir.write("token.json", &offline.to_string());
    let vyper = fake_vyper();
    let record = |file: &str, options: &[&str]| {
        let mut args = vec!["verify-submission", "--submission", &submission];
        args.extend(["--bytecode", &target, "--record-out", file]);
        args.extend(options);
        run(&args)
    };
    let verified = |file: &str| {
        let args = ["dataset", "verify-segment", "--kind", "submissions", file];
        run(&args).status.success()
    };

    // The last line of a file that somebody edited, or whose writer was killed, can have no end.
    let records = dir.write("records.ndjson", "");
    assert!(record(&records, &[]).status.success());
    let first = fs::read_to_string(&records).unwrap();
    fs::write(&records, first.trim_end()).unwrap();
    let recompiled = record(&records, &["--vyper", vyper.to_str().unwrap()]);
    assert!(recompiled.status.success(), "{recompiled:?}");
    assert!(record(&records, &[]).status.success());
    assert!(verified(&records));
    let lines = fs::read_to_string(&records).unwrap();
    let versions: Vec<_> = lines
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .map(|row| row["compiler_version"].clone())
        .collect();
    // The bundle states 0.4.3+commit.bff19ea2, but only the second time anybody looked.
    assert_eq!(versions, [json!(null), json!("0.4.3"), json!(null)]);
    assert!(lines.ends_with("}\n"), "{lines}");

    // Readers take a file with this name for a compressed one.
    let compressed = dir.0.join("records.ndjson.zst");
    let refused = record(compressed.to_str().unwrap(), &[]);
    assert_eq!(refused.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("leave out .zst"), "{stderr}");
    assert!(!compressed.exists());
}
