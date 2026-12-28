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

/// A factory gives every contract its own immutable, so each has another codehash.
#[test]
fn a_submission_for_one_contract_makes_those_for_its_siblings() {
    let dir = TempDir::new("siblings");
    let with_owner = |digit: &str| hex::decode(format!("{RUNTIME}{}", digit.repeat(64))).unwrap();
    let siblings = [with_owner("2"), with_owner("3")];
    let mut unrelated = with_owner("4");
    unrelated[0] = 0x60;
    let db = dir.0.join("atlas.db");
    let mut store = AtlasStore::open(&db).unwrap();
    for code in siblings.iter().chain([&unrelated, &target()]) {
        store
            .upsert_bytecode(code, None, None, "rpc", None)
            .unwrap();
    }
    drop(store);

    let mut submission: serde_json::Value = serde_json::from_str(&bundle()).unwrap();
    submission["compiled_runtime_hex"] = json!(hex::encode(target()));
    let sources = submission["sources"].clone();
    // The contract does not use this file, so it is not in the submissions for the others.
    submission["sources"]["Token2.vy"] = json!("# nobody owns this");
    submission["contract_name"] = json!("Token");
    let submission = dir.write("token.json", &submission.to_string());
    let (db, vyper) = (db.to_str().unwrap(), fake_vyper());
    let vyper = ["--vyper", vyper.to_str().unwrap()];
    let staging = dir.0.join("staging");
    let bundles = staging.join("bundles");
    let verify = |submission: &str, options: &[&str]| {
        let mut args = vec!["verify-submission", "--submission", submission, "--db", db];
        args.extend(["--siblings-out", bundles.to_str().unwrap()]);
        args.extend(options);
        run(&args)
    };
    let written = || {
        let files = fs::read_dir(&bundles).into_iter().flatten();
        let mut names: Vec<_> = files.map(|f| f.unwrap().file_name()).collect();
        names.sort();
        names
    };
    let mut codehashes = siblings.each_ref().map(|code| keccak256_hex(code));
    codehashes.sort();
    let files = codehashes.each_ref().map(|hash| format!("{hash}.json"));

    // Without a compiler the sources prove nothing.
    let out = verify(&submission, &[]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--solc or --vyper"), "{stderr}");
    // A submission that does not prove its own contract proves no other.
    let mut wrong: serde_json::Value = serde_json::from_str(&bundle()).unwrap();
    wrong["codehash"] = json!(keccak256_hex(&unrelated));
    let wrong = dir.write("wrong.json", &wrong.to_string());
    let out = verify(&wrong, &vyper);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("siblings: 0\n"), "{stdout}");
    assert!(written().is_empty());

    let out = verify(
        &submission,
        &[&vyper[..], &["--siblings-limit", "1"]].concat(),
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let expected = "siblings: 1, 1 more left out (--siblings-limit)\n";
    assert!(stdout.ends_with(expected), "{stdout}");
    assert_eq!(written(), [files[0].as_str()]);

    // The next run goes on there. Whoever has a better submission for the first one keeps it.
    let first = bundles.join(&files[0]);
    let ours = fs::read(&first).unwrap();
    fs::write(&first, "the original source").unwrap();
    let options = [&vyper[..], &["--siblings-limit", "1", "--json"]].concat();
    let out = verify(&submission, &options);
    assert!(out.status.success(), "{out:?}");
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["siblings"], json!([codehashes[1]]));
    assert_eq!(report["siblings_kept"], 1);
    assert_eq!(report["siblings_omitted"], 0);
    assert_eq!(report["tier"], "bytecode_exec_match");
    assert_eq!(written(), files.each_ref().map(String::as_str));
    assert_eq!(fs::read(&first).unwrap(), b"the original source");
    fs::write(&first, ours).unwrap();

    let out = verify(&submission, &vyper);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let expected = "siblings: 0, 2 already there and not changed (--siblings-out)\n";
    assert!(stdout.ends_with(expected), "{stdout}");
    for (file, codehash) in files.iter().zip(&codehashes) {
        let json = fs::read(bundles.join(file)).unwrap();
        let sibling: serde_json::Value = serde_json::from_slice(&json).unwrap();
        assert_eq!(sibling["codehash"], json!(codehash));
        // The bytecode in the submission is that of another contract.
        assert_eq!(sibling["compiled_runtime_hex"], "");
        assert_eq!(sibling["sources"], sources);
    }

    // The promoter accepts them without knowing where they come from.
    let path = |name: &str| dir.0.join(name).display().to_string();
    let (segments, index) = (path("segments"), path("index"));
    let mut args = vec!["dataset", "promote", "--staging", staging.to_str().unwrap()];
    args.extend([
        "--segments",
        &segments,
        "--index",
        &index,
        "--db",
        db,
        "--json",
    ]);
    args.extend(vyper);
    let out = run(&args);
    let summary: PromotionSummary = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(summary.bundles_accepted, 2, "{summary:?}");
    assert_eq!(summary.bundles_rejected, 0, "{summary:?}");
}
