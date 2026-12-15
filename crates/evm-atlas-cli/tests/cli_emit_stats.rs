use evm_store::AtlasStore;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Minimal dispatcher exposing `0x18160ddd` (`totalSupply()`) plus a `LOG1` block whose
/// topic0 is `Transfer(address,address,uint256)`.
const SAMPLE_BYTECODE_HEX: &str = concat!(
    "0x366004106026575f3560e01c806318160ddd146019576026565b34156022575f5ffd",
    "5b5f54005b5f5ffd5b7fddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523",
    "b3ef5f5fa100"
);
const TRANSFER_TOPIC: &str = "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const TEST_ADDRESS: &str = "0x1111111111111111111111111111111111111111";

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock before unix epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "evm-atlas-emit-stats-{tag}-{}-{id}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_evm-atlas")
}

fn run_in(cwd: &Path, args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(bin());
    cmd.args(args)
        .current_dir(cwd)
        .env_remove("EVM_ATLAS_SIGS_DB")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(Stdio::null());
    for (key, value) in envs {
        cmd.env(key, value);
    }
    cmd.output().expect("run evm-atlas")
}

fn stdout_str(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr_str(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn assert_success(output: &Output, context: &str) {
    assert!(
        output.status.success(),
        "{context}: expected success, status={:?}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        stdout_str(output),
        stderr_str(output)
    );
}

fn assert_failure(output: &Output, context: &str) -> String {
    assert!(
        !output.status.success(),
        "{context}: expected non-zero exit, stdout:\n{}\nstderr:\n{}",
        stdout_str(output),
        stderr_str(output)
    );
    stderr_str(output)
}

fn sample_bytes() -> Vec<u8> {
    evm_re::decode_hex_bytecode(SAMPLE_BYTECODE_HEX).expect("valid sample bytecode")
}

fn ingest_sample(db_path: &Path) -> String {
    let bytes = sample_bytes();
    let mut store = AtlasStore::open(db_path).expect("open test store");
    let analysis = store
        .upsert_bytecode(&bytes, Some(TEST_ADDRESS), Some(42), "test", None)
        .expect("upsert sample bytecode");
    assert_eq!(analysis.dispatch.functions.len(), 1);
    assert_eq!(analysis.dispatch.functions[0].selector, "0x18160ddd");
    assert_eq!(analysis.dispatch.events.len(), 1);
    assert_eq!(
        analysis.dispatch.events[0].topic0,
        format!("0x{TRANSFER_TOPIC}")
    );
    analysis.codehash
}

fn assert_line(stdout: &str, expected: &str) {
    assert!(
        stdout.lines().any(|line| line == expected),
        "missing line {expected:?} in:\n{stdout}"
    );
}

#[test]
fn emit_bytecode_stdout_and_out_file() {
    let dir = TempDir::new("emit-out");
    let stdout_run = run_in(
        dir.path(),
        &["emit", "--bytecode", SAMPLE_BYTECODE_HEX],
        &[],
    );
    assert_success(&stdout_run, "emit --bytecode stdout");
    assert!(
        stdout_run.stderr.is_empty(),
        "unexpected stderr: {}",
        stderr_str(&stdout_run)
    );
    let stdout_text = stdout_str(&stdout_run);
    assert!(stdout_text.contains("pragma solidity ^0.8.0;"));
    assert!(stdout_text.contains("function unresolved_18160ddd() external view"));
    assert!(
        stdout_text.contains(&format!(
            "// event UnknownEvent_ddf252ad (LOG1, topic0=0x{TRANSFER_TOPIC})"
        )),
        "unexpected event output:\n{stdout_text}"
    );

    let out_rel = "nested/dir/Contract.sol";
    let out_path = dir.path().join(out_rel);
    let out_run = run_in(
        dir.path(),
        &["emit", "--bytecode", SAMPLE_BYTECODE_HEX, "--out", out_rel],
        &[],
    );
    assert_success(&out_run, "emit --bytecode --out");
    assert!(
        out_run.stdout.is_empty(),
        "--out should not also write to stdout"
    );
    assert!(
        out_run.stderr.is_empty(),
        "unexpected stderr: {}",
        stderr_str(&out_run)
    );
    let file_text = std::fs::read_to_string(&out_path).expect("read emitted file");
    assert_eq!(file_text, stdout_text);
}

#[test]
fn emit_address_and_codehash_from_store() {
    let dir = TempDir::new("emit-store");
    let db_path = dir.path().join("atlas.db");
    let codehash = ingest_sample(&db_path);
    let db_arg = db_path.to_str().expect("utf-8 db path");

    let baseline_run = run_in(
        dir.path(),
        &["emit", "--bytecode", SAMPLE_BYTECODE_HEX],
        &[],
    );
    assert_success(&baseline_run, "emit baseline");
    let baseline = stdout_str(&baseline_run);

    let by_address = run_in(
        dir.path(),
        &["emit", "--db", db_arg, "--address", TEST_ADDRESS],
        &[],
    );
    assert_success(&by_address, "emit --address");
    assert_eq!(stdout_str(&by_address), baseline);

    let by_codehash = run_in(
        dir.path(),
        &["emit", "--db", db_arg, "--codehash", &codehash],
        &[],
    );
    assert_success(&by_codehash, "emit --codehash");
    assert_eq!(stdout_str(&by_codehash), baseline);

    let missing_input = run_in(dir.path(), &["emit", "--db", db_arg], &[]);
    let stderr = assert_failure(&missing_input, "emit missing input");
    assert!(
        stderr.contains("provide one of --bytecode, --address, or --codehash"),
        "unexpected stderr: {stderr}"
    );

    let unknown_address = run_in(
        dir.path(),
        &[
            "emit",
            "--db",
            db_arg,
            "--address",
            "0x000000000000000000000000000000000000dead",
        ],
        &[],
    );
    let stderr = assert_failure(&unknown_address, "emit unknown address");
    assert!(
        stderr.contains("contract not found in store"),
        "unexpected stderr: {stderr}"
    );

    let unknown_codehash = format!("0x{}", "11".repeat(32));
    let unknown_hash_run = run_in(
        dir.path(),
        &["emit", "--db", db_arg, "--codehash", &unknown_codehash],
        &[],
    );
    let stderr = assert_failure(&unknown_hash_run, "emit unknown codehash");
    assert!(
        stderr.contains("contract not found in store"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn emit_no_sigs_and_sigs_db_fallback() {
    let dir = TempDir::new("emit-sigs");
    let baseline_run = run_in(
        dir.path(),
        &["emit", "--bytecode", SAMPLE_BYTECODE_HEX],
        &[],
    );
    assert_success(&baseline_run, "emit baseline");
    let baseline = stdout_str(&baseline_run);

    let corrupt = dir.path().join("corrupt.redb");
    std::fs::write(&corrupt, b"not a redb database").expect("write corrupt file");
    let corrupt_arg = corrupt.to_str().expect("utf-8 corrupt path");
    let missing = dir.path().join("missing.redb");
    let missing_arg = missing.to_str().expect("utf-8 missing path");

    // A missing or unreadable signature DB degrades gracefully to unsigned output.
    let missing_run = run_in(
        dir.path(),
        &[
            "emit",
            "--bytecode",
            SAMPLE_BYTECODE_HEX,
            "--sigs-db",
            missing_arg,
        ],
        &[],
    );
    assert_success(&missing_run, "emit --sigs-db missing");
    assert_eq!(stdout_str(&missing_run), baseline);

    let corrupt_run = run_in(
        dir.path(),
        &[
            "emit",
            "--bytecode",
            SAMPLE_BYTECODE_HEX,
            "--sigs-db",
            corrupt_arg,
        ],
        &[],
    );
    assert_success(&corrupt_run, "emit --sigs-db corrupt");
    assert_eq!(stdout_str(&corrupt_run), baseline);

    let env_run = run_in(
        dir.path(),
        &["emit", "--bytecode", SAMPLE_BYTECODE_HEX],
        &[("EVM_ATLAS_SIGS_DB", corrupt_arg)],
    );
    assert_success(&env_run, "emit EVM_ATLAS_SIGS_DB corrupt");
    assert_eq!(stdout_str(&env_run), baseline);

    let env_missing_run = run_in(
        dir.path(),
        &["emit", "--bytecode", SAMPLE_BYTECODE_HEX],
        &[("EVM_ATLAS_SIGS_DB", missing_arg)],
    );
    assert_success(&env_missing_run, "emit EVM_ATLAS_SIGS_DB missing");
    assert_eq!(stdout_str(&env_missing_run), baseline);

    // --no-sigs ignores both --sigs-db and EVM_ATLAS_SIGS_DB.
    let no_sigs_run = run_in(
        dir.path(),
        &[
            "emit",
            "--bytecode",
            SAMPLE_BYTECODE_HEX,
            "--no-sigs",
            "--sigs-db",
            corrupt_arg,
        ],
        &[("EVM_ATLAS_SIGS_DB", corrupt_arg)],
    );
    assert_success(&no_sigs_run, "emit --no-sigs with env and flag");
    assert_eq!(stdout_str(&no_sigs_run), baseline);
    assert!(
        no_sigs_run.stderr.is_empty(),
        "unexpected stderr: {}",
        stderr_str(&no_sigs_run)
    );
}

#[test]
fn stats_default_json_and_summary() {
    let dir = TempDir::new("stats");

    let empty_db = dir.path().join("empty").join("atlas.db");
    let empty_db_arg = empty_db.to_str().expect("utf-8 empty db path");
    let empty_run = run_in(dir.path(), &["stats", "--db", empty_db_arg], &[]);
    assert_success(&empty_run, "stats empty default JSON");
    assert!(empty_db.exists());
    let empty_json: Value =
        serde_json::from_slice(&empty_run.stdout).expect("empty stats output is JSON");
    for field in [
        "unique_bytecodes",
        "total_addresses",
        "total_selector_rows",
        "unique_selectors",
        "total_event_rows",
        "verified_ground_truth_count",
        "raw_bytecode_bytes",
        "compressed_bytecode_bytes",
    ] {
        assert_eq!(empty_json[field].as_u64(), Some(0), "empty {field}");
    }
    assert_eq!(empty_json.as_object().expect("json object").len(), 8);

    let populated_db = dir.path().join("populated").join("atlas.db");
    ingest_sample(&populated_db);
    let populated_db_arg = populated_db.to_str().expect("utf-8 populated db path");
    let json_run = run_in(dir.path(), &["stats", "--db", populated_db_arg], &[]);
    assert_success(&json_run, "stats populated default JSON");
    assert!(json_run.stderr.is_empty());
    let json: Value =
        serde_json::from_slice(&json_run.stdout).expect("populated stats output is JSON");
    assert_eq!(json["unique_bytecodes"].as_u64(), Some(1));
    assert_eq!(json["total_addresses"].as_u64(), Some(1));
    assert_eq!(json["total_selector_rows"].as_u64(), Some(1));
    assert_eq!(json["unique_selectors"].as_u64(), Some(1));
    assert_eq!(json["total_event_rows"].as_u64(), Some(1));
    assert_eq!(json["verified_ground_truth_count"].as_u64(), Some(0));
    assert_eq!(
        json["raw_bytecode_bytes"].as_u64(),
        Some(sample_bytes().len() as u64)
    );
    let compressed = json["compressed_bytecode_bytes"]
        .as_u64()
        .expect("compressed bytes");
    assert!(compressed > 0);

    let summary_run = run_in(
        dir.path(),
        &["stats", "--db", populated_db_arg, "--summary"],
        &[],
    );
    assert_success(&summary_run, "stats --summary");
    assert!(summary_run.stderr.is_empty());
    let summary = stdout_str(&summary_run);
    assert!(!summary.trim_start().starts_with('{'));
    assert!(summary.starts_with("evm-atlas store summary\n"));
    assert_eq!(summary.lines().count(), 9);
    assert_line(&summary, "unique_bytecodes: 1");
    assert_line(&summary, "total_addresses: 1");
    assert_line(&summary, "total_selector_rows: 1");
    assert_line(&summary, "unique_selectors: 1");
    assert_line(&summary, "total_event_rows: 1");
    assert_line(&summary, "verified_ground_truth_count: 0");
    assert_line(
        &summary,
        &format!("raw_bytecode_bytes: {}", sample_bytes().len()),
    );
    assert_line(
        &summary,
        &format!("compressed_bytecode_bytes: {compressed}"),
    );

    let summary_again = run_in(
        dir.path(),
        &["stats", "--db", populated_db_arg, "--summary"],
        &[],
    );
    assert_success(&summary_again, "stats --summary repeat");
    assert_eq!(stdout_str(&summary_again), summary);

    let empty_summary_run = run_in(
        dir.path(),
        &["stats", "--db", empty_db_arg, "--summary"],
        &[],
    );
    assert_success(&empty_summary_run, "stats --summary empty");
    let empty_summary = stdout_str(&empty_summary_run);
    assert_eq!(empty_summary.lines().count(), 9);
    for field in [
        "unique_bytecodes",
        "total_addresses",
        "total_selector_rows",
        "unique_selectors",
        "total_event_rows",
        "verified_ground_truth_count",
        "raw_bytecode_bytes",
        "compressed_bytecode_bytes",
    ] {
        assert_line(&empty_summary, &format!("{field}: 0"));
    }
}
