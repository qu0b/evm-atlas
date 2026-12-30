use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Minimal hand-crafted Solidity-style dispatcher exposing `0x18160ddd` (totalSupply()).
const SAMPLE_SELECTOR_BYTECODE: &str =
    "0x366004106026575f3560e01c806318160ddd146019576026565b34156022575f5ffd5b5f54005b5f5ffd";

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
            "evm-atlas-cli-{tag}-{}-{id}-{nanos}",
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

fn run_in(cwd: &Path, args: &[&str], stdin_data: Option<&[u8]>) -> Output {
    let mut cmd = Command::new(bin());
    cmd.args(args)
        .current_dir(cwd)
        // The names in a developer's own signature database must not change the output.
        .env_remove("EVM_ATLAS_SIGS_DB")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(if stdin_data.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });
    let mut child = cmd.spawn().expect("spawn evm-atlas");
    if let Some(data) = stdin_data {
        let mut pipe = child.stdin.take().expect("piped stdin");
        pipe.write_all(data).expect("write stdin");
    }
    child.wait_with_output().expect("wait for evm-atlas")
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

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn metadata_bytecode() -> String {
    let mut code = vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x00];
    let mut cbor = Vec::new();
    cbor.push(0xa2);
    cbor.extend_from_slice(&[0x64, b'i', b'p', b'f', b's']);
    cbor.extend_from_slice(&[0x58, 0x22]);
    cbor.extend_from_slice(&[0x12; 34]);
    cbor.extend_from_slice(&[0x64, b's', b'o', b'l', b'c']);
    cbor.extend_from_slice(&[0x43, 0x00, 0x08, 0x14]);
    let cbor_len = cbor.len() as u16;
    code.extend_from_slice(&cbor);
    code.extend_from_slice(&cbor_len.to_be_bytes());
    format!("0x{}", hex_encode(&code))
}

#[test]
fn analyze_accepts_inline_file_and_stdin_bytecode() {
    let dir = TempDir::new("analyze");
    let hex = "0x6080604052600035";

    let inline = run_in(dir.path(), &["analyze", hex], None);
    assert_success(&inline, "analyze inline");
    let inline_json: Value =
        serde_json::from_slice(&inline.stdout).expect("analyze inline output is JSON");
    let inline_codehash = inline_json["codehash"]
        .as_str()
        .expect("codehash string")
        .to_string();
    assert!(inline_codehash.starts_with("0x"));
    assert_eq!(inline_codehash.len(), 66);
    assert_eq!(inline_json["raw_len"].as_u64(), Some(8));

    let file = dir.path().join("runtime.hex");
    std::fs::write(&file, format!("{hex}\n")).expect("write bytecode file");
    let file_arg = format!("@{}", file.display());
    let from_file = run_in(dir.path(), &["analyze", &file_arg], None);
    assert_success(&from_file, "analyze @file");
    let file_json: Value =
        serde_json::from_slice(&from_file.stdout).expect("analyze @file output is JSON");
    assert_eq!(
        file_json["codehash"].as_str(),
        Some(inline_codehash.as_str())
    );

    let from_stdin = run_in(
        dir.path(),
        &["analyze", "-"],
        Some(format!("{hex}\n").as_bytes()),
    );
    assert_success(&from_stdin, "analyze stdin");
    let stdin_json: Value =
        serde_json::from_slice(&from_stdin.stdout).expect("analyze stdin output is JSON");
    assert_eq!(
        stdin_json["codehash"].as_str(),
        Some(inline_codehash.as_str())
    );

    let bad_hex = run_in(dir.path(), &["analyze", "0xzzzz"], None);
    let stderr = assert_failure(&bad_hex, "analyze bad hex");
    assert!(
        stderr.contains("invalid hex bytecode"),
        "unexpected stderr: {stderr}"
    );

    let missing = dir.path().join("does-not-exist.hex");
    let missing_arg = format!("@{}", missing.display());
    let missing_out = run_in(dir.path(), &["analyze", &missing_arg], None);
    let stderr = assert_failure(&missing_out, "analyze missing @file");
    assert!(
        stderr.contains("failed to read"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn bytecode_input_edge_cases_are_handled_cleanly() {
    let dir = TempDir::new("inputs");
    let empty_file = dir.path().join("empty.hex");
    std::fs::write(&empty_file, "").expect("write empty file");
    let ws_file = dir.path().join("whitespace.hex");
    std::fs::write(&ws_file, " \n\t\n").expect("write whitespace file");
    let odd_file = dir.path().join("odd.hex");
    std::fs::write(&odd_file, "0x123\n").expect("write odd file");
    let bad_utf8_file = dir.path().join("invalid-utf8.hex");
    std::fs::write(&bad_utf8_file, [0xff, 0xfe, 0x80]).expect("write invalid utf8 file");
    let common_empty_arg = format!("@{}", empty_file.display());
    let common_ws_arg = format!("@{}", ws_file.display());

    let assert_empty_analysis = |output: &Output, context: &str| {
        assert_success(output, context);
        let json: Value =
            serde_json::from_slice(&output.stdout).expect("empty analysis output is JSON");
        assert_eq!(json["raw_len"].as_u64(), Some(0), "{context}");
        assert_eq!(json["instruction_count"].as_u64(), Some(0), "{context}");
    };

    assert_empty_analysis(
        &run_in(dir.path(), &["analyze", "0x"], None),
        "analyze empty 0x literal",
    );
    assert_empty_analysis(
        &run_in(dir.path(), &["analyze", &common_empty_arg], None),
        "analyze empty @file",
    );
    assert_empty_analysis(
        &run_in(dir.path(), &["analyze", &common_ws_arg], None),
        "analyze whitespace-only @file",
    );
    assert_empty_analysis(
        &run_in(dir.path(), &["analyze", "-"], Some(b"")),
        "analyze empty stdin",
    );
    assert_empty_analysis(
        &run_in(dir.path(), &["analyze", "-"], Some(b" \n\t")),
        "analyze whitespace-only stdin",
    );

    for args in [
        vec!["disasm", "0x"],
        vec!["disasm", &common_empty_arg],
        vec!["disasm", &common_ws_arg],
    ] {
        let output = run_in(dir.path(), &args, None);
        assert_success(&output, &format!("disasm {args:?}"));
        assert_eq!(stdout_str(&output), "", "disasm {args:?}");
    }
    let empty_stdin = run_in(dir.path(), &["disasm", "-"], Some(b""));
    assert_success(&empty_stdin, "disasm empty stdin");
    assert_eq!(stdout_str(&empty_stdin), "");

    let odd_arg = format!("@{}", odd_file.display());
    for (context, args) in [
        ("analyze odd literal", vec!["analyze", "0x123"]),
        ("disasm odd literal", vec!["disasm", "abc"]),
        ("analyze odd @file", vec!["analyze", &odd_arg]),
    ] {
        let output = run_in(dir.path(), &args, None);
        let stderr = assert_failure(&output, context);
        assert!(
            stderr.contains("invalid hex bytecode"),
            "{context}: unexpected stderr: {stderr}"
        );
    }

    let bad_utf8_arg = format!("@{}", bad_utf8_file.display());
    let bad_utf8_file_out = run_in(dir.path(), &["analyze", &bad_utf8_arg], None);
    let stderr = assert_failure(&bad_utf8_file_out, "analyze invalid utf8 @file");
    assert!(
        stderr.contains("failed to read"),
        "unexpected stderr: {stderr}"
    );
    assert!(stderr.contains("UTF-8"), "unexpected stderr: {stderr}");

    let bad_utf8_stdin = run_in(dir.path(), &["analyze", "-"], Some(&[0xff, 0xfe, 0x80]));
    let stderr = assert_failure(&bad_utf8_stdin, "analyze invalid utf8 stdin");
    assert!(
        stderr.contains("failed to read bytecode from stdin"),
        "unexpected stderr: {stderr}"
    );
    assert!(stderr.contains("UTF-8"), "unexpected stderr: {stderr}");

    for args in [vec!["analyze", "@"], vec!["disasm", "@"]] {
        let output = run_in(dir.path(), &args, None);
        let stderr = assert_failure(&output, &format!("empty file arg {args:?}"));
        assert!(
            stderr.contains("empty path after '@'"),
            "unexpected stderr: {stderr}"
        );
    }
}

#[test]
fn disasm_supports_files_limits_blocks_and_metadata() {
    let dir = TempDir::new("disasm");
    let code = "0x60806040525b600000";

    let inline = run_in(dir.path(), &["disasm", code], None);
    assert_success(&inline, "disasm inline");
    let inline_stdout = stdout_str(&inline);
    assert!(inline_stdout.contains("0x0000: PUSH1 0x80"));
    assert!(inline_stdout.contains("0x0005: JUMPDEST"));
    assert_eq!(inline_stdout.lines().count(), 6);
    assert!(stderr_str(&inline).is_empty());

    let limited = run_in(dir.path(), &["disasm", code, "--limit", "2"], None);
    assert_success(&limited, "disasm --limit");
    assert_eq!(stdout_str(&limited).lines().count(), 2);

    let blocks = run_in(dir.path(), &["disasm", code, "--blocks"], None);
    assert_success(&blocks, "disasm --blocks");
    let blocks_stdout = stdout_str(&blocks);
    assert!(
        blocks_stdout.contains("; --- block 0x0000..0x0005 edges=[0x0005:Fallthrough] ---"),
        "missing first block header:\n{blocks_stdout}"
    );
    assert!(
        blocks_stdout.contains("; --- block 0x0005..0x0009 edges=[] ---"),
        "missing second block header:\n{blocks_stdout}"
    );
    assert!(blocks_stdout.contains("0x0000: PUSH1 0x80"));
    assert!(blocks_stdout.contains("0x0005: JUMPDEST"));

    let code_file = dir.path().join("code.hex");
    std::fs::write(&code_file, format!("{code}\n")).expect("write code file");
    let code_arg = format!("@{}", code_file.display());
    let from_file = run_in(dir.path(), &["disasm", &code_arg], None);
    assert_success(&from_file, "disasm @file");
    assert_eq!(stdout_str(&from_file), inline_stdout);

    let from_stdin = run_in(
        dir.path(),
        &["disasm", "-"],
        Some(format!("{code}\n").as_bytes()),
    );
    assert_success(&from_stdin, "disasm stdin");
    assert_eq!(stdout_str(&from_stdin), inline_stdout);

    let meta_hex = metadata_bytecode();
    let meta = run_in(dir.path(), &["disasm", &meta_hex], None);
    assert_success(&meta, "disasm metadata");
    let meta_stdout = stdout_str(&meta);
    let meta_stderr = stderr_str(&meta);
    assert!(
        meta_stderr.contains("stripped 53 bytes of metadata"),
        "unexpected metadata stderr: {meta_stderr}"
    );
    assert!(
        meta_stderr.contains("compiler=Some(\"solc\")"),
        "unexpected metadata stderr: {meta_stderr}"
    );
    assert!(
        meta_stderr.contains("version=Some(\"0.8.20\")"),
        "unexpected metadata stderr: {meta_stderr}"
    );
    assert_eq!(meta_stdout.lines().count(), 4);
    assert!(meta_stdout.contains("0x0005: STOP"));
    assert!(!meta_stdout.contains("a264697066"));
    assert!(!meta_stdout.contains("stripped"));
    assert!(!meta_stderr.contains("0x0005: STOP"));

    // Closing the reader early (like `| head -n 5`) must not panic or fail the process.
    let big_file = dir.path().join("big.hex");
    std::fs::write(&big_file, format!("0x{}\n", "00".repeat(20_000)))
        .expect("write big bytecode file");
    let big_arg = format!("@{}", big_file.display());
    let run_with_closed_head = |extra_args: &[&str]| {
        let mut args = vec!["disasm", big_arg.as_str()];
        args.extend_from_slice(extra_args);
        let mut child = Command::new(bin())
            .args(&args)
            .current_dir(dir.path())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn evm-atlas for broken pipe");
        let mut stdout = BufReader::new(child.stdout.take().expect("piped stdout"));
        let mut head = Vec::new();
        for _ in 0..5 {
            let mut line = String::new();
            let n = stdout.read_line(&mut line).expect("read disasm line");
            assert!(n > 0, "disasm exited before emitting 5 lines");
            head.push(line);
        }
        drop(stdout);
        let output = child
            .wait_with_output()
            .expect("wait for evm-atlas broken pipe");
        assert_success(&output, "disasm broken pipe");
        assert_eq!(head.len(), 5);
        assert!(
            stderr_str(&output).is_empty(),
            "unexpected stderr: {}",
            stderr_str(&output)
        );
    };
    run_with_closed_head(&[]);
    run_with_closed_head(&["--blocks"]);
}

#[test]
fn disasm_edge_cases_for_limits_blocks_and_dynamic_jumps() {
    let dir = TempDir::new("disasm-edge");
    let code = "0x60806040525b600000";

    let single = run_in(dir.path(), &["disasm", "00"], None);
    assert_success(&single, "disasm single instruction");
    assert_eq!(stdout_str(&single), "0x0000: STOP\n");
    let single_blocks = run_in(dir.path(), &["disasm", "00", "--blocks"], None);
    assert_success(&single_blocks, "disasm single instruction --blocks");
    assert_eq!(
        stdout_str(&single_blocks),
        "; --- block 0x0000..0x0001 edges=[] ---\n0x0000: STOP\n"
    );

    for extra in [vec!["--limit", "0"], vec!["--blocks", "--limit", "0"]] {
        let mut args = vec!["disasm", code];
        args.extend_from_slice(&extra);
        let output = run_in(dir.path(), &args, None);
        assert_success(&output, &format!("disasm {extra:?}"));
        assert_eq!(stdout_str(&output), "", "disasm {extra:?}");
    }

    let one = run_in(dir.path(), &["disasm", code, "--limit", "1"], None);
    assert_success(&one, "disasm --limit 1");
    assert_eq!(stdout_str(&one), "0x0000: PUSH1 0x80\n");
    let one_blocks = run_in(
        dir.path(),
        &["disasm", code, "--blocks", "--limit", "1"],
        None,
    );
    assert_success(&one_blocks, "disasm --blocks --limit 1");
    assert_eq!(
        stdout_str(&one_blocks),
        "; --- block 0x0000..0x0005 edges=[0x0005:Fallthrough] ---\n0x0000: PUSH1 0x80\n"
    );

    let dynamic = "0x3556";
    let dynamic_analysis = run_in(dir.path(), &["analyze", dynamic], None);
    assert_success(&dynamic_analysis, "analyze dynamic jump");
    let json: Value = serde_json::from_slice(&dynamic_analysis.stdout).expect("analysis JSON");
    assert_eq!(json["dynamic_jump_block_count"].as_u64(), Some(1));

    let dynamic_blocks = run_in(dir.path(), &["disasm", dynamic, "--blocks"], None);
    assert_success(&dynamic_blocks, "disasm dynamic jump");
    assert_eq!(
        stdout_str(&dynamic_blocks),
        "; --- block 0x0000..0x0002 edges=[] ---\n0x0000: CALLDATALOAD\n0x0001: JUMP\n"
    );
}

#[test]
fn emit_bytecode_prints_solidity_skeleton() {
    let dir = TempDir::new("emit");
    let output = run_in(
        dir.path(),
        &["emit", "--bytecode", SAMPLE_SELECTOR_BYTECODE, "--no-sigs"],
        None,
    );
    assert_success(&output, "emit --bytecode");
    let stdout = stdout_str(&output);
    assert!(stdout.starts_with("// SPDX-License-Identifier: UNLICENSED\n"));
    assert!(stdout.contains("pragma solidity ^0.8.0;"));
    assert!(stdout.contains("contract Contract_"));
    assert!(stdout.contains("// --- Recovered External Functions ---"));
    assert!(stdout.contains("unresolved_18160ddd"));
}

#[test]
fn offline_store_round_trip() {
    let dir = TempDir::new("store");
    let db = dir.path().join("atlas.db");
    let db_str = db.to_str().expect("utf-8 db path").to_string();
    let jsonl = dir.path().join("contracts.jsonl");

    let row1 = format!(
        "{{\"address\":\"0x1111111111111111111111111111111111111111\",\"bytecode\":\"{SAMPLE_SELECTOR_BYTECODE}\",\"block_number\":100}}"
    );
    let row2 = format!(
        "{{\"address\":\"0x2222222222222222222222222222222222222222\",\"bytecode\":\"{SAMPLE_SELECTOR_BYTECODE}\",\"block_number\":101}}"
    );
    std::fs::write(&jsonl, format!("{row1}\n{row2}\n")).expect("write jsonl");
    let jsonl_str = jsonl.to_str().expect("utf-8 jsonl path");

    let ingest = run_in(
        dir.path(),
        &["ingest-jsonl", jsonl_str, "--db", &db_str],
        None,
    );
    assert_success(&ingest, "ingest-jsonl");
    let ingest_stdout = stdout_str(&ingest);
    assert!(ingest_stdout.contains("Ingested 2 rows"));
    assert!(
        ingest_stdout.contains("1 unique bytecodes across 2 addresses"),
        "unexpected ingest output: {ingest_stdout}"
    );

    // The same rows of another chain need another database.
    let other_db = dir.path().join("chain-10.db");
    let other_db = other_db.to_str().expect("utf-8 db path");
    for (db, success) in [(db_str.as_str(), false), (other_db, true)] {
        let args = ["ingest-jsonl", jsonl_str, "--chain-id", "10", "--db", db];
        let ingest = run_in(dir.path(), &args, None);
        assert_eq!(ingest.status.success(), success, "{db}");
        let args = ["progress", "show", "--json", "--db", db];
        let shown: Value = serde_json::from_slice(&run_in(dir.path(), &args, None).stdout)
            .expect("the report is JSON");
        assert_eq!(shown["chain_id"], if success { 10 } else { 1 });
        assert_eq!(shown["totals"]["total_addresses"], 2);
    }

    let stats = run_in(dir.path(), &["stats", "--db", &db_str], None);
    assert_success(&stats, "stats");
    let stats_json: Value = serde_json::from_slice(&stats.stdout).expect("stats output is JSON");
    assert_eq!(stats_json["unique_bytecodes"].as_u64(), Some(1));
    assert_eq!(stats_json["total_addresses"].as_u64(), Some(2));
    assert_eq!(stats_json["total_selector_rows"].as_u64(), Some(1));
    assert_eq!(stats_json["unique_selectors"].as_u64(), Some(1));
    assert_eq!(stats_json["total_event_rows"].as_u64(), Some(0));
    assert_eq!(stats_json["verified_ground_truth_count"].as_u64(), Some(0));
    assert!(stats_json["raw_bytecode_bytes"].as_u64().unwrap_or(0) > 0);
    assert!(
        stats_json["compressed_bytecode_bytes"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );

    let analyze = run_in(dir.path(), &["analyze", SAMPLE_SELECTOR_BYTECODE], None);
    assert_success(&analyze, "analyze sample");
    let analysis: Value = serde_json::from_slice(&analyze.stdout).expect("analysis JSON");
    let codehash = analysis["codehash"]
        .as_str()
        .expect("codehash string")
        .to_string();
    assert_eq!(
        analysis["dispatch"]["functions"][0]["selector"].as_str(),
        Some("0x18160ddd")
    );

    for selector in ["0x18160ddd", "18160ddd", "0x18160DDD", " 0X18160DDD "] {
        let query = run_in(
            dir.path(),
            &["query-selector", selector, "--db", &db_str],
            None,
        );
        assert_success(&query, &format!("query-selector {selector:?}"));
        let query_stdout = stdout_str(&query);
        let lines: Vec<&str> = query_stdout.lines().collect();
        assert_eq!(lines.len(), 1, "unexpected query output: {query_stdout}");
        let (found_codehash, address) = lines[0].split_once('\t').expect("tab-separated row");
        assert_eq!(found_codehash, codehash);
        assert!(
            address == "0x1111111111111111111111111111111111111111"
                || address == "0x2222222222222222222222222222222222222222",
            "unexpected address: {address}"
        );
    }

    for bad_selector in ["0x1234", "zzzzzzzz", "0x18160ddd00"] {
        let query = run_in(
            dir.path(),
            &["query-selector", bad_selector, "--db", &db_str],
            None,
        );
        let stderr = assert_failure(&query, &format!("query-selector invalid {bad_selector}"));
        assert!(
            stderr.contains("invalid 4-byte selector"),
            "unexpected stderr: {stderr}"
        );
    }

    let zero_limit = run_in(
        dir.path(),
        &[
            "query-selector",
            "0x18160ddd",
            "--db",
            &db_str,
            "--limit",
            "0",
        ],
        None,
    );
    assert_success(&zero_limit, "query-selector --limit 0");
    let warning = stderr_str(&zero_limit);
    assert!(warning.contains("more than 0 contracts"), "{warning}");
    assert_eq!(stdout_str(&zero_limit), "");

    let one_limit = run_in(
        dir.path(),
        &[
            "query-selector",
            "0x18160ddd",
            "--db",
            &db_str,
            "--limit",
            "1",
        ],
        None,
    );
    assert_success(&one_limit, "query-selector --limit 1");
    assert_eq!(stdout_str(&one_limit).lines().count(), 1);
    assert_eq!(stderr_str(&one_limit), "", "the list is complete");

    let unknown_selector = run_in(
        dir.path(),
        &["query-selector", "0xdeadbeef", "--db", &db_str],
        None,
    );
    assert_success(&unknown_selector, "query-selector unknown selector");
    assert_eq!(stdout_str(&unknown_selector), "");

    let inline_disasm = run_in(dir.path(), &["disasm", SAMPLE_SELECTOR_BYTECODE], None);
    assert_success(&inline_disasm, "disasm inline sample");
    assert!(!stdout_str(&inline_disasm).is_empty());

    let by_address = run_in(
        dir.path(),
        &[
            "disasm",
            "--address",
            "0x1111111111111111111111111111111111111111",
            "--db",
            &db_str,
        ],
        None,
    );
    assert_success(&by_address, "disasm --address");
    assert_eq!(stdout_str(&by_address), stdout_str(&inline_disasm));

    let by_codehash = run_in(
        dir.path(),
        &["disasm", "--codehash", &codehash, "--db", &db_str],
        None,
    );
    assert_success(&by_codehash, "disasm --codehash");
    assert_eq!(stdout_str(&by_codehash), stdout_str(&inline_disasm));

    let missing_address = run_in(
        dir.path(),
        &[
            "disasm",
            "--address",
            "0x3333333333333333333333333333333333333333",
            "--db",
            &db_str,
        ],
        None,
    );
    let stderr = assert_failure(&missing_address, "disasm missing address");
    assert!(
        stderr.contains(
            "contract not found in store for address 0x3333333333333333333333333333333333333333"
        ),
        "unexpected stderr: {stderr}"
    );
    let missing_codehash = run_in(
        dir.path(),
        &["disasm", "--codehash", "0xdeadbeef", "--db", &db_str],
        None,
    );
    let stderr = assert_failure(&missing_codehash, "disasm missing codehash");
    assert!(
        stderr.contains("contract not found in store for codehash 0xdeadbeef"),
        "unexpected stderr: {stderr}"
    );
    let no_source = run_in(dir.path(), &["disasm", "--db", &db_str], None);
    let stderr = assert_failure(&no_source, "disasm without source");
    assert!(
        stderr.contains("provide bytecode, --address, or --codehash"),
        "unexpected stderr: {stderr}"
    );

    let emit = run_in(
        dir.path(),
        &[
            "emit",
            "--codehash",
            &codehash,
            "--db",
            &db_str,
            "--no-sigs",
        ],
        None,
    );
    assert_success(&emit, "emit --codehash");
    let emit_stdout = stdout_str(&emit);
    assert!(emit_stdout.contains("// SPDX-License-Identifier: UNLICENSED"));
    assert!(emit_stdout.contains(&codehash));
    assert!(emit_stdout.contains("unresolved_18160ddd"));

    let reanalyze = run_in(dir.path(), &["reanalyze", "--db", &db_str], None);
    assert_success(&reanalyze, "reanalyze");
    let reanalyze_stdout = stdout_str(&reanalyze);
    assert!(reanalyze_stdout.contains("Re-analyzing 1 unique bytecodes"));
    assert!(reanalyze_stdout.contains("Done."));

    let stats_after = run_in(dir.path(), &["stats", "--db", &db_str], None);
    assert_success(&stats_after, "stats after reanalyze");
    let stats_after_json: Value =
        serde_json::from_slice(&stats_after.stdout).expect("stats output is JSON");
    assert_eq!(stats_after_json["unique_bytecodes"].as_u64(), Some(1));
    assert_eq!(stats_after_json["total_addresses"].as_u64(), Some(2));
    assert_eq!(stats_after_json["unique_selectors"].as_u64(), Some(1));
}

#[test]
fn ingest_jsonl_counts_and_stores_every_batch() {
    // More rows than are written at once, with one contract for each two addresses.
    const ROWS: usize = 2 * 1024 + 3;
    let dir = TempDir::new("batches");
    let mut lines = vec![String::new(), "  ".to_string()];
    for n in 0..ROWS {
        let code = format!("60{:02x}60{:02x}00", (n / 2) >> 8, (n / 2) & 0xff);
        lines.push(format!(
            r#"{{"address":"0x{n:040x}","bytecode":"0x{code}"}}"#
        ));
    }
    lines.insert(1000, r#"{"address":null,"bytecode":"0x"}"#.to_string());
    lines.push(r#"{"bytecode":""}"#.to_string());
    std::fs::write(dir.path().join("rows.jsonl"), lines.join("\n")).unwrap();

    // The second time, everything is there already.
    for _ in 0..2 {
        let args = ["ingest-jsonl", "rows.jsonl", "--db", "atlas.db"];
        let ingest = run_in(dir.path(), &args, None);
        assert_success(&ingest, "ingest-jsonl");
        let shown = stdout_str(&ingest);
        let counted = format!("Ingested {ROWS} rows (2 empty skipped)");
        assert!(shown.starts_with(&counted), "{shown}");
        let stored = format!(
            " Store now has {} unique bytecodes across {ROWS} addresses.\n",
            ROWS.div_ceil(2)
        );
        assert!(shown.ends_with(&stored), "{shown}");
    }
}

/// Dumps name the chain and the hash of the code as well. If these do not fit, the code would be
/// stored for a contract that has another one.
#[test]
fn ingest_jsonl_refuses_rows_that_contradict_themselves() {
    let dir = TempDir::new("contradictions");
    let code = "0x6001600055";
    let analyze = run_in(dir.path(), &["analyze", code], None);
    let analysis: Value = serde_json::from_slice(&analyze.stdout).unwrap();
    let codehash = analysis["codehash"].as_str().unwrap().to_string();
    assert!(codehash.starts_with("0x7efcce47"));
    let upper = codehash[2..].to_uppercase();
    let row = |more: &str| {
        let address = "11".repeat(20);
        format!(r#"{{"address":"0x{address}","bytecode":"{code}"{more}}}"#)
    };
    let mut n = 0;
    let mut ingest = |lines: &str, args: &[&str]| {
        n += 1;
        std::fs::write(dir.path().join("rows.jsonl"), lines).unwrap();
        let db = format!("{n}.db");
        let output = run_in(
            dir.path(),
            &[&["ingest-jsonl", "rows.jsonl", "--db", &db], args].concat(),
            None,
        );
        let store = evm_store::AtlasStore::open_existing(&dir.path().join(&db)).unwrap();
        let stored = store.code_at(&"11".repeat(20)).unwrap();
        (output, stored)
    };

    for (more, args, block) in [
        ("", &[][..], None),
        (
            r#","codehash":null,"chain_id":null,"block_number":null"#,
            &[],
            None,
        ),
        (&format!(r#","codehash":"{codehash}""#), &[], None),
        (&format!(r#","codehash":"{upper}""#), &[], None),
        (r#","chain_id":1,"block_number":7"#, &[], Some(7)),
        // As BigQuery exports integers, and as nodes write them.
        (r#","chain_id":"1","block_number":"7""#, &[], Some(7)),
        (
            r#","chain_id":"0xa","block_number":"0x7""#,
            &["--chain-id", "10"],
            Some(7),
        ),
    ] {
        let (output, stored) = ingest(&row(more), args);
        assert_success(&output, more);
        assert_eq!(stored, Some((codehash.clone(), block)), "{more}");
    }

    let other = format!(r#","codehash":"0x{}""#, "22".repeat(32));
    for (more, args, message) in [
        (
            other.as_str(),
            &[][..],
            "but its bytecode hashes to 0x7efcce47",
        ),
        (r#","codehash":"""#, &[], "but its bytecode hashes to"),
        (r#","chain_id":10"#, &[], "about chain 10, not chain 1;"),
        (r#","chain_id":"10""#, &[], "about chain 10, not chain 1;"),
        (
            r#","chain_id":1"#,
            &["--chain-id", "10"],
            "about chain 1, not chain 10;",
        ),
        (
            r#","chain_id":"mainnet""#,
            &[],
            "\"mainnet\" is not a whole number",
        ),
        (
            r#","block_number":"-7""#,
            &[],
            "\"-7\" is not a whole number",
        ),
        (r#","block_number":7.5"#, &[], "expected a whole number"),
    ] {
        // Behind a row without code, which has nothing to compare, and an empty line.
        let empty = format!(r#"{{"bytecode":"0x"{other}}}"#);
        let lines = format!("{empty}\n\n{}\n", row(more));
        let (output, stored) = ingest(&lines, args);
        let stderr = assert_failure(&output, more);
        assert!(stderr.contains("invalid row on line 3"), "{stderr}");
        assert!(stderr.contains(message), "{more}: {stderr}");
        assert_eq!(stored, None, "{more}");
    }
}

/// `dataset promote` takes no larger ones, so this must not tell a contributor that one is fine.
#[test]
fn verify_submission_has_the_size_limit_of_a_promotion() {
    const LIMIT: u64 = 16 << 20;
    let dir = TempDir::new("large-bundle");
    let bundle = std::fs::File::create(dir.path().join("bundle.json")).unwrap();
    for (len, message) in [
        (LIMIT, "invalid SubmissionBundle JSON"),
        (LIMIT + 1, "bundle is larger than 16777216 bytes"),
        (1 << 40, "bundle is larger than 16777216 bytes"),
    ] {
        // Holes in the file: it takes no space.
        bundle.set_len(len).unwrap();
        let args = ["verify-submission", "--submission", "bundle.json"];
        let output = run_in(
            dir.path(),
            &[&args[..], &["--bytecode", "0x00"]].concat(),
            None,
        );
        let stderr = assert_failure(&output, message);
        assert!(stderr.contains(message), "{len}: {stderr}");
    }
}

#[test]
fn query_selector_handles_empty_db_and_malformed_input() {
    let dir = TempDir::new("query-empty");
    let db = dir.path().join("nested").join("atlas.db");
    let db_str = db.to_str().expect("utf-8 db path");

    for selector in ["0xa9059cbb", "a9059cbb", "0XA9059CBB"] {
        let output = run_in(
            dir.path(),
            &["query-selector", selector, "--db", db_str],
            None,
        );
        assert_success(&output, &format!("query-selector empty db {selector:?}"));
        assert_eq!(stdout_str(&output), "");
    }
    assert!(db.exists(), "query-selector should open/create the store");

    let bad_db = dir.path().join("bad-selector.db");
    let bad_db_str = bad_db.to_str().expect("utf-8 db path");
    for bad_selector in ["nothex", "0x1234", ""] {
        let output = run_in(
            dir.path(),
            &["query-selector", bad_selector, "--db", bad_db_str],
            None,
        );
        let stderr = assert_failure(
            &output,
            &format!("query-selector malformed {bad_selector:?}"),
        );
        assert!(
            stderr.contains("invalid 4-byte selector"),
            "unexpected stderr: {stderr}"
        );
    }
    assert!(
        !bad_db.exists(),
        "malformed selector must fail before opening the db"
    );
}

#[test]
fn commands_for_stored_contracts_do_not_create_a_database() {
    let dir = TempDir::new("missing-db");
    let bundle = r#"{"schema_version": 1, "codehash": "0x00", "submitter": "a", "license": "MIT",
        "language": "solidity", "compiler": "solc", "compiler_version": "0.8.28"}"#;
    std::fs::write(dir.path().join("bundle.json"), bundle).unwrap();
    let hash = format!("0x{}", "11".repeat(32));
    for command in [
        vec!["disasm", "--codehash", &hash],
        vec!["emit", "--codehash", &hash],
        vec!["progress", "show"],
        vec!["progress", "unresolved", "--indexed", "indexed.ndjson"],
        vec!["reanalyze"],
        vec!["verify-submission", "--submission", "bundle.json"],
        vec!["dataset", "export-indexed", "--out", "out.ndjson"],
        vec!["dataset", "export-sourcify-refs", "--out", "out.ndjson"],
        vec![
            "dataset",
            "promote",
            "--staging",
            "a",
            "--segments",
            "b",
            "--index",
            "c",
        ],
    ] {
        let args = [command.as_slice(), &["--db", "no/such.db"]].concat();
        let output = run_in(dir.path(), &args, None);
        let err = assert_failure(&output, &command.join(" "));
        assert!(err.contains("no database at no/such.db"), "{err}");
        let files: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(files, ["bundle.json"], "{command:?}");
    }
}

/// These two create it. Without a word, a wrong path looks like a selector that no contract has.
#[test]
fn a_new_database_is_not_taken_for_one_without_contracts() {
    let dir = TempDir::new("new-db");
    for (db, command) in [
        ("no/a.db", vec!["stats"]),
        ("no/b.db", vec!["stats", "--summary"]),
        ("no/c.db", vec!["query-selector", "0xa9059cbb"]),
    ] {
        let args = [command.as_slice(), &["--db", db]].concat();
        let first = run_in(dir.path(), &args, None);
        assert_success(&first, db);
        let note = format!("note: there was no database at {db}, so this one is new and empty\n");
        assert_eq!(stderr_str(&first), note);
        let again = run_in(dir.path(), &args, None);
        assert_success(&again, db);
        assert_eq!(stderr_str(&again), "", "it is there now");
        assert_eq!(again.stdout, first.stdout);
    }
}

/// The address was ignored, so the report looked as if it was about that contract.
#[test]
fn verify_submission_refuses_an_address_without_a_database() {
    let dir = TempDir::new("address-without-db");
    let mut args = vec!["verify-submission", "--submission", "bundle.json"];
    args.extend(["--address", "0x1111111111111111111111111111111111111111"]);
    for bytecode in [&[][..], &["--bytecode", "0x00"]] {
        let output = run_in(dir.path(), &[&args, bytecode].concat(), None);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(stderr_str(&output).contains("--db <DB>"), "{output:?}");
    }
}

/// `stats` and `query-selector` create a missing database, but must not add tables to another one.
#[test]
fn reading_commands_refuse_a_file_that_is_not_a_catalog() {
    let dir = TempDir::new("not-a-catalog");
    let notes = dir.path().join("notes.txt");
    let text = "not a database, ".repeat(100);
    std::fs::write(&notes, &text).unwrap();
    std::fs::write(dir.path().join("empty.db"), "").unwrap();
    for command in [
        vec!["stats"],
        vec!["query-selector", "0xa9059cbb"],
        vec!["progress", "show"],
        vec!["progress", "unresolved", "--indexed", "indexed.ndjson"],
        vec!["reanalyze"],
        vec!["emit", "--codehash", "0x00"],
    ] {
        for db in ["notes.txt", "empty.db"] {
            let args = [command.as_slice(), &["--db", db]].concat();
            let err = assert_failure(&run_in(dir.path(), &args, None), &args.join(" "));
            assert!(err.contains("as an evm-atlas database"), "{err}");
        }
    }
    assert_eq!(std::fs::read_to_string(&notes).unwrap(), text);
    assert_eq!(std::fs::read(dir.path().join("empty.db")).unwrap(), b"");
}
