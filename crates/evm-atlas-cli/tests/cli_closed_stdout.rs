//! Commands whose output nobody reads to the end (`evm-atlas .. | head`) or that cannot be written.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// A dispatcher for `SELECTOR` alone.
const CODE: &str =
    "0x366004106026575f3560e01c806318160ddd146019576026565b34156022575f5ffd5b5f54005b5f5ffd";
const SELECTOR: &str = "0x18160ddd";

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("evm-atlas-stdout-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    /// Input for `ingest-jsonl`.
    fn rows(&self) -> PathBuf {
        self.0.join("rows.jsonl")
    }

    /// A catalog with `count` contracts that have `SELECTOR`.
    fn catalog(&self, count: u8) -> PathBuf {
        let db = self.0.join("atlas.db");
        let mut store = evm_store::AtlasStore::open(&db).unwrap();
        for n in 0..count {
            let mut code = evm_re::decode_hex_bytecode(CODE).unwrap();
            code.push(n);
            store
                .upsert_bytecode(&code, Some(&format!("0x{n:040x}")), Some(1), "test", None)
                .unwrap();
        }
        let row = format!(r#"{{"address":"0x{:040x}","bytecode":"{CODE}"}}"#, 1);
        std::fs::write(self.rows(), row).unwrap();
        db
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The path of another file in the directory of the catalog `db`.
fn beside(db: &str, name: &str) -> &'static str {
    let path = Path::new(db).with_file_name(name);
    path.into_os_string().into_string().unwrap().leak()
}

fn commands<'a>(db: &'a Path, rows: &'a Path) -> Vec<Vec<&'a str>> {
    let [db, rows] = [db, rows].map(|path| path.to_str().unwrap());
    let [segment, staging, segments, index] =
        ["a.ndjson", "staging", "segments", "index"].map(|name| beside(db, name));
    let [names, sigs] = ["names.txt", "sigs.redb"].map(|name| beside(db, name));
    std::fs::write(names, "totalSupply()\n").unwrap();
    std::fs::create_dir_all(staging).unwrap();
    vec![
        vec!["version"],
        vec!["version", "--format", "ndjson"],
        vec!["analyze", CODE],
        vec!["analyze", CODE, "--format", "ndjson"],
        vec!["disasm", CODE],
        vec!["emit", "--no-sigs", "--bytecode", CODE],
        vec!["query-selector", SELECTOR, "--db", db],
        vec!["stats", "--db", db],
        vec!["stats", "--summary", "--db", db],
        vec!["progress", "show", "--db", db],
        vec!["reanalyze", "--db", db],
        vec!["ingest-jsonl", rows, "--db", db],
        vec!["import-signatures", names, "--sigs-db", sigs],
        vec![
            "dataset",
            "export-sourcify-refs",
            "--db",
            db,
            "--out",
            segment,
        ],
        vec!["dataset", "export-indexed", "--db", db, "--out", segment],
        vec!["dataset", "verify-segment", "--kind", "indexed", segment],
        vec!["progress", "rollup", "--indexed", segment],
        vec![
            "dataset",
            "promote",
            "--staging",
            staging,
            "--segments",
            segments,
            "--index",
            index,
        ],
    ]
}

fn run(args: &[&str], stdout: impl Into<Stdio>) -> Output {
    Command::new(env!("CARGO_BIN_EXE_evm-atlas"))
        .args(args)
        .stdout(stdout)
        .stderr(Stdio::piped())
        .output()
        .unwrap()
}

#[test]
fn a_closed_pipe_is_no_error() {
    let dir = TempDir::new("pipe");
    for args in commands(&dir.catalog(2), &dir.rows()) {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let output = run(&args, writer);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(0), "{args:?}: {stderr}");
        assert_eq!(stderr, "", "{args:?}");
    }
}

/// `evm-atlas .. 2>&1 | head`: a note that nobody can read must not end the work.
#[test]
fn closed_pipes_for_both_outputs_are_no_error() {
    let dir = TempDir::new("both");
    let (db, rows) = (dir.catalog(2), dir.rows());
    let db = db.to_str().unwrap();
    let with_metadata = format!("{CODE}a164736f6c634300081c000a");
    let mut all = commands(Path::new(db), &rows);
    // These have something to say on stderr.
    let query = vec!["query-selector", SELECTOR, "--limit", "1", "--db", db];
    let disasm = vec!["disasm", &with_metadata];
    let names = beside(db, "two.txt");
    std::fs::write(names, "totalSupply()\nmint(uint)\n").unwrap();
    let sigs = beside(db, "sigs.redb");
    let import = vec!["import-signatures", names, "--sigs-db", sigs];
    for args in [&query, &disasm, &import] {
        let output = run(args, Stdio::piped());
        assert!(!output.stderr.is_empty(), "{args:?}");
        all.push(args.clone());
    }
    let closed = || {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        writer
    };
    let run = |args: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_evm-atlas"));
        let command = command.args(args).stdout(closed()).stderr(closed());
        command.status().unwrap().code()
    };
    for args in &all {
        assert_eq!(run(args), Some(0), "{args:?}");
    }
    assert_eq!(run(&["analyze", "0x0"]), Some(1));

    // The record comes after a warning.
    let (bundle, record) = (dir.0.join("bundle.json"), dir.0.join("record.jsonl"));
    let codehash = evm_re::keccak256_hex(&evm_re::decode_hex_bytecode(CODE).unwrap());
    let json = format!(
        r#"{{"schema_version":1,"codehash":"{codehash}","submitter":"s","license":"MIT","language":"solidity","compiler":"solc","compiler_version":"0.8.28","compiled_runtime_hex":"{CODE}","sources":{{"C.sol":"// SPDX-License-Identifier: MIT"}}}}"#
    );
    std::fs::write(&bundle, json).unwrap();
    let [bundle, out] = [&bundle, &record].map(|path| path.to_str().unwrap());
    let args = ["verify-submission", "--submission", bundle, "--bytecode"];
    let args = [&args[..], &[CODE, "--record-out", out]].concat();
    assert_eq!(run(&args), Some(0));
    let record = std::fs::read_to_string(record).unwrap();
    assert!(record.contains(&codehash), "{record}");
}

#[test]
#[cfg(target_os = "linux")]
fn a_full_disk_is_an_error_but_no_panic() {
    let dir = TempDir::new("full");
    for args in commands(&dir.catalog(2), &dir.rows()) {
        let full = std::fs::File::options().write(true).open("/dev/full");
        let output = run(&args, full.unwrap());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{args:?}: {stderr}");
        assert!(stderr.contains("No space left"), "{args:?}: {stderr}");
    }
}

#[test]
fn a_shortened_list_of_contracts_says_so() {
    let dir = TempDir::new("limit");
    let db = dir.catalog(30);
    let query = |limit: &[&str]| {
        let mut args = vec!["query-selector", SELECTOR, "--db", db.to_str().unwrap()];
        args.extend(limit);
        let output = run(&args, Stdio::piped());
        assert!(output.status.success());
        let lines = String::from_utf8(output.stdout).unwrap().lines().count();
        (lines, String::from_utf8(output.stderr).unwrap())
    };

    for (limit, listed) in [(&[][..], 25), (&["--limit", "29"], 29)] {
        let (lines, stderr) = query(limit);
        assert_eq!(lines, listed);
        let expected = format!("more than {listed} contracts have {SELECTOR}");
        assert!(stderr.contains(&expected), "{stderr}");
    }
    let largest = usize::MAX.to_string();
    for limit in ["30", "31", &largest] {
        assert_eq!(query(&["--limit", limit]), (30, String::new()), "{limit}");
    }
}
