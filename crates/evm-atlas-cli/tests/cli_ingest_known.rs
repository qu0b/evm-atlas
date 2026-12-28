//! `ingest-jsonl` stores what others know about a contract: its verified source, and what a pass made of it.
//! A client needs no SQL for that, and nothing is stored for another bytecode than the one in the row.

#[allow(dead_code)]
#[path = "../src/api/v1.rs"]
mod v1;

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::time::Duration;
use v1::{ErrorCode, Record};

const ADDRESS: &str = "0x1111111111111111111111111111111111111111";

struct Dir(PathBuf);

impl Dir {
    fn new(label: &str) -> Self {
        let name = format!("evm-atlas-known-{label}-{}", std::process::id());
        let root = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        Self(root)
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_evm-atlas"));
        command.args(args).current_dir(&self.0);
        command
    }

    fn write(&self, rows: &[Value]) {
        let lines: Vec<_> = rows.iter().map(ToString::to_string).collect();
        std::fs::write(self.0.join("rows.jsonl"), lines.join("\n")).unwrap();
    }

    fn for_people(&self, db: &str, rows: &[Value]) -> Output {
        self.write(rows);
        let args = ["ingest-jsonl", "rows.jsonl", "--db", db];
        self.command(&args).output().unwrap()
    }

    /// The records about `rows`, and the exit code.
    fn ingest(&self, db: &str, rows: &[Value]) -> (Vec<Record>, u8) {
        self.write(rows);
        self.ingest_file(db)
    }

    fn ingest_file(&self, db: &str) -> (Vec<Record>, u8) {
        let args = [
            "ingest-jsonl",
            "rows.jsonl",
            "--db",
            db,
            "--format",
            "ndjson",
        ];
        stream(&self.command(&args).output().unwrap(), "ingest-jsonl")
    }

    fn export(&self, db: &str) -> Vec<v1::Stored> {
        let all = "bytecode,abi,sources,decompilations";
        let args = ["export", "--db", db, "--include", all];
        let (records, exit) = stream(&self.command(&args).output().unwrap(), "export");
        assert_eq!(exit, 0);
        let stored = records.into_iter().filter_map(|record| match record {
            Record::Stored(stored) => Some(*stored),
            Record::Catalog(_) => None,
            other => panic!("{other:?}"),
        });
        stored.collect()
    }

    /// The name in the verified source of `code`.
    fn name(&self, db: &str, code: &str) -> Option<String> {
        let stored = self.export(db);
        let contract = stored.iter().find(|c| c.codehash == hash(code)).unwrap();
        contract.verified.as_ref()?.contract_name.clone()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What is between the header and the summary, which has to repeat the exit code.
fn stream(output: &Output, command: &str) -> (Vec<Record>, u8) {
    let stdout = String::from_utf8(output.stdout.clone()).unwrap();
    let mut records: Vec<Record> = stdout
        .lines()
        .map(|line| {
            let record: Record = serde_json::from_str(line).unwrap();
            let raw: Value = serde_json::from_str(line).unwrap();
            assert_eq!(serde_json::to_value(&record).unwrap(), raw, "round trip");
            record
        })
        .collect();
    let Some(Record::Summary(summary)) = records.pop() else {
        panic!("no summary: {stdout}");
    };
    assert!(matches!(records.remove(0), Record::Header(header) if header.command == command));
    assert_eq!(output.status.code(), Some(summary.exit_code.into()));
    let errors =
        |record: &&Record| matches!(record, Record::Error(v1::Error { index: Some(_), .. }));
    assert_eq!(summary.errors, records.iter().filter(errors).count() as u64);
    (records, summary.exit_code)
}

fn hash(code: &str) -> String {
    evm_re::keccak256_hex(&evm_re::decode_hex_bytecode(code).unwrap())
}

fn verified(name: &str, match_type: &str) -> Value {
    json!({
        "provider": "sourcify_v2",
        "contract_name": name,
        "compiler": "solc",
        "compiler_version": "0.8.28",
        "match_type": match_type,
        "abi_json": "[]",
        "sources_json": "{}",
    })
}

fn ingested(index: u64, code: Option<&str>, verified: Option<bool>) -> Record {
    Record::Ingested(v1::Ingested {
        index,
        codehash: code.map(hash),
        verified,
    })
}

#[test]
fn what_export_prints_can_be_stored_again() {
    let dir = Dir::new("again");
    // Texts that a parser or a line-based format can damage. Sourcify has ABIs with such numbers.
    let mut known = verified("Ünï\u{2028}\"code\"", "match");
    known["abi_json"] = json!("[\n  {\"gas\": 13211877381977778000000000000000000000001}\n]");
    known["sources_json"] =
        json!(r#"{"files": {"A.sol": {"content": "contract A {}\n"}}, "x": 1e400}"#);
    let implementation = format!("0x{}", "2b".repeat(20));
    let pass = |pass: &str, model: &str| {
        json!({
            "pass_name": pass, "model": model, "source_code": format!("// {pass} {model}\ncontract A {{}}"),
            "reasoning_effort": "low", "summary_json": "{\"a\": [1.50]}",
            "prompt_tokens": 7, "completion_tokens": 8, "elapsed_ms": 9,
        })
    };
    let rows = [
        json!({"bytecode": "0x6001", "address": ADDRESS, "block_number": 5, "proxy_impl_addr": implementation,
            "verified": known}),
        // As small as it can be.
        json!({"bytecode": "0x6002", "verified": {"provider": "p", "abi_json": "[]", "sources_json": "[\"A.sol\"]"},
            "decompilations": [{"pass_name": "p", "model": "", "source_code": "x"}]}),
        json!({"bytecode": "0x6003", "decompilations": [pass("b", "a"), pass("a", "b"), pass("a", "a")]}),
        json!({"bytecode": "0x6004", "verified": null, "decompilations": []}),
    ];
    let done = [Some(true), Some(true), None, None];
    let expected: Vec<_> = ["0x6001", "0x6002", "0x6003", "0x6004"]
        .iter()
        .zip((0..).zip(done))
        .map(|(code, (index, verified))| ingested(index, Some(code), verified))
        .collect();
    assert_eq!(dir.ingest("a.db", &rows), (expected, 0));

    let first = dir.export("a.db");
    let of = |code: &str| first.iter().find(|c| c.codehash == hash(code)).unwrap();
    let stored = serde_json::to_value(of("0x6001").verified.as_ref().unwrap()).unwrap();
    assert_eq!(stored, known);
    let address = serde_json::to_value(&of("0x6001").address).unwrap();
    let expected = json!({"address": ADDRESS, "block_number": 5, "source": "dataset", "proxy_impl_addr": implementation});
    assert_eq!(address, expected);
    let decompilations = of("0x6003").decompilations.as_ref().unwrap();
    assert_eq!(
        serde_json::to_value(decompilations).unwrap(),
        json!([pass("a", "a"), pass("a", "b"), pass("b", "a")])
    );
    assert_eq!(of("0x6004").verified, None);
    assert_eq!(of("0x6004").decompilations, Some(vec![]));

    let rows: Vec<_> = first
        .iter()
        .map(|contract| {
            let mut row = serde_json::to_value(contract).unwrap();
            if let Some(entry) = &contract.address {
                row["address"] = json!(entry.address);
                row["block_number"] = json!(entry.block_number);
                row["proxy_impl_addr"] = json!(entry.proxy_impl_addr);
            }
            row
        })
        .collect();
    // Twice, because everything is there the second time.
    for _ in 0..2 {
        assert_eq!(dir.ingest("b.db", &rows).1, 0);
        let mut second = dir.export("b.db");
        // The only thing that a row does not say: `--source` is about all of them.
        for contract in &mut second {
            assert!(
                contract
                    .address
                    .as_ref()
                    .is_none_or(|a| a.source == "dataset")
            );
        }
        assert_eq!(second, first);
    }
}

/// An address can get other code, and dumps arrive in any order. A client that stores the row and then asks which
/// code the address has gives the newer code the source of the older one.
#[test]
fn a_source_belongs_to_the_bytecode_in_its_row() {
    let dir = Dir::new("moved");
    let row = |code: &str, block: u64, name: &str| json!({"address": ADDRESS, "bytecode": code, "block_number": block, "verified": verified(name, "match")});
    dir.ingest("a.db", &[row("0x6001", 200, "New")]);
    dir.ingest("a.db", &[row("0x6002", 100, "Old")]);
    assert_eq!(dir.name("a.db", "0x6001").as_deref(), Some("New"));
    assert_eq!(dir.name("a.db", "0x6002").as_deref(), Some("Old"));
}

#[test]
fn an_exact_match_stays_in_whatever_order_sources_arrive() {
    let dir = Dir::new("exact");
    let row =
        |name: &str, kind: &str| json!({"bytecode": "0x6001", "verified": verified(name, kind)});
    // What is stored in the end, and for each row if its source was taken.
    type Case<'a> = (&'a [(&'a str, &'a str)], &'a str, &'a [bool]);
    let cases: [Case; 7] = [
        (&[("A", "exact_match"), ("B", "match")], "A", &[true, false]),
        (&[("B", "match"), ("A", "exact_match")], "A", &[true, true]),
        (
            &[("A", "full_match"), ("B", "partial_match")],
            "A",
            &[true, false],
        ),
        (
            &[("A", "full_match"), ("B", "exact_match")],
            "B",
            &[true, true],
        ),
        // Without a better one, the last source is the one that somebody wanted to store.
        (
            &[("A", "exact_match"), ("B", "exact_match")],
            "B",
            &[true, true],
        ),
        (&[("A", "match"), ("B", "other")], "B", &[true, true]),
        (
            &[("A", "exact_match"), ("B", "full_match")],
            "B",
            &[true, true],
        ),
    ];
    for (n, (sources, name, taken)) in cases.iter().enumerate() {
        let db = format!("{n}.db");
        let rows: Vec<_> = sources.iter().map(|(name, kind)| row(name, kind)).collect();
        let expected: Vec<_> = (0..)
            .zip(*taken)
            .map(|(n, taken)| ingested(n, Some("0x6001"), Some(*taken)))
            .collect();
        assert_eq!(dir.ingest(&db, &rows), (expected, 0), "{sources:?}");
        assert_eq!(
            dir.name(&db, "0x6001").as_deref(),
            Some(*name),
            "{sources:?}"
        );
    }
    // The new one replaces all of the old one, also where it knows less.
    let less = json!({"provider": "other", "abi_json": "[{}]", "sources_json": "{}"});
    let less = json!({"bytecode": "0x6001", "verified": less});
    assert_eq!(dir.ingest("5.db", &[less]).1, 0);
    let [contract] = &dir.export("5.db")[..] else {
        panic!("one contract");
    };
    let empty = v1::Verified {
        provider: "other".into(),
        contract_name: None,
        compiler: None,
        compiler_version: None,
        match_type: None,
        abi_json: Some("[{}]".into()),
        sources_json: Some("{}".into()),
    };
    assert_eq!(contract.verified, Some(empty));
    // One without a type of match is no better than any other.
    let mut unnamed = verified("C", "");
    unnamed["match_type"] = Value::Null;
    let rows = [
        json!({"bytecode": "0x6001", "verified": unnamed}),
        row("B", "match"),
    ];
    dir.ingest("null.db", &rows);
    assert_eq!(dir.name("null.db", "0x6001").as_deref(), Some("B"));

    let output = dir.for_people("0.db", &[row("B", "match"), row("C", "exact_match")]);
    let stdout = String::from_utf8(output.stdout).unwrap();
    let text = "Stored 1 verified sources, and left 1 out for better ones.";
    assert!(stdout.contains(text), "{stdout}");
}

/// `export` leaves the sources out unless they are asked for, and its records can be sent back.
#[test]
fn the_better_of_two_records_stays_in_whatever_order_they_arrive() {
    let dir = Dir::new("sources");
    // From the worst to the best. No digest confirms the names in the sources of a `match`.
    let kinds = [
        ("match", false),
        ("match", true),
        ("exact_match", false),
        ("exact_match", true),
    ];
    let row = |name: &str, (kind, sources): (&str, bool)| {
        let mut verified = verified(name, kind);
        if !sources {
            verified.as_object_mut().unwrap().remove("sources_json");
        }
        json!({"bytecode": "0x6001", "verified": verified})
    };
    for (first, old) in kinds.into_iter().enumerate() {
        for (second, new) in kinds.into_iter().enumerate() {
            let db = format!("{first}{second}.db");
            let taken = second >= first;
            let expected = [true, taken];
            let expected = (0..)
                .zip(expected)
                .map(|(n, taken)| ingested(n, Some("0x6001"), Some(taken)));
            let rows = [row("old", old), row("new", new)];
            assert_eq!(
                dir.ingest(&db, &rows),
                (expected.collect(), 0),
                "{old:?} {new:?}"
            );
            let [contract] = &dir.export(&db)[..] else {
                panic!("one contract");
            };
            let mut better = match taken {
                true => row("new", new),
                false => row("old", old),
            };
            let stored = serde_json::to_value(&contract.verified).unwrap();
            assert_eq!(stored, better["verified"].take(), "{old:?} {new:?}");
        }
    }
}

#[test]
fn a_contract_of_the_catalog_needs_no_bytecode() {
    let dir = Dir::new("hash");
    dir.ingest("a.db", &[json!({"bytecode": "0x6001"})]);
    let text = |code: &str| json!([{"pass_name": "p", "model": "m", "source_code": code}]);
    let upper = hash("0x6001").to_uppercase().replacen("0X", "", 1);
    let rows = [
        json!({"codehash": hash("0x6001"), "decompilations": text("one")}),
        json!({"codehash": upper, "verified": verified("A", "match"), "decompilations": text("two")}),
    ];
    let expected = vec![
        ingested(0, Some("0x6001"), None),
        ingested(1, Some("0x6001"), Some(true)),
    ];
    assert_eq!(dir.ingest("a.db", &rows), (expected, 0));
    let [contract] = &dir.export("a.db")[..] else {
        panic!("no contract is new");
    };
    // The last one of a pass and model stays.
    let [decompilation] = &contract.decompilations.as_ref().unwrap()[..] else {
        panic!("{contract:?}");
    };
    assert_eq!(decompilation.source_code, "two");

    let known = verified("A", "match");
    for (row, message) in [
        (
            json!({"codehash": hash("0x6002"), "verified": known}),
            "no contract with the codehash 0x",
        ),
        (
            json!({"codehash": hash("0x6002"), "decompilations": text("x")}),
            "no contract with the codehash 0x",
        ),
        // Nobody can check that the address has this code.
        (
            json!({"codehash": hash("0x6001"), "address": ADDRESS, "verified": known}),
            "missing field `bytecode`",
        ),
        (
            json!({"codehash": hash("0x6001")}),
            "missing field `bytecode`",
        ),
        (
            json!({"codehash": hash("0x6001"), "bytecode": null, "decompilations": []}),
            "missing field `bytecode`",
        ),
        (
            json!({"address": ADDRESS, "verified": known}),
            "missing field `bytecode`",
        ),
        (json!({"verified": known}), "missing field `bytecode`"),
    ] {
        let (records, exit) = dir.ingest("a.db", std::slice::from_ref(&row));
        let [Record::Error(error)] = &records[..] else {
            panic!("{row}: {records:?}");
        };
        assert_eq!(
            (error.index, error.code, exit),
            (Some(0), ErrorCode::InvalidRow, 3)
        );
        assert!(error.message.contains(message), "{row}: {}", error.message);
    }
    assert_eq!(dir.export("a.db").len(), 1);
}

/// Rows whose bytecode is fine, but not what comes with it.
fn wrong() -> Vec<(Value, &'static str)> {
    let row = |field: &str, value: Value| {
        let mut known = verified("A", "match");
        known[field] = value;
        json!({"bytecode": "0x60ff", "verified": known})
    };
    let pass = |field: &str, value: Value| {
        let mut pass = json!({"pass_name": "p", "model": "m", "source_code": "x"});
        pass[field] = value;
        json!({"bytecode": "0x60ff", "decompilations": [pass]})
    };
    vec![
        (row("provider", json!("")), "no provider"),
        (row("provider", Value::Null), "expected a string"),
        (row("abi_json", Value::Null), "no ABI"),
        (row("abi_json", json!("{}")), "the ABI is not a JSON list"),
        (row("abi_json", json!("[1")), "the ABI is not a JSON list"),
        (
            row("abi_json", json!("[NaN]")),
            "the ABI is not a JSON list",
        ),
        // A list and not its text: numbers in it could be rounded on the way.
        (row("abi_json", json!([])), "expected a string"),
        (
            row("sources_json", json!("{} {}")),
            "the sources are not JSON",
        ),
        (pass("pass_name", json!("")), "names no pass"),
        (pass("source_code", json!("")), "no source code"),
        (pass("source_code", json!(" \n\t")), "no source code"),
        (pass("source_code", Value::Null), "expected a string"),
        (
            pass("summary_json", json!("{")),
            "summary of the decompilation is not JSON",
        ),
        (pass("elapsed_ms", json!(u64::MAX)), "too large"),
        (pass("elapsed_ms", json!(-1)), "expected u64"),
    ]
}

#[test]
fn nothing_of_a_row_is_stored_if_a_part_does_not_fit() {
    let dir = Dir::new("wrong");
    let mut rows = vec![json!({"bytecode": "0x6001"})];
    rows.extend(wrong().into_iter().map(|(row, _)| row));
    rows.push(json!({"bytecode": "0x"}));
    rows.push(json!({"bytecode": "0x6002", "address": "0x12"}));
    rows.push(json!({"bytecode": "0x6003", "verified": verified("A", "match")}));
    dir.write(&rows);
    // Neither text nor JSON, and behind an empty line, which is no row.
    let path = dir.0.join("rows.jsonl");
    let mut lines = std::fs::read(&path).unwrap();
    lines.extend(b"\n\n{\"bytecode\": \"0x\xff\"}\nnonsense\n{\"bytecode\": \"0x6004\"}\n");
    std::fs::write(&path, lines).unwrap();

    let (records, exit) = dir.ingest_file("a.db");
    assert_eq!(exit, 3);
    let messages = wrong().into_iter().map(|(_, message)| message);
    let mut messages: Vec<_> = messages.collect();
    messages.extend(["address", "invalid unicode", "expected ident"]);
    let last = records.len() as u64 - 1;
    let good: Vec<_> = [
        ingested(0, Some("0x6001"), None),
        ingested(last - 5, None, None),
        ingested(last - 3, Some("0x6003"), Some(true)),
        ingested(last, Some("0x6004"), None),
    ]
    .into();
    let errors: Vec<_> = records.iter().filter(|r| !good.contains(r)).collect();
    assert_eq!(errors.len() + good.len(), records.len());
    assert_eq!(errors.len(), messages.len());
    for (record, message) in errors.iter().zip(&messages) {
        let Record::Error(error) = record else {
            panic!("{record:?} is no error: {message}");
        };
        assert_eq!(error.code, ErrorCode::InvalidRow);
        assert_eq!(
            records.iter().position(|r| r == *record),
            error.index.map(|n| n as usize)
        );
        assert!(
            error.message.contains(message),
            "{message}: {}",
            error.message
        );
        let number = error.index.unwrap() + 1 + u64::from(error.index.unwrap() > last - 3);
        assert!(
            error
                .message
                .starts_with(&format!("invalid row on line {number}: ")),
            "{}",
            error.message
        );
    }
    let codes: Vec<_> = dir
        .export("a.db")
        .into_iter()
        .map(|c| c.bytecode.unwrap())
        .collect();
    let mut expected = ["0x6001", "0x6003", "0x6004"];
    expected.sort_by_key(|code| hash(code));
    assert_eq!(codes, expected);

    // For people, the first one ends the run. What was there before it is stored.
    for (row, message) in wrong() {
        let rows = [
            json!({"bytecode": "0x6005"}),
            row,
            json!({"bytecode": "0x6006"}),
        ];
        let output = dir.for_people("b.db", &rows);
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(1), "{stderr}");
        assert!(
            stderr.contains("invalid row on line 2") && stderr.contains(message),
            "{stderr}"
        );
        let [contract] = &dir.export("b.db")[..] else {
            panic!("one is stored");
        };
        assert_eq!(contract.codehash, hash("0x6005"));
    }
}

/// As the contract promises for every command, so a client can keep one process and send what it finds.
#[test]
fn each_row_is_answered_before_the_next_one_is_sent() {
    let dir = Dir::new("wait");
    let args = ["ingest-jsonl", "-", "--db", "a.db", "--format", "ndjson"];
    let mut engine = dir.command(&args);
    let mut engine = engine
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut rows = engine.stdin.take().unwrap();
    let stdout = BufReader::new(engine.stdout.take().unwrap());
    let (send, answers) = mpsc::channel();
    std::thread::spawn(move || stdout.lines().try_for_each(|line| send.send(line.unwrap())));
    let mut next = || {
        let line = answers.recv_timeout(Duration::from_secs(60));
        let line = line.unwrap_or_else(|_| {
            let _ = engine.kill();
            panic!("no answer")
        });
        serde_json::from_str::<Record>(&line).unwrap()
    };
    assert!(matches!(next(), Record::Header(_)));
    for (index, code) in ["0x6001", "0x6002", "0x6003"].into_iter().enumerate() {
        writeln!(
            rows,
            "{}",
            json!({"bytecode": code, "verified": verified("A", "match")})
        )
        .unwrap();
        assert_eq!(next(), ingested(index as u64, Some(code), Some(true)));
        // It is in the catalog by then.
        assert_eq!(dir.name("a.db", code).as_deref(), Some("A"));
    }
    drop(rows);
    assert!(matches!(next(), Record::Summary(summary) if summary.ok == 3));
    assert!(engine.wait().unwrap().success());
}

#[test]
fn rows_are_stored_if_nobody_reads_the_records() {
    let dir = Dir::new("closed");
    // More than can be on their way at once.
    let rows: Vec<_> = (0..1500)
        .map(|n| json!({"bytecode": format!("0x61{n:04x}")}))
        .collect();
    dir.write(&rows);
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let args = [
        "ingest-jsonl",
        "rows.jsonl",
        "--db",
        "a.db",
        "--format",
        "ndjson",
    ];
    let status = dir
        .command(&args)
        .stdout(writer)
        .stderr(Stdio::null())
        .status();
    assert_eq!(status.unwrap().code(), Some(0));
    assert_eq!(dir.export("a.db").len(), rows.len());
}

/// The next row would have the same trouble, and a client that repeats the rows with an error would never end.
#[cfg(unix)]
#[test]
fn a_full_disk_is_no_fault_of_a_row() {
    let dir = Dir::new("full");
    dir.ingest("a.db", &[json!({"bytecode": "0x6001"})]);
    let text = "x".repeat(4000);
    let rows: Vec<_> = (0..2000)
        .map(|n| {
            json!({"codehash": hash("0x6001"), "decompilations":
            [{"pass_name": n.to_string(), "model": "m", "source_code": text}]})
        })
        .collect();
    dir.write(&rows);
    // No file can get larger than half a megabyte, or one, as shells count in different units.
    let limited = "trap '' XFSZ; ulimit -f 1000; exec \"$@\"";
    let engine = env!("CARGO_BIN_EXE_evm-atlas");
    let output = Command::new("sh")
        .args([
            "-c",
            limited,
            "sh",
            engine,
            "ingest-jsonl",
            "rows.jsonl",
            "--db",
            "a.db",
            "--format",
            "ndjson",
        ])
        .current_dir(&dir.0)
        .output()
        .unwrap();
    let (records, exit) = stream(&output, "ingest-jsonl");
    let Some(Record::Error(error)) = records.last() else {
        panic!("{:?}", records.last());
    };
    assert_eq!(
        (error.index, error.code, exit),
        (None, ErrorCode::Io, 1),
        "{error:?}"
    );
    let good = &records[..records.len() - 1];
    let context = format!("failed to store the row on line {}: ", good.len() + 1);
    assert!(error.message.starts_with(&context), "{error:?}");
    assert!(
        good.iter()
            .all(|record| matches!(record, Record::Ingested(_)))
    );
    assert!((10..rows.len()).contains(&good.len()), "{}", good.len());
    // What it said is true.
    let stored = dir.export("a.db")[0].decompilations.as_ref().unwrap().len();
    assert_eq!(stored, good.len());
}

#[test]
fn an_input_that_cannot_be_read_is_an_error_of_the_run() {
    let dir = Dir::new("input");
    let ingest = |path: &Path| {
        let path = path.to_str().unwrap();
        let args = ["ingest-jsonl", path, "--db", "a.db", "--format", "ndjson"];
        stream(&dir.command(&args).output().unwrap(), "ingest-jsonl")
    };
    // A directory can be opened on Unix, and every attempt to read from it fails.
    for path in [dir.0.join("missing"), dir.0.clone()] {
        let (records, exit) = ingest(&path);
        let [Record::Error(error)] = &records[..] else {
            panic!("{records:?}");
        };
        assert_eq!((error.index, error.code, exit), (None, ErrorCode::Io, 1));
    }
}
