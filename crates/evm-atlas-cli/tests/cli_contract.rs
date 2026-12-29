//! Runs the real `evm-atlas` binary and checks it against the NDJSON contract v1.

#[allow(dead_code)]
#[path = "../src/api/v1.rs"]
mod v1;

use std::ffi::OsStr;
use std::fmt::Debug;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::time::Duration;
use v1::{ErrorCode, Mutability, Record};

/// Dispatches `totalSupply()` (0x18160ddd) to a body with a CALLVALUE guard and an SLOAD.
const TOTAL_SUPPLY: &str =
    "0x366004106026575f3560e01c806318160ddd146019576026565b34156022575f5ffd5b5f54005b5f5ffd";

fn engine(args: &[impl AsRef<OsStr>], stdin: impl AsRef<[u8]>) -> Output {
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
        .write_all(stdin.as_ref())
        .unwrap();
    child.wait_with_output().unwrap()
}

/// Runs an NDJSON command and returns its records after checking the framing: every line
/// round-trips through `Record`, the stream starts with a v1 header and ends with a summary
/// whose `exit_code` is the process exit code.
fn ndjson(
    args: &[impl AsRef<OsStr> + Debug],
    stdin: impl AsRef<[u8]>,
    expected_exit: i32,
) -> Vec<Record> {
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

/// Both formats accept the same arguments.
#[test]
fn a_dash_reads_one_bytecode_from_stdin() {
    let human = engine(&["analyze", "-"], TOTAL_SUPPLY);
    let human: serde_json::Value = serde_json::from_slice(&human.stdout).unwrap();
    let args = [
        "analyze",
        "--format",
        "ndjson",
        "--include",
        "analysis",
        "-",
    ];
    let records = ndjson(&args, TOTAL_SUPPLY, 0);
    assert_eq!(contracts(&records)[0].analysis.as_ref(), Some(&human));
    let bad = ndjson(&args, "0xzz", 3);
    assert_eq!(errors(&bad)[0].code, ErrorCode::InvalidHex);
}

#[test]
fn at_path_errors_distinguish_io_from_bad_hex() {
    let dir = std::env::temp_dir().join(format!("evm-atlas-at-path-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let bad_hex = dir.join("bad.hex");
    std::fs::write(&bad_hex, "0xzz").unwrap();
    let no_text = dir.join("no-text.hex");
    std::fs::write(&no_text, b"0x\xff").unwrap();
    let cases = [
        // Exists but cannot be read as a file.
        (format!("@{}", dir.display()), ErrorCode::Io),
        (
            format!("@{}", dir.join("missing.hex").display()),
            ErrorCode::Io,
        ),
        (format!("@{}", bad_hex.display()), ErrorCode::InvalidHex),
        (format!("@{}", no_text.display()), ErrorCode::InvalidHex),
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

/// One damaged line of a large dump costs that line, not everything behind it.
#[test]
fn a_line_that_is_not_text_fails_alone() {
    let args = ["analyze", "--format", "ndjson", "--input", "-"];
    let records = ndjson(&args, b"0x00\n\xff\xfe\n\r\n0x6001\r\n0x", 3);
    let good: Vec<_> = contracts(&records)
        .iter()
        .map(|c| (c.index, c.raw_len))
        .collect();
    assert_eq!(good, [(0, 1), (2, 2), (3, 0)]);
    let errors = errors(&records);
    assert_eq!(errors.len(), 1);
    assert_eq!(
        (errors[0].index, errors[0].code),
        (Some(1), ErrorCode::InvalidHex)
    );
}

/// All cores work on the lines, so many are done before the ones in front of them.
#[test]
fn records_keep_the_order_of_the_input() {
    let codes: Vec<String> = (0..400)
        .map(|n| match n % 16 {
            0 => format!("0x{}{n:04x}", "5b".repeat(3000)),
            5 | 11 => format!("0x{n:05x}"),
            _ => format!("0x61{n:04x}"),
        })
        .collect();
    let file = std::env::temp_dir().join(format!("evm-atlas-order-{}.txt", std::process::id()));
    std::fs::write(&file, codes.join("\n")).unwrap();
    let args = ["analyze", "--format", "ndjson", "--input"].map(OsStr::new);
    let records = ndjson(&[&args[..], &[file.as_os_str()]].concat(), "", 3);
    std::fs::remove_file(&file).unwrap();

    let found = records[1..records.len() - 1]
        .iter()
        .map(|record| match record {
            Record::Contract(contract) => (Some(contract.index), Some(contract.codehash.clone())),
            Record::Error(error) => (error.index, None),
            other => panic!("neither a contract nor an error: {other:?}"),
        });
    let expected = codes.iter().zip(0..).map(|(code, index)| {
        let code = evm_re::decode_hex_bytecode(code).ok();
        (Some(index), code.map(|code| evm_re::keccak256_hex(&code)))
    });
    assert!(found.eq(expected));
    let s = summary(&records);
    assert_eq!((s.items, s.ok, s.errors), (400, 350, 50));
}

/// A client can keep one process and ask it one question after the other.
#[test]
fn a_line_is_answered_before_the_next_one_comes() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_evm-atlas"))
        .args(["analyze", "--format", "ndjson", "--input", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn evm-atlas");
    let mut stdin = child.stdin.take().unwrap();
    let stdout = BufReader::new(child.stdout.take().unwrap());
    let (sender, lines) = mpsc::channel();
    std::thread::spawn(move || stdout.lines().try_for_each(|line| sender.send(line)));
    let next = || {
        let line = lines.recv_timeout(Duration::from_secs(60));
        let line = line.expect("no answer to a line that is complete").unwrap();
        serde_json::from_str::<Record>(&line).unwrap()
    };

    assert!(matches!(next(), Record::Header(_)));
    for asked in 0..3 {
        stdin.write_all(b"0x00\n").unwrap();
        let Record::Contract(contract) = next() else {
            panic!("the answer to line {asked} is no contract");
        };
        assert_eq!(contract.index, asked);
    }
    drop(stdin);
    assert!(matches!(next(), Record::Summary(_)));
    assert!(child.wait().unwrap().success());
}

/// The compiler version is a text in the bytecode, so its author decides what is in it.
#[test]
fn text_from_the_bytecode_stays_in_its_line() {
    let version = "0.8.19\u{2028}\u{85}\r\n\"{";
    let mut metadata = b"\xa1\x64solc".to_vec();
    metadata.push(0x60 + u8::try_from(version.len()).unwrap());
    metadata.extend(version.bytes());
    let mut code = vec![0x00, 0xfe];
    code.extend(&metadata);
    code.extend(u16::try_from(metadata.len()).unwrap().to_be_bytes());
    let hex: String = code.iter().map(|byte| format!("{byte:02x}")).collect();

    let records = ndjson(&["analyze", "--format", "ndjson", &hex], "", 0);
    let found = contracts(&records)[0].metadata.as_ref().unwrap();
    assert_eq!(found.compiler_version.as_deref(), Some(version));
}

/// A client must not take a list for the whole one if the engine knows better.
#[test]
fn a_record_says_which_lists_are_not_complete() {
    let codes = [
        // `LOG0` has no topic.
        "0x5f5fa000",
        // An EIP-1167 clone.
        "0x363d3d373d3d3d363d7322222222222222222222222222222222222222225af43d82803e903d91602b57fd5bf3",
        // if calldatasize() > 4 { forward to 0x33.. } else { forward to sload(1) }
        "0x60043611602257365f5f375f5f365f6001545af43d5f5f3e601e573d5ffd5b3d5ff35b365f5f375f5f36\
         5f7333333333333333333333333333333333333333335af43d5f5f3e604c573d5ffd5b3d5ff3",
        // Jumps to where the caller says, with a `DELEGATECALL` in the code.
        "0x5f35565b5f5f5f5f6001545af400",
    ];
    let args = ["analyze", "--format", "ndjson", "--input", "-"];
    let records = ndjson(&args, codes.join("\n"), 0);
    let contracts = contracts(&records);
    let logs: Vec<_> = contracts.iter().map(|c| c.unlisted_logs).collect();
    assert_eq!(logs, [1, 0, 0, 0]);
    assert!(contracts.iter().all(|c| c.diagnostics.is_empty()));
    assert!(contracts[0].events.is_empty());

    let address = |digit: &str| format!("0x{}", digit.repeat(40));
    let slot = format!("slot 0x{:064x}", 1);
    let proxies = contracts.iter().map(|c| {
        let proxy = &c.proxy;
        (
            proxy.kind.as_str(),
            proxy.targets.clone(),
            proxy.targets_incomplete,
        )
    });
    assert_eq!(
        proxies.collect::<Vec<_>>(),
        [
            ("none", vec![], false),
            ("eip1167_minimal_proxy", vec![address("2")], false),
            ("custom_delegatecall_proxy", vec![address("3"), slot], false),
            ("none", vec![], true),
        ]
    );
}

/// A skeleton needs the bytecode for this. The analysis only says that the contract accepts more calls.
#[test]
fn a_skeleton_declares_what_the_bytecode_shows() {
    let stops_without_call_data = "0x36156008575f5ffd5b00";
    let mut args = vec!["analyze", "--format", "ndjson", "--include", "skeleton"];
    args.push(stops_without_call_data);
    let records = ndjson(&args, "", 0);
    let skeleton = contracts(&records)[0].skeleton.as_ref().unwrap();
    assert!(skeleton.contains("receive() external"), "{skeleton}");
    assert!(!skeleton.contains("fallback()"), "{skeleton}");
}

#[test]
fn unreadable_input_is_fatal() {
    // On Linux, a directory can be opened, and only reading it fails.
    let directory = std::env::temp_dir();
    for path in [Path::new("/nonexistent/x"), &directory] {
        let args = ["analyze", "--format", "ndjson", "--input"].map(OsStr::new);
        let records = ndjson(&[&args[..], &[path.as_os_str()]].concat(), "", 1);
        let errors = errors(&records);
        assert_eq!((errors[0].index, errors[0].code), (None, ErrorCode::Io));
    }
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

/// Such an argument is refused before any command starts, so this is about all of them.
#[cfg(unix)]
#[test]
fn an_argument_that_is_not_text_exits_2() {
    use std::os::unix::ffi::OsStrExt;
    let bad = OsStr::from_bytes(b"/tmp/\xff");
    let text = OsStr::new;
    for option in ["--input", "--include"] {
        let args = ["analyze", "--format", "ndjson", option].map(text);
        let records = ndjson(&[&args[..], &[bad]].concat(), "", 2);
        assert_eq!(errors(&records)[0].code, ErrorCode::Usage);
        let Record::Header(header) = &records[0] else {
            unreachable!("checked by ndjson()");
        };
        assert_eq!(header.command, "analyze");
    }
    let human = engine(&[text("disasm"), bad], "");
    assert_eq!(human.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&human.stderr).contains("panicked"));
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

/// Accepts `room` bytes, then fails every write.
struct Full {
    room: usize,
    kind: std::io::ErrorKind,
}

impl Write for Full {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.room == 0 {
            return Err(self.kind.into());
        }
        let n = buf.len().min(self.room);
        self.room -= n;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A stream with one failed item, on an output that breaks after `room` bytes.
fn broken_stream(room: usize, kind: std::io::ErrorKind) -> std::io::Result<(bool, v1::ExitCode)> {
    let mut stream = v1::Stream::start(Full { room, kind }, "analyze")?;
    stream.emit(Record::Error(v1::Error {
        index: Some(0),
        code: ErrorCode::InvalidHex,
        message: "bad".into(),
    }))?;
    let closed = stream.is_closed();
    Ok((closed, stream.finish()?))
}

#[test]
fn a_client_may_stop_reading_after_any_byte() {
    use std::io::ErrorKind::{BrokenPipe, StorageFull};
    let mut closed_early = 0;
    for room in 0..200 {
        let (closed, exit) = broken_stream(room, BrokenPipe).unwrap();
        assert_eq!(exit, v1::ExitCode::ItemErrors, "{room} bytes");
        closed_early += usize::from(closed);
        // Only a closed pipe is the client's choice. Other failures lose records it waits for.
        let err = broken_stream(room, StorageFull).unwrap_err();
        assert_eq!(err.kind(), StorageFull, "{room} bytes");
    }
    assert!((1..200).contains(&closed_early), "{closed_early}");
}

/// Runs the engine with a stdout that nobody reads, and a stdin that stays open.
fn unread(args: &[&str]) -> Output {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let mut child = Command::new(env!("CARGO_BIN_EXE_evm-atlas"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(writer)
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn evm-atlas");
    let stdin = child.stdin.take();
    let start = std::time::Instant::now();
    while child.try_wait().unwrap().is_none() {
        if start.elapsed() > std::time::Duration::from_secs(30) {
            child.kill().unwrap();
            panic!("{args:?} still waits for input that nobody needs");
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    drop(stdin);
    child.wait_with_output().unwrap()
}

/// `scripts/ci/contract.sh` reads one line with `head -n1` under `pipefail`.
#[test]
fn a_closed_stdout_does_not_change_the_exit_code() {
    for (args, exit) in [
        (&["version", "--format", "ndjson"][..], 0),
        (&["analyze", "--format", "ndjson", TOTAL_SUPPLY], 0),
        (&["analyze", "--format", "ndjson", "--input", "-"], 0),
        (&["analyze", "--format", "ndjson", "0xzz"], 3),
        (&["analyze", "--format", "ndjson", "--bogus"], 2),
        (
            &["--contract-version=2", "version", "--format", "ndjson"],
            4,
        ),
    ] {
        let out = unread(args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(exit), "{args:?}: {stderr}");
        assert!(!stderr.contains("pipe"), "{args:?}: {stderr}");
    }
}

/// A full disk is a failure, unlike a client that has read enough.
#[cfg(target_os = "linux")]
#[test]
fn an_output_that_cannot_be_written_is_fatal() {
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_evm-atlas"))
        .args(["version", "--format", "ndjson"])
        .stdout(full)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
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
