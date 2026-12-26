//! `emit` against a signature database that other processes use at the same time.

use evm_store::sigs::{SigLookup, write_signatures};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

const TRANSFER: &str = "Transfer(address,address,uint256)";

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "evm-atlas-cli-sigs-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `totalSupply()` reads slot 0; calls with less than 4 bytes of calldata log `Transfer`.
fn token_bytecode() -> String {
    let topic = evm_re::keccak256_hex(TRANSFER.as_bytes());
    format!(
        "0x60043610602257{load}8063{selector}14601957{revert}5b{body}5b7f{topic}5f5fa100",
        load = "5f3560e01c",
        selector = "18160ddd",
        revert = "5f5ffd",
        body = "5f545f5260205ff3",
        topic = &topic[2..]
    )
}

/// The event name is only stored under its first 4 bytes, as in public 4-byte databases.
fn write_names(path: &Path) {
    let transfer_key = &evm_re::keccak256_hex(TRANSFER.as_bytes())[..10];
    write_signatures(
        path,
        &[
            ("0x18160ddd", &["totalSupply()"]),
            (transfer_key, &["collision(uint256)", TRANSFER]),
        ],
        &[],
    )
    .expect("write signature db");
}

fn spawn_emit(bytecode: &str, sigs_db: &Path) -> Child {
    Command::new(env!("CARGO_BIN_EXE_evm-atlas"))
        .args(["emit", "--bytecode", bytecode, "--sigs-db"])
        .arg(sigs_db)
        .env_remove("EVM_ATLAS_SIGS_DB")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn evm-atlas")
}

fn assert_named(output: &Output) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "stderr:\n{stderr}");
    assert!(stderr.is_empty(), "unexpected stderr:\n{stderr}");
    assert!(
        stdout.contains("function totalSupply() external"),
        "{stdout}"
    );
    assert!(stdout.contains("event Transfer(address"), "{stdout}");
    assert!(!stdout.contains("collision"), "{stdout}");
    assert!(!stdout.contains("unresolved_"), "{stdout}");
    assert!(!stdout.contains("UnknownEvent_"), "{stdout}");
}

#[test]
fn parallel_processes_all_resolve_names() {
    let dir = TempDir::new("parallel");
    let path = dir.0.join("sigs.redb");
    write_names(&path);
    let before = std::fs::read(&path).expect("read signature db");
    let bytecode = token_bytecode();

    // This process holds the database open throughout, so every child has to share it.
    let held = SigLookup::open(&path).expect("open signature db");
    let children: Vec<Child> = (0..8).map(|_| spawn_emit(&bytecode, &path)).collect();
    let outputs: Vec<Output> = children
        .into_iter()
        .map(|child| child.wait_with_output().expect("wait for evm-atlas"))
        .collect();
    drop(held);

    for output in &outputs {
        assert_named(output);
        assert_eq!(output.stdout, outputs[0].stdout);
    }
    assert_eq!(std::fs::read(&path).expect("read signature db"), before);
}

#[test]
fn emit_waits_for_a_writer_to_finish() {
    let dir = TempDir::new("wait");
    let path = dir.0.join("sigs.redb");
    write_names(&path);

    let writer = File::open(&path).expect("open signature db");
    writer.lock().expect("take the writer's lock");
    let mut child = spawn_emit(&token_bytecode(), &path);
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        child.try_wait().expect("poll evm-atlas").is_none(),
        "emit finished while the database was locked"
    );
    writer.unlock().expect("release the writer's lock");
    assert_named(&child.wait_with_output().expect("wait for evm-atlas"));
}

#[test]
fn emit_fails_if_the_database_stays_locked() {
    let dir = TempDir::new("locked");
    let path = dir.0.join("sigs.redb");
    write_names(&path);

    let writer = File::open(&path).expect("open signature db");
    writer.lock().expect("take the writer's lock");
    let output = spawn_emit(&token_bytecode(), &path)
        .wait_with_output()
        .expect("wait for evm-atlas");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "a locked database must not pass");
    assert!(output.stdout.is_empty(), "no output without names");
    assert!(stderr.contains("locked by a writer"), "{stderr}");
}

fn spawn_import(args: &[&str], sigs_db: &Path, stdin: &str) -> Child {
    let mut child = Command::new(env!("CARGO_BIN_EXE_evm-atlas"))
        .arg("import-signatures")
        .args(args)
        .env("EVM_ATLAS_SIGS_DB", sigs_db)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn evm-atlas");
    let mut pipe = child.stdin.take().expect("piped stdin");
    pipe.write_all(stdin.as_bytes()).expect("write stdin");
    child
}

fn run_import(args: &[&str], sigs_db: &Path, stdin: &str) -> Output {
    spawn_import(args, sigs_db, stdin)
        .wait_with_output()
        .expect("wait for evm-atlas")
}

/// Another import can take a minute, so waiting for it must not look like a hang.
#[test]
fn import_says_that_it_waits_for_another_one() {
    let dir = TempDir::new("import-wait");
    let path = dir.0.join("sigs.redb");
    let other = File::create(dir.0.join("sigs.redb.import.lock")).expect("create the lock file");
    other.lock().expect("take the lock of another import");

    let mut child = spawn_import(&["-"], &path, "totalSupply()");
    let mut stderr = BufReader::new(child.stderr.take().expect("piped stderr"));
    let mut text = String::new();
    stderr.read_line(&mut text).expect("read stderr");
    assert!(text.starts_with("waiting for another process"), "{text}");
    // Long enough for several more attempts.
    std::thread::sleep(Duration::from_millis(200));
    assert!(!path.exists(), "imported in spite of the lock");

    other.unlock().expect("release the lock");
    stderr.read_to_string(&mut text).expect("read stderr");
    let output = child.wait_with_output().expect("wait for evm-atlas");
    assert!(output.status.success(), "{text}");
    assert_eq!(text.lines().count(), 1, "said once: {text}");
    let sigs = SigLookup::open(&path).expect("open signature db");
    assert_eq!(sigs.counts(), (1, 0));
}

#[test]
fn imported_signatures_name_functions_and_events() {
    let dir = TempDir::new("import");
    let path = dir.0.join("new/sigs.redb");
    let input = format!("totalSupply()\n{TRANSFER}\nbad(uint)\ntotalSupply()\n");
    let output = run_import(&["-"], &path, &input);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(
        stdout.starts_with("4 lines, 1 rejected, 2 new signatures"),
        "{stdout}"
    );
    assert!(stdout.ends_with("now has 2 selectors\n"), "{stdout}");
    assert!(stderr.contains("skipped 1 lines"), "{stderr}");
    assert!(stderr.contains("bad(uint)"), "{stderr}");

    let emitted = spawn_emit(&token_bytecode(), &path)
        .wait_with_output()
        .expect("wait for evm-atlas");
    assert_named(&emitted);
}

/// `collate_propagate_storage(bytes16)` and `burn(uint256)` share the selector 0x42966c68.
#[test]
fn prefer_puts_imported_names_first() {
    let dir = TempDir::new("prefer");
    let path = dir.0.join("sigs.redb");
    let file = dir.0.join("burn.txt");
    std::fs::write(&file, "burn(uint256)\n").expect("write signatures");
    let file = file.to_str().expect("UTF-8 path");
    let candidates = || {
        let sigs = SigLookup::open(&path).expect("open signature db");
        sigs.lookup_functions(&["0x42966c68".to_string()])["0x42966c68"].clone()
    };

    let junk = "collate_propagate_storage(bytes16)";
    assert!(run_import(&["-"], &path, junk).status.success());
    assert!(run_import(&[file], &path, "").status.success());
    assert_eq!(candidates(), [junk, "burn(uint256)"]);
    assert!(run_import(&[file, "--prefer"], &path, "").status.success());
    assert_eq!(candidates(), ["burn(uint256)", junk]);
}

/// A failed download piped into the import must not look like a success or leave a database.
#[test]
fn importing_nothing_is_an_error() {
    let dir = TempDir::new("nothing");
    let path = dir.0.join("sigs.redb");
    for input in ["", "\n \n", "<html>404</html>\n"] {
        let output = run_import(&["-"], &path, input);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{input:?}");
        assert!(stderr.contains("no signatures to import"), "{stderr}");
        assert!(!path.exists(), "{input:?}");
    }
}

/// Other tools write databases too. A name that belongs to another selector must not be printed,
/// even if it is the first candidate, and the reader must learn that something was left out.
#[test]
fn emit_leaves_out_names_that_do_not_hash_to_their_key() {
    let dir = TempDir::new("false-names");
    let path = dir.0.join("sigs.redb");
    let transfer = evm_re::keccak256_hex(TRANSFER.as_bytes());
    let emit = |selector: &str, topic: &str, functions: &[&str], events: &[&str]| {
        let _ = std::fs::remove_file(&path);
        write_signatures(&path, &[(selector, functions)], &[(topic, events)])
            .expect("write signature db");
        let bytecode = token_bytecode()
            .replace("18160ddd", &selector[2..])
            .replace(&transfer[2..], &topic[2..]);
        let output = spawn_emit(&bytecode, &path)
            .wait_with_output()
            .expect("wait for evm-atlas");
        let stderr = String::from_utf8(output.stderr).expect("UTF-8 stderr");
        assert!(output.status.success(), "{stderr}");
        (String::from_utf8(output.stdout).expect("UTF-8"), stderr)
    };

    let (stdout, stderr) = emit(
        "0x18160ddd",
        &transfer,
        &["claimReward()", "totalSupply( )", "totalSupply()"],
        &["Harmless(uint256)", TRANSFER],
    );
    assert!(stdout.contains("function totalSupply() "), "{stdout}");
    assert!(stdout.contains("event Transfer(address"), "{stdout}");
    assert!(!stdout.contains("claimReward"), "{stdout}");
    assert!(!stdout.contains("Harmless"), "{stdout}");
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    assert!(stderr.contains("ignored 3 names"), "{stderr}");
    assert!(
        stderr.contains("\"claimReward()\" for 0x18160ddd"),
        "{stderr}"
    );

    // Without a true name, the selector stays unresolved. The warning is printed to a terminal.
    let unknown_topic = format!("0x{}", "ab".repeat(32));
    let hostile = format!("\u{1b}[2Jx{}", "y".repeat(5_000));
    let (stdout, stderr) = emit(
        "0x12345678",
        &unknown_topic,
        &[&hostile],
        &["Harmless(uint256)"],
    );
    assert!(stdout.contains("unresolved_12345678"), "{stdout}");
    assert!(stdout.contains("UnknownEvent_"), "{stdout}");
    assert!(stderr.contains("ignored 2 names"), "{stderr}");
    assert!(!stderr.contains('\u{1b}'), "{stderr:?}");
    assert!(stderr.len() < 1_000, "{} bytes", stderr.len());
}

/// The parser of the emitter skips parameter names and spaces. A contract can choose its selectors so
/// that a text with them hashes to one, and would then be shown as the harmless function in it.
#[test]
fn emit_does_not_read_another_signature_out_of_a_name() {
    let dir = TempDir::new("disguised-names");
    let path = dir.0.join("sigs.redb");
    let function = "transfer(address to,uint256 amount)";
    let event = "Transfer(address from,address to,uint256 amount)";
    let (selector, topic) = (
        &evm_re::keccak256_hex(function.as_bytes())[..10],
        evm_re::keccak256_hex(event.as_bytes()),
    );
    write_signatures(&path, &[(selector, &[function])], &[(&topic, &[event])])
        .expect("write signature db");
    let transfer = evm_re::keccak256_hex(TRANSFER.as_bytes());
    let bytecode = token_bytecode()
        .replace("18160ddd", &selector[2..])
        .replace(&transfer[2..], &topic[2..]);
    let output = spawn_emit(&bytecode, &path)
        .wait_with_output()
        .expect("wait for evm-atlas");
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 stdout");
    let stderr = String::from_utf8(output.stderr).expect("UTF-8 stderr");
    let unresolved = format!("function unresolved_{}", &selector[2..]);
    assert!(stdout.contains(&unresolved), "{stdout}");
    assert!(stdout.contains("UnknownEvent_"), "{stdout}");
    assert!(!stdout.to_lowercase().contains("transfer("), "{stdout}");
    assert!(stderr.contains("ignored 2 names"), "{stderr}");
}

/// `many_msg_babbage(bytes1)` was made to have the selector of `transfer`, and is in public lists.
/// It must not name the function of every token, whatever the order in the database.
#[test]
fn a_collision_does_not_replace_a_standard_name() {
    let dir = TempDir::new("collision");
    let path = dir.0.join("sigs.redb");
    let bytecode = token_bytecode().replace("18160ddd", "a9059cbb");
    for list in [
        "many_msg_babbage(bytes1)\ntransfer(address,uint256)\n",
        "many_msg_babbage(bytes1)\n",
    ] {
        let _ = std::fs::remove_file(&path);
        let import = run_import(&["-"], &path, list);
        assert!(import.status.success(), "{import:?}");
        let output = spawn_emit(&bytecode, &path)
            .wait_with_output()
            .expect("wait for evm-atlas");
        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8(output.stdout).expect("UTF-8 stdout");
        let line = stdout
            .lines()
            .find(|line| line.contains("selector=0xa9059cbb"))
            .unwrap_or_else(|| panic!("{stdout}"));
        let (declaration, comment) = line.split_once("/*").expect("comment");
        assert!(declaration.contains("function transfer(address"), "{line}");
        assert!(comment.contains("alts: many_msg_babbage(bytes1"), "{line}");
    }
}

/// People paste `--help` into public issues.
#[test]
fn help_names_the_variable_without_its_value() {
    for command in ["emit", "import-signatures"] {
        let output = Command::new(env!("CARGO_BIN_EXE_evm-atlas"))
            .args([command, "--help"])
            .env("EVM_ATLAS_SIGS_DB", "/private/place/sigs.redb")
            .output()
            .expect("run evm-atlas");
        let help = String::from_utf8(output.stdout).expect("UTF-8 stdout");
        assert!(help.contains("EVM_ATLAS_SIGS_DB"), "{help}");
        assert!(!help.contains("/private/place"), "{help}");
    }
}

/// `EVM_ATLAS_SIGS_DB=` in a shell and `${EVM_ATLAS_SIGS_DB:-}` in a script set an empty variable.
#[test]
fn an_empty_variable_names_no_database() {
    let dir = TempDir::new("empty-variable");
    let path = dir.0.join("sigs.redb");
    write_names(&path);
    let bytecode = token_bytecode();
    let emit = |variable: Option<&Path>, options: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_evm-atlas"));
        command
            .args(["emit", "--bytecode", &bytecode])
            .args(options)
            .env_remove("EVM_ATLAS_SIGS_DB");
        if let Some(variable) = variable {
            command.env("EVM_ATLAS_SIGS_DB", variable);
        }
        command.output().expect("run evm-atlas")
    };
    let empty = Some(Path::new(""));
    for options in [&[][..], &["--no-sigs"]] {
        let (without, with_empty) = (emit(None, options), emit(empty, options));
        assert!(without.status.success(), "{without:?}");
        assert_eq!(with_empty, without, "{options:?}");
    }
    // One that is not empty is used, unless the option names another database.
    let missing = dir.0.join("missing.redb");
    let warns = |output: &Output| String::from_utf8_lossy(&output.stderr).contains("missing.redb");
    assert_named(&emit(Some(&path), &[]));
    assert!(warns(&emit(Some(&missing), &[])));
    let option = ["--sigs-db", path.to_str().expect("UTF-8 path")];
    assert_named(&emit(Some(&missing), &option));
    // Neither of them is used if the caller wants no names.
    let without = emit(None, &["--no-sigs"]);
    assert!(String::from_utf8_lossy(&without.stdout).contains("unresolved_18160ddd"));
    assert_eq!(emit(Some(&path), &["--no-sigs"]), without);
    assert_eq!(emit(None, &["--no-sigs", option[0], option[1]]), without);
    // An empty option is a mistake of the caller.
    assert_eq!(emit(None, &["--sigs-db", ""]).status.code(), Some(2));
}

/// One of them was ignored, and the output did not say which.
#[test]
fn a_contract_is_named_in_one_way() {
    let hash = format!("0x{}", "11".repeat(32));
    let address = ["--address", "0x0000000000000000000000000000000000000001"];
    let codehash = ["--codehash", &hash];
    for (command, bytecode) in [("emit", &["--bytecode", "0x00"][..]), ("disasm", &["0x00"])] {
        let inputs = [bytecode, &address, &codehash];
        for (first, second) in [(0, 1), (0, 2), (1, 2), (2, 1)] {
            let output = Command::new(env!("CARGO_BIN_EXE_evm-atlas"))
                .arg(command)
                .args(inputs[first])
                .args(inputs[second])
                .env_remove("EVM_ATLAS_SIGS_DB")
                .output()
                .expect("run evm-atlas");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(2), "{command}: {stderr}");
            assert!(stderr.contains("cannot be used with"), "{stderr}");
            assert!(output.stdout.is_empty(), "{command} {first} {second}");
        }
    }
}
