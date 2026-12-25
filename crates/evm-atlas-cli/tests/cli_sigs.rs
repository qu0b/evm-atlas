//! `emit` against a signature database that other processes use at the same time.

use evm_store::sigs::{SigLookup, write_signatures};
use std::fs::File;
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
        "0x36600410602257{load}8063{selector}14601957{revert}5b{body}5b7f{topic}5f5fa100",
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
