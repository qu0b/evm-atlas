//! `similar`: which contracts with a source have the functions of another contract. What it finds is tested
//! in `evm-store`; here is how it is called, and what it says if there is nothing to find.

use serde_json::{Value, json};
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

/// Two functions behind the dispatcher of solc: one stores its argument, the other one stops.
const CODE: &str =
    "60003560e01c80631111111114601e5780632222222214602657600080fd5b600435600055005b00";
const ADDRESS: &str = "0x1111111111111111111111111111111111111111";

struct TempDir(PathBuf);

impl TempDir {
    /// A catalog with one contract, which has no source.
    fn new(tag: &str) -> Self {
        let name = format!("evm-atlas-similar-{tag}-{}", std::process::id());
        let dir = Self(std::env::temp_dir().join(name));
        let _ = fs::remove_dir_all(&dir.0);
        fs::create_dir_all(&dir.0).unwrap();
        let row = json!({"address": ADDRESS, "bytecode": format!("0x{CODE}"), "block_number": 1});
        fs::write(dir.0.join("rows.jsonl"), row.to_string()).unwrap();
        let done = dir.run(&["ingest-jsonl", "rows.jsonl", "--db", "atlas.db"]);
        assert!(done.status.success(), "{done:?}");
        dir
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_evm-atlas"))
            .args(args)
            .current_dir(&self.0)
            .output()
            .unwrap()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn a_contract_is_named_by_address_codehash_or_bytecode() {
    let dir = TempDir::new("names");
    let codehash = evm_re::keccak256_hex(&evm_re::decode_hex_bytecode(CODE).unwrap());
    for (option, value) in [
        ("--address", ADDRESS),
        ("--codehash", &codehash),
        ("--bytecode", CODE),
    ] {
        let done = dir.run(&["similar", option, value, "--db", "atlas.db"]);
        assert!(done.status.success(), "{done:?}");
        let out = text(&done.stdout);
        assert!(out.starts_with("2 functions with "), "{out}");
        assert!(out.contains("compared with 0 contracts that have a source\n"));
        assert!(out.ends_with("in no contract with a source: 0x11111111 0x22222222\n"));

        let done = dir.run(&["similar", option, value, "--db", "atlas.db", "--json"]);
        let json: Value = serde_json::from_slice(&done.stdout).unwrap();
        assert_eq!(json["functions"], 2);
        assert_eq!(json["contracts"], json!([]));
        assert_eq!(
            json["unknown_functions"],
            json!(["0x11111111", "0x22222222"])
        );
    }
}

#[test]
fn a_catalog_can_be_searched_as_a_whole() {
    let dir = TempDir::new("all");
    let done = dir.run(&["similar", "--all", "--db", "atlas.db"]);
    assert!(done.status.success(), "{done:?}");
    assert_eq!(
        text(&done.stdout),
        "1 contract without a source, and 0 of them the code of one that has a source, but for immutables and \
         metadata\n"
    );
    let done = dir.run(&["similar", "--all", "--db", "atlas.db", "--json"]);
    let json: Value = serde_json::from_slice(&done.stdout).unwrap();
    let expected = json!({"without_source": 1, "have_one": 0, "sources": [], "more_sources": 0});
    assert_eq!(json, expected);
    let done = dir.run(&["similar", "--all", "--address", ADDRESS, "--db", "atlas.db"]);
    assert!(
        text(&done.stderr).contains("cannot be used with"),
        "{done:?}"
    );
}

#[test]
fn a_search_without_a_contract_or_a_catalog_is_an_error() {
    let dir = TempDir::new("errors");
    let other = "0x2222222222222222222222222222222222222222";
    for (args, message) in [
        (
            &["--address", other, "--db", "atlas.db"][..],
            "has no bytecode for 0x2222",
        ),
        (
            &["--address", ADDRESS, "--db", "none.db"],
            "no database at none.db",
        ),
        (
            &["--bytecode", "0x6", "--db", "atlas.db"],
            "invalid hex bytecode",
        ),
        (&["--db", "atlas.db"], "required"),
        (
            &["--address", ADDRESS, "--bytecode", CODE],
            "cannot be used with",
        ),
    ] {
        let done = dir.run(&[&["similar"], args].concat());
        assert!(!done.status.success(), "{args:?}");
        assert_eq!(text(&done.stdout), "", "{args:?}");
        assert!(text(&done.stderr).contains(message), "{done:?}");
    }
    // A mistyped path must not leave an empty catalog behind.
    assert!(!dir.0.join("none.db").exists());
}
