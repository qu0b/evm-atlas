//! Commands that work on a stored contract use its bytecode, not the analysis stored next to it,
//! which an older or newer engine may have written.

use evm_re::analysis::EngineStamp;
use evm_re::{analyze_bytecode, keccak256_hex};
use evm_store::AtlasStore;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const ADDRESS: &str = "0x1111111111111111111111111111111111111111";

/// A dispatcher with one function.
fn dispatcher(selector: [u8; 4]) -> Vec<u8> {
    let mut code = hex::decode("5f3560e01c63aabbccdd14600f57005b600000").unwrap();
    code[6..10].copy_from_slice(&selector);
    code
}

struct Catalog {
    root: PathBuf,
    code: Vec<u8>,
}

impl Catalog {
    /// Holds `code` with the analysis of another contract, as if an engine had got it wrong.
    fn new(label: &str) -> Self {
        let name = format!("evm_atlas_stored_code_{label}_{}", std::process::id());
        let root = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let code = dispatcher([0xaa, 0xbb, 0xcc, 0xdd]);
        let mut analysis = analyze_bytecode(&dispatcher([0x11, 0x22, 0x33, 0x44])).0;
        analysis.codehash = keccak256_hex(&code);
        let blob = zstd::stream::encode_all(code.as_slice(), 3).unwrap();
        AtlasStore::open(&root.join("atlas.db"))
            .unwrap()
            .upsert_preanalyzed(&analysis, &blob, Some(ADDRESS), Some(1), "rpc", None)
            .unwrap();
        Self { root, code }
    }

    fn db(&self) -> PathBuf {
        self.root.join("atlas.db")
    }

    /// Rename a field of the stored analysis, as another version of the engine might.
    fn make_analysis_unreadable(&self) {
        let mut file = std::fs::read(self.db()).unwrap();
        let (field, other) = (b"\"exec_len\":", b"\"exec_xxx\":");
        let found: Vec<usize> = (0..file.len() - field.len())
            .filter(|&at| file[at..].starts_with(field))
            .collect();
        assert_eq!(found.len(), 1);
        file[found[0]..found[0] + other.len()].copy_from_slice(other);
        std::fs::write(self.db(), file).unwrap();
        let store = AtlasStore::open_existing(&self.db()).unwrap();
        assert!(store.get_by_address(ADDRESS).is_err());
    }

    /// `command` for the stored contract by address and by codehash. Both have to agree.
    fn run(&self, command: &[&str]) -> String {
        let codehash = keccak256_hex(&self.code);
        let [by_address, by_codehash] = [["--address", ADDRESS], ["--codehash", &codehash]]
            .map(|key| stdout(evm_atlas(command, &self.db()).args(key)));
        assert_eq!(by_address, by_codehash);
        by_address
    }
}

impl Drop for Catalog {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn evm_atlas(args: &[&str], db: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_evm-atlas"));
    command.args(args).arg("--db").arg(db);
    command.env_remove("EVM_ATLAS_SIGS_DB");
    command
}

fn stdout(command: &mut Command) -> String {
    let Output {
        status,
        stdout,
        stderr,
    } = command.output().unwrap();
    assert!(status.success(), "{}", String::from_utf8_lossy(&stderr));
    String::from_utf8(stdout).unwrap()
}

#[test]
fn emit_and_disasm_do_not_use_the_stored_analysis() {
    let catalog = Catalog::new("emit");
    let code = hex::encode(&catalog.code);
    let direct = |args: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_evm-atlas"));
        stdout(command.args(args).env_remove("EVM_ATLAS_SIGS_DB"))
    };
    let skeleton = direct(&["emit", "--bytecode", &code]);
    assert!(skeleton.contains("aabbccdd") && !skeleton.contains("11223344"));
    let listing = direct(&["disasm", &code]);

    assert_eq!(catalog.run(&["emit"]), skeleton);
    assert_eq!(catalog.run(&["disasm"]), listing);
    catalog.make_analysis_unreadable();
    assert_eq!(catalog.run(&["emit"]), skeleton);
    assert_eq!(catalog.run(&["disasm"]), listing);
}

#[test]
fn reanalyze_replaces_an_analysis_that_is_wrong_or_cannot_be_read() {
    for readable in [true, false] {
        let catalog = Catalog::new(if readable { "wrong" } else { "unreadable" });
        if !readable {
            catalog.make_analysis_unreadable();
        }
        let listed = |selector: &str| {
            let query = stdout(&mut evm_atlas(&["query-selector", selector], &catalog.db()));
            query.lines().count()
        };
        assert_eq!((listed("0x11223344"), listed("0xaabbccdd")), (1, 0));

        let report = stdout(&mut evm_atlas(&["reanalyze"], &catalog.db()));
        assert!(
            report.contains("1 bytecodes -> 1 selector rows"),
            "{report}"
        );
        assert_eq!((listed("0x11223344"), listed("0xaabbccdd")), (0, 1));
        let store = AtlasStore::open_existing(&catalog.db()).unwrap();
        let stored = store.get_by_address(ADDRESS).unwrap().unwrap();
        let fresh = analyze_bytecode(&catalog.code).0;
        assert_eq!(
            serde_json::to_value(&stored.analysis).unwrap(),
            serde_json::to_value(&fresh).unwrap()
        );
        let at = store.code_at(ADDRESS).unwrap();
        assert_eq!(
            at,
            Some((fresh.codehash, Some(1))),
            "the address is the same"
        );
    }
}

/// After an interruption, nobody wants to wait for the contracts that are done.
#[test]
fn reanalyze_can_leave_out_the_reports_of_this_engine() {
    // The report is wrong, but this engine wrote it, so without the option it would be replaced.
    let catalog = Catalog::new("outdated");
    let mut store = AtlasStore::open(&catalog.db()).unwrap();
    for (selector, fingerprint) in [
        (0x01, None),
        (0x02, Some("0123456789abcdef")),
        (0x03, Some("")),
    ] {
        let code = dispatcher([selector; 4]);
        let mut analysis = analyze_bytecode(&code).0;
        let stamp = analysis.engine.take().unwrap();
        analysis.engine = fingerprint.map(|fingerprint| EngineStamp {
            fingerprint: fingerprint.into(),
            ..stamp
        });
        let blob = zstd::stream::encode_all(code.as_slice(), 3).unwrap();
        store
            .upsert_preanalyzed(&analysis, &blob, None, None, "rpc", None)
            .unwrap();
    }
    drop(store);

    let reanalyze = |options: &[&str], count: usize| {
        let command = [&["reanalyze"], options].concat();
        let report = stdout(&mut evm_atlas(&command, &catalog.db()));
        let expected = format!("Re-analyzing {count} unique bytecodes");
        assert!(report.starts_with(&expected), "{options:?}: {report}");
        // The totals are those of the whole catalog.
        assert!(
            report.contains("4 bytecodes -> 4 selector rows"),
            "{report}"
        );
        let query = ["query-selector", "0x11223344"];
        stdout(&mut evm_atlas(&query, &catalog.db()))
            .lines()
            .count()
    };
    assert_eq!(reanalyze(&["--outdated"], 3), 1);
    assert_eq!(reanalyze(&["--outdated"], 0), 1);
    assert_eq!(reanalyze(&[], 4), 0);
}

#[test]
fn a_submission_is_verified_without_a_readable_analysis() {
    let catalog = Catalog::new("verify");
    catalog.make_analysis_unreadable();
    let bundle = serde_json::json!({
        "schema_version": 1, "codehash": keccak256_hex(&catalog.code), "submitter": "test",
        "license": "MIT", "language": "solidity", "compiler": "solc",
        "compiler_version": "0.8.26", "sources": {"A.sol": "contract A {}"},
        "compiled_runtime_hex": hex::encode(&catalog.code),
    });
    let path = catalog.root.join("bundle.json");
    std::fs::write(&path, bundle.to_string()).unwrap();
    let command = ["verify-submission", "--submission", path.to_str().unwrap()];
    for key in [&[][..], &["--address", ADDRESS]] {
        let report = stdout(evm_atlas(&command, &catalog.db()).args(key));
        assert!(report.contains("verify-submission: ACCEPTED"), "{report}");
    }
}

/// Printing one of them would look like the answer for the other.
#[test]
fn a_command_about_one_contract_refuses_a_second_one() {
    let catalog = Catalog::new("two");
    let hash = keccak256_hex(&catalog.code);
    let (address, codehash) = (["--address", ADDRESS], ["--codehash", &hash]);
    for code in [&["emit", "--bytecode", "0x00"][..], &["disasm", "0x00"]] {
        let command = &code[..1];
        for args in [
            [code, &address].concat(),
            [code, &codehash].concat(),
            [command, &address, &codehash].concat(),
        ] {
            let out = evm_atlas(&args, &catalog.db()).output().unwrap();
            assert_eq!(out.status.code(), Some(2), "{args:?}");
            assert!(out.stdout.is_empty(), "{args:?}");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(stderr.contains("cannot be used with"), "{stderr}");
        }
        // The path of a catalog alone names no contract.
        stdout(&mut evm_atlas(code, &catalog.db()));
    }
}
