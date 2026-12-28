//! `export` prints what a catalog has as NDJSON, so that no client has to open the database.

#[allow(dead_code)]
#[path = "../src/api/v1.rs"]
mod v1;

use evm_store::AtlasStore;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use v1::{ErrorCode, Record};

const ADDRESS: &str = "0x1111111111111111111111111111111111111111";

struct Catalog(PathBuf);

impl Catalog {
    /// Holds `codes`, the first one with an address.
    fn new(label: &str, codes: &[&[u8]]) -> Self {
        let name = format!("evm-atlas-export-{label}-{}", std::process::id());
        let root = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let catalog = Self(root);
        let mut store = AtlasStore::open(&catalog.db()).unwrap();
        for (n, code) in codes.iter().enumerate() {
            let address = (n == 0).then_some(ADDRESS);
            store
                .upsert_bytecode(code, address, Some(1), "test", None)
                .unwrap();
        }
        catalog
    }

    fn db(&self) -> PathBuf {
        self.0.join("atlas.db")
    }
}

impl Drop for Catalog {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn export(db: &Path, more: &[&str], stdout: impl Into<Stdio>) -> Output {
    Command::new(env!("CARGO_BIN_EXE_evm-atlas"))
        .args(["--contract-version", "1", "export", "--format", "ndjson"])
        .args(["--db", db.to_str().unwrap()])
        .args(more)
        .stdout(stdout)
        .stderr(Stdio::piped())
        .output()
        .unwrap()
}

/// The records behind those for the stream and the catalog, and the exit code, which the summary has to repeat.
fn records(db: &Path, more: &[&str]) -> (Vec<Record>, u8) {
    let output = export(db, more, Stdio::piped());
    let stdout = String::from_utf8(output.stdout).unwrap();
    let mut records: Vec<Record> = stdout
        .lines()
        .map(|line| {
            let record: Record = serde_json::from_str(line).unwrap();
            let raw: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!(serde_json::to_value(&record).unwrap(), raw, "round trip");
            record
        })
        .collect();
    let Some(Record::Summary(summary)) = records.pop() else {
        panic!("no summary: {stdout}");
    };
    let Record::Header(header) = records.remove(0) else {
        panic!("no header: {stdout}");
    };
    assert_eq!(header.command, "export");
    match &records[0] {
        Record::Catalog(catalog) => {
            assert_eq!(catalog.split, None);
            records.remove(0);
        }
        // A catalog that cannot be read has nothing to say.
        Record::Error(error) => assert_eq!(error.index, None),
        other => panic!("no catalog: {other:?}"),
    }
    assert_eq!(output.status.code(), Some(summary.exit_code.into()));
    let stored = |record: &&Record| matches!(record, Record::Stored(_));
    assert_eq!(summary.ok, records.iter().filter(stored).count() as u64);
    (records, summary.exit_code)
}

/// The chain that the second line names.
fn chain_id(db: &Path) -> Option<u64> {
    let stdout = String::from_utf8(export(db, &[], Stdio::piped()).stdout).unwrap();
    let line = stdout.lines().nth(1).unwrap();
    match serde_json::from_str(line).unwrap() {
        Record::Catalog(catalog) => catalog.chain_id,
        other => panic!("not about the catalog: {other:?}"),
    }
}

fn stored(records: &[Record]) -> Vec<&v1::Stored> {
    let stored = records.iter().filter_map(|record| match record {
        Record::Stored(stored) => Some(&**stored),
        _ => None,
    });
    stored.collect()
}

#[test]
fn a_catalog_can_be_read_without_sqlite() {
    let codes: [&[u8]; 3] = [&[0x5f, 0x00], &[0x00], &[0x60, 0x01, 0x00]];
    let catalog = Catalog::new("read", &codes);
    let (all, exit) = records(&catalog.db(), &["--include", "bytecode"]);
    assert_eq!(exit, 0);
    let all = stored(&all);

    let mut expected: Vec<_> = codes
        .iter()
        .map(|code| {
            let address = (code == &codes[0]).then(|| ADDRESS.to_string());
            let hex = format!("0x{}", hex::encode(code));
            (evm_re::keccak256_hex(code), address, hex, code.len() as u64)
        })
        .collect();
    expected.sort();
    let found: Vec<_> = all
        .iter()
        .map(|c| {
            let code = c.bytecode.clone().unwrap();
            let address = c.address.as_ref().map(|a| {
                assert_eq!((a.block_number, a.source.as_str()), (Some(1), "test"));
                a.address.clone()
            });
            (c.codehash.clone(), address, code, c.raw_len)
        })
        .collect();
    assert_eq!(found, expected);
    assert!(all.iter().zip(0..).all(|(c, n)| c.index == n));
    assert!(all.iter().all(|c| c.verified.is_none()));

    let (without, _) = records(&catalog.db(), &[]);
    assert!(stored(&without).iter().all(|c| c.bytecode.is_none()));
    assert_eq!(records(&catalog.db(), &["--verified"]), (vec![], 0));
    assert_eq!(chain_id(&catalog.db()), Some(1));
}

#[test]
fn a_damaged_contract_costs_one_record() {
    let codes: [&[u8]; 3] = [&[0x5f, 0x00], &[0x00], &[0x60, 0x01, 0x00]];
    let catalog = Catalog::new("damaged", &codes);
    // The code of another contract under this hash.
    let analysis = evm_re::analyze_bytecode(codes[1]).0;
    let other = zstd::stream::encode_all(&[0x01][..], 3).unwrap();
    AtlasStore::open(&catalog.db())
        .unwrap()
        .upsert_preanalyzed(&analysis, &other, None, None, "test", None)
        .unwrap();

    let (all, exit) = records(&catalog.db(), &["--include", "bytecode"]);
    assert_eq!((all.len(), stored(&all).len(), exit), (3, 2, 3));
    let errors: Vec<_> = all
        .iter()
        .zip(0..)
        .filter_map(|(record, n)| match record {
            Record::Error(error) => Some((n, error)),
            _ => None,
        })
        .collect();
    let [(place, error)] = &errors[..] else {
        panic!("one contract is damaged: {errors:?}");
    };
    assert_eq!((error.index, error.code), (Some(*place), ErrorCode::Io));
    assert!(error.message.contains(&analysis.codehash), "{error:?}");
    // Nothing else depends on the code.
    assert_eq!(records(&catalog.db(), &[]).1, 0);
}

#[test]
fn a_catalog_that_is_not_there_is_not_empty() {
    let catalog = Catalog::new("missing", &[]);
    let missing = catalog.0.join("other.db");
    let (all, exit) = records(&missing, &[]);
    let [Record::Error(error)] = &all[..] else {
        panic!("{all:?}");
    };
    assert_eq!((error.index, error.code, exit), (None, ErrorCode::Io, 1));
    assert!(!missing.exists());
    assert_eq!(records(&catalog.db(), &[]), (vec![], 0));
    assert_eq!(chain_id(&catalog.db()), None);

    let human = Command::new(env!("CARGO_BIN_EXE_evm-atlas"))
        .args(["export", "--format", "human"])
        .output()
        .unwrap();
    assert_eq!(human.status.code(), Some(2));
}
