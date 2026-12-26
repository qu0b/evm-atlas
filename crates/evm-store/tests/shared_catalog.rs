//! Several processes use one catalog, or one of them stops while it creates the catalog.

use evm_store::AtlasStore;
use rusqlite::Connection;
use std::path::{Path, PathBuf};
use std::sync::Barrier;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

struct Dir(PathBuf);

impl Dir {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "evm-atlas-shared-catalog-{}-{label}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tables(conn: &Connection) -> Vec<String> {
    let mut stmt = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        .unwrap();
    let names = stmt.query_map([], |r| r.get(0)).unwrap();
    names.collect::<Result<_, _>>().unwrap()
}

/// A connection that is writing to a new file, as another process does while it creates a catalog.
/// SQLite itself does not wait for its lock before it switches the file to WAL mode.
fn writer_of_new_file(path: &Path) -> Connection {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch("BEGIN IMMEDIATE").unwrap();
    conn
}

#[test]
fn opening_waits_for_a_process_that_creates_the_file() {
    let dir = Dir::new("waits");
    let path = dir.file("atlas.db");
    let writer = writer_of_new_file(&path);
    thread::scope(|s| {
        let opened = s.spawn(|| AtlasStore::open(&path).map(|store| store.stats().unwrap()));
        thread::sleep(Duration::from_millis(300));
        assert!(!opened.is_finished(), "it did not wait");
        drop(writer);
        assert_eq!(opened.join().unwrap().unwrap().unique_bytecodes, 0);
    });
}

#[test]
fn opening_gives_up_when_the_file_stays_locked() {
    let dir = Dir::new("gives-up");
    let path = dir.file("atlas.db");
    let _writer = writer_of_new_file(&path);
    let start = Instant::now();
    let err = AtlasStore::open(&path).err().expect("the file is locked");
    assert!(format!("{err:#}").contains("locked"), "{err:#}");
    let waited = start.elapsed();
    assert!(waited >= Duration::from_secs(4), "{waited:?}");
    assert!(waited < Duration::from_secs(60), "{waited:?}");
}

#[test]
fn many_can_create_one_catalog_at_once() {
    let dir = Dir::new("create");
    for round in 0..25 {
        let path = dir.file(&format!("{round}.db"));
        let start = Barrier::new(8);
        thread::scope(|s| {
            for id in 0..8u8 {
                let (path, start) = (&path, &start);
                s.spawn(move || {
                    start.wait();
                    let mut store = AtlasStore::open(path).unwrap();
                    let address = format!("0x{id:040x}");
                    store
                        .upsert_bytecode(&[0x60, id, 0x00], Some(&address), None, "test", None)
                        .unwrap();
                });
            }
        });
        let stats = AtlasStore::open_existing(&path).unwrap().stats().unwrap();
        assert_eq!((stats.unique_bytecodes, stats.total_addresses), (8, 8));
    }
}

/// As after a process that was killed while it created the tables: all of them, or none.
#[test]
fn a_catalog_is_created_completely_or_not_at_all() {
    let dir = Dir::new("complete");
    let path = dir.file("atlas.db");
    let conn = Connection::open(&path).unwrap();
    // The third table cannot get its index, because there is a view with this name.
    conn.execute_batch("CREATE VIEW selectors AS SELECT 1 AS selector")
        .unwrap();
    let err = AtlasStore::open(&path).err().expect("no catalog fits here");
    assert!(format!("{err:#}").contains("may not be indexed"), "{err:#}");
    assert_eq!(tables(&conn), Vec::<String>::new());

    conn.execute_batch("DROP VIEW selectors").unwrap();
    drop(conn);
    let undisturbed = dir.file("other.db");
    let [repaired, expected] = [&path, &undisturbed].map(|path| {
        AtlasStore::open(path).unwrap();
        tables(&Connection::open(path).unwrap())
    });
    assert_eq!(repaired, expected);
    assert!(expected.contains(&"selectors".to_string()), "{expected:?}");
}

/// `ingest-jsonl` and others open the catalog that somebody else writes to.
#[test]
fn opening_a_complete_catalog_does_not_wait_for_its_writer() {
    let dir = Dir::new("writer");
    let path = dir.file("atlas.db");
    AtlasStore::open(&path).unwrap();
    let writer = Connection::open(&path).unwrap();
    writer.execute_batch("BEGIN IMMEDIATE").unwrap();
    let start = Instant::now();
    AtlasStore::open(&path).unwrap();
    assert!(start.elapsed() < Duration::from_secs(4));
}

#[test]
fn statistics_describe_one_state_of_the_catalog() {
    let dir = Dir::new("stats");
    let path = dir.file("atlas.db");
    let mut writer = AtlasStore::open(&path).unwrap();
    let reader = AtlasStore::open_existing(&path).unwrap();
    let done = AtomicBool::new(false);
    thread::scope(|s| {
        s.spawn(|| {
            // Each write adds one contract at one address.
            for id in 0..1500u16 {
                let [hi, lo] = id.to_be_bytes();
                let address = format!("0x{id:040x}");
                writer
                    .upsert_bytecode(&[0x61, hi, lo, 0x00], Some(&address), None, "test", None)
                    .unwrap();
            }
            done.store(true, Ordering::Release);
        });
        let mut seen = std::collections::BTreeSet::new();
        while !done.load(Ordering::Acquire) {
            let stats = reader.stats().unwrap();
            assert_eq!(stats.unique_bytecodes, stats.total_addresses);
            seen.insert(stats.unique_bytecodes);
        }
        assert!(seen.len() > 10, "read only {} states", seen.len());
    });
}

/// The report reads one table after the other. A contract that is only in a later one counts too, so
/// numbers from several states would add up to a catalog that never existed.
#[test]
fn a_progress_report_describes_one_state_of_the_catalog() {
    let dir = Dir::new("report");
    let path = dir.file("atlas.db");
    let mut writer = AtlasStore::open(&path).unwrap();
    let reader = AtlasStore::open_existing(&path).unwrap();
    let done = AtomicBool::new(false);
    thread::scope(|s| {
        s.spawn(|| {
            // A contract without an address, then one with an address, and so on.
            for id in 0..1000u16 {
                let [hi, lo] = id.to_be_bytes();
                let address = format!("0x{id:040x}");
                for (last, address) in [(0x00, None), (0xfe, Some(address.as_str()))] {
                    writer
                        .upsert_bytecode(&[0x61, hi, lo, last], address, None, "test", None)
                        .unwrap();
                }
            }
            done.store(true, Ordering::Release);
        });
        let mut seen = std::collections::BTreeSet::new();
        while !done.load(Ordering::Acquire) {
            let totals = reader.progress_report().unwrap().totals;
            let (contracts, addresses) = (totals.unique_codehashes, totals.total_addresses);
            assert!(
                contracts == 2 * addresses || contracts == 2 * addresses + 1,
                "{contracts} contracts, {addresses} addresses"
            );
            seen.insert(contracts);
        }
        assert!(seen.len() > 10, "read only {} states", seen.len());
    });
}

#[test]
fn many_can_migrate_one_catalog_at_once() {
    let dir = Dir::new("migrate");
    for round in 0..25 {
        let path = dir.file(&format!("{round}.db"));
        AtlasStore::open(&path).unwrap();
        // As a catalog of version 1.
        Connection::open(&path)
            .unwrap()
            .execute_batch(
                "ALTER TABLE bytecodes DROP COLUMN analysis_version;
                 ALTER TABLE bytecodes DROP COLUMN engine_fingerprint;
                 PRAGMA user_version = 1",
            )
            .unwrap();
        let start = Barrier::new(8);
        thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    start.wait();
                    AtlasStore::open(&path).unwrap();
                });
            }
        });
    }
}
