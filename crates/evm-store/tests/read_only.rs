//! Reading commands must work without write permission and must not change what they read.
#![cfg(unix)]

use evm_store::AtlasStore;
use std::fs::{self, Permissions};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

const ADDRESS: &str = "0x1111111111111111111111111111111111111111";
const OTHER: &str = "0x2222222222222222222222222222222222222222";

struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        // Characters that mean something in a SQLite URI.
        let name = format!("evm-atlas read?only#%41&x=1 {}-{id}", std::process::id());
        let path = std::env::temp_dir().join(name);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn db(&self) -> PathBuf {
        self.0.join("atlas.db")
    }

    fn files(&self) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// Take away write permission. False if that has no effect, as for root.
    fn protect(&self) -> bool {
        for name in self.files() {
            fs::set_permissions(self.0.join(name), Permissions::from_mode(0o444)).unwrap();
        }
        fs::set_permissions(&self.0, Permissions::from_mode(0o555)).unwrap();
        fs::write(self.0.join("probe"), "").is_err()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.0, Permissions::from_mode(0o755));
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn add(store: &mut AtlasStore, address: &str, code: &[u8]) {
    store
        .upsert_bytecode(code, Some(address), Some(1), "test", None)
        .unwrap();
}

fn catalog(path: &Path) -> AtlasStore {
    let mut store = AtlasStore::open(path).unwrap();
    add(&mut store, ADDRESS, &[0x00]);
    store
}

fn addresses(path: &Path) -> u64 {
    let store = AtlasStore::open_existing(path).unwrap();
    assert!(store.get_by_address(ADDRESS).unwrap().is_some());
    store.stats().unwrap().total_addresses
}

fn error(path: &Path) -> String {
    format!("{:#}", AtlasStore::open_existing(path).err().unwrap())
}

#[test]
fn reads_a_snapshot_without_write_permission() {
    let dir = Dir::new();
    drop(catalog(&dir.db()));
    let before = fs::read(dir.db()).unwrap();
    dir.protect();
    assert_eq!(addresses(&dir.db()), 1);
    // The same if only the directory is protected.
    fs::set_permissions(dir.db(), Permissions::from_mode(0o644)).unwrap();
    assert_eq!(addresses(&dir.db()), 1);
    assert_eq!(fs::read(dir.db()).unwrap(), before);
}

/// An interrupted transaction without WAL: the file has half of it, the journal undoes it.
#[test]
fn refuses_a_protected_snapshot_with_an_interrupted_transaction() {
    let from = Dir::new();
    drop(catalog(&from.db()));
    let writer = rusqlite::Connection::open(from.db()).unwrap();
    writer
        .execute_batch(
            "PRAGMA journal_mode = DELETE;
             CREATE TABLE filler (x);
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 200)
             INSERT INTO filler SELECT zeroblob(3000) FROM n;
             PRAGMA cache_size = 1;
             BEGIN;
             UPDATE filler SET x = randomblob(3000);",
        )
        .unwrap();
    // SQLite writes to the file once its cache is full, and before that the header of the journal.
    // Connections of other tests in this process make the cache larger, so one update may not do.
    while fs::read(from.0.join("atlas.db-journal")).unwrap()[0] == 0 {
        writer
            .execute_batch("INSERT INTO filler SELECT randomblob(3000) FROM filler;")
            .unwrap();
    }
    let dir = Dir::new();
    for name in ["atlas.db", "atlas.db-journal"] {
        fs::copy(from.0.join(name), dir.0.join(name)).unwrap();
    }
    if !dir.protect() {
        return;
    }
    assert!(error(&dir.db()).contains("as an evm-atlas database"));
}

#[test]
fn reads_a_protected_file_in_a_writable_directory() {
    let dir = Dir::new();
    drop(catalog(&dir.db()));
    fs::set_permissions(dir.db(), Permissions::from_mode(0o444)).unwrap();
    assert_eq!(addresses(&dir.db()), 1);
}

#[test]
fn sees_what_a_running_writer_has_committed_and_leaves_no_files() {
    let dir = Dir::new();
    let mut writer = catalog(&dir.db());
    assert_eq!(addresses(&dir.db()), 1);
    add(&mut writer, OTHER, &[0x00]);
    assert_eq!(addresses(&dir.db()), 2);
    drop(writer);
    assert_eq!(addresses(&dir.db()), 2);
    assert_eq!(dir.files(), ["atlas.db"]);
}

/// Copy a catalog while a writer is still open, so that rows are only in the `-wal` file.
fn unmerged_copy(to: &Dir) {
    let from = Dir::new();
    let _writer = catalog(&from.db());
    for name in ["atlas.db", "atlas.db-wal"] {
        fs::copy(from.0.join(name), to.0.join(name)).unwrap();
    }
    assert!(fs::metadata(to.0.join("atlas.db-wal")).unwrap().len() > 0);
}

#[test]
fn refuses_a_protected_snapshot_with_unmerged_changes() {
    let dir = Dir::new();
    unmerged_copy(&dir);
    let links = Dir::new();
    let link = links.0.join("link.db");
    symlink(dir.db(), &link).unwrap();
    if !dir.protect() {
        return;
    }
    for path in [dir.db(), link] {
        let err = error(&path);
        assert!(
            err.contains("atlas.db-wal has changes that are not in"),
            "{err}"
        );
    }
}

/// Without knowing what is in the `-wal` file, nobody can say that the database is complete.
#[test]
fn refuses_a_snapshot_if_it_cannot_look_for_unmerged_changes() {
    let dir = Dir::new();
    drop(catalog(&dir.db()));
    let wal = dir.0.join("atlas.db-wal");
    symlink(&wal, &wal).unwrap();
    let err = error(&dir.db());
    assert!(err.contains("cannot tell whether"), "{err}");
}

#[test]
fn merges_unmerged_changes_where_that_is_possible() {
    let dir = Dir::new();
    unmerged_copy(&dir);
    assert_eq!(addresses(&dir.db()), 1);
}

#[test]
fn does_not_touch_other_files() {
    let dir = Dir::new();
    let other = dir.0.join("other.db");
    rusqlite::Connection::open(&other)
        .unwrap()
        .execute_batch("CREATE TABLE mine (x); INSERT INTO mine VALUES (1);")
        .unwrap();
    let text = dir.0.join("notes.txt");
    fs::write(&text, "not a database, ".repeat(100)).unwrap();
    let empty = dir.0.join("empty.db");
    fs::write(&empty, "").unwrap();
    for path in [other, text, empty] {
        let before = fs::read(&path).unwrap();
        let err = error(&path);
        assert!(err.contains("as an evm-atlas database"), "{err}");
        assert_eq!(fs::read(&path).unwrap(), before, "{}", path.display());
    }
    assert_eq!(dir.files(), ["empty.db", "notes.txt", "other.db"]);
    assert!(error(&dir.db()).contains("no database at"));
}

#[test]
fn cannot_write() {
    let dir = Dir::new();
    drop(catalog(&dir.db()));
    let mut store = AtlasStore::open_existing(&dir.db()).unwrap();
    let result = store.upsert_bytecode(&[0x00], Some(OTHER), Some(1), "test", None);
    assert!(result.is_err());
    drop(store);
    assert_eq!(addresses(&dir.db()), 1);
}
