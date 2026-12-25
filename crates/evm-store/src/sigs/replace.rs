//! Changing a signature database without getting in the way of its readers.
//!
//! A large import writes for half a minute. `redb` locks the file for all of it, so every reader
//! would give up, and readers that overlap would keep the import from ever starting. Instead the
//! import changes a copy in the same directory and then renames it over the database. Readers see
//! the old content or the new one, and an import that fails or is killed changes nothing.

use super::{SigsError, guarded, read_only};
use anyhow::{Context, Result, bail};
use redb::Database;
use std::fs::{File, OpenOptions};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Run `edit` on a copy of the database at `path`, or on a new one, and put the result in its place.
///
/// Waits up to `lock_wait` for another call that changes the same database, and as long again for a
/// process that writes to the file directly. Two files appear next to the database: the copy
/// (`*.import.redb`), which is deleted first if a killed import left it behind, and an empty lock
/// file (`*.import.lock`), which stays, because removing it would let two imports hold "the" lock.
///
/// The result has `redb`'s file format 3 even if the old file had format 2, the default of
/// `redb` 2.x. That version reads both, but later ones cannot open or upgrade format 2.
pub(super) fn replace<T>(
    path: &Path,
    lock_wait: Duration,
    edit: impl FnOnce(&Database) -> Result<T>,
) -> Result<T> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory {}", parent.display()))?;
    }
    // Replace the file that a symbolic link points to, not the link.
    let target = match path.canonicalize() {
        Ok(target) if target.is_file() => target,
        // Refused before opening, which would block on a FIFO, and before leaving a lock file.
        Ok(_) => bail!(SigsError::unreadable(
            path,
            "not a regular file".to_string()
        )),
        Err(err) if err.kind() == ErrorKind::NotFound && !path.is_symlink() => path.to_path_buf(),
        Err(err) => return Err(err).with_context(|| format!("failed to open {}", path.display())),
    };

    let lock_path = sibling(&target, ".import.lock");
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock_path)
        .with_context(|| format!("failed to open {}", lock_path.display()))?;
    read_only::wait_for_lock(path, lock_wait, || lock.try_lock())?;

    let copy = Copy(sibling(&target, ".import.redb"));
    // Held until the end: a process that writes to the file directly must not lose its changes.
    let mut original = copy_database(path, &target, &copy.0, lock_wait)?;
    let result = guarded(path, || {
        let mut db = Database::builder()
            .create_with_file_format_v3(true)
            .create(&copy.0)
            .with_context(|| format!("failed to open {}", copy.0.display()))?;
        db.upgrade().context("failed to upgrade the file format")?;
        let result = edit(&db)?;
        // `redb` doubles the file when it is full, so repeated imports would leave it mostly empty.
        db.compact().context("failed to compact the copy")?;
        Ok(result)
    })?;
    OpenOptions::new()
        .write(true)
        .open(&copy.0)
        .and_then(|file| file.sync_all())
        .with_context(|| format!("failed to write {}", copy.0.display()))?;
    if original.is_none() {
        original = Some(claim(path, &target)?);
    }
    std::fs::rename(&copy.0, &target)
        .with_context(|| format!("failed to replace signature db {}", path.display()))?;
    drop(original);
    Ok(result)
}

/// Copy `target` to `copy` and return it with a shared lock. Without a `target`, make sure that no
/// old `copy` is left.
fn copy_database(
    path: &Path,
    target: &Path,
    copy: &Path,
    lock_wait: Duration,
) -> Result<Option<File>> {
    match std::fs::remove_file(copy) {
        Err(err) if err.kind() != ErrorKind::NotFound => {
            return Err(err).with_context(|| format!("failed to remove {}", copy.display()));
        }
        _ => {}
    }
    // Renaming would also replace a write-protected file, so ask for write access here.
    let original = match OpenOptions::new().read(true).write(true).open(target) {
        Ok(original) => original,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(err).with_context(|| {
                format!("failed to open signature db {} for writing", path.display())
            });
        }
    };
    read_only::wait_for_lock(path, lock_wait, || original.try_lock_shared())?;
    std::fs::copy(target, copy)
        .with_context(|| format!("failed to copy {} to {}", path.display(), copy.display()))?;
    Ok(Some(original))
}

/// Create `target` as an empty file with a shared lock. There was nothing to lock when the import
/// began, so this fails if another process has created a database there since.
fn claim(path: &Path, target: &Path) -> Result<File> {
    let taken = || {
        format!(
            "signature db {} was created by another process during the import; run it again",
            path.display()
        )
    };
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(target)
        .with_context(|| match target.symlink_metadata() {
            Ok(_) => taken(),
            Err(_) => format!("failed to create signature db {}", path.display()),
        })?;
    // Others can open the file before it is locked here, and even have written to it already.
    read_only::wait_for_lock(path, Duration::ZERO, || file.try_lock_shared())
        .with_context(taken)?;
    if file.metadata()?.len() > 0 {
        bail!(taken());
    }
    Ok(file)
}

fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

/// The path of the copy, removed at the end unless it was renamed.
struct Copy(PathBuf);

impl Drop for Copy {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::super::{SigLookup, write_signatures};
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    const KEY: &str = "11111111";

    /// For steps that must succeed. A released lock can stay for a moment: if another test starts a
    /// process, that process has a copy of every open file until it runs its program.
    const WAIT: Duration = Duration::from_secs(10);

    /// Open the database as other programs do, which does not wait for locks.
    fn open_directly(path: &Path) -> Database {
        let start = std::time::Instant::now();
        loop {
            match Database::open(path) {
                Ok(db) => return db,
                Err(err) => assert!(start.elapsed() < WAIT, "{err}"),
            }
        }
    }

    struct Dir(PathBuf);

    impl Dir {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let name = format!(
                "evm-atlas-replace-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            );
            let dir = std::env::temp_dir().join(name);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn files(&self) -> Vec<String> {
            let entries = std::fs::read_dir(&self.0).unwrap();
            let mut names: Vec<_> = entries
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn insert(db: &Database, sig: &str) -> Result<()> {
        let transaction = db.begin_write()?;
        transaction
            .open_table(super::super::FN_TABLE)?
            .insert(KEY, sig)?;
        transaction.commit()?;
        Ok(())
    }

    fn name_in(path: &Path) -> String {
        let sigs = SigLookup::open_with_wait(path, WAIT).unwrap();
        sigs.try_lookup_functions(&[KEY.to_string()]).unwrap()[KEY].join(";")
    }

    #[test]
    fn readers_can_open_the_old_content_until_the_new_one_is_complete() {
        let dir = Dir::new();
        let path = dir.0.join("sigs.redb");
        write_signatures(&path, &[(KEY, &["old()"])], &[]).unwrap();
        let early = SigLookup::open(&path).unwrap();
        replace(&path, WAIT, |db| {
            assert_eq!(name_in(&path), "old()");
            insert(db, "new()")?;
            assert_eq!(name_in(&path), "old()");
            Ok(())
        })
        .unwrap();
        assert_eq!(name_in(&path), "new()");
        // A reader from before keeps the content that it opened.
        let found = early.try_lookup_functions(&[KEY.to_string()]).unwrap();
        assert_eq!(found[KEY], ["old()"]);
        assert_eq!(dir.files(), ["sigs.redb", "sigs.redb.import.lock"]);
    }

    #[test]
    fn a_failed_change_leaves_the_database_as_it_was() {
        let dir = Dir::new();
        let path = dir.0.join("sigs.redb");
        write_signatures(&path, &[(KEY, &["old()"])], &[]).unwrap();
        let before = std::fs::read(&path).unwrap();
        for panics in [false, true] {
            let result: Result<()> = replace(&path, WAIT, |db| {
                insert(db, "new()")?;
                assert!(!panics, "expected by the test");
                bail!("stopped")
            });
            assert!(result.is_err());
            assert!(std::fs::read(&path).unwrap() == before);
            assert_eq!(dir.files(), ["sigs.redb", "sigs.redb.import.lock"]);
        }
    }

    #[test]
    fn a_copy_left_by_a_killed_import_is_not_used() {
        let dir = Dir::new();
        let path = dir.0.join("sigs.redb");
        let copy = dir.0.join("sigs.redb.import.redb");
        // Without a database, then with one.
        for name in ["first()", "second()"] {
            write_signatures(&copy, &[("22222222", &["leftover()"])], &[]).unwrap();
            replace(&path, WAIT, |db| insert(db, name)).unwrap();
            assert_eq!(name_in(&path), name);
            assert_eq!(SigLookup::open(&path).unwrap().counts(), (1, 0));
        }
    }

    #[test]
    fn the_result_can_be_opened_by_later_versions_of_redb() {
        let dir = Dir::new();
        let (new, old) = (dir.0.join("new.redb"), dir.0.join("old.redb"));
        write_signatures(&old, &[("22222222", &["kept()"])], &[]).unwrap();
        let had_old_format = |path: &Path| {
            let probe = dir.0.join("probe.redb");
            std::fs::copy(path, &probe).unwrap();
            open_directly(&probe).upgrade().unwrap()
        };
        assert!(had_old_format(&old));
        for (path, entries) in [(&new, 1), (&old, 2)] {
            replace(path, WAIT, |db| insert(db, "added()")).unwrap();
            assert_eq!(name_in(path), "added()");
            assert_eq!(SigLookup::open(path).unwrap().counts(), (entries, 0));
            assert!(!had_old_format(path));
        }
    }

    #[test]
    fn other_writers_are_reported() {
        let dir = Dir::new();
        let path = dir.0.join("sigs.redb");
        let assert_locked = |result: Result<()>| {
            let err = result.unwrap_err();
            let locked = matches!(err.downcast_ref(), Some(SigsError::Locked { .. }));
            assert!(locked, "{err:#}");
        };
        let nested = || replace(&path, Duration::from_millis(30), |db| insert(db, "b()"));
        replace(&path, WAIT, |db| {
            assert_locked(nested());
            insert(db, "a()")
        })
        .unwrap();
        assert_eq!(name_in(&path), "a()");

        let direct = open_directly(&path);
        assert_locked(nested());
        drop(direct);
        replace(&path, WAIT, |db| insert(db, "b()")).unwrap();
        // A direct writer is kept out as well, or its changes would be lost.
        replace(&path, WAIT, |_| {
            assert!(write_signatures(&path, &[(KEY, &["lost()"])], &[]).is_err());
            Ok(())
        })
        .unwrap();
        assert_eq!(name_in(&path), "b()");
    }

    #[test]
    fn a_database_that_another_process_creates_meanwhile_is_kept() {
        let dir = Dir::new();
        let direct = |path: &Path| write_signatures(path, &[(KEY, &["direct()"])], &[]).unwrap();
        for still_open in [false, true] {
            let path = dir.0.join(format!("{still_open}.redb"));
            let mut writer = None;
            let result = replace(&path, WAIT, |db| {
                direct(&path);
                writer = still_open.then(|| open_directly(&path));
                insert(db, "imported()")
            });
            let err = format!("{:#}", result.unwrap_err());
            assert!(err.contains("created by another process"), "{err}");
            drop(writer);
            assert_eq!(name_in(&path), "direct()");
            // The next attempt starts from that database.
            replace(&path, WAIT, |db| {
                assert!(db.begin_read()?.open_table(super::super::FN_TABLE).is_ok());
                insert(db, "imported()")
            })
            .unwrap();
            assert_eq!(name_in(&path), "imported()");
        }
    }

    /// What an import leaves behind if it is killed between claiming the path and renaming.
    #[test]
    fn an_empty_file_is_filled() {
        let dir = Dir::new();
        let path = dir.0.join("sigs.redb");
        File::create(&path).unwrap();
        replace(&path, WAIT, |db| insert(db, "new()")).unwrap();
        assert_eq!(name_in(&path), "new()");
    }

    #[test]
    fn a_failed_change_does_not_create_a_database() {
        let dir = Dir::new();
        let path = dir.0.join("sigs.redb");
        let result: Result<()> = replace(&path, WAIT, |_| bail!("stopped"));
        assert!(result.is_err());
        assert_eq!(dir.files(), ["sigs.redb.import.lock"]);
    }

    #[cfg(unix)]
    #[test]
    fn links_modes_and_write_protection_are_respected() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = Dir::new();
        let path = dir.0.join("sigs.redb");
        let link = dir.0.join("link.redb");
        write_signatures(&path, &[(KEY, &["old()"])], &[]).unwrap();
        symlink("sigs.redb", &link).unwrap();
        let set_mode = |mode| {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        set_mode(0o640);
        replace(&link, WAIT, |db| insert(db, "new()")).unwrap();
        assert!(link.is_symlink());
        assert_eq!(name_in(&path), "new()");
        let mode = path.metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o640);

        set_mode(0o440);
        // The superuser may write to it anyway.
        if OpenOptions::new().write(true).open(&path).is_err() {
            assert!(replace(&path, WAIT, |db| insert(db, "no()")).is_err());
            assert_eq!(name_in(&path), "new()");
        }

        let dangling = dir.0.join("dangling.redb");
        symlink("missing.redb", &dangling).unwrap();
        assert!(replace(&dangling, WAIT, |db| insert(db, "no()")).is_err());
        assert!(dangling.is_symlink());
        assert!(replace(&dir.0, WAIT, |db| insert(db, "no()")).is_err());
        assert!(!sibling(&dir.0, ".import.lock").exists());
    }
}
