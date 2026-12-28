//! Opening a catalog without writing to it.

use crate::{AtlasStore, MAINNET};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OpenFlags, ffi};
use std::fmt::Write;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

impl AtlasStore {
    /// Open the catalog at `path` for reading. Fails if there is none: after a typing error, an
    /// empty database would look like a result.
    ///
    /// Works for files and directories without write permission, such as snapshots, and never adds
    /// tables to a database that is not a catalog.
    pub fn open_existing(path: &Path) -> Result<Self> {
        ensure!(path.is_file(), "no database at {}", path.display());
        // SQLite keeps its `-wal` file next to the file that a link points to.
        let path = &path
            .canonicalize()
            .with_context(|| format!("failed to resolve {}", path.display()))?;
        // SQLite itself falls back to reading if the file is write-protected. Asking for write
        // access lets the last reader clean up the `-wal` and `-shm` files.
        let conn = match connect(path, OpenFlags::SQLITE_OPEN_READ_WRITE) {
            Err(err) if needs_shared_memory(&err) => {
                ensure_complete(path)?;
                connect_immutable(path)
            }
            other => other,
        };
        let conn = conn.with_context(|| {
            format!("failed to read {} as an evm-atlas database", path.display())
        })?;
        Ok(Self {
            conn,
            chain_id: MAINNET,
        })
    }

    /// Like [`AtlasStore::open_existing`], but a missing catalog is created and has no contracts.
    pub fn open_existing_or_empty(path: &Path) -> Result<Self> {
        if path.exists() {
            Self::open_existing(path)
        } else {
            Self::open(path)
        }
    }
}

/// Connect and read the schema, because SQLite opens the file only when it is first used.
fn connect(path: &Path, flags: OpenFlags) -> rusqlite::Result<Connection> {
    let conn = Connection::open_with_flags(path, flags | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
    conn.pragma_update(None, "query_only", true)?;
    conn.prepare("SELECT codehash FROM bytecodes LIMIT 1")?
        .exists([])?;
    Ok(conn)
}

/// Readers of a WAL database share a `-shm` file. These are the errors if there is none and the
/// directory does not allow creating it. An interrupted transaction gives others.
fn needs_shared_memory(err: &rusqlite::Error) -> bool {
    err.sqlite_error().is_some_and(|e| {
        matches!(
            e.extended_code,
            ffi::SQLITE_READONLY_DIRECTORY | ffi::SQLITE_CANTOPEN
        )
    })
}

/// Fail if there are changes in a `-wal` file: without them, the database is outdated. So is it, for
/// all we know, if we cannot look.
fn ensure_complete(path: &Path) -> Result<()> {
    let mut wal = path.as_os_str().to_owned();
    wal.push("-wal");
    let wal = PathBuf::from(wal);
    let changes = match wal.metadata() {
        Err(err) if err.kind() == ErrorKind::NotFound => 0,
        metadata => metadata
            .with_context(|| format!("cannot tell whether {} has changes", wal.display()))?
            .len(),
    };
    ensure!(
        changes == 0,
        "{} has changes that are not in the database yet, and its directory is read-only; \
         open the database once where it is writable, or copy both files to such a place",
        wal.display()
    );
    Ok(())
}

/// Read the file alone, without locks. If another user can write to the directory, they must not
/// do so while this connection is open.
fn connect_immutable(path: &Path) -> rusqlite::Result<Connection> {
    let mut uri = String::from("file:");
    for byte in path.as_os_str().as_encoded_bytes() {
        write!(uri, "%{byte:02X}").expect("writing to a String");
    }
    uri.push_str("?immutable=1");
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI;
    connect(Path::new(&uri), flags)
}
