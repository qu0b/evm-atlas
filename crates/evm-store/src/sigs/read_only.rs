//! Read-only access to a `redb` file for any number of concurrent processes.
//!
//! `redb` 2.x only offers a read-write handle: opening one takes an exclusive file lock and rewrites
//! the header, so two processes can never read the same database at once. [`ReadOnlyFile`] takes a
//! *shared* lock instead and keeps everything `redb` writes (header flags, allocator state, crash
//! repair) in memory. The file itself is never modified, and a `redb` writer still excludes readers
//! because both sides lock the whole file.

use super::SigsError;
use redb::{Builder, Database, StorageBackend};
use std::collections::BTreeMap;
use std::fs::{File, TryLockError};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

const BLOCK_LEN: usize = 4096;
const LOCK_POLL_INTERVAL: Duration = Duration::from_millis(20);
/// After this long, a waiting process says on stderr what it is waiting for.
const LOCK_NOTICE_AFTER: Duration = Duration::from_secs(1);

/// Open `path` for reading, waiting up to `lock_wait` for a process that is writing to it.
pub(super) fn open(path: &Path, lock_wait: Duration) -> Result<Database, SigsError> {
    let unreadable = |reason: String| SigsError::unreadable(path, reason);
    // Checked before opening: opening a FIFO would block.
    let metadata = std::fs::metadata(path).map_err(|err| unreadable(err.to_string()))?;
    if !metadata.is_file() {
        return Err(unreadable("not a regular file".to_string()));
    }
    let file = File::open(path).map_err(|err| unreadable(err.to_string()))?;
    wait_for_lock(path, lock_wait, || file.try_lock_shared())?;
    let backend = ReadOnlyFile::new(file).map_err(|err| unreadable(err.to_string()))?;
    // `redb` would initialize a new database in an empty backend.
    if backend.state().len == 0 {
        return Err(unreadable("file is empty".to_string()));
    }
    super::guarded(path, || Ok(Builder::new().create_with_backend(backend)?))
}

/// Repeat `try_lock` for up to `lock_wait` while another process holds the lock.
pub(super) fn wait_for_lock(
    path: &Path,
    lock_wait: Duration,
    try_lock: impl Fn() -> Result<(), TryLockError>,
) -> Result<(), SigsError> {
    let start = Instant::now();
    let mut noticed = false;
    loop {
        match try_lock() {
            Ok(()) => return Ok(()),
            // `redb` does not lock on such platforms either.
            Err(TryLockError::Error(err)) if err.kind() == io::ErrorKind::Unsupported => {
                return Ok(());
            }
            Err(TryLockError::Error(err)) => {
                return Err(SigsError::unreadable(path, err.to_string()));
            }
            Err(TryLockError::WouldBlock) => {
                let waited = start.elapsed();
                if waited >= lock_wait {
                    return Err(SigsError::Locked {
                        path: path.to_path_buf(),
                        waited,
                    });
                }
                if waited >= LOCK_NOTICE_AFTER && !noticed {
                    noticed = true;
                    eprintln!(
                        "waiting for another process that is changing signature db {}",
                        path.display()
                    );
                }
                std::thread::sleep(LOCK_POLL_INTERVAL.min(lock_wait - waited));
            }
        }
    }
}

/// A file that is only ever read, with writes kept in memory on top of it.
#[derive(Debug)]
struct ReadOnlyFile {
    state: Mutex<State>,
}

#[derive(Debug)]
struct State {
    file: File,
    /// Leading bytes still backed by the file; everything after them reads as zero.
    file_len: u64,
    len: u64,
    /// Written blocks by block index. They shadow the file.
    written: BTreeMap<u64, Box<[u8; BLOCK_LEN]>>,
}

impl ReadOnlyFile {
    fn new(file: File) -> io::Result<Self> {
        let len = file.metadata()?.len();
        Ok(Self {
            state: Mutex::new(State {
                file,
                file_len: len,
                len,
                written: BTreeMap::new(),
            }),
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl State {
    fn check_range(&self, offset: u64, len: usize) -> io::Result<()> {
        match offset.checked_add(len as u64) {
            Some(end) if end <= self.len => Ok(()),
            _ => Err(io::ErrorKind::UnexpectedEof.into()),
        }
    }

    /// Fill `out` from the file alone, with zeros past `file_len`.
    fn read_file(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        let available = self.file_len.saturating_sub(offset).min(out.len() as u64) as usize;
        let (backed, rest) = out.split_at_mut(available);
        if !backed.is_empty() {
            self.file.seek(SeekFrom::Start(offset))?;
            self.file.read_exact(backed)?;
        }
        rest.fill(0);
        Ok(())
    }
}

/// Split `offset..offset + len` at block boundaries into `(block, start in block, range in buffer)`.
fn block_spans(
    offset: u64,
    len: usize,
) -> impl Iterator<Item = (u64, usize, std::ops::Range<usize>)> {
    let mut done = 0;
    std::iter::from_fn(move || {
        if done == len {
            return None;
        }
        let position = offset + done as u64;
        let start = (position % BLOCK_LEN as u64) as usize;
        let count = (BLOCK_LEN - start).min(len - done);
        let span = done..done + count;
        done += count;
        Some((position / BLOCK_LEN as u64, start, span))
    })
}

impl StorageBackend for ReadOnlyFile {
    fn len(&self) -> io::Result<u64> {
        Ok(self.state().len)
    }

    fn read(&self, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        let mut state = self.state();
        state.check_range(offset, len)?;
        let mut out = vec![0; len];
        state.read_file(offset, &mut out)?;
        for (block, start, span) in block_spans(offset, len) {
            if let Some(data) = state.written.get(&block) {
                let count = span.len();
                out[span].copy_from_slice(&data[start..start + count]);
            }
        }
        Ok(out)
    }

    fn set_len(&self, len: u64) -> io::Result<()> {
        let mut state = self.state();
        if len < state.len {
            // Bytes cut off here must read as zero if the storage grows again.
            state.file_len = state.file_len.min(len);
            let (block, start) = (len / BLOCK_LEN as u64, (len % BLOCK_LEN as u64) as usize);
            state.written.split_off(&(block + 1));
            if let Some(data) = state.written.get_mut(&block) {
                data[start..].fill(0);
            }
        }
        state.len = len;
        Ok(())
    }

    fn sync_data(&self, _eventual: bool) -> io::Result<()> {
        Ok(())
    }

    fn write(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        let mut state = self.state();
        state.check_range(offset, data.len())?;
        for (block, start, span) in block_spans(offset, data.len()) {
            if !state.written.contains_key(&block) {
                let mut content = Box::new([0; BLOCK_LEN]);
                state.read_file(block * BLOCK_LEN as u64, &mut content[..])?;
                state.written.insert(block, content);
            }
            if let Some(content) = state.written.get_mut(&block) {
                content[start..start + span.len()].copy_from_slice(&data[span]);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn backend_over(content: &[u8]) -> (ReadOnlyFile, std::path::PathBuf) {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "evm-atlas-read-only-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&path, content).unwrap();
        let backend = ReadOnlyFile::new(File::open(&path).unwrap()).unwrap();
        (backend, path)
    }

    /// Every operation must agree with a plain in-memory buffer, and the file must stay as it was.
    #[test]
    fn behaves_like_a_buffer_and_never_touches_the_file() {
        let original: Vec<u8> = (0..3 * BLOCK_LEN + 700).map(|i| (i % 251) as u8).collect();
        let (backend, path) = backend_over(&original);
        let mut model = original.clone();
        // xorshift64: deterministic operation sequence.
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = |bound: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % bound as u64) as usize
        };
        for step in 0..4_000 {
            match next(8) {
                0 => {
                    let len = next(6 * BLOCK_LEN);
                    backend.set_len(len as u64).unwrap();
                    model.resize(len, 0);
                }
                1..=3 => {
                    let offset = next(model.len() + 1);
                    let len = next((model.len() - offset).min(2 * BLOCK_LEN) + 1);
                    let data = vec![(step % 255) as u8 + 1; len];
                    backend.write(offset as u64, &data).unwrap();
                    model[offset..offset + len].copy_from_slice(&data);
                }
                _ => {
                    let offset = next(model.len() + 1);
                    let len = next(model.len() - offset + 1);
                    assert_eq!(
                        backend.read(offset as u64, len).unwrap(),
                        model[offset..offset + len],
                        "step {step}: read {len} at {offset}"
                    );
                }
            }
            assert_eq!(backend.len().unwrap(), model.len() as u64);
        }
        assert_eq!(std::fs::read(&path).unwrap(), original);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn out_of_range_access_is_an_error() {
        let (backend, path) = backend_over(&[7; 100]);
        assert_eq!(backend.read(100, 0).unwrap(), Vec::<u8>::new());
        for (offset, len) in [(0, 101), (100, 1), (u64::MAX, 1), (u64::MAX, 0)] {
            assert!(backend.read(offset, len).is_err(), "read {len} at {offset}");
            assert!(
                backend.write(offset, &vec![0; len]).is_err(),
                "write {len} at {offset}"
            );
        }
        std::fs::remove_file(path).unwrap();
    }
}
