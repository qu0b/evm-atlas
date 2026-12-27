# 2026-12-25: reading one `sigs.redb` from many processes

- Tried: replacing `redb::Database::open` in `SigLookup` so that parallel `evm-atlas emit` runs can share a signature database.
- Scope: `crates/evm-store/src/sigs.rs`, `redb` 2.6.4 (the locked version), databases in file format v2.
- Yield: on `main`, 21 of 24 parallel runs printed no names, with exit code 0 and nothing on stderr. With a shared lock, 0 of 24 differ from a single run, and the file is no longer written to.
- Retry of: no
- Killed by: `redb::ReadOnlyDatabase` is not an option. It does not exist in 2.x, and 3.x rejects v2 files with `UpgradeRequired`, so existing databases would need a migration. Copying the file per process works but costs its full size (135 MB) each time.
- Worth retrying: yes, once `redb` 3.x and format v3 are adopted for other reasons; `sigs/read_only.rs` can then be deleted. What works in 2.x: a `StorageBackend` that takes `File::try_lock_shared` and keeps every write in memory. `redb` writes even when it only reads (header flag on open, allocator state on close, repair after a crash), so a backend that rejects writes cannot open a database. Both sides lock the whole file, so readers and `redb` writers still exclude each other.
- Before the `redb` dependency is raised: 5.0.1 refuses v2 files ("Manual upgrade required") and cannot upgrade them, so that takes `redb` 2.6. `evm-atlas import-signatures` writes v3. `redb` 5 opens such a file after one repair (0.4 s for 4.5M selectors), but not with `ReadOnlyDatabase` before that repair.
- `redb` doubles a file that is full. Three imports of 1.2M signatures gave 1078 MB with 354 MB in use; compacting the copy after each import gives 542 MB.
- A released file lock can stay for a moment. A process that another thread starts has a copy of every open file, with its lock, until it runs its program: 158 of 20,000 locks were still held after closing the file, 0 without such a thread. A test that takes a lock again without waiting is flaky as soon as another test in the same binary starts processes.
- Evidence: branches `work/store-cli-shared-signature-db` and `work/store-cli-signature-import`; tests in `crates/evm-store/tests/sigs_redb.rs` and `crates/evm-atlas-cli/tests/cli_sigs.rs`.
