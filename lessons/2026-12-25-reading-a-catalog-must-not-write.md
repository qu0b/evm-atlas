# 2026-12-25: Reading a catalog must not write to it

- Tried: every reading command on a catalog without write permission, on a SQLite file of another program, and next to a running ingest (store-cli).
- Scope: `crates/evm-store/src/read_only.rs`; a mainnet catalog with 1,434 contracts.
- Yield: `open` creates tables and sets WAL mode, and reading commands used it too. All six failed on a protected snapshot, and `stats` added six tables to a foreign database.
- Retry of: no
- Killed by: -
- Worth retrying: no. New reading commands use `AtlasStore::open_existing`.
- `SQLITE_OPEN_READ_ONLY` alone is not enough. Catalogs are in WAL mode, and readers of those need a `-shm` file that SQLite cannot create in a protected directory. Only `immutable=1` works there, and it silently ignores the `-wal` file, so check first that this file is empty or missing. SQLite keeps it next to the target of a link, not next to the link.
- Error codes with SQLite 3.45 and 3.46: `READONLY_DIRECTORY` for a clean snapshot, `CANTOPEN` if there is a `-wal` file but no `-shm`. An interrupted transaction without WAL gives other codes (`READONLY_ROLLBACK`, `IOERR_DELETE`). It must stay an error, because the file alone is half written.
- Evidence: `crates/evm-store/tests/read_only.rs`. As root, permissions have no effect, so its two refusal tests end early there.
