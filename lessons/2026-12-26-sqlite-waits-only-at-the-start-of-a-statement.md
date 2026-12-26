# 2026-12-26: SQLite waits for a lock only at the start of a statement

- Tried: killing `ingest-jsonl` at nine points with three signals, and running several commands on
  one catalog at once, then comparing the tables with those of an undisturbed run.
- Scope: `AtlasStore::open` and `stats` in `crates/evm-store/src/lib.rs`, on 867 to 3,503 dev contracts.
- Yield: stored contracts were never lost or damaged. Creating a catalog had two faults:
  - 12 of 1,200 processes that opened a new catalog with others ended with "database is locked"
    within milliseconds, although `rusqlite` waits 5 s for a lock. `PRAGMA journal_mode = WAL` reads
    the file first and needs the write lock later. SQLite does not wait there, because two
    processes that both hold a read lock would wait for each other. The set-up is repeated now.
  - 17 of 400 processes killed while they created a catalog left one to five of the six tables,
    because each `CREATE TABLE` was a transaction of its own. All are created in one now.
  - `stats` counted in seven statements, so its numbers could belong to different moments.
- For tests: let another connection hold `BEGIN IMMEDIATE` on a new file. A connection that only
  reads is not enough: SQLite does wait for that one, so the test passed without the fix. And check
  that opening a complete catalog does not take the write lock, or it waits for every writer.
- Retry of: 2026-12-15-sqlite-concurrent-migration-race.md, for the schema without versions. On #29
  the fault described there still exists: 7 of 8 processes fail.
- Killed by: -
- Worth retrying: no, unless a command writes to a catalog in more than one transaction per contract.
- Evidence: branch `work/store-cli-segment-streaming`, `crates/evm-store/tests/shared_catalog.rs`.
