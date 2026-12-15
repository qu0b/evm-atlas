# 2026-12-15: SQLite concurrent schema migration race leaves DB unopenable

- Tried: Reviewing concurrent open and migration behavior of the SQLite WAL store `AtlasStore::open` / `AtlasStore::init` in `crates/evm-store/src/lib.rs` (PR #29, review #53).
- Scope: `crates/evm-store/src/lib.rs` schema migration path (`MIGRATIONS`, `LATEST_SCHEMA_VERSION = 2`, `schema_version`) on fresh/pre-versioning (`user_version = 0`) databases.
- Yield: Two processes opening a fresh/v0 database concurrently could leave it permanently unopenable: `user_version = 1` while v2 columns already existed, so every later open failed with `schema migration 1 -> 2 failed: duplicate column name: analysis_version`.
- Retry of: no
- Killed by: `init` read `PRAGMA user_version` before any transaction, then applied each `MIGRATIONS[i]` in its own `TransactionBehavior::Immediate` transaction without re-checking `user_version` inside the write lock. The losing connection re-ran the idempotent v1 DDL and committed `user_version = 1` over a database another connection had already upgraded to v2; its v2 `ALTER TABLE bytecodes ADD COLUMN analysis_version` then failed, and rollback left `user_version = 1` with v2 columns/tables present.
- Worth retrying: no; prevention: re-read `PRAGMA user_version` inside the `BEGIN IMMEDIATE` transaction and skip migrations already applied, or apply all pending migrations atomically in one `IMMEDIATE` transaction and set the final `user_version` only after all DDL succeeds; add a concurrent-open regression test that holds a write lock, starts two opens, and verifies the final version and reopenability.
- Evidence: PR #29, review #53.
