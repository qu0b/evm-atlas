# 2026-12-15: SQLite concurrent schema migration race leaves DB unopenable

- Tried: Reviewing concurrent open and migration behavior of the SQLite WAL store (PR #29, review #53).
- Scope: `crates/evm-store` schema migration path on fresh/v0 databases.
- Yield: Two processes opening a fresh/v0 database concurrently could leave it permanently unopenable: `user_version = 1` while v2 columns already existed, so every later open failed with `duplicate column name`.
- Retry of: no
- Killed by: `PRAGMA user_version` was read outside a transaction, then each migration ran in its own `BEGIN IMMEDIATE` transaction without re-checking `user_version` inside the write lock, letting the losing connection move `user_version` backward before its DDL failed.
- Worth retrying: no; prevention: read `PRAGMA user_version` inside the `BEGIN IMMEDIATE` write transaction and either skip already-applied steps or apply all pending steps atomically in one `IMMEDIATE` transaction, and add a concurrent-open regression test.
- Evidence: PR #29, review #53.
