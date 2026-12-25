# 2026-12-25: the last row written is not the newest one

- Tried: letting the last ingested row decide which code an address has (the catalog until now),
  while a rollup of segments lets the newest block decide
- Scope: `ingest-jsonl` and `fetch`, with an address that has other code in another block
- Yield: a dump read in another order gave another catalog. A row from block 100 replaced the code
  of block 200, and `export-indexed` published it, so the rollup never saw the newer code. The new
  code also kept the `source` of the old one. An address like `hello` was stored, and every later
  export failed.
- Retry of: no
- Killed by: code can change at an address (`CREATE2` after `SELFDESTRUCT`, EIP-7702), and dumps and
  historical fetches come in any order
- Worth retrying: no. No such row was found in practice: all 1,566 addresses of a mainnet dev
  catalog that have a block have the stored code at that block, and all 1,691 have it today.
- Still open: a row without a block can replace the code but leaves the block of the old one. An
  existing test expects this.
- Also: SQLite writes an open transaction to the file only when its page cache is full, and all
  connections of a process share that limit. A test that needs a half-written file has to wait for
  a journal that does not start with a zero byte. Otherwise it fails when other tests run beside it.
- Evidence: `store_edges.rs` and `read_only.rs` in PR #347
