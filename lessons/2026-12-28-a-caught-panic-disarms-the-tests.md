# 2026-12-28: a pipeline that catches panics disarms the tests that look for them

- Tried: running `dispatch`, `proxy`, and `symbolic` as passes that are isolated with `catch_unwind`,
  as `ARCHITECTURE.md` asks, with callers and tests unchanged
- Scope: `pipeline.rs` and `analyze_bytecode` in `evm-re`
- Yield: 62 test files call `analyze_bytecode`, and one of them looked at `diagnostics`. With a
  planted panic for code that ends inside a `PUSH`, 11 tests in ten of these files fail if
  `analyze_bytecode` passes the panic on, and none if it does not.
- Retry of: no
- Killed by: a failed pass left a report that says "no functions, no proxy". Tests that wait for a
  panic see no panic, and `ingest-jsonl` and `reanalyze` store that report, the latter over a good
  one. Before, the run stopped.
- Worth retrying: no, not for fields that have no value for "unknown". `analyze_bytecode` now panics
  if a pass for such a field has failed. A failed pass that writes a section only leaves it out,
  which everybody can see, and in debug builds it panics as well, because tests are debug builds.
- **"Nothing found" and "did not finish" must not look the same.** Isolating a failure is only safe
  where its absence shows.
- Evidence: `only_a_section_can_be_left_out` in `crates/evm-re/src/pipeline.rs`
