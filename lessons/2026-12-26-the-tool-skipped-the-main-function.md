# 2026-12-26: The mutation tool skipped the function that decides everything

- Tried: every mutant of `lib.rs`, `cfg.rs`, `disasm.rs`, and `opcode.rs` against the tests that reach it.
- Scope: `crates/evm-re/src/`, #348.
- Yield: the first run had no mutant in `gets_to`, 190 lines that decide what counts as code, and did not say
  so. The tool leaves out tests, and it took each function for one whose attributes contain "test". A doc
  comment is an attribute, and this one says "solc tests the result of a call".
- Then: 66 mutants that the tool cannot make (match arms, values) were written by hand, 14 went unnoticed. In one of
  them, a zero from an earlier block counts as not zero, and code that runs is hidden. The engine
  was right, but no test would have kept it so. 5,000 random programs with zeros and branches missed it as well.
- Retry of: no
- Killed by: -
- Worth retrying: yes. Before reading the results, list the lines without any mutant. A long range is a gap of the
  tool, not a sign of simple code. Match arms need mutants of their own.
- Evidence: `crates/evm-re/tests/appended_data.rs`, `crates/evm-re/tests/execution.rs`.
