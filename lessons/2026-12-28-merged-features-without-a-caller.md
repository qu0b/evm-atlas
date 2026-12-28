# 2026-12-28: Two merged features that no user could see

- Tried: read what is on `main` after 25 PRs were merged, from the command that a user runs.
- Scope: every public function of `evm-re` and `evm-store`, and who calls it outside of tests.
- Yield: 1. #351 and #353 declare return types, storage types, `receive`, and `fallback` in
  `emit_solidity_skeleton_with_code`. `evm-atlas emit` still called the older function next to it, so skeletons
  had none of this. Both PR texts say so, because the CLI belongs to another role.
- Why nothing failed: the tests of both PRs call the new function, their scores were measured with a patched
  CLI, and the old function still does what its own tests ask for. `compile-rate` runs the real `emit`, but
  its totals are not a gate.
- The gates looked the other way, too: the tests that limit time and memory on hostile code still call the old
  function, so they do not measure what `emit` runs.
- Retry of: no
- Killed by: -
- Worth retrying: yes, after each batch of merges. List the public functions that only tests call. A new entry point
  next to an old one is not finished until its callers have moved, and a sentence such as "the CLI does not use this
  yet" needs somebody who is told.
- Evidence: `crates/evm-atlas-cli/tests/cli_emit_types.rs`, #351, #353.
