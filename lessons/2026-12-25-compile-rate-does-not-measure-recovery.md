# 2026-12-25: Judging emitted skeletons by whether they compile

- Tried: using the solc compile rate as the only score for `evm-atlas emit`.
- Scope: 607 dev and 488 blind holdout contracts, engine with all open engine PRs merged.
- Yield: the rate is 1.0 on both sets. The same skeletons declare 0 of 3170 dev events, 0 of 2493
  custom errors, and 0 of 9783 return types, and name 10217 of 13741 functions.
- Retry of: no
- Killed by: everything the emitter cannot name becomes a comment or `unresolved_<selector>()`, which
  always compiles. `eval` did not show the gap either, because it scores the analysis, where the
  same events and errors are found.
- Worth retrying: no. Score the final output against the verified ABI by full signature. Compiling is
  a precondition, not a measure of recovery.
- Evidence: `py/evm_atlas/skeleton_abi.py`; `interface` in `evm-atlas-py compile-rate`.
