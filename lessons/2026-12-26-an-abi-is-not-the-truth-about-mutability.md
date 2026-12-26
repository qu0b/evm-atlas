# 2026-12-26: an ABI is not the truth about mutability

- Tried: finding out how much of the mutability error (about 6% of functions in every table) is the engine's.
  `mutability-eval` puts `pure` on every function of the contract's sources and loosens what solc's own check
  refuses, until it accepts. That gives the strictest label for each function.
- Scope: Solidity from 0.4.17 on, the first 300 verified contracts by codehash of the dev and of the blind set,
  12,607 functions, and 600 contracts on dev later.
- Yield: the ABIs are right for .936 (dev) and .940 (blind), the merge of all open engine PRs for .987 and .992,
  `main` for .907 and .921. `eval` puts `main` and the merge at most .09 apart and hides that the
  merge is closer to the truth than the ABIs. Of its labels that are too strict on dev, each `check` was read:
  dead code, unused values, or a hook that only another contract overrides, so no fault. Labels that are too
  loose come from linked libraries (`DELEGATECALL`) and from `CALL` before 0.5, which bytecode cannot tell apart
  from writes. What is left is an immutable of 32 bytes, which looks like a constant.
- Retry of: no
- Killed by: -
- Worth retrying: yes, for each release of the engine. Do not tune labels to `eval` any more.
- Two mistakes on the way: a `constant` before 0.5 can be computed from state, so its getter is not always `pure`;
  and an override in an unrelated contract of the same sources loosens the function that it overrides, which
  first looked like engine faults (reason `override`).
- Evidence: `py/evm_atlas/mutability_truth.py`, `py/tests/test_mutability_truth.py`
