# 2026-12-26: an ABI is not the truth about mutability

- Tried: finding out how much of the mutability error (6 to 7% of functions in every table) is the engine's.
  `mutability-eval` puts `pure` on every function of the contract's sources and loosens what solc's own check
  refuses, until it accepts. That gives the strictest label for each function.
- Scope: Solidity from 0.4.17 on. The first 300 verified contracts by codehash of the dev and of the blind set
  (12,607 functions), then 1,200 on dev (1,168 judged, 25,336 functions).
- Yield: exact labels, on 300 contracts each: ABIs .936 (dev) and .940 (blind), `main` .907 and .921, the merge of
  all open engine PRs .987 and .992. On 1,168 dev contracts the merge has .994 and the ABIs .928. So the merge
  is closer to the truth than the ABIs that it was scored against.
  - 78 labels are stricter than what solc accepts. 28 are getters of 32-byte immutables, which look like constants,
    and 28 depend on overrides. The sources of the 22 others were read: code behind a certain revert, unused
    values, 32-byte immutables in an expression, or a hook that only another contract overrides. For one
    contract, a call on chain confirmed that its transfers always revert. None is a fault of the engine.
  - 83 are looser. 27 come from `CALL` before 0.5, and 49 are in contracts with a `DELEGATECALL`, mostly calls to
    linked libraries. Bytecode cannot tell either from a write. The other 7 are `view` for `pure`.
- Retry of: no
- Killed by: -
- Worth retrying: yes, for each new state of the engine. Do not tune labels to `eval` any more.
- Mistakes on the way, all in the score: a `constant` before 0.5 can be computed from state, so its getter is not
  always `pure`. The AST does not say `isPure` for a mere name, and taking that for "no" moved labels
  on the blind set only, which is how it was noticed. An override in an unrelated contract of the same sources
  loosens the function that it overrides (reason `override`).
- Evidence: `py/evm_atlas/mutability_truth.py`, `py/tests/test_mutability_truth.py`
