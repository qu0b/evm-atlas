# 2026-12-25: a lost error, slot, or `view` label can be a correction

- Tried: auditing engine changes by the declared items that a change loses on the dev catalog, and
  reporting each one as a regression.
- Scope: the 25 items that three engine changes lost on 607 verified contracts.
- Yield: 0 regressions. All 25 are declared, but the deployed code cannot use them:
  - 10 errors of a diamond proxy. Only its constructor uses the library that declares them, yet solc
    0.8.17 also puts that library into the runtime code, where nothing jumps to it.
  - 10 string slots of OpenZeppelin's EIP-712 base, in 5 contracts. They are read only if an
    immutable holds a sentinel, and in these deployments it holds the short name or version itself.
  - 4 `view` functions of a Vyper contract that has no instruction reading any state.
  - 1 counter of ERC721A. solc left the test `type(uint256).max != type(uint256).max` in front of the
    only instruction that reads it.
- Retry of: no
- Killed by: ABIs, layouts, and mutability describe the source. A more precise engine loses recall on
  them. `attainable` does not show it, because the constants do occur in the code.
- Worth retrying: yes, as a list of candidates. Before calling one a regression, check that the entry
  point can reach the code with the deployed immutables. Executions (`activity-eval`, `flow-eval`) and
  generated contracts have no such items, so a loss there is real.
- Evidence: `py/evm_atlas/generated.py`, `py/evm_atlas/activity_truth.py`
