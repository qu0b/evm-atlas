# 2026-12-25: Bounding a path search by visits per block

- Tried: stopping the dispatcher evaluator of `evm-re` from following a copy loop until its budget is
  spent, by forgetting the state of a path once its block had been visited 64 times by any path.
- Scope: throwaway builds on the merged open PRs, scored on six catalogs: 607 verified dev contracts,
  2441 active dev ones, 548 generated ones, and the 488 and 2427 of the two holdouts.
- Yield: a 548-byte contract went from more than 200 to about 25 ms of CPU. All four dev scores were
  identical to the last digit, but the verified holdout lost 3 events and 14 mutability labels.
- Retry of: no
- Killed by: the holdout loss. The likely cause, not traced because the holdout is blind: visits per
  block also count different paths through a block that many functions share, so a contract with
  enough functions reaches any such limit without a loop.
- Worth retrying: not in this form. Counting the backward jumps of each path instead finds repetition
  only. With the same limit of 64 it was as fast on the same contracts and changed no score on any of
  the six catalogs. Identical dev scores do not show that a new limit is harmless: score the holdout
  before keeping one.
- Evidence: `evm-atlas-py cost-eval` measures the CPU time per contract
