# 2026-12-25: a minimum per function is not a budget per contract

- Tried: bounding the work of label inference in `selector.rs` with limits per function (#332).
- Scope: three walks per function, and sets of blocks rebuilt per function; 24 KB contracts with
  100 to 1400 functions that all reach most of the code, found by random search.
- Yield: up to 8 s of CPU for one contract. The contract's budget was divided by the number of
  functions but never below a minimum, so 1000 functions could spend twice the budget. The other
  walks had no limit per contract at all. Five parts of the work cost about the same, so lowering a
  single constant did not help.
- What works: a budget that all functions draw from, set from the largest use seen on deployed
  contracts, and a label that claims nothing (`payable` or `nonpayable`) once it is spent. A question
  such as "can a write run after this block" has one answer per block, so it is computed once for the
  contract, backwards from the writes, instead of forwards for every function.
- Retry of: no
- Killed by: -
- Worth retrying: no. When a new walk per function is added, give it a limit per contract as well.
  Test it by comparing the cost of 300 and 1200 functions, which does not depend on the machine.
- Evidence: `many_functions_that_reach_the_whole_contract_share_one_budget` in
  `crates/evm-re/tests/function_bodies.rs`
