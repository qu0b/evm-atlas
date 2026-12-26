# 2026-12-25: Making RC-CFA states small, and spending what that saves

- Tried: Numbering the abstract values of an exploration, so that a state holds four bytes per value
  instead of 33. Then larger budgets, which memory had ruled out before.
- Scope: `crates/evm-re/src/cfa/**`; 610 verified and 2,441 active mainnet contracts (dev), hostile code.
- Yield: The numbering alone leaves all 610 reports byte-identical at 0.66x the CPU, and the largest
  analysis holds 13 MiB instead of 110. Even contracts at the state limit have fewer than 800 different
  values. With four times the states for storage and errors, 22 more custom errors are found on active
  dev and 4 on verified dev.
- Retry of: 2026-12-25-loops-that-move-the-stack.md (its higher state limit)
- Killed by: -
- What works: small constants are their own number and need no table. Where copies of a tested value lie
  is computed once per block, not once per state.
- A limit on states does not limit time. A recursive function with one block of 20 KB kept the engine busy
  for 15 s within 24,000 states. A state now counts as several if its block is long.
- Worth retrying: no for these variants:
  - fewer precise visits once a part of the budget is used: contexts are left out less often, but events
    are lost;
  - eight visits per context for facts: loops over arrays are followed turn by turn, and each element
    is reported as a variable. This looked like 48 more slots found;
  - eight visits for every function: some run out of states. It also seemed to resolve four times as many
    functions as it does, because a run that is cut off early has not met its unresolved jump yet. Count
    a function as resolved only if its exploration also finished.
- Worth retrying: yes for the 24,000 states of `run_rc_cfa`, which events come from. 96,000 find 22 more
  topics on active dev and lose none. `context_fanout_hits_state_cap_cleanly` fixes the number.
- Evidence: `crates/evm-re/tests/cfa_budget.rs`, `crates/evm-re/src/cfa/values.rs`.
