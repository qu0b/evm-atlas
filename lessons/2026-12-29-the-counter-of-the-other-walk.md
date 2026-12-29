# 2026-12-29: the counter of the other walk said that no limit was reached

- Tried: finding out why following Vyper's table of jumps lost four right mappings on the blind set, invented one, and
  added unknown writes, all in one contract that nobody may look at. Dev had lost nothing.
- Scope: `cfa/`, for contracts of Vyper and for all that need more than 24,000 states
- Yield: two causes that the totals had mixed up.
  - The order of hashed words. `keccak256(20 . keccak256(x . 5))` is `m[x][20]` in Solidity and
    `d[keccak256(_abi_encode(x, 5))]` in Vyper. It counted as a proof of Solidity and turned all mappings of the contract.
    It counts as ambiguous now. `corpus-eval` found the forms with random programs. The one that blind has, keys that are
    constants in each round of a loop, needs another rule, because a table of jumps alone does not show Vyper: programs in
    Huff have the same one and hash like Solidity.
  - The limit on states. `cfa_states_explored` belongs to the walk for the dispatcher. The slots come from a longer one that
    tells functions apart, and that had reached its limit in two dev contracts. Then it began again with all functions
    joined, and a write that it knew exactly became one to any slot. It goes on now and shares only new contexts: 77 needless
    unknown writes less in 12 dev contracts, 23 % fewer states for those that reach the limit.
- Refuted on the way: a lower limit on states or contexts alone loses no slot on dev, and no Vyper contract on dev shows the
  order of Solidity.
- Taken back: "a table of functions means Vyper". It repaired all forms, no random code of mainnet spoke against it, and one
  program in Huff did.
- Retry of: 2026-12-26-a-limit-that-is-reached-is-a-silent-miss.md
- Killed by: -
- Worth retrying: print which limit was reached in a report. One field for each walk, not one for both.
- **Lower a limit and compare again.** It takes seconds with a small build of one module, and shows on dev what blind only
  hints at.
- Evidence: `crates/evm-re/tests/order_of_hashes.rs`, `functions_that_were_told_apart_stay_apart` in `cfa_budget.rs`
