# 2026-12-25: dispatchers need evaluation, not patterns

- Tried: replacing the dispatcher byte patterns in `selector.rs` with a small evaluator that treats
  only `calldataload(0) >> 224` as symbolic and reports a function when a branch proves
  `selector == c`.
- Scope: `crates/evm-re/src/selector.rs`, `crates/evm-re/src/selector/**`; 297 dev and 244 blind
  holdout verified contracts, 505 unlabeled dev runtimes, and generated Vyper contracts on 0.3.9,
  0.3.10, 0.4.0, and 0.4.3 in every optimizer mode, legacy and Venom.
- Yield: selector recall .8150 -> 1.0000 (dev) and .8907 -> 1.0000 (holdout). One mechanism covers
  Vyper sparse and dense jump tables, Vyper 0.2 value checks between comparisons, unoptimized
  via-IR (the shift sits in a helper function), and solc 0.4 `EXP(2, 0xe0)`. It also removed the
  false selectors `0x00000000` and `0x000000e0`, which were a call-value check and a shift amount.
- Notes for the next change here:
  - A fork over table indices must be charged to the instruction budget. Without that, a 24 KB
    input queued millions of paths (3.2 s instead of 0.02 s).
  - solc before 0.4.10 compiles `throw` to a jump to an invalid destination, so a value check may
    have no reverting block at all.
  - A block that contains `CALLVALUE` and can revert is not a value check: `x + msg.value` has an
    overflow check. Look at what the `JUMPI` condition is.
  - `sol05-ownable` and `sol07-pausable` in `corpus/golden` are hand-assembled with swapped
    binary-search branches: every one of their 8 functions reverts when called. An evaluator that
    enforces `GT`/`LT` pivots reports none of them.
- Not covered: several selectors sharing one branch through `OR`, and `msg.sig` compared while still
  left-aligned (admin checks inside transparent proxies, absent from the ABI).
- Retry of: no
- Killed by: -
- Worth retrying: no
- Evidence: branch `work/re-emit-semantic-dispatcher`
