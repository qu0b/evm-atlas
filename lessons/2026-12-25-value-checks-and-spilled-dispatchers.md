# 2026-12-25: evaluate with a nonzero call value, and expect dispatcher variables in memory

- Tried: replacing the "`CALLVALUE` check within four blocks of the entry" scan in `selector.rs` with
  its definition. The function is evaluated with `msg.value != 0`, and it is nonpayable if no path can
  then succeed. The dispatcher evaluator also got sparse memory instead of its first 64 bytes.
- Scope: `crates/evm-re/src/selector.rs`, `crates/evm-re/src/selector/dispatcher.rs`; 607 dev and 488
  blind holdout verified contracts, and 683 generated via-IR contracts.
- Yield: every declared `payable` function is labelled payable (384 dev, 275 holdout), and no declared
  `nonpayable` one is. Selector recall on the larger dev set went from .9963 to 1.0000.
- Notes for the next change here:
  - solc's via-IR pipeline moves variables that do not fit the stack to fixed memory above `0x80`.
    That can hit the dispatcher's own variables, and then every selector is lost, not some. It
    happened in 1 of 607 dev contracts, but in 46 of 683 generated ones built for `paris` or
    `london`. A rare total failure barely moves an average.
  - Argument loops run with concrete counters, so a long array used up the budget. Forgetting the
    state after a few visits to a block bounds the loop and only adds paths, so it stays sound.
  - A solc library cannot declare `payable` and has no value check. It is recognizable by
    `ADDRESS == <own address>` before the dispatch. The same comparison inside a function body is a
    UUPS check, whose function can be payable.
  - `GAS` before a call is an operand, not `gasleft()`.
- Not covered: optimized via-IR moves the library check into the body when only one function writes,
  and then the code equals a UUPS check, so those functions stay `payable`. Legacy solc pushes the
  precompile address of `sha256` in an earlier block, so such functions stay `view`.
- Retry of: 2026-12-25-dispatchers-need-evaluation-not-patterns.md
- Killed by: -
- Worth retrying: no
- Evidence: branch `work/re-emit-semantic-dispatcher`
