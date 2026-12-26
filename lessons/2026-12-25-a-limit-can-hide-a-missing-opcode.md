# 2026-12-25: a limit can hide a missing opcode

- Tried: bounding the loops that the dispatcher walk follows, and keeping the creation code of
  deployed contracts out of the event search when a constant points into it by chance.
- Scope: `crates/evm-re/src/selector/**`; 610 dev and 721 blind holdout contracts, 2441 and 2427
  contracts active in random blocks, 548 generated ones, and 1375 generated factories from 8 solc
  versions.
- Yield: contracts with a copy loop analyze 2 to 20 times faster. Child events reported for generated
  factories: 10 -> 0. No event, selector, label, or fallback flag changed on any of the six catalogs.
- The loop bound (64 backward jumps on a path, then the state is forgotten) first turned
  `has_fallback_or_receive` wrong in 3 dev contracts whose fallback always reverts. They measure a
  revert string with `BYTE` in a loop. The evaluator did not know `BYTE`, so the loop had no end, and
  the old answer was right only because the budget ran out before anything was decided. Evaluating
  `BYTE` ends the loop after the string. Raising the limit would have hidden this again.
- Data starts behind the code that mentions it. So a block taken for running code by mistake cannot
  move the start of the data, and everything behind that start can be left out without an exception.
- Notes for the next change here:
  - Compare every field of the analysis, not only the scores. No score covers the fallback flag.
  - Compare sets, not counts. `found - expected` hid 297 missing events behind extra ones. Those are
    a `cfa/` gap that #330 closes.
  - Break each rule on purpose. The first `BYTE` test passed without `BYTE`: its bytecode was wrong.
- Retry of: 2026-12-25-a-topic-is-an-operand-not-a-neighbour.md
- Killed by: -
- Worth retrying: no
- Evidence: branch `work/re-emit-semantic-dispatcher`, `tests/event_topics.rs`,
  `tests/dispatcher_semantics.rs`
