# 2026-12-29: A judge that repeats a step of the engine

- Tried: checking whether `flow-eval` judges the blocks that a report is about. The report says how many blocks a function
  reaches, not which ones. So the scorer explored each function again, with a budget that it guessed the way the engine once
  computed it, and took the result for the answer of the engine.
- Scope: `crates/evm-eval/src/flow.rs`; 160 random contracts of the dev catalog, and the 2,439 of the active dev catalog that have
  recorded jumps.
- Yield: 51 of the 4,447 functions in the random contracts and 68 of the 3,488 that traced calls entered have another number of blocks in the
  report than in the scorer. They are `not_judged` now.
- Retry of: no
- Killed by: -
- **How it grew old:** the engine got a second walk that follows every path of a function, and the exploration that the scorer knew
  became the one for functions where that walk gives up. Nothing failed. The scorer still found nearly the same blocks, and
  `claimed_complete_wrongly` stayed 0, also for functions of which it had looked at other blocks than the engine.
- **It can be wrong both ways.** Where it finds fewer blocks, a call that ran one of the others contradicts a report that is right. That
  is how it was noticed, with a real call. Where it finds more, a block that the engine has lost counts as reached.
- **The sizes were there to compare.** The code already looked at the number in the report, to choose between two budgets, and went
  on with the first one if neither fitted.
- Limits: two sets of the same size are taken for the same one. What the functions that are not judged claim is not checked
  here; for that, the engine would have to say which blocks it means.
- Worth retrying: yes, once the engine gives that list.
- Evidence: the unit tests in `crates/evm-eval/src/flow.rs`
