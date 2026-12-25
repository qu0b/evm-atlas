# 2026-12-25: a limit on steps is not a limit on time

- Tried: reading every loop inside a loop of the engine, and writing the program that makes both long,
  because a random search had found nothing slower than 0.5 s (re-core stream)
- Scope: a local merge of the open engine PRs; dispatcher walk, proxy walk, RC-CFA, error tracing, and
  the symbolic pass; programs of at most 24 KB
- Yield: 29 s of CPU for one contract, in a release build. Every walk had a limit and kept to it:
  - An `EXP` with a large exponent counted as one instruction and took hundreds of multiplications.
  - What a branch tests was worked out with a search through the whole stack for each `ISZERO` in the
    block, and again for each function.
  - Each exploration collected all `JUMPDEST`s again, and there was one exploration per block.
  - Each new state looked up 128 words in a set, and joined 256 words one by one.
- Second round, for the walks that read types for the skeleton (#351, #353): 6.8 s and 706 MB for one
  contract, in a release build. The real contract that takes longest needs 0.9 s in total.
  - Neither walk knew that execution halts with more than 1024 words on the stack. That is a limit
    without a choice to make, for every walk that starts at PC 0.
  - A comparison and a read of the free memory pointer looked at the whole stack and cost one step.
  - Merging two states made a new set of literals per word, and every set was kept. Charging for each
    word that differs is wrong: real contracts use up that budget already, and lose types. A limit on
    the sets, far above the 240 that a real contract needs, changes no skeleton of 3,370 contracts.
- Tests: a program that is stopped by a new limit does not test the others any more. Write another
  version that stays below it.
- Retry of: 2026-12-25-random-search-misses-quadratic-code.md (on #348), for the rest of the engine
- Killed by: -
- Worth retrying: yes, after each new walk. For each limit, ask what the most expensive single step is,
  and what happens before the first step is counted
- Evidence: `crates/evm-re/tests/analysis_time.rs`, which fails on that merge and passes on `main`
