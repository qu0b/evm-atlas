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
- Retry of: 2026-12-25-random-search-misses-quadratic-code.md (on #348), for the rest of the engine
- Killed by: -
- Worth retrying: yes, after each new walk. For each limit, ask what the most expensive single step is,
  and what happens before the first step is counted
- Evidence: `crates/evm-re/tests/analysis_time.rs`, which fails on that merge and passes on `main`
