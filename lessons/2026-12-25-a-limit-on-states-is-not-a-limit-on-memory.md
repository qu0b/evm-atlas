# 2026-12-25: a limit on explored states is not a limit on memory

- Tried: searching for programs of at most 24 KB that make one analysis slow or large, by changing a random program and keeping what costs more (re-core stream)
- Scope: `main` at 7aa1638 and a local merge of the open engine PRs; 13 searches of 35 to 45 s
- Yield: up to 511 MB for one contract on the merge, against 8 MB on `main` for the same programs. Every walk had a limit on its steps, and all time limits held. Two causes: a walk that keeps a copy of each state it has seen without paying for its size, and an exploration that keeps its states while a second one runs
- Retry of: no
- Killed by: -
- Worth retrying: yes, after each new walk. Keep the memory of a state in mind when choosing a limit on states: 24,000 states of 10 KB are 240 MB, once per core
- Evidence: `crates/evm-re/tests/analysis_memory.rs`. Catalogs of deployed contracts did not show it, and a guess from reading the code named the wrong module; measuring the stages one by one found the right one
