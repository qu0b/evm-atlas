# 2026-12-26: Read each loop in a loop again, also after it was bounded once

- Tried: the walk that finds what can run has a budget, and dozens of hostile programs took at most 0.1 s. A
  mutant without a test led back to one of its limits, and from there to every loop in a loop.
- Scope: `landings` and `gets_to` in `crates/evm-re/src/lib.rs`, #348.
- Yield: five costs that the budget did not count, for 24 KB of code:
  - 12,000 times `DUP1; ISZERO`: for each value on the stack, the chain of `ISZERO`s was followed to its
    start. 3.2 s, now 0.01 s, because each `ISZERO` takes over what the one before it found.
  - 3,000 jumps with different masks: each constant was tried with each of them. 0.86 s, now nothing beyond 16.
  - 1,445 tables with more entries than the limit: they were read first, and counted then. 0.16 s.
  - Paths are sorted, which compares all their values. Only copying them was charged.
  - Copies of paths were charged after all of one step were made. 1,000 paths that lead to 400 stacks each took
    672 MB. Two programs for this did nothing: equal stacks are one, and the walk came to the block too early.
- Retry of: 2026-12-25-random-search-misses-quadratic-code.md
- Killed by: -
- Worth retrying: yes, after each change of the walk. A budget bounds what is charged and nothing else, so ask
  of each loop who pays for it. What happens once per block is not free if the block is the whole contract.
- Evidence: `hostile_code_of_maximum_size_is_fast` in `crates/evm-re/tests/appended_data.rs`. Without the fixes, one of its
  programs runs for more than a minute in a debug build, where the limit is a second.
  `crates/evm-re/tests/walk_memory.rs` counts memory, which a limit in time does not see.
