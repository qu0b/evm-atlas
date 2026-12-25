# 2026-12-25: search for slow programs at random

- Tried: evolve 24 KB programs towards more CPU time (random pieces with valid jump targets, copies,
  parts of real contracts), to find inputs that take `evm-re` long.
- Scope: disassembly, CFG, `split_executable`, and `runnable_cfg`; about 29,000 programs in 40 s on
  six threads, starting from dev contracts and from nothing.
- Yield: at most 7 ms, although the same code took 1 s and 221 MB for a program that was found by
  reading it. `stated_ranges` stored one range per pair of addresses that a number in the code fits.
  That takes thousands of addresses of gaps, and thousands of numbers that are their distances, in one
  program. No small step towards that is any slower, so the search has nothing to follow.
- Retry of: no
- Killed by: -
- Worth retrying: yes, for costs that grow in small steps, such as the number of abstract states. A
  low maximum is no bound, though. For each loop inside a loop, write the program that makes both
  long, and add it to the tests.
- Evidence: `hostile_code_of_maximum_size_is_fast` in `crates/evm-re/tests/appended_data.rs`, PR #348
