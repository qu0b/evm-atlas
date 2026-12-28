# 2026-12-28: a time limit needs a margin on both sides

- Tried: finding out why a pull request without a change to `evm-re` failed at `quotients_of_large_words`, and where the 565 s of the Rust tests in CI go, re-core
- Scope: `crates/evm-re/tests`
- Yield: one limit without a margin, two limits on the time of the clock, and one test binary that needed 210 of the 565 s, most of it for bookkeeping. It takes 2.4 to 3 times less CPU time now and prints the same
- Retry of: no
- Killed by: -
- Worth retrying: yes, for the next test at the top of the list (`function_bodies`, 31 s)
- Evidence: `quotients_of_large_words` failed in CI on #369, and `evaluation_is_bounded_on_hostile_dispatchers` in two local gates; neither branch changes the engine
- **Write down three numbers for a limit: today's time, the limit, and the time with the fault that the test is for.** The limit was 5 s, a runner of GitHub needed 5.4 s, and nobody knew the third number. Measure it before you raise a limit, with the fault planted, or the test may no longer see what it is for. And measure CPU time: a process that gets no processor also looks slow.
- **The time of the clock tests the machine.** `evaluation_is_bounded_on_hostile_dispatchers` took 3.5, 4.7, and 7.2 s in three copies next to each other. `timing::timed` counts the CPU time of the thread. Five files had an own copy of it or none.
- **In a build without optimizations, the elegant line is the expensive one.** `[a, b].map(Option::unwrap_or_default)`, twice for each executed instruction, took 15 % of the oracle's time, and one tree lookup per instruction and claim took a third. A profile of the debug build shows that, one of the release build does not.
- Before touching a test for its speed, keep the old binary. Both have to print the same for the same contracts, violations included.
