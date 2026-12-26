# Limit CPU time, not wall time

Four test files of `evm-re` allowed a few milliseconds of wall time for work on hostile code. On a machine that
other processes use as well, `const_mem_clone_bomb_and_interleaved_diamonds_complete_fast` failed at times. Its
engine code had not changed, so each time somebody ran the tests again and moved on.

**Reproduced:** 12 copies of the four test binaries on one core (`taskset -c`). With wall time, that test and
`quadratic_mload_add_mstore_chain_is_linear_and_fast` failed in 12 of 12 copies. With the CPU time of the thread
(`tests/timing/mod.rs`), nothing failed.

**The limits still work:** with extra work inside the measured part, each of the seven tests fails.

- Use `timing::timed` for a new limit on time, or count steps or bytes, which is better where it is possible.
- `/proc/thread-self/schedstat` moves in steps of a clock tick, 1 to 4 ms. For a limit of a few milliseconds,
  measure several runs together.
- A test that fails "sometimes" can be made to fail always. That costs less than running it again each time.
