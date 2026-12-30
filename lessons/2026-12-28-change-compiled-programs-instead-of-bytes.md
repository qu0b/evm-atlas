# 2026-12-28: change compiled programs instead of bytes, and keep their jumps right

- Tried: a deterministic test that changes the compiled programs of `tests/fixtures/` at random and checks for panics,
  deep recursion, memory, time, and the same output twice, re-core
- Scope: 1,462 programs of up to 1,024 bytes from solc, Solar, and Vyper, one round of changes each; the report, the
  skeleton with made-up names, and the parameter types
- Yield: nothing on `main`. On an older state of the function bodies (656f133a) it finds the memory that was reserved
  for a length in the code. It does not find the recursion that overflowed the stack of a worker (dad31a92), not in one
  round and not in seven minutes: that takes a loop over bits that the type of an argument does not have
- Retry of: no
- Killed by: -
- Worth retrying: yes, in a release build with `CHANGES_PER_PROGRAM=100`, for each new pass and for merges of open
  branches
- Evidence: `crates/evm-re/tests/changed_programs.rs`
- **Changes of single bytes do not get far,** because the jumps behind them lead nowhere. The engine has 79 additions
  that are guarded against an overflow. In the random test that was there (`adversarial_bytecode`), 2 of them do
  overflow, in this one 17. So a plain `+` at one of these places would be noticed.
- **Three things keep a changed program alive:** jump targets are labels until the end, what is put in leaves the stack
  as it was, and an instruction is exchanged for one with as many operands and results. Three of four programs still
  have functions that the engine finds.
- **Try it on a fault that was there.** Two old engines showed what the test can find and what it cannot. A test that
  passes on `main` says nothing about that.
- **An abort is no panic.** `catch_unwind` does not see a stack that overflows or memory that is refused. Write the
  program to a file before it runs, and let the allocator refuse what no program may need, or the fault takes the
  machine down first.
- **A release build hides the failure of a new pass.** The report notes it, and the analysis goes on. So the test looks
  for such a note, or the long search would pass for a pass that panics.
- **Let each program depend on its own seed only,** or a new fixture changes all of them, and an unrelated PR turns red.
