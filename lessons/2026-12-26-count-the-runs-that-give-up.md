# Count the runs that give up

The interpreter behind `tests/execution.rs` ended a run at any instruction that it could not compute, so that it
never reports code that cannot run. Division was one of these if an operand had more than 128 bits. Nothing said
so, and all tests passed.

A test of random dispatchers then used the same interpreter. solc before 0.5 reads the selector as
`calldataload(0) / 2^224`, so every call of such a program ended there. About 800 of 14,700 reported functions
"never ran", which looked like a fault of the engine.

- A run that ends early agrees with every report. Count how many runs end for this reason, by instruction.
- Look for the cause in the checker first if a whole group of programs disagrees.
- The compiled fixtures of `tests/execution.rs` do not divide by such numbers, so its results stay as they were.
  It now divides words of any size, with expected values from Python.
