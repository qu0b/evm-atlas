# 2026-12-28: the limits on time and memory were only tested at the old code size

- Tried: running every hand-made worst case of `analysis_time`, `analysis_memory`, and `shared_error_memory` with 65,536
  instead of 24,576 bytes, because EIP-7954 raises the largest code of a contract with Amsterdam, re-core
- Scope: `crates/evm-re/tests`; families of generated programs at both sizes on a release build; real sources that compile to
  24 to 64 KiB
- Yield: two costs that grow with the square of the code size, both once per function that cannot be followed to its end.
  With them, one time limit does not hold: 21.1 s of 20, and 8.2 s at the old size. The program that shows the other one takes
  0.7 s of CPU time in a release build at the old size, and 5.5 s at the new one. One memory limit does not hold either (102 MiB
  of 64), because what is kept per block grows with the blocks. The other limits hold
- Retry of: no
- Killed by: -
- Worth retrying: yes, after each new pass. A budget says nothing about work that is done once per function or once per state
  and looks at the whole code
- Evidence: `many_functions_that_hash_a_word_that_may_be_in_the_code` in `crates/evm-re/tests/analysis_time.rs`; `explore` in `selector.rs` and `reachable_from_context_sensitive` in `cfa/reachability.rs`
- **Measure at two sizes and look at the ratio.** At one size, 0.7 s looks like a normal contract. The same program took
  7.5 times as long with 2.67 times the code, and that ratio names the fault without any profile.
- **"Once per function" is the pattern.** A limit on the states of a function does not cover a pass over all `JUMPDEST`s that
  runs before or after the states are explored. Code of 64 KiB has room for 3,000 functions and 32,000 `JUMPDEST`s.
- **Check that the program does what its name says.** The first version jumped to `calldataload(0)`. That begins with the
  selector and is never an address, so the engine rightly followed each function to its end, and the program was fast.
- **Raise a limit by at most as much as the time of its program grew, and never by more than the size.** Then no limit has more
  room than before, and a fault that grows like the program is found as before, also where a budget ends the work.
- In 37 real contracts of 24 to 44 KB, the budgets hide no function, event, error, or slot: 2.67 times as much of each budget finds
  the same. But two of them lose the types that their last functions return, and one has six `view` functions that are called
  `nonpayable`. Compare every field: two sets of findings can be equal while labels and types differ.
