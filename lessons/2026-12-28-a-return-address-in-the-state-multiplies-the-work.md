# 2026-12-28: a return address in the state multiplies the work by the number of callers

- Tried: the walk that tells code from data (`gets_to` in `lib.rs`) has a budget. A contract of 46 KB, which EIP-7954 will allow, used it up,
  and then nothing counts as data. A budget in proportion to the size would not have been enough
- Scope: `gets_to` and `Stacks` in `crates/evm-re/src/lib.rs`
- Yield: that contract needs 1.1 instead of 2.6 million units, and the most expensive one of 9,653 real contracts 0.34 instead of 0.93 million,
  with a limit of 1.05 million. One real contract of 12 KB had been over the limit all along (2.9 million, now 0.2): its table of
  strings counted as code. For all others, the same blocks run as before
- Retry of: no
- Killed by: -
- Worth retrying: yes, for each walk that keeps the whole stack in its state
- Evidence: `a_function_is_followed_once_for_all_its_callers` in `crates/evm-re/tests/appended_data.rs`, `crates/evm-re/tests/walk_memory.rs`
- **Ask what a state holds that the next blocks do not look at.** The stack was a graph already, so that callers could share it. But the return
  address lay in one row with the arguments above it, so no two callers ever had the same row, and a function of 100 blocks that 300
  places call had 30,000 states. Cut above the address, it has 100, and 300 at its end.
- **Sharing moves the cost to the place where the ways part.** The first version sent the last block of a function back to work for each new
  caller, and it read all callers again. What a block has taken so far has to be kept where the stack goes on in several ways, and only the
  new way is followed.
- **A cut can mix up callers.** A lower row that was known by its own values alone also stood for calls with other arguments: the stacks of one
  were combined with the arguments of the other. It only cost precision, in 3 of 120,000 random programs, and no real contract showed it. The
  row is known by all values of the call now.
- **An exact walk is the best control for a walk that merges.** The same code with a node for each stack merges nothing. It cannot finish every
  program, but it did for 23,000 random ones, and no block was lost. Planted mistakes were lost blocks there within 2,500 programs.
- Pitfall: another order of the walk took the teeth out of a test for memory. Its program was made for a walk from the back of the code to the
  front, and with the new order no planted mistake was noticed any more. The new programs enter the expensive block last, behind a loop.
  They notice two of three costs that nobody pays for. The third one, the copies for a new caller, showed only in a program with one byte of
  padding: the walk reads a jump table at odd addresses, too, and there one such address was a block that takes three values. Written on
  purpose, that is a block that the walk enters before a loop has found the stacks below it: 83 MiB if nobody pays, 5 MiB as it is.
- Pitfall: the first numbers in the new test for the budget came from the version before the last one, and had never run.
