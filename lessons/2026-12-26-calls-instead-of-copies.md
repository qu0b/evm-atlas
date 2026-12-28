# 2026-12-26: Internal functions as calls when lifting

- Tried: RFC section 4.4. `ir::ssa::lift_with_calls` gives the external function and the internal ones that
  it calls, each with its arguments and results, instead of a copy for every call. A jump is a candidate if
  an address to return to is on the stack. What it leads to is lifted without its caller and only stays a
  function if it uses nothing but its arguments and always returns the same number of items.
- Scope: every function that the dispatcher analysis finds, in 1,667 dev and 1,700 blind contracts, and
  generated contracts. Not used by the pipeline yet, so no report changes.
- Yield: recursive functions are lifted. 6 of 34,502 functions on dev are left without a result (84 with
  copies alone), and 33 of 35,119 on the blind sets (189). Each of the others ran next to its bytecode on
  10 inputs, with the same effects. So did contracts with changed bytes and random programs.
- Compared with `functionDebugData` of solc 0.8.10 to 0.8.39 in 70 generated contracts, legacy and via-IR,
  optimized or not: 3,525 of 3,790 internal functions are found, all with the right number of arguments and
  results (solc says 0 and 0 for the 19 getters of legacy code, which is not what they do). 261 of the
  others are entry points, panics, and reverts, which code can jump to without an address to return to. The
  last 4 are not traced. 32 are found that solc gives no address for.
- Retry of: -
- Killed by: -
- What it took to tell calls from other jumps, each found with that list:
  - the address right behind the jump is not enough. solc merges equal code behind different calls, and
    pushes several addresses at once when one function goes on in another;
  - with any address on the stack, the place where the arms of `f(a ? b : c)` meet looks like a function.
    Code can run into such a place from above, but never into a function;
  - legacy getters return with `DUP2 JUMP` and leave the address on the stack. Whatever is called next
    seems to have one more argument then;
  - a pointer to an internal function is a variable, so the target is on the stack, too, as if it was a
    way back.
- Watch out:
  - agreement in every run says nothing about what is called a function. A wrong one is lifted just as
    well, only the list of the compiler shows it;
  - a call returns nowhere if the code behind it does not start with a `JUMPDEST`. Reading the code showed
    this, no run did;
  - an internal function that starts with a loop needs a block in front of it that sets the parameters.
- Worth retrying: no for functions of Vyper before 0.4 as calls. They keep the return address in memory, so
  they would need to know what the caller wrote there. They are copied.
- Still open: more than 1,024 items on the stack of all callers together fail in the bytecode only.
- Evidence: `crates/evm-re/tests/fixtures/internal_functions/`, `crates/evm-re/tests/oracle/lifted.rs`,
  `crates/evm-re/tests/structured_ssa.rs`.
