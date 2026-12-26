# Running a function does not show that it is too large

**Area:** `ir/ssa.rs` (lifted functions), 2026-12-26

- **What we relied on:** lifted functions and their bytecode run on the same inputs, and no function of the mainnet sets
  ever differed. A differential test only finds what is wrong in some run.
- **What it could not find:** in contracts of Vyper 0.3.0 and 0.3.1 every lifted function had the whole contract in it.
  These releases fetch the selector with `CALLDATACOPY(28, 0, 4)`, copied calldata counted as unknown, and so each
  test of the dispatcher kept both sides. Such a function does the right thing for every call.
- **What found it:** a fixture that lists exactly which slots a function writes. One function wrote `0, 0, 1, 1, 2`
  instead of `0, 1, 2`. `lifted_functions_contain_no_others` now asks the question for all compiled contracts: no
  function may have the entry of another one that it does not reach itself.
- **The same blind spot for immutables:** the code of one deployment never takes the other side of `if (IMMUTABLE)`,
  so no run of it shows that the side is missing. The test changes the words that the constructor wrote and runs the
  function that was lifted from the original.
- **Two facts of the EVM behind the fix:** a `CALLDATACOPY` writes what a `CALLDATALOAD` from the same place gives,
  as both go on with zeros behind the calldata. For a second word this only holds if the place is a constant:
  `ADD` can start at 0 again, a copy never does. And the constructor changes words of the code, but not its size.
