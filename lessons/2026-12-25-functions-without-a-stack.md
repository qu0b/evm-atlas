# 2026-12-25: Lifting functions to named values and nested statements

- Tried: Stage 3 of the RFC, sections 3 and 4. `ir::ssa::lift` evaluates a contract from PC 0 for calls
  with one selector and gives blocks over named values, with parameters instead of phis.
  `ir::structure::structure` turns them into `if`, loops, and labeled statements (Ramsey, "Beyond
  Relooper"). Not used by the pipeline yet, so no report changes.
- Scope: every function that the dispatcher analysis finds, in 1,191 dev and 1,456 blind contracts, and
  in generated Solidity and Vyper contracts.
- Yield: 99.7% of 24,841 functions on dev and 99.5% of 30,554 on the blind sets have a structure. Each
  one ran next to its bytecode on 10 inputs: 24 million effects have the same operands in the same order,
  and every call ends the same way. So do 90,000 contracts with changed bytes and 200,000 random programs.
- Retry of: -
- Killed by: -
- What made the difference, in functions that could not be lifted on 1,555 dev contracts (31,508):
  - 1,547 with constants on the stack alone;
  - 1,035 with return addresses in memory, and with what a branch found out about a value (legacy `try`
    tests the same flag twice, and where the tests disagree, the stack does not fit the code);
  - 181 with all words of memory at constant addresses. Vyper before 0.3 reads the selector from there;
    without it, each function has the code of all others;
  - 168 with limits for the address of a store (`base + 32 * i` with `i < 12`);
  - 102 when only the current state of each edge counts, and recursion has a better limit. A loop
    counter is a constant in the first turn, so its check folds and leaves no fact. Joining with that old
    state loses the fact for good.
- Worth retrying: no for these variants:
  - every number that is a jump target as a return address: 0x60 and 0x80 are one in many contracts, and
    blocks multiply. Compilers write all code addresses with the same width;
  - the same return address twice on the stack as proof of recursion. solc shares equal code behind
    different calls, and four levels of `supportsInterface` return to one address.
- Still open: recursive functions (35 on dev; see `2026-12-26-calls-instead-of-copies.md`), functions of more than
  4,096 blocks, Vyper code that pushes a number of items that depends on the input.
- Watch out: agreement in every run is not soundness. A jump back to PC 0 was joined without the state
  that the call starts with. 300,000 runs of mainnet code and 130,000 of random programs agreed all the
  same. Reading the code for what each join assumes showed it, and a program of four lines proves it.
- Evidence: `crates/evm-re/tests/oracle/lifted.rs`, `crates/evm-re/tests/structured_ssa.rs`.
