# 2026-12-26: zero has many spellings, and `RETURNDATASIZE` is one of them

- Tried: `RETURNDATASIZE` as zero on every path without a call or creation so far (EIP-211), in the
  evaluator that finds the functions of a contract.
- Scope: `crates/evm-re/src/selector/dispatcher.rs`. Solar 0.3.0 and 0.3.1 write every zero before a
  call like this for EVM versions before Shanghai, including the offset at which the selector is read.
- Yield: 0 -> 579 of 579 and 0 -> 594 of 594 functions in 29 generated contracts per release, with no
  false one. Reports of 3,209 dev contracts, 2,441 active ones, and all generated catalogs from other
  compilers stay the same; one blind contract gets the 5 functions that were missing.
- Notes for the next change here:
  - The byte patterns before the evaluator accepted a `CALLDATALOAD` from any offset. A more exact rule
    can lose what a loose one found by accident. No catalog had such a compiler until now.
  - Without functions, the code that copies an embedded contract was not known to run, so the events of
    that contract counted. This is where 5 and 8 false events in the generated contracts came from.
  - Whether something was called belongs to the path. It must survive when a long loop forgets
    everything that was computed. A test with the call inside the loop does not notice if it does not.
  - A function is judged from its entry on, where a call may be behind it, so there it is unknown.
- Not covered: `PC` is always known as well, but treating it so changed no report of 9,849 contracts.
  `MSIZE` is zero until memory is touched; not tried.
- Retry of: no
- Killed by: -
- Worth retrying: no
- Evidence: branch `work/re-emit-semantic-dispatcher`, `crates/evm-re/tests/return_data_as_zero.rs`
