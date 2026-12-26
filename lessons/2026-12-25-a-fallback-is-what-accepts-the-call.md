# 2026-12-25: a fallback is what accepts the call

- Tried: declaring `receive` and `fallback` in skeletons by running three calls through the code: one
  without data, one with a single zero byte, and one with a selector that the code does not contain.
  Before, every contract that accepts unmatched calls got `fallback() external payable`.
- Scope: `crates/evm-re/src/selector/dispatcher.rs`, `crates/evm-re/src/emit/`; 1,191 dev and 1,214
  blind holdout contracts, 684 generated ones, 15 compiler builds from solc 0.4.11 to 0.8.35.
- Yield: by kind and mutability, precision / recall on dev .348 / .306 -> .981 / .937, on the holdout
  .388 / .330 -> .978 / .897. About 3% more CPU time per skeleton.
- Why three calls: compilers send every call with fewer than four bytes to the same place, so code
  that treats missing data like an unknown selector has no `receive`. Only a call that differs in
  nothing but `CALLDATASIZE` shows whether the contract tells the two apart. It must be a zero byte,
  because Vyper picks a table bucket by `msg.sig`, and missing data reads as zero.
- Since 2026-12-26 there are five calls: with zero to three bytes, and with the unknown selector. A fallback may want
  exactly two bytes. A `receive` is also what alone may send value, because a call with two bytes can run all that
  the one without data does, and then check the value.
- The two new calls have budgets of their own. With one budget for five calls, a contract that three calls had been
  enough for got the default for "cannot tell", a payable fallback. One contract of the blind set had shown that
  something was wrong, and a program of 14,000 instructions in front of the check showed what.
- Do not only run the unknown selector for `fallback`. A fallback may demand short calldata, and some
  Vyper releases check the value only after the test for four bytes, so that short calls can pay
  a fallback that the source declares as nonpayable.
- Differences from the ABI that are right: a fallback that always reverts is not declared, and one
  that requires empty calldata is a `receive`, also before solc 0.6.
- Dropped: a separate test for "the short call fails". If it reaches the block in which the call
  without data ends, it ends there too; no skeleton changed without the test.
- Testing: a default that is also a likely answer hides broken rules. Two rules could be removed
  without a failing test, because "cannot tell" also gives a payable fallback. Tests for such rules
  must expect the other answer.
- Retry of: -
- Killed by: -
- Worth retrying: no
- Evidence: `work/re-emit-storage-types`, `tests/fallback_kinds.rs`
