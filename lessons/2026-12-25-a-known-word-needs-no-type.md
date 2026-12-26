# 2026-12-25: a word can be returned without knowing its type

- Tried: bodies for functions whose result has no known type, such as `decimals()` and `WETH()` in
  optimized code. The word was known, but the function got neither a type nor a body. Now it gets
  `assembly { mstore(0, 18) return(0, 32) }`, which claims nothing. Also custom errors in bodies.
- Scope: `crates/evm-re/src/emit/bodies.rs`, `follow.rs`, `functions.rs`; dev and blind holdout, 12
  builds from solc 0.4.26 to 0.8.28.
- Yield: 34.5% -> 41.5% of all functions on dev have a body, 33.4% -> 41.5% on the holdout. None was
  lost or changed, and all give the same results as the original code.
- Where to look came from counting why functions had no body. Custom errors, the planned step, stood
  for 100 functions on dev, and missing types for 1,700.
- Killed: taking the type of the returned variable. It was right for 372 of 478 functions on dev.
  Solidity widens numbers silently, so a `uint64` variable says nothing about the result, and `uint256`
  is also what a slot is called if nothing is known. Kept for `address`, `bytesN`, and conditions: 162
  of 162 on dev, 111 of 116 on the holdout.
- A flag from storage that is returned without `ISZERO ISZERO` is no flag, whatever was written to it.
  The comparison of executions found that, in two functions.
- solc jumps on `SUB` instead of `EQ ISZERO` in the builds from 0.8.17 on, and not in 0.8.4. Without
  that rule, `if (a == b) revert` had no body in new builds. A fixture compiled with several versions
  showed it; the total did not.
- Killed as well: bodies for the mappings of Vyper. It hashes the slot before the key, so
  `mapping_slot_1[arg0]` in Solidity reads another slot than the code does. The names look right, and
  all 280 new bodies on dev were wrong on the same storage.
- Worth trying for Vyper: `sload` of the hash in assembly. That also returns the word as it is, where a
  variable of type `address` would drop bits that Vyper keeps.
- Limit: errors are only named if the analysis finds their selectors, which needs #335.
- Worth retrying: Vyper, as above
- Evidence: `work/re-emit-function-bodies`, `tests/emitted_bodies.rs`
