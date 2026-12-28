# 2026-12-25: Recovering custom errors from single basic blocks

- Tried: Matching `SHL(224, selector)` stores and the `REVERT` that returns them inside one basic
  block (the original `ir/errors.rs`), then replacing it with a bounded forward trace.
- Scope: `crates/evm-re/src/ir/errors.rs`; 297 verified mainnet contracts (dev set), 820 ABI errors.
- Yield: The block-local matcher found 29% of the ABI errors, the trace finds 86%, which is 99% of
  those whose selector is in the bytecode at all. What the matcher could not see:
  1. `revert(p, sub(end, p))` where both ends come from separate `mload(0x40)`: sizes need pointers
     of the form `symbol + offset`, not expression shapes.
  2. Shared tails and ABI encoders in other blocks, and `0x40`, `4`, `0x24` hoisted by via-IR. The
     constants RC-CFA proves at block entry supply the latter (34 more errors).
  3. Selectors with trailing zero bits, which solc emits as `PUSH3 x; PUSH1 0xe5; SHL`.
- Retry of: no
- Killed by: -
- Worth retrying: no for these variants, which changed nothing or lost errors on the dev set:
  - seeding constant memory words in addition to stack words;
  - a special alias rule for via-IR stack-to-memory spill slots;
  - tracing 128 to 1,024 blocks per start instead of 64 (1,024 exhausts the shared budget).
  A visit cap per block is also wrong: an error with two dynamic arguments enters the same copy loop
  twice. Following the least visited successor first leaves loops early without a cap.
- Evidence: `crates/evm-re/tests/revert_errors.rs`, `crates/evm-re/tests/fixtures/revert_errors/`.
