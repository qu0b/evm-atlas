# 2026-12-25: reading an immutable is `view`, and only the encoding shows it

- Tried: reporting a function as at least `view` when its reachable body reads a value fixed at
  deployment. solc patches such a value into a `PUSH32` slot, while literals use the shortest push,
  so a `PUSH32` with a leading zero byte is an immutable. Vyper appends immutables to the runtime
  and reads them with `CODECOPY`.
- Scope: `crates/evm-re/src/selector.rs`; 297 dev and 244 blind holdout verified contracts; probe
  contracts on solc 0.6.12, 0.8.0, 0.8.13, 0.8.28 and Vyper 0.3.9, 0.3.10, 0.4.0, 0.4.3.
- Yield: mutability .8736 -> .9097 (dev) and .8812 -> .9000 (holdout, 111 fixed, 0 broken).
- Notes for the next change here:
  - The rule is not absolute. solc >=0.8 lets a `pure` function read an immutable declared with a
    number literal (`immutable k = 5`), and Vyper before 0.4 accepted `@pure` on any immutable read.
    The bytecode is the same either way. This costs 15 dev functions in 6 contracts, against 243
    fixed. Do not add a "small value" exception for them.
  - `CODECOPY` alone proves nothing in Solidity: with few optimizer runs, solc keeps repeated
    literals and long strings behind the code. Vyper function bodies copy only immutables, in every
    optimizer mode and on Venom.
  - Vyper >=0.3.10 leaves no metadata in the runtime. Its `selector ^ constant` test identifies it:
    0 of 210 dev Solidity contracts and 48 of 50 such Vyper contracts have one.
- Not covered: Solidity immutables that fill the word (`bytes32` hashes, negative integers), Vyper
  >=0.3.10 with `--optimize none` (it compares with `EQ`), and getters of a `constant`, whose
  bytecode equals that of a `pure` function.
- Retry of: no
- Killed by: -
- Worth retrying: no
- Evidence: branch `work/re-emit-semantic-dispatcher`
