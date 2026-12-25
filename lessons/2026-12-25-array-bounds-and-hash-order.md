# 2026-12-25: Finding arrays by their bounds check, and the compiler by its hash order

- Tried: (a) Reporting `SLOAD(slot + index)` as an array at `slot` when a `JUMPI` proves that the index
  is bounded. (b) Telling Vyper's `keccak256(slot . key)` from solc's `keccak256(key . slot)` when both
  words are small constants, by looking at the other mappings of the contract.
- Scope: `crates/evm-re/src/cfa/**`; 607 verified and 2,441 active mainnet contracts (dev), generated
  Solidity and Vyper contracts with exact layouts.
- Yield: On generated code, recall of variables that are not mappings .83 -> .99 (Solidity) and
  .74 -> .99 (Vyper), and precision of Vyper mappings .961 -> .997. Mainnet contracts rarely have such
  arrays: recall .9291 -> .9319 on dev and unchanged on the blind set.
- Retry of: 2026-12-25-execution-refutes-static-claims.md (its open item on arrays)
- Killed by: -
- Worth retrying: no for these variants:
  - unknown value plus constant as an array: a member of an unknown storage pointer looks the same;
  - any comparison as a bound: the end of a loop over slots is one too. Only a literal or a stored
    length counts, and a value that was a constant on some path is not an index;
  - any hash of a constant next to an unknown word as proof of the order. Solidity contracts compute
    `keccak256(abi.encode(1, x))` for other reasons, and 5 of 420 generated ones were taken for Vyper.
    Only a hash that is used as a storage address counts;
  - a hash of an ambiguous hash as proof. Vyper's `m[7][1]` then looks like a Solidity mapping at 1.
- Still open: arrays in unoptimized via-IR code, where a function returns the length; a contract in
  which every mapping key is a constant, because nothing shows the order; arrays at slot 0 that are
  read without a bounds check.
- Watch out: tests with a time limit fail when other builds share the machine. Run them alone before
  suspecting the change.
- Evidence: `crates/evm-re/src/cfa/bounds.rs`, `crates/evm-re/tests/storage_regions.rs`,
  `crates/evm-re/tests/fixtures/storage/`.
