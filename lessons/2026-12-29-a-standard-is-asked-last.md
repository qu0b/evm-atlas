# 2026-12-29: A standard says what a function should return, so it is asked last

- Tried: fill in the types of results that the code leaves open with what a final ERC says about a function with this
  signature (standing `re-emit` role).
- Scope: `crates/evm-re/src/emit/standards.rs`, `emit/returns.rs`; solc 0.5.17 to 0.8.28 in both pipelines; all contracts of
  the dev catalog that have such a function.
- Yield: 1,135 results on dev, and the ABI agrees with 1,124 of them. Each rule comes from a wrong type that the `auditor`
  role constructed, and none of them costs a right one:
  - A constant that does not fit refutes the ERC. `decimals()` can return 1000.
  - So does a value of which only a bound is known. `x & 0xfff` can be larger than any `uint8`. The bound had been
    computed, and a filter left it out, since only constants were in mind. **What cannot be excluded counts like what was
    seen.**
  - All ERCs with this signature have to agree. The `approve` of ERC-721 returns nothing.
  - One word is no text. The `name()` of some tokens returns a `bytes32`.
- Retry of: no
- Killed by: -
- Worth retrying: yes, for Vyper. There, `x & 2` is just some unknown word, so a `transfer` that returns it still gets the
  `bool` of ERC-20.
- Evidence: `crates/evm-re/tests/standard_results.rs`
