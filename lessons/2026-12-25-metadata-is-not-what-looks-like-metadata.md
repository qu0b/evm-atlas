# 2026-12-25: metadata is not what looks like metadata

- Tried: false claims against `verify-submission --solc` that use the freedom T1 gives to compiler metadata (store-cli).
- Scope: `compare_runtime` in `crates/evm-store/src/verify.rs` and `verify/solc.rs`; solc 0.8.28 for the claims, and mainnet contracts of the off-git dev catalogs for the check that honest ones still pass.
- Yield: four false claims reached T1. (1) A `bytes constant` shaped like the metadata of an embedded contract, whose "digest" contains the owner's address: the submitted source named another owner than the chain. (2) The same with `appendCBOR: false` and the constant at the end of the code. (3) 900 bytes of code as an over-long `ipfs` value. (4) 2,000 bytes of code behind Vyper metadata, which the parser takes for immutables. In (3) and (4) the submitted source jumps there with inline assembly.
- Rule: find out where the compiler put its digests, not where bytes look like one. solc does not say it, but compiling the same source with one more newline changes every digest and no constant. The metadata at the end of the chain's code has to be of a form that solc writes.
- Retry of: 2026-12-25-verify-submission-trust.md (that round allowed any digest at the same position on both sides)
- Killed by: comparing a constant with the list of real digests in the compiler output is not enough, because a source can contain the digest of an unrelated contract as a constant.
- Worth retrying: the 32 bytes of a digest stay free in T1. Inline assembly can read them or jump into them, and about one digest in eight contains the byte of a `JUMPDEST`. Refusing those would also refuse honest contracts. Only T0 covers these bytes.
- Evidence: branch `work/store-cli-vyper-verify`; tests in `crates/evm-store/src/verify/solc_tests.rs`.
