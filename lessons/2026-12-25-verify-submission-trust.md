# 2026-12-25: What a submission can and cannot prove

- Tried: verifying real, Sourcify-matched mainnet contracts with `verify-submission --solc`, and submitting false claims to it and to `dataset promote` (store-cli).
- Scope: 288 solc contracts from the off-git dev catalog, 0.4.6 to 0.8.37, legacy and `viaIR`; the promoter, `compare_runtime` in `crates/evm-store/src/verify.rs`, and `verify/solc.rs`.
- Yield: false claims that were accepted before: a staged record stating its own tier; a copy of the on-chain bytecode with unrelated source; a contract with another owner address, by declaring the address an immutable range; any contract without recovered selectors against an empty contract (54 of 64 in the dev catalog); a wrong compiler version; a source missing from the bundle that solc found in the working directory (0.8.17 and 0.8.28 read it, 0.8.0 and older refuse).
- Retry of: no
- Killed by: two rules that looked right were dropped. (1) Requiring the claimed compiler commit: official builds of one release for Linux and JavaScript can have different commits (0.4.15, 0.5.9, 0.5.11), and one drops a leading zero (0.5.14), so correct bundles fail; compare the release and record the compiler that ran. (2) Limiting the share of masked bytes when the compiler reports the positions: a small contract with many immutables exceeds 25%; require one value per immutable instead.
- Worth retrying: no. When adding a compiler (Vyper), take open positions, version and source list from its output, never from the bundle.
- Evidence: branch `work/store-cli-verify-trust`; tests in `crates/evm-store/src/verify/solc_tests.rs` and `dataset.rs`.
