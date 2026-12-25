# 2026-12-25: A time limit alone does not contain a compiler

- Tried: compiling small hostile sources with the submission verifier, and measuring what real contracts need (store-cli).
- Scope: `verify/compiler.rs` and `promote_staging` in `crates/evm-store`; solc 0.8.28; the 27 largest solc inputs among the 100 dev contracts with the most code, and 15 Vyper contracts.
- Yield: if every contract creates the two before it, each is 1.6 times as large as the last. 28 of them (1.8 KB) made solc take 3.7 GB and print 932 MB within the time limit, all of which was read into memory. Real contracts needed at most 620 MB, 5 MB of output and 2.1 MB of input.
- Retry of: no
- Killed by: two alternatives. The standard library cannot set a memory limit, and a crate for it changes the lockfile; `sh -c 'ulimit -v ...; exec ...'` needs neither. A hash check on names read from `sigs.redb` was dropped: none of 916,846 stored names has a wrong hash.
- Worth retrying: no. When wrapping Vyper in a shell, unset the variables the shell adds: the output of 0.3.4 to 0.3.7 depends on the size of the environment.
- Evidence: branch `work/store-cli-vyper-verify`; tests in `crates/evm-store/src/verify/solc_tests.rs` and `dataset.rs`.
