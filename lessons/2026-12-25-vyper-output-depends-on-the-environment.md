# 2026-12-25: Vyper 0.3.4 to 0.3.7 can compile one input to different bytecode

- Tried: verifying Sourcify-matched mainnet Vyper contracts by recompiling them (store-cli).
- Scope: 87 contracts of the off-git dev catalog, 0.2.4 to 0.4.3; own contracts on every Linux release binary from 0.2.4 to 0.4.3; `crates/evm-store/src/verify/vyper.rs`.
- Yield: one contract (0.3.7) did not match although compiler, settings and source were right. The compiler emits internal functions in the order of a Python `set` of objects, which follows their memory addresses. Adding environment variables to the process gave 6 different orders in 40 runs; each environment always gave the same one. Which order is on chain depends on the machine of the deployer. 0.3.8 replaced the set.
- Retry of: no
- Killed by: three shortcuts that looked right. (1) `PYTHONHASHSEED` has no effect on the order in the release binaries. (2) Passing on the environment of the caller makes the result depend on the host. (3) Clearing it leaves no UTF-8 locale, and Vyper then rejects sources with characters such as `©`; send ASCII-only JSON. Names of more than 15 bytes for the added variables did not change the order in 40 runs, short ones did.
- Worth retrying: yes, if contracts of 0.3.4 to 0.3.7 fail with equal length and equal selectors. The 16 tries cover every order seen here, but larger sets can have more. Also open: 0.3.1 does not report the size of the immutables, so its contracts that have some reach only T3.
- Evidence: branch `work/store-cli-vyper-verify`; tests in `crates/evm-store/src/verify/vyper_tests.rs`.
