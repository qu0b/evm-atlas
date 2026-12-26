# 2026-12-25: A well-formed reference is not a true one

- Tried: staged `indexed` and `sourcify-refs` rows with a valid form and false content against `dataset promote` (store-cli).
- Scope: `crates/evm-store/src/dataset.rs`, `dataset/confirm.rs`; a copy of an off-git mainnet catalog with 1,455 addresses.
- Yield: three false Sourcify references raised coverage from 99.79 to 100 percent, and `promote` skips real submissions for such a contract. One false segment gave all 1,455 addresses another code, at block 2^64-1. The newest block decides, so no honest row can ever replace that. `promote --confirm-refs` compares every row with `--db` and rejects both.
- Retry of: no
- Killed by: -
- Worth retrying: no. A limit on the block number does not help, because a false row can state the current block. Comparing with a catalog is the only check without a network, and it refuses true rows that the catalog does not have yet. So it is optional, and what to do by default is the owner's decision.
- Evidence: branch `work/store-cli-segment-streaming`; tests in `crates/evm-store/src/dataset/confirm_tests.rs`.
