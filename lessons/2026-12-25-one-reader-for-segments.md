# 2026-12-25: One checking reader for all segment files

- Tried: false, damaged and large segments against `dataset export-*`, `verify-segment`, `promote` and `progress rollup` (store-cli).
- Scope: `crates/evm-store/src/{dataset,progress,segment}.rs`; three off-git mainnet catalogs (35, 631 and 2,441 addresses) and a generated segment with 1.5M rows.
- Yield: addresses counted in two tiers when a Sourcify reference and the index disagree; the placeholder address of references counted as a contract; the code of a redeployed address depended on file names; `address: "hello"` and `match_type: "mismatch"` verified; contracts of a generated test catalog exported as Sourcify references; 34 KB of compressed blank lines took 2.1 GB of memory; a promotion that was interrupted left a cut file that was never repaired.
- Retry of: no
- Killed by: -
- Worth retrying: no. When adding a row check, add it to `parse_row` only. A check in `verify-segment` that the rollup does not share is useless, and one that only the rollup has lets a single upload break every later rollup. Check the copy, not the staged file, because its owner can replace it between the two.
- Staged names are untrusted too: a link to `/dev/zero`, a FIFO, or two links to their own directory kept `promote` busy forever, a link to a file elsewhere got its text quoted in the rejection, and one directory without permissions stopped the whole run. Look at the type with `symlink_metadata` before opening, and make each such entry one rejection. This does not help against an owner who swaps the file between the look and the opening.
- Evidence: branch `work/store-cli-segment-streaming`; tests in `crates/evm-store/src/segment_tests.rs` and `progress.rs`.
