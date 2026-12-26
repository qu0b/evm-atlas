# 2026-12-25: A summary must not grow with the chain

- Tried: `progress rollup` and `dataset promote` on generated segments with 8.75M addresses, an eighth of mainnet, so that the hash tables are as full as with 70M (store-cli). Before, 1.5M rows had been the most.
- Scope: `crates/evm-store/src/progress.rs`, `crates/evm-atlas-cli/src/cmd/progress.rs`.
- Yield: `progress.json` is the file that everybody fetches, and it listed every range of indexed blocks. 1.05M contracts in scattered blocks gave 103 MB, 8.75M in 3M consecutive blocks 15 MB. Now it lists the 1,000 longest gaps and counts the others: 88 KB and 97 KB. `progress show --url` read a response of any size; it stops at 16 MiB.
- Retry of: no
- Killed by: -
- Worth retrying: no. Before adding a list to the report, ask how long it is for the whole chain. If it has to be cut, state what is missing (`omitted_gaps`, `omitted_gap_blocks`), because a range that silently spans gaps claims blocks that nobody indexed.
- Not solved: about 5 microseconds of CPU per row. Three quarters of that is reading and checking rows, which could run in parallel per segment. The memory, 1.5 GB for 8.75M addresses at the time, is now 0.44 GB, see `2026-12-25-a-sorted-list-instead-of-a-table.md`.
- Evidence: branch `work/store-cli-segment-streaming`; tests `block_coverage_*` in `progress.rs` and `progress_show_reads_a_report_from_a_url_but_not_an_endless_one`.
