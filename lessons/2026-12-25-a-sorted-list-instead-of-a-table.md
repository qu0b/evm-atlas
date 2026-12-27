# 2026-12-25: a sorted list instead of a hash table for tens of millions of rows

- Tried: rolling up index segments of mainnet's size. `progress rollup` and `dataset promote` kept
  the newest row of every address in a hash table.
- Scope: generated segments with 8.75 million addresses, 250,000 codes and 3 million blocks, an
  eighth of mainnet. Not run with all 70 million.
- Yield: 1,501 MB before, 444 MB after, for the same report and manifest, byte for byte. A slot of
  the table had 57 bytes, up to half of the slots are empty, and while it grows it exists twice. A
  row of the list has 40 bytes. The list is sorted and superseded rows are dropped whenever it has
  doubled, so its length depends on the number of addresses and not on the number of rows. The CPU
  time did not change measurably, because reading and checking the rows takes most of it.
- Retry of: no
- Killed by: -
- Worth retrying: no. If 70 million addresses still need too much, look at the set of indexed
  blocks and the table of codehashes next (their share was not measured).
- Evidence: `crates/evm-store/src/progress.rs` (`Rollup::compact`) and its tests
  `dropping_superseded_rows_early_changes_nothing`, `a_sighting_has_40_bytes`
