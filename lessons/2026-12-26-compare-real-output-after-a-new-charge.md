# 2026-12-26: compare real output before and after a new charge

- Tried: charging full price for each word stored at an unknown address in the return types (#351). These
  words were free before, and 22 KB of hostile code took more than 20 s.
- Yield: the hostile program took 0.1 s, but 21 of 7,478 dev contracts lost return types that they had
  before. "Real code has a handful of them" was an assumption, and large functions disproved it.
- What works: the price that all other words in memory have, an eighth. The hostile program takes 0.4 s, no
  dev contract changes, and the holdout loses 5 of 93,629 declared return types instead of 27.
- Pitfall: hostile programs and unit tests pass with both prices. Only whole skeletons of real contracts,
  compared before and after, showed the difference.
- Pitfall: a plausible cause is not the cause. Each store also scanned all of these words, which looked like
  the reason. Removing the scan alone is worth two to three times on programs made for it, and nothing on
  the one that was slow.
- Retry of: no
- Worth retrying: no
- Evidence: `Memory::tracked` and `vague_stores_cost_extra_at_every_block` in
  `crates/evm-re/src/emit/returns.rs`
