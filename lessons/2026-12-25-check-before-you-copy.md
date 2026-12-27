# 2026-12-25: a staged file must pass its checks before it is copied

- Tried: copying a staged segment first and checking only the copy, so that its owner cannot change
  it after the check (the approach of #347 until now)
- Scope: `dataset promote` with sparse files of 1 TB, which take 8 KB on their owner's disk
- Yield: a plain one kept `promote` busy until it was stopped after 20 s; a `.zst` one was written
  out in full, up to the 400 MB that the test allowed. One file could stop everybody's promotions.
- Retry of: 2026-12-25-untrusted-sources-need-resource-limits.md, which limits bundles, not segments
- Killed by: the size of a file says nothing about what it cost to make. Checking first is also not
  enough: a zstd frame that decoders skip holds up to 4 GiB without content, so 200 of them are read
  for a long time before the first row. Compressed data without content needs a limit of its own.
- Worth retrying: no. Check, copy no more than was checked, then check the copy. That costs about 5 s
  of CPU time per 1.5M rows.
- Also: test that a limit lets large valid input through. Freezing this one at its first value would
  refuse every segment above 16 MiB, and at first no test noticed.
- Evidence: `segment_tests.rs` in PR #347
