# 2026-12-28: a time limit was too close to today's time, and the test could not see its fault any more

- Tried: finding out which of 17 merges made `powers_with_large_exponents` exceed its 25 s in CI, re-core
- Scope: `crates/evm-re/tests/analysis_time.rs`
- Yield: none of them did. The test took 20 s on our machine all the time, and a slow runner needs up to twice as long. While looking for a margin, it turned out that
  the test did not notice when the guard against long powers was taken out
- Retry of: no
- Killed by: -
- Worth retrying: no
- Evidence: the CI runs of 13712d5d (25.5 s) and of the merge before it (green, the same engine), and the table in the pull request
- **A short cut for the values of a test takes its teeth out.** The program raised 2^256 - 1 to its own power. #356 made that cheap for this base, so the test measured the
  short cut, and nobody measured other bases. After a change that makes a hostile program fast, plant the old fault again, or choose values that the short cut does not cover.
- **To get a margin, make the program smaller before you raise the limit.** With 50 functions instead of 300, the same limit is far from both numbers.
- **Runners of GitHub differ by a factor of two for the same tests.** In 27 runs of one day, the whole file took 16 to 37 s, and all of them were green. A green run says nothing
  about the margin, because the time is only printed if the test fails.
- Look at the engine of the last green run before you look for the merge that broke a test. Here it was the same one.
- **A limit also has to leave room for the next feature.** `deep stack` takes 4.4 s of its 10 s on `main`, and 8.0 s with the pull request that writes function bodies. That one failed on a
  slow runner with 10.3 s. Time the programs with the open pull requests as well, and compare with the time of the fault (31 s here), not only with today's time.
- **A green run can be close to its limit.** `source_selectors` took 4.1 of 5 s in a green run: two open pull requests gave it a quarter more to do, and the runner was 1.3 times as slow as usual. The logs of CI
  have the time of each test program. Before many pull requests land, compare the slowest run with the limits.
