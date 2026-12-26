# 2026-12-26: A lock binds only those who take it

- Tried: checking `dataset promote` and `progress rollup` against an independent model, written in
  Python from the design document. It generates random segments and sequences of promotions with
  broken files, rows of other chains, leftovers in staging, lost bundles, two runs at once, and
  killed runs, and compares every report, record, and file of the index.
- Yield: no difference in the reports. The fault came from the question which planted mistakes the
  model does *not* notice. Of eleven it missed one: a promotion without the lock on the index. The
  tests of the repository notice all eleven, that one with eight promotions at once. But looking for
  the users of the lock showed that `progress rollup`, which writes the same two files, never took
  it. A rollup that had read the segments before a promotion could write after it: 600,010 addresses
  were published, 600,000 were in `progress.json` afterwards, and both commands ended with exit
  code 0.
- Fix: a rollup takes the lock of each index that it writes to before it reads the segments. It
  creates no lock in a directory that no promotion has used. Two names of one directory are resolved
  first, because a process that locks the same file twice waits for itself forever.
- Not faults: `duplicate_submissions_skipped` depends on the order of the rows, because a worse
  submission is only a duplicate if the better one was read first (a test on `main` asserts it). For
  the same reason the credit for two equally good submissions goes to the first file. `promote` can
  only write both if two promotions run at once, or if a lost bundle is replaced by another one.
- Mistakes on the way: all differences that the model reported at first were its own. A bundle that is
  restored gives the same record, and so the same segment, so "a new row" was the wrong expectation.
- Retry of: no
- Killed by: -
- Worth retrying: for a new command that writes to `index/`.
- Evidence: PR #347
