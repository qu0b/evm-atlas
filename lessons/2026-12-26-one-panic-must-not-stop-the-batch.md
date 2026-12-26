# 2026-12-26: one panic must not stop the batch

- Tried: `dataset promote` with a bundle that makes the verifier panic
- Scope: the threads that compile staged bundles. Up to T3, they run the analysis engine on code that
  the submitter chooses.
- Yield: before, the thread ended and the result of its bundle never came. Results count in the order
  of the files, so all later ones waited for it and were not saved. The run failed without a new
  index, and the next one failed in the same way, because the bundle was still staged. Now this
  bundle is rejected with the message of the panic, and the others are promoted.
- Retry of: no
- Killed by: n/a
- Worth retrying: no. No input is known that makes the verifier panic; the tests plant one.
- Not covered: a stack overflow or a failed allocation ends the process, and nothing can catch that.
  Bounds in the engine are still needed. `ingest-jsonl` and `reanalyze` still stop at a panic. The
  versioned analysis envelope catches panics for each pass, which covers them too, so there is no
  second mechanism for them here.
