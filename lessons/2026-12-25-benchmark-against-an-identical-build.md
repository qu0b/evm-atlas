# 2026-12-25: Benchmark an engine change against an identical build

- Tried: speeding up `evm-re` by profiling 610 mainnet contracts, and timing each candidate as whole
  runs of the old and the new binary, one after the other.
- Scope: decoding (`disasm.rs`), and trials in RC-CFA on a local merge of the open PRs
  (#329, #332, #336, #337), which costs about 4x the CPU of `main`.
- Yield: whole runs on a shared machine were useless. One binary varied by 40% between runs, and the
  same change measured as 11% faster, then as slower. Comparing two *identical* builds showed the
  bias of the method: 0.94 to 1.05 for the analysis, and 0.81 for decoding, because the build that
  ran first always met a cold cache. What resolves 2%: link both versions into one binary, alternate
  the order on every contract, read the thread's CPU time, and keep the minimum per contract.
  Counted allocations do not depend on load at all, so tests should limit those and not seconds.
  With that method, relative to 1.007 for identical builds:
  - Operands stored inline instead of in a `Vec`: 0.97 and 0.99 in two runs on `main`, 0.98 and 1.01
    on the merge, so nothing measurable there. The profile had shown `malloc` and `free` at the top,
    but only 6% of the allocations on `main`, and 2% on the merge, came from decoding.
  - Using the exploration from PC 0 for both the dispatcher and the storage and error facts, instead
    of running it twice: 0.79 on the merge, with identical reports. Not in a PR yet.
  - Assembling the code bytes only when RC-CFA needs them: 0.99. Looking up jump destinations in a
    bitmap instead of a `BTreeSet`: 0.98. Both are within the noise.
- Retry of: no
- Killed by: -
- Worth retrying: the bitmap and the lazy bytes, no. Fewer explorations per contract, yes: the profile
  has the rest of the cost in one exploration per function.
- Evidence: `crates/evm-re/tests/decode_cost.rs`, branch `work/re-core-inline-immediates`.
