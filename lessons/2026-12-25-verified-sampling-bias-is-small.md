# 2026-12-25: Checking whether verified contracts hide failures on unverified ones

- Tried: scoring `evm-re` on all code that ran in 70 random mainnet blocks, using selectors, logs,
  and value transfers from block traces as truth, then comparing the contracts whose address is in
  Sourcify's export with the rest. All other catalogs contain verified contracts only.
- Scope: 2217 distinct dev codes, blocks from all years; engine = `main` plus the open engine PRs.
- Yield: 1745 of them (79%) are verified, so verified contracts already cover most code in use.
  Attainable recall, verified against unverified: selectors .998 and .994, events .951 and .944. The
  same mechanisms fail on both sides. What stands out is code without a compiler version in its
  metadata (4% of the codes): selector recall .95, against .99 to 1.0 for every known compiler.
- Retry of: no
- Killed by: -
- Worth retrying: no for the comparison. Keep the traces: they judge what an ABI cannot. In a
  second draw, `main` labelled 229 of 2192 functions seen writing as `view` or `pure`.
- Two label mistakes to avoid: a DELEGATECALL inherits value, so it does not show that a library
  function is payable; and a function that delegates its own call to a library is not a proxy.
- Evidence: `py/evm_atlas/activity_truth.py`, `corpus/README.md`
