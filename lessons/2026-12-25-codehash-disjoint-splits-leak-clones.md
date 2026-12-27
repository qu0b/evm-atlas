# 2026-12-25: Codehash-disjoint evaluation splits still leak clones

- Tried: Keeping a blind holdout disjoint from the dev catalog and `corpus/golden/` by comparing codehashes.
- Scope: 488 random mainnet candidates from 12 ranges of the Sourcify export; `py/evm_atlas/split.py`, `py/evm_atlas/sampling.py`.
- Yield: 14 candidates repeated a dev, golden, or already sampled contract. A codehash check catches 3 of them. 10 more had the same opcodes with other immediates or metadata, and 1 had the same name and ABI but different opcodes.
- Retry of: no
- Killed by: Clones that differ in immutables, embedded constants, or metadata have distinct codehashes, so a codehash check misses most of the overlap.
- Worth retrying: no; prevention: compare codehash, opcode skeleton, and contract name plus ABI, and run `evm-atlas-py check-split` whenever either catalog grows. Clustered sampling makes this far worse: drawing 20 neighbours at a time from Sourcify's verification order, 83 of 240 candidates were repeats.
- Evidence: `py/tests/test_split.py::test_sampler_rejects_clones_and_respects_strata`; `corpus/README.md`.

Related trap: `eval` scores stored analyses. When several checkouts share a catalog, each `reanalyze`
replaces the others' results, so a score can belong to another engine build. Use `eval --fresh`.
