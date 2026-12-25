# 2026-12-25: Codehash-disjoint evaluation splits still leak clones

- Tried: Building a blind holdout of verified mainnet contracts that is disjoint from the dev catalog and `corpus/golden/`, first by comparing codehashes only.
- Scope: Random Sourcify match-id cursors on chain 1; `py/evm_atlas/split.py`, `py/evm_atlas/sampling.py`.
- Yield: In a 240-contract random draw, 83 candidates (35%) had the same opcode sequence as a dev, golden, or already drawn contract. Clones that differ in immutables, embedded constants, or metadata have distinct codehashes, so a codehash check alone does not catch them.
- Retry of: no
- Killed by: A distinct codehash does not mean distinct code. Such a holdout partly re-scores the dev set, and repeated templates dominate its totals.
- Worth retrying: no; prevention: reject candidates by codehash, opcode skeleton (no PUSH immediates or metadata trailer), and contract name plus ABI, and run `evm-atlas-py check-split` whenever either catalog grows.
- Evidence: `py/tests/test_split.py::test_sampler_rejects_clones_and_respects_strata`; `corpus/README.md`.

Two measurement traps found while validating this:

- `eval` scores stored analyses. When several checkouts share a catalog, each `reanalyze` replaces the others' results, so a score can belong to another engine build. Use `eval --fresh`.
- Backing off per thread does not clear a shared rate limit, because the other threads keep it active. One listing spent 37 s in retries that way. Hold one cooldown for all threads.
