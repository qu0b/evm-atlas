# 2026-12-25: Sampling verified contracts by looping over the Sourcify API

- Tried: Filling a stratified holdout from random match-id cursors on Sourcify's v2 list endpoint, then one `fields=all` request per candidate.
- Scope: Chain 1, `py/evm_atlas/sampling.py` before it was rewritten on this branch.
- Yield: 116 of 240 contracts, few of them outside solc 0.8, before HTTP 429 dominated the run. Pacing, shared cooldowns, and larger pages did not help enough.
- Retry of: no
- Killed by: Sourcify's 429 body says the API is for single lookups, not bulk collection, and points to its Parquet export. More retry logic was the wrong response; read the body of the first 429.
- Worth retrying: no. DuckDB reads the export in place: 12 random 1M-row ranges gave about 172,000 mainnet compilations across all strata, including rare Vyper versions, in well under a minute. Filter on `created_at` as well as `id` when reading `compilation_artifacts`, so DuckDB skips row groups of a 40 GB table.
- Evidence: `corpus/README.md`, <https://docs.sourcify.dev/llms.txt>.
