# 2026-12-29: ask once for all contracts, not once for each

- Tried: `refine-layouts` on both whole catalogs, one lookup at Sourcify's API for each contract.
- Scope: 1,238 contracts, six processes, 15 minutes.
- Yield: after about a thousand lookups the API refused (429, "not for bulk collection"), and that hits everybody behind the same address. Waiting as long as it says does not turn a collection into single lookups.
- Retry of: no. `corpus/README.md` forbade such loops for collecting contracts, but four commands did the same for sources.
- Killed by: the terms of the API.
- Worth retrying: no, use `fetch-sources`. It reads Sourcify's Parquet export once: 6,403 contracts with 23,100 distinct sources in 3 minutes, 76 MB on disk. The commands refuse more than 100 lookups at the API now.
- Learned on the way: the export is not sorted by address, so finding 53 contracts takes as long as finding 6,403. A contract can be verified by its creation code only (three of dev, all Vyper), and one address can have several compilations.
- Evidence: `py/tests/test_compiler_inputs.py`
