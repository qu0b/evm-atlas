# 2026-12-25: names for recent contracts, from Sourcify's signature tables

- Tried: extending `sigs.redb` (916,000 4-byte entries) with signatures from Sourcify's Parquet export, through `evm-atlas import-signatures`.
- Scope: `signatures` (11.1M rows) and `compiled_contracts_signatures` (188M rows), scored with `compile-rate` on the dev (607) and blind (721, aggregates only) catalogs. All 922,127 compilations whose function set equals that of a catalog contract were left out first, because otherwise the score only shows that a contract's own names were imported.
- Yield: with the open engine PRs merged, recall of functions .74 -> .91, events .36 -> .79, custom errors .18 -> .78 on dev; .79 -> .93, .42 -> .82, .24 -> .83 on the blind set. Precision stays at .96 or above for events and errors.
- Retry of: no
- Killed by: -
- Worth retrying: not with the plain `signatures` table. It is not limited to verified contracts: about 500,000 rows use aliases such as `uint`, which no compiler hashes, and others have spaces, carriage returns, or parameter names. Joining it with the usage table and keeping signatures of at least 2 compilations gives 4.1M rows, all canonical. Importing all 7.2M used signatures adds 1 to 4 points of recall for twice the file size.
- Two traps: (1) more names mean more tuple parameters, so an emitter that cannot declare them compiles fewer skeletons (589 -> 539 of 607 on `main`, fixed by #329). (2) Looking up every historical spelling of every key took 80% of the import time; one scan for unusual keys replaces it.
- Evidence: branch `work/store-cli-signature-import`; `scripts/dev/export_sourcify_signatures.py` writes the list.
- **A database from elsewhere can name a selector wrongly, and only `emit` can notice.** The import computes every hash, but other tools write `sigs.redb` too. `emit` now drops a name whose exact text does not hash to its key, and says so. Checking only canonical texts is not enough: the emitter also reads `claimReward( )` and `claimReward(uint x)`, so one space would get a false name through. Both local databases (0.9M and 4.5M texts) had no such entry; a planted one was found.
