# 2026-12-26: One source under many pipelines shows what the pipeline hides

- Tried: draw `optimizerSteps` in `generate-catalog --rare-settings`, and compile the sources of `corpus/generated`
  with drawn pipelines, next to the same settings without one.
- Scope: solc 0.6.12 to 0.8.39; the merge of all open engine PRs; both verified catalogs, the blind one in totals.
- Yield: two mechanisms that lose facts, each with a patch for #352.
  - Via-IR code compiled with `"optimizerSteps": "u"` can share the code that encodes a custom error between functions
    that revert in places of their own. The engine lost the error, because its trace did not know the return address.
    This is not only a matter of rare settings: the patch finds 3 more errors on dev, all in the ABI, and 6 on blind,
    3 of them in the ABI.
  - `string` and `bytes` keys of more than two words are missed from solc 0.5 to 0.7 with ABI coder v1. The loop that
    copies the key makes its address unknown, and the rule asked for it although it did not need it. No verified
    contract of either set changes.
- The second has nothing to do with pipelines. It showed up in the same catalog, and changing one setting at a time
  ruled out each setting. The compiled tests of that rule all had `pragma abicoder v2`.
- 18 of 3,700 verified dev contracts set `optimizerSteps`, 6 of them to `u`; 10 of 3,959 blind ones do.
- Errors on the way:
  - The first script said "missed" for all settings, because it read a field that the report does not have. A mapping
    that is known to be found has to be in the same output.
  - Keys of one repeated word were found at any length, which seemed to rule out the loop. Those probes had
    ABI coder v2. Change one thing at a time in probes, too.
  - `generate-catalog` writes at the end, so shards that run into a time limit leave nothing. Large via-IR programs take
    solc several seconds each with any pipeline.
- Retry of: no
- Killed by: -
- Worth retrying: yes, for other settings. The same source with and without a setting needs no catalog, and
  `evm-eval known-errors --corpus <copy>` already compares with exact truth.
- Evidence: `corpus/idioms/errors/encoding-shared-by-several-reverts.toml`,
  `corpus/idioms/storage/long-key-copied-in-a-loop.toml`
