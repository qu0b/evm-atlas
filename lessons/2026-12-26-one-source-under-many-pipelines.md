# 2026-12-26: One source under many pipelines shows what the pipeline hides

- Tried: draw `optimizerSteps` in `generate-catalog --rare-settings`, and compile the sources of `corpus/generated`
  with drawn pipelines, next to the same settings without one.
- Scope: solc 0.6.12 to 0.8.39; the merge of all open engine PRs; both verified catalogs, the blind one in totals.
- Yield: three mechanisms that lose facts, each with a patch for #352.
  - Via-IR code compiled with `"optimizerSteps": "u"` can share the code that encodes a custom error between functions
    that revert in places of their own. The engine lost the error, because its trace did not know the return address.
    The patch finds one more error on dev and two on blind, all in the ABI.
  - `string` and `bytes` keys of more than two words are missed from solc 0.5 to 0.7 with ABI coder v1. The loop that
    copies the key makes its address unknown, and the rule asked for it although it did not need it. No verified
    contract of either set changes.
  - Events, found on the way: the engine enters code that a cut-off exploration did not reach, but threw away the events
    that it met there. Keeping them finds the last 6 of 16,140 attainable events on dev and 2 more on blind, all in
    the ABI. The lesson of the same day about limits had guessed that a contract with five of them needs a higher limit.
- The mapping keys have nothing to do with pipelines. They showed up in the same catalog, and changing one setting at a
  time ruled out each setting. The compiled tests of that rule all had `pragma abicoder v2`.
- 18 of 3,700 verified dev contracts set `optimizerSteps`, 6 of them to `u`; 10 of 3,959 blind ones do.
- Errors on the way:
  - The first version of the error patch followed every return whose target was unknown, "because each target is a real
    caller". On blind it found 6 more errors, and `eval` said that 3 of them are in the ABI. `source-eval` said that the
    other 3 are selectors of functions that the sources declare. solc merges the ends of unrelated functions, so the
    targets of such an end include callers that never ran the code before it. A return is only safe to follow in a
    block that cannot run without the block that pushed the selector.
    Two active dev contracts showed the mechanism, and a program of 200 bytes now fails on the first version.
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
