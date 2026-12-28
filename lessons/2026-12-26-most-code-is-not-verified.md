# 2026-12-26: Scoring the code that random blocks create

- Tried: every catalog so far came from Sourcify or from code in use today. `sample-created` takes what random
  blocks created, with `trace_block`, whether or not anybody verified it. The code itself is then the only truth.
- Scope: 3,000 blocks for dev and 3,000 others for the holdout. 13,524 contracts in the dev blocks gave 239 new
  opcode skeletons for dev.
- Yield, all open engine PRs merged, on dev: 2,991 of 2,991 functions exist and none is overlooked, 39 of 39 proxies
  found, 239 of 239 skeletons compile, and 462 of 462 judged function bodies do what the original does. The scores
  of verified code were not flattering the engine.
- The yield for the scores was larger. Each of these had been invisible, because verified contracts hardly have them:
  - `proxy-eval` reported on 0 contracts without an error: it joined with the verified ones.
  - Proxies that only serve their owner counted as wrong. Two of four are judged right by calling as the
    addresses that the contract knows. For the other two, another contract decides who may call.
  - `dispatch-eval` could not say that a function is missing without an ABI. The constants of the code say it:
    this finds four functions that `main` misses, three times the `masterCopy()` of Safe's proxies.
  - It confirmed a function that does not exist, `0x00000000` of a proxy: the last jump of a proxy depends on
    whether the implementation knows the selector.
  - It called the functions in question first, and some contracts do something for the first call only.
- The search for overlooked functions on 4,246 dev contracts, 93,134 functions: none. The first run named nine
  constants of Vyper contracts, such as the seconds of a week. Each had a list of the selector table to itself.
  The same made 16 of 300 invented selectors "exist" in twelve large Vyper contracts, if asked one at a time. Asked
  together, none did, as they are controls for each other: a check of a scorer has to ask the way the scorer does.
  Calling 256 unknown selectors in a row reaches every list, and now none of the 300 exists.
- Events, errors, and variables of such code had no score at all. Calling every function and storing what it does
  (`trace-activity`) gives `activity-eval` something to compare with. It tells engines apart: on dev, `main` misses 27 of
  the 41 errors seen, on blind 24 of 28, and the merge none. The only "miss" of the merge on dev was a fault of the
  truth: the compiler had hashed the slot of an array in advance, and both constants were behind the code. The length of
  an array is read next to its elements, so any slot in use can be the one that was hashed. Few events show up (53 and
  62), as most functions that change something refuse a stranger.
- Not explained: one overlooked function on the created half of the holdout, for `main` and the merge alike. It
  may only be looked at when dev shows one.
- Killed by: -
- Worth retrying: yes, with new blocks. It needs no ABI and no quota, and every draw is new code.
- Traps:
  - The dev half was added a second time from cached traces, with an index in place of the block number. Its contracts
    are a random sample all the same, but every block looked like one of 2015. No score reads that number, so nothing
    showed it until somebody printed it. After a draw, compare how the blocks of both halves are spread.
  - Clones with arguments behind the code differ in their opcode skeleton, because data is read as opcodes. They
    were about a fifth of the first sample and would have been in both splits. Compare only the part that can run.
  - A function "overlooked" by the engine can be no function: one contract was damaged before it was created, and its
    comparison jumps to no `JUMPDEST`; a diamond has its selectors in storage.
  - Look at the scorer first if unusual code has bad scores. All ten differences of the merged engine that I read were
    gaps of the truth or limits of the report format, and none was a wrong finding.
