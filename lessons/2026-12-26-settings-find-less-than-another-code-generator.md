# 2026-12-26: Settings of solc hide nothing more, another code generator does

- Tried: compile one generated source with one setting changed at a time (every EVM version, `runs`, each optimizer
  step on its own, revert strings, metadata, the SSA code generator) and compare each result with exact truth. Then
  the same for Solar.
- Scope: 380 variants of 30 programs with solc 0.4.26 to 0.8.35, 205 variants of 8 programs with Solar 0.3.0 and
  0.3.1; the merge of all open engine PRs.
- Yield:
  - solc from Byzantium on: no fact is lost that the same program shows with ordinary settings. The engine of `main`
    makes 1,578 errors on 94 of these files, so the comparison can fail.
  - Solar: arrays at a hashed slot from 2^255 on were missed, because Solar subtracts the negated slot. That is every
    second hash: 24 of 40 names of a namespace, and the array was missed for all 24.
  - Solar: `shares[OWNER % 5]` with an immutable `OWNER` lost the slot, because the engine divided only numbers below
    2^128.
  - solc, with any settings: `words[uint8(key)]` in a packed array with a `bytes1 key` lost the write in via-IR code.
    The index is only shifted, and the engine bounded a number after a mask but not after a shift.
- Before Byzantium there is no `REVERT` and no `STATICCALL`. Custom errors and some labels cannot be found there.
- Errors on the way:
  - The first small program for the negated slot was found by the old engine, and so was the first compiled fixture.
    One had a hash below 2^255, the other computed its hash at run time. Forty names instead of one showed the rule.
  - A program of 81 lines was reduced for a minute with little gain. Reading the one function with the write, and
    changing one type at a time, took less.
- Retry of: 2026-12-26-one-source-under-many-pipelines.md
- Killed by: -
- Worth retrying: not for settings of solc. Yes for new versions of Solar, whose optimizer changes quickly.
- Evidence: `corpus/idioms/storage/negated-base-of-an-array.toml`,
  `corpus/idioms/storage/index-from-an-immutable.toml`
