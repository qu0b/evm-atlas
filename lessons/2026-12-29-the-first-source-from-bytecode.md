# 2026-12-29: The first source that was written from bytecode showed what the tools never said

- Tried: write the source of an unverified mainnet contract from its bytecode and get it accepted with `new-submission`,
  as a contributor would.
- Scope: `0x1bc8f124e7e320c71a6394de0458e8d7ea27623e` (1,923 bytes, solc 0.8.0, 7 functions), which 40,780 clones call.
  Until then only original sources and generated skeletons had gone through the pipeline.
- Yield: T1 with the third draft, all 1,174 instructions are the same. The skeleton of `emit` had six of the seven
  bodies. The names of four functions came from public signature databases, the last one from a search over words.
- What was missing: for the second draft the report said `selector_f1` 0.86 and `first_mismatch_offset` 34. That byte is
  a selector in the dispatcher. If one function gets longer, all places behind it are others, so the first byte that
  differs hardly ever says where the source is wrong. A comparison by hand showed it at once: the contract has a
  constant (`PUSH20`) where the draft had an immutable (`PUSH32`), and a modifier with an argument had left one more
  value on the stack. `new-submission` prints this comparison now, unless the code is the same.
- How it works: read both codes side by side from the start of each function. What both push at the same step is the
  same constant, or the place of the same block in each, so these two places are compared next. No jump has to be
  resolved, and moved code is no difference.
- Trap: a number can be the offset of a block by chance, `PUSH1 0x40` above all. Only a push as wide as those in front
  of jumps is a place.
- Trap: half of all instructions are the same in codes that have nothing in common but the source, because `POP`, `DUP`,
  and `SWAP` are everywhere. With the optimizer turned on or off, 13 to 80 % were the same in 27 real contracts, and
  with one changed number or operator at least 97 %. "Fewer than half" would have been the wrong sign of wrong settings.
- Trap: the limit for hostile code counted compared instructions, and two costs were not in it. Each block of a run
  looked for the end of the run again (6.6 s for 48 KB of `JUMPDEST`), and each difference sorted its functions once
  more for each of them (7 s for 2,000 functions that share 2,000 differences). The first test for hostile code had
  neither shape, and it had no limit for the time either.
- Retry of: no
- Killed by: -
- Worth retrying: yes. Selectors without a known name are what stops the next one: a source needs a name with the same
  selector before any code can match.
- Evidence: `crates/evm-store/src/verify/comparison.rs`, `an_author_learns_where_the_code_is_another_one` in
  `crates/evm-atlas-cli/tests/cli_new_submission.rs`.
