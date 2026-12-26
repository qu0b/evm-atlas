# 2026-12-26: every part stayed below the limit, and two of them together did not

- Tried: every pair of 66 short pieces of code, repeated to 8 or 24 KB, in four surroundings, with the CPU time and the peak memory of each analysis. Then a program that needs the two largest consumers at once (re-core stream)
- Scope: the walk of #348 alone (17,424 programs, all pairs) and a local merge of the open engine PRs (10,737 of the pairs, and all single pieces)
- Yield: the walk of #348 takes at most 0.07 s and 17 MB. On the merge no program of the search held more than 129 MB, but one written by hand holds 344 MB. It has 15,000 blocks that are entered with 128 known words on the stack and 128 in memory, written out for all blocks before the first one is looked at (148 MB). And a loop of `CALL`s that takes seven unknown words per byte (192 MB)
- Retry of: 2026-12-25-a-limit-on-states-is-not-a-limit-on-memory
- Killed by: -
- Worth retrying: yes, after each new pass. Ask of the largest consumers whether they are held at the same time, and write the program that needs all of them. A search with repeated pieces does not find it
- Evidence: `many_known_words_next_to_many_unknown_ones` in `crates/evm-re/tests/analysis_memory.rs`. A sample of the call sites whose memory is live at the peak named both causes in one run; reading the code had not
