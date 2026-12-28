# 2026-12-26: a limit on instructions, and up to half of the time went into hashing

- Tried: evolving programs towards more CPU time on a local merge of the open engine PRs, starting from 200 contracts, and then a profile of what the slowest one does. After that the same profile for twelve ordinary mainnet contracts (re-core stream)
- Scope: the walks for return types (#351) and storage types (#353), which together take more than half of the time for a report and a skeleton
- Yield: a hostile contract of 24 KB took 0.9 s for the skeleton. Its walk charges an eighth of an instruction for each word of the state, but hashed the state with SipHash, one call per field, and copied it once more than needed. The same was true of ordinary contracts: numbering the words hashed 32 bytes one by one for every `PUSH`, and twice if the word was known. Looking up literals by value, moving the last copy, and a cheaper hash leave 0.68 of the instructions for report and skeleton, and no output of 1,957 contracts changes
- Retry of: 2026-12-25-a-step-is-not-a-unit-of-time
- Killed by: -
- Worth retrying: yes, after each new walk. Profile ordinary contracts too, not only the slowest program: SipHash was the largest item of both, 45 % and 37 %, in two different walks. Compare builds with the same flags. The first counts here compared one with overflow checks to one without, and had to be repeated
- Evidence: the patches are described in #349 and wait for #353 and #352. `crates/evm-re/tests/repeatable_output.rs` checks what a new hash table can break without any score showing it: that the same bytecode gives the same output again
