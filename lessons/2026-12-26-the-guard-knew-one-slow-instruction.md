# 2026-12-26: the guard knew one slow instruction, and the next one came in without it

- Tried: reading how #352 computes with constants, after its exploration had got a rule for `EXP`: a large exponent takes hundreds of multiplications and counts as one step, so the result is unknown (re-core stream)
- Scope: a local merge of all open PRs (#329 to #353), programs of 24 KB, report and skeleton
- Yield: `DIV` and `MOD`, which came in after that rule, divided one bit at a time, up to 256 rounds per step. The largest word divided by 1 again and again: more than 40 s for one contract with 300 functions, in a release build. The same contract with `XOR` takes 1.8 s. The error trace computes powers as well and had no rule at all: 0.54 s instead of 0.03 s
- Fix: a division that finds about 60 bits per round and takes at most 4. It gives the same results, for 27 million pairs of words and for the reports and skeletons of all 4,482 dev contracts, so no finding is lost. The rule for `EXP` is in the function that computes now, and no longer in one of its callers
- The same question for every opcode, in code that 100 functions lead to, found one more. The exploration computed the hash of constants again in every state and for every function: about 20 s for one contract that hashes the same word in a loop, 1.0 s with a table of the hashes. A chain in which each hash is the input of the next defeats a table, so there is also a limit of 1,024 different ones per exploration
- Tests: one program per slow instruction only covers those that somebody thought of. `no_arithmetic_on_constants_takes_much_longer_than_the_rest` tries every arithmetic opcode with large and small operands and compares it with the median
- Retry of: 2026-12-25-a-step-is-not-a-unit-of-time
- Killed by: the same test for all opcodes. In a debug build, copies to memory look slower than the bad division, because each looks at all known words. In a release build they take at most 4 times the median, about 1 s for the worst contract
- Worth retrying: yes, for each instruction that a walk learns to compute. Evolving programs towards more CPU time is no replacement: about 11,800 had been tried on an engine with this division, and it was not found
- Evidence: `crates/evm-re/tests/analysis_time.rs`. Four of its tests fail on that merge without the two fixes, which are offered to #352
