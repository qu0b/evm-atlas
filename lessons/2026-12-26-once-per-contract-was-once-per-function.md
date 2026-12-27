# 2026-12-26: a value that is computed once was computed once per function

- Tried: finding out why repeated `DUPN` and `SWAPN` made an analysis six times slower than `DUP16`, by counting instructions instead of guessing (re-core stream)
- Scope: the exploration of #352, on its own and with the Amsterdam opcodes
- Yield: two costs. Both values were kept in a cell that is filled once, in a struct that is made again for every function. What a branch tests was worked out 60 times for 60 functions, 90 % of all instructions. And a search for ERC-7201 places went through all of the code once per function: 1,000 functions that hash two literals took 1.5 to 3.3 s at 24 KB, and 0.3 to 0.5 s once the search asks first whether the word can be such a place. Neither the limit on states nor the one on instructions counts such work
- Retry of: 2026-12-25-count-the-work-not-the-states
- Killed by: the first fix for the search, not the idea. It left the hashes out of walks that report no storage. But a hash also tells two states apart, so a walk that runs out of states stopped at another block: 3 of 6,456 blind reports changed, and 0 of 7,279 dev and generated ones. With a limit of 64 states instead of 2,048, 11 dev reports change, and labels in both directions
- Worth retrying: yes. For each lazily filled cell, ask how many of the structs around it are made, and write a contract with as many functions as fit. If a change should not alter results, lower the limits in both engines and compare again: rare differences become frequent
- Evidence: `many_functions_that_hash_a_word_that_may_be_in_the_code` in `crates/evm-re/tests/analysis_time.rs`
