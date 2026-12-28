# 2026-12-27: a bounded walk found one type, and it was printed 64 times

- Tried: programs of at most 24 KB that make the report and the skeleton as large as possible. Memory and time had limits by then, and nobody had measured the output (re-core stream)
- Scope: 37 programs written for this, on `main` and on a local merge of all open PRs (#329 to #353), release builds
- Yield: `main` prints at most 0.5 MB, for a contract with 2,200 functions. On the merge, one contract of 18 KB takes 7.5 s and prints 11.8 MB, and larger ones did not end within 50 s. The analysis is not the problem, it takes 0.1 s of that. The code has one mapping whose slot is one of 64, and its values are a tree of a thousand structs. The walk over the code sees the tree once and stays within its limit. After that the type is built, named, and printed again for each slot
- Naming was worse than printing: each struct of a slot starts with the same name, and the search for a free number began at 2 every time. That alone made the time grow with the square of the number of structs
- Fix, offered to #353: remember the last number that was tried for each name, and pay for putting types together from a budget of its own. A slot behind that limit stays a plain word, so no type is ever printed in part. The seven worst programs take at most 0.8 s and print at most 1.3 MB with it
- Retry of: 2026-12-25-a-limit-on-states-is-not-a-limit-on-memory
- Killed by: -
- Worth retrying: yes, for each new thing that a skeleton declares. A limit on what a walk does is no limit on what is made from its result. Ask how often one result can be used, and write the program in which everything shares it
- Evidence: `one_type_that_many_slots_have` in `crates/evm-re/tests/analysis_time.rs` and `analysis_memory.rs`. The second one now limits what is printed for each of its programs
