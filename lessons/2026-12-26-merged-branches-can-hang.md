# 2026-12-26: branches that finish alone can hang together

- Tried: timing the skeletons of 7,279 dev and generated contracts on a local merge of the open engine branches, one process for every 60 contracts with its own time and memory limit (re-core stream)
- Scope: the merge at 2026-12-26 with the type walks for Solidity and Vyper; not `main`, which has none of them
- Yield: one contract whose skeleton never ends and takes all memory. 25 lines of Vyper 0.2.4 to 0.2.12 with a struct in a struct do the same. Each branch passes its tests and finishes this contract alone: one finds more slots, another finds more members, and only both together reach a loop whose comment says "must not be before the cursor"
- Retry of: no
- Killed by: -
- Worth retrying: yes, on each new merge. A precondition that only a comment states should be checked where it is relied on
- Evidence: `structs_in_structs` in `crates/evm-re/tests/analysis_memory.rs`
- An earlier run had shown it: 1,455 contracts went in, 1,454 lines came out, and both engines agreed on all of them. Count what comes out. And test a gate against what it is for: ours measured the peak after the call, so it would have hung as well
- The first fix ended the loop by dropping the next member of the struct. The skeleton compiled and looked fine; only the comparison with the source showed that a variable was gone
