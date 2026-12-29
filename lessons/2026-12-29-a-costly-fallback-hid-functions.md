# 2026-12-29: what comes first in the code used up the search for the functions

- Tried: finding out why the report of a token sale had 42 of its 59 functions, and none of 17 small contracts on mainnet
  (both seen by the `corpus-eval` role, next to EVMole on random mainnet codes)
- Scope: the walk of the dispatcher, `Walker::run` in `crates/evm-re/src/selector/dispatcher.rs`
- Yield: two causes.
  - Compilers first ask if the calldata is long enough for a selector, so the fallback is next to the first comparison.
    The walk followed all paths side by side, with one budget. The fallback of the sale has thousands of ways through
    it, so nothing was left for the end of a chain of 59 comparisons. A path that asked for the selector a few
    instructions ago now goes first (the idea of the `auditor` role). My first version only let calls wait that are too
    short for a selector. That missed the same fallback behind the smaller half of a split dispatcher.
  - Code written by hand reads the selector with `MSIZE CALLDATALOAD`. `MSIZE` is zero until an instruction uses memory.
- Retry of: no
- Killed by: no score could show it. The recall of selectors is 1.0 on both catalogs, because verified contracts hardly
  ever have such a fallback, and nothing said that the walk had ended early. **Spend a limit on what it is for, first,
  and say so when it was not enough.** The walk now knows if a path was left that can still ask for the selector.
- Worth retrying: yes, for thousands of ways in front of a dispatcher. Behind 18 independent conditions no function is
  found, but then the walk says that some may be missing. To follow the newest path first gets behind them (tried by the
  `auditor` role, with no other result on any of 5,574 dev contracts). It loses all functions, though, if the code falls
  through to something costly more than 32 instructions from its start, where the order that we have finds all of them
  and the old one found some. Taking turns between both orders was not tried.
- Evidence: `crates/evm-re/tests/costly_fallbacks.rs` with a sale from four builds of solc 0.4.26 to 0.8.28, all of which
  lost functions; `crates/evm-re/tests/memory_size_as_zero.rs`, which compares each claim with a run of the code
