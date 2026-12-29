# 2026-12-29: contexts need the whole chain of waiting calls, not its nearest part

- Tried: contexts of a block are told apart by the return addresses on the stack, up to 12 of them, and 8 once a block has many contexts. Now by all of
  them, up to 64, if none waits twice. If one does, the code is recursive, and the old limits hold
- Scope: `crates/evm-re/src/cfa/domain.rs`; 43 builds of 31 real sources with 24.6 to 45 KB, 17 builds of a probe, dev
- Yield: see the pull request. Where states with different farthest addresses were joined, nobody knew where the last call returns to. The code behind it was
  then entered without its stack, so each store whose slot lies there counted as a write to any slot, and its variable was missing
- How it was found: 16 sources built with via-IR and without the optimizer had 223 writes to unknown slots. Of the nine that were at hand as deployed, eight have none there.
  All budgets at 2.67 times their size changed none of them, and neither did a stack of 512 words. Longer lists of return addresses did
- Does not work: a limit of 24 addresses for all code. Recursive functions combine a few addresses to ever more contexts, and two more of 240 large contracts
  reached the limit of 24,000 states
- Retry of: 2026-12-25-loops-that-move-the-stack.md
- Killed by: -
- Worth retrying: yes, for speed. In three ordinary contracts, 25 to 74 % of the repeated visits with another stack differ there only in what belongs to callers.
  Following a function once for all its callers, as the walk for data does, could save them
- Evidence: `crates/evm-re/tests/call_chains.rs`
- **Compare a limit with what reaches it, not with what is usual.** "solc's nested ABI encoders put nine return addresses on the stack" was right for the optimizer.
  Without it, via-IR code puts two per call there, 35 for fourteen nested functions.
