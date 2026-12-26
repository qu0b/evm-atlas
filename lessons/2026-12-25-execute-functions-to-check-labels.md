# 2026-12-25: execute functions to check labels, and never label a truncated exploration

- Tried: running every recovered function on mainnet state and comparing what it did with its label.
  A caller contract, placed by state override, calls each selector with several arguments, with and
  without value, from a stranger and from the contract's owner. A tracer records the opcodes.
- Scope: `crates/evm-re/src/selector.rs`; 607 dev contracts, 13801 functions, 9518 of which returned
  successfully at least once. Engine: all open PRs merged.
- Yield: two contracts whose label contradicts the execution. Both were writers labelled `view`.
  - One exploration stopped at its limit of 2048 states without saying so, and the unexplored part
    held the `SSTORE`. The same limit let 2048 padding `JUMPDEST`s turn any writer into `pure`.
  - One has an unresolved jump in `cfa/` and is still open.
- Notes for the next change here:
  - A budget is fine, a silent one is not. If a reached block has successors and none was reached,
    the exploration stopped early, and only the weakest label is safe.
  - Share a budget between the functions of a contract. Then a few large functions can be explored
    without raising the worst case for a contract with 900 of them.
  - The ABI cannot show such errors, because it is not what the bytecode does. Of the 948 functions
    declared `view` and predicted `pure`, 943 ran to completion without reading any state. That is
    a limit of the ABI as a label, not something to fix.
  - Libraries accept a call value and run `ADDRESS` before dispatching. Both look like
    contradictions and are not.
- Not covered: writes that no attempted call reached, and a truncated exploration whose remaining
  paths only revisit known blocks.
- Retry of: 2026-12-25-value-checks-and-spilled-dispatchers.md
- Killed by: -
- Worth retrying: yes, whenever a label rule changes
- Evidence: branch `work/re-emit-semantic-dispatcher`
