# 2026-12-25: what a cut-off walk can still do

- Tried: finding out what a function may do in code that reachability did not enter, instead of only
  asking whether the walk stopped early. The label now counts every static successor that was not
  entered. After a jump with an unknown target, it also counts every jump target whose address the
  reached code wrote down.
- Scope: `crates/evm-re/src/selector.rs`; 607 dev and 488 blind holdout verified contracts, 2441 and
  2427 contracts active in random blocks, 420 generated Solidity and 128 generated Vyper contracts.
- Yield, this branch alone: 395 dev labels fixed and 8 broken, 344 holdout labels fixed and 0 broken.
  With #330 and the other open PRs merged, most jumps are resolved: 0 fixed, 7 broken on dev, no
  change on the holdout.
- Why the old check missed it: it looked for a block with no entered successor. The budget can end
  between the two sides of a branch, and the entered side is often a shared revert block.
- Dropped:
  - `nonpayable` whenever a side of a branch is missing. Such a side is usually dead because the
    condition is constant: 293 `view` labels changed on dev, against 33 when its content decides.
  - Written addresses without an unknown jump. With all PRs merged this broke 40 dev labels and fixed
    1, against 7 and 0, and broke 18 on generated Solidity.
- A literal that the next instruction uses as a memory, storage, or calldata address is not a jump
  target. Vyper code is full of offsets that equal a `JUMPDEST` by chance.
- Open:
  - A budget spent only on known blocks, by helpers that call each other many times, is still not
    noticed without #330. With it, the return address becomes unknown and the rule above applies.
  - A jump target read from storage. The code that stored it may be the constructor's.
  - The 7 dev labels are Vyper 0.2 functions whose return address is lost behind a loop.
- Retry of: 2026-12-25-execute-functions-to-check-labels.md
- Killed by: -
- Worth retrying: yes, if `reachable_from_context_sensitive` reports that it was cut off. The label
  would not have to infer it.
- Evidence: `work/re-emit-semantic-dispatcher`, `tests/value_and_state_rules.rs`
