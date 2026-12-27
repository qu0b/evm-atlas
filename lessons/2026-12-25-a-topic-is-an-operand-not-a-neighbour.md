# 2026-12-25: a topic is an operand, not a neighbour

- Tried: replacing the event fallback that took any `PUSH32` up to 24 instructions before a `LOG`. Now
  a topic is the third operand of the `LOG`, and RC-CFA also starts at code that it does not reach
  from PC 0, except for the creation code of other contracts.
- Scope: `crates/evm-re/src/selector/**`; 607 dev and 488 blind holdout verified contracts, 2441 and
  2427 contracts active in random blocks, generated contracts with exact truth, and 168 runtimes from
  solc 0.4.24 to 0.8.28.
- Yield: holdout event precision .9857 -> .9978 and recall .8695 -> .8971. Precision on generated
  contracts .90 -> 1.0.
- Two sources of false events, each needing its own rule:
  - String literals and addresses stored next to the `LOG`. Reading the operand removes them.
  - Creation code of deployed contracts. The contract mentions its start, where nothing can run, and
    none of the addresses inside, which are relative to that start.
- Dropped: reading the copied range from `CODECOPY`. via-IR passes the size, and in loops also the
  source, from another block.
- Open: code before the data that is never mentioned still counts. It has to for function pointers
  that a constructor stored. But no ABI match on either set needs it, and it is behind all 5 holdout
  events that the ABI omits, none of which was logged at deployment. On dev it adds 9 events, all
  logged at deployment. Leaving such code out gives a holdout precision of 1.0000 at the same recall,
  and fails `crates/evm-atlas-cli/tests/cli_emit_stats.rs`, whose sample has a `LOG1` that no jump
  can reach.
- Notes for the next change here:
  - Two dev events were lost that the ABI lists. Both sat in creation code: the factory's ABI declares
    them, but the factory does not log them. An ABI match does not prove that a contract logs an event.
  - Check that a test fails without the rule it covers. Two of the first tests here did not.
- Retry of: no
- Killed by: -
- Worth retrying: no
- Evidence: branch `work/re-emit-semantic-dispatcher`
