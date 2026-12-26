# 2026-12-26: a filtered graph changes the rules that ask it

- Tried: merging the rule for appended data (#332) with the graph that has only runnable blocks (#348).
- Yield: no text conflict and no score showed that the rule had stopped working. It looked for a block where
  the data starts, and the filter removes that one. Factories reported the events of their children.
- What works: asking the instructions whether anything can run at an address. A unit test removes the block
  and expects the same result.
- Yield of repairing it: one of 7,478 dev contracts lost an event, and the ABI declares that event. The dead
  rule had hidden a second fault: `CODECOPY` from `table + 2 * index` in Vyper counted as unknown, so every
  constant could be the start of the data, and a shift by `0xe0` was one.
- Pitfall: "this only removes false events" was wrong. Look up every difference on the dev set.
- Retry of: no
- Worth retrying: no
- Evidence: `data_start` and `table_starts` in `crates/evm-re/src/selector/events.rs`
