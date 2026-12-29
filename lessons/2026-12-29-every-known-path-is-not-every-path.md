# 2026-12-29: "every path has checked the value" left out the path that nobody could follow

- Tried: reading, for each helper that answers "as far as I know", whether its callers ask how far that is
- Scope: `run_rc_cfa` in `crates/evm-re/src/cfa/reachability.rs`, and the label that `crates/evm-re/src/selector.rs` makes of it
- Yield: a false label and a false body. `if callvalue() { jump(F xor selector xor X) }` in front of the dispatcher takes ether
  to the function at `F`. The walk in `selector/` follows that jump and knew it. The label also asks
  `callvalue_guarded_blocks`, and these were the blocks that every KNOWN path enters behind a check. So `F` was `view`,
  and a function that returns `msg.value` got the body `return 0`. In 400 random programs with such ways, 26 labels were
  false. Now there is no such block if a path can jump to an unknown target without the check, and none is false.
- Retry of: no
- Killed by: the exploration knew that a target was open, and kept it to itself. **An answer about "every path" is about none if one of
  the paths is open.**
- Worth retrying: not without RC-CFA's answer at all. Where the walk of the dispatcher runs out of budget, it still knows a
  check in front of everything.
- Evidence: `crates/evm-re/tests/guards_and_open_jumps.rs`
