# 2026-12-29: blocks that were only added are no evidence

- Tried: contexts with the whole chain of waiting calls. An old test about labels turned red, "behind a computed jump, depth 12:
  `pure`", for a function that can jump to a write.
- Scope: `Functions::reachable_from` in `crates/evm-re/src/cfa/reachability.rs`, and the label that `crates/evm-re/src/selector.rs`
  makes of it
- Yield: the contexts were right, they only used up the budget sooner. When the walk of a function runs out of states, the blocks
  that are left are added by the addresses that the code writes. The caller asked "is the block of this jump among them, and is no
  jump open?" and got a yes for a jump that no state had ever reached. `main` says the same of any function with more paths than
  states in front of such a jump. Each computed jump counts as open now if the walk was cut off. Of 120,459 functions in 5,514 real
  contracts, five have an open jump more, and one label goes from `view` to `nonpayable`.
- Retry of: 2026-12-29-every-known-path-is-not-every-path.md, for a walk that ends early
- Killed by: -
- Worth retrying: no
- **A set that mixes what was seen with what was added has to say so**, or somebody takes the second for the first.
- The first program written for this did not use up the budget, because the walk goes breadth-first and the shortest way to the jump
  was short. It passed on the old engine as well, so it tested nothing. Run a new test on the old engine first.
- Evidence: `a_walk_that_was_cut_off_knows_no_computed_jump` in `crates/evm-re/tests/function_bodies.rs`
