# 2026-12-25: Stopping the exploration of a function early

- Tried: Ending the per-function exploration in RC-CFA once it cannot find another block. When the budget ends, `close_over_written_targets` adds every block that the function may still lead to. If the explored blocks already equal that set, more states cannot add one. Checked at 64, 128, 256, ... states.
- Scope: All 3,287 explorations of one function in 610 dev and 2,441 active dev contracts, on a merge of the open engine PRs (#329, #330, #332, #335, #336, #337, #339, #343, #348, #350). There, these explorations are a quarter of the CPU time on dev and three quarters on hostile dispatchers.
- Yield: Almost nothing. It saves 2.4% of the states on dev and 4.8% on active dev. In 16 functions a jump with an unknown target was only found after the point where it would have stopped, so it is not exact either.
- Retry of: no
- Killed by: The functions that cost most never get there. 91 used up their budget, with 22% of all these states, and only two of them were covered at a check. The closure contains blocks that they never reach.
- Worth retrying: Not this rule. What the data shows instead: for all 90 of those functions that had a check, the closure had its final size at the first one, after 64 states. The other 16,000 only decide whether an unknown jump is reported. Limits of 8,192, 4,096, and 2,048 states instead of 16,384 changed no mutability label in the 3,051 contracts, and 1,024 changed four. They do change `reachable_blocks` and `has_dynamic_jumps`, in 39 contracts at 8,192 and 234 at 2,048. Measure the blind holdout before lowering the limit.
- Evidence: #349, #350; `cfa/reachability.rs` at 42e49a0, `selector.rs` at 9624adc.
