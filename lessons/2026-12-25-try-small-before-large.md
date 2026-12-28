# 2026-12-25: give every function a small limit before any gets a large one

- Tried: raising the work limit for following all paths of a function (`re-emit`, #332). It was 20,000
  per function, and the larger via-IR functions and transfers of taxed tokens did not finish, so their
  label came from a summary of what might run.
- Scope: about 157,000 functions of 6,739 deployed contracts, dev and blind.
- Yield: 1.4% of the functions of verified contracts need more than 20,000, 0.2% more than 100,000, and
  seven more than 400,000. With 400,000, 1187 functions no longer end at an unknown jump, and 20 labels
  became stricter, none looser. Executing the active contracts shows no new write behind a `view`.
- Dropped: one large limit for all. Ten functions that never finish then spend the budget of the
  contract, and small functions behind them lose their label. Also dropped: a tenth of what is left for
  each function. After 50 that never finish, too little is left for ordinary ones.
- What works: try all functions with the small limit, then only those that ran out with the next one.
  No function can be worse off than with the small limit alone, and one that stops at an unknown jump
  is not tried again.
- Watch out for: the cost per unit of work. The larger limits first cost 10 to 24% more CPU. Most of it
  was copying stacks and looking up jump targets in a tree. Without that, the CPU time is as before.
- Retry of: [`2026-12-25-a-minimum-per-function-is-no-budget.md`](2026-12-25-a-minimum-per-function-is-no-budget.md)
- Killed by: -
- Worth retrying: no
- Evidence: `functions_that_need_too_much_work_do_not_starve_the_others` in
  `crates/evm-re/tests/function_bodies.rs`
