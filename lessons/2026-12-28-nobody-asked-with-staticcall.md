# 2026-12-28: Nobody had asked with `STATICCALL`

- Tried: finding a write that a function body leaves out because it changes nothing, such as `owner = owner`. The audit of the bodies
  had found one by reading the emitter, and `behavior-eval` called that body right.
- Scope: four functions with such a write and four without, in four builds (0.7.6 and 0.8.28 without the optimizer, 0.8.28 with it
  and with via-IR), with the bodies of `work/re-emit-bodies` before the repair; 21 right bodies of 6 random dev contracts.
- **Yield:** no storage, log, or result differs in a usual call, so no number of calls could have shown it. Asked with `STATICCALL`, the
  original fails and the body answers: noticed for all ten functions whose write the compiler had left in the code. The twins stay
  right, and so do the real bodies in 243 calls. It takes up to 6 more rounds for each function.
- Retry of: none
- Why it was missed: a debug node starts each call as a transaction, and a transaction is never static. All made-up calls had inherited that.
- **List what a test harness always does the same way,** such as the kind of call, the gas, the block, and who starts it. Each of these is
  something that no result can depend on, as far as the test can see.
- Evidence: `replay_static` in `py/evm_atlas/behavior_truth.py`,
  `test_a_write_that_changes_nothing_is_missed_by_whoever_allows_none`
