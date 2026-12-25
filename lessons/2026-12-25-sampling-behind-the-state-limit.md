# 2026-12-25: Entering code once more after RC-CFA has used up its states

- Tried: When `run_rc_cfa` reaches its 24,000 states, it drops the states that still wait. Instead, go on
  without a budget, but only with states that show something new. That is linear in the code size, so it
  needs no larger limit.
- Scope: 912 verified and 2,441 active mainnet contracts (dev). 90 of them reach the limit. On those,
  96,000 states find 14 more event topics in 7 contracts and lose none, so 14 is what there is to gain.
- Yield: 0. No variant finds any of the 14 topics, or changes any other part of a report:
  - each block once (checked on all 3,353 contracts): every block has been entered before the limit;
  - each block once per event topic on the stack;
  - the same, and per innermost one or two return addresses;
  - with four return addresses, the contexts multiply again, and it did not finish within five minutes.
- Retry of: 2026-12-25-count-the-work-not-the-states.md (its larger limit for events)
- Killed by: The topics are all plain `PUSH32` words, but the way to their `LOG` leads through nested
  helpers. A short key sends the path back to a caller that was followed before.
- Worth retrying: no for sampling. Yes for summaries: what a helper does to the stack does not depend on
  its caller, so it could be computed once and applied at each call.
- Also settled: five storage slots that disappeared with the larger budget were never real. #350 stopped
  early and then entered code that cannot run: the branch for texts of more than 31 bytes, for constants of
  at most seven letters, and data behind the code. A finished exploration knows better.
- Evidence: `code_that_cannot_run_is_left_out_once_all_paths_are_known` in
  `crates/evm-re/tests/cfa_budget.rs`.
