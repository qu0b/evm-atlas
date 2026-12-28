# 2026-12-28: Ground truth stopped at the first condition

- Tried: making more facts for `activity-eval` out of catalogs that nobody verified. `trace-activity` called each function with
  plain arguments, and most functions that change something refuse a stranger. The calls that lead `behavior-eval` through the
  conditions of a function need no skeleton and no ABI, so they can show what code does as well.
- Scope: 62 functions of 25 random dev contracts, 13 of them never verified, with both kinds of calls on the same block. The engine is `main`.
- **Yield:** 59 instead of 41 functions accepted a call, 26 instead of 9 were seen writing, 20 instead of 8 events were logged, and 17
  instead of 6 mappings written. `main` had found all of it, and had reached every block that ran, so this is a stronger check and
  no new failure.
- Retry of: none
- Why it had not been done: the steering was written for judging function bodies, and its loop compared two codes in each round. Nobody
  asked who else could use the calls. Taking the comparison out of the loop needed ten lines.
- **A tool that finds inputs is worth more than the check it was made for.** Ask of each one what else could be measured with them.
- What it cost: the node limits how often it is asked, whatever is in a request, so a round that asks twice takes twice as long. Making the
  calls and tracing where they lead are one request now, also in `behavior-eval`.
- What such a fact means: no state on the chain has to lead there. A stand-in answered, or a slot held another word. It is still something that
  the code does, and an analysis claims no more than that.
- Evidence: `steer` in `py/evm_atlas/behavior_truth.py`, `py/evm_atlas/called_activity.py`,
  `test_steered_calls_show_what_is_behind_conditions`
