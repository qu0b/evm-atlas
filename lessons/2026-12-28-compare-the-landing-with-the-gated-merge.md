# 2026-12-28: what a landing leaves behind makes no test fail

- Tried: comparing `main`, after 25 PRs had landed in a few hours, with the local merge of the same PRs that had passed the whole gate (`git diff <gated merge> main`), re-core and auditor
- Scope: all files. They differ in 12, one of them (faster `EXP`) on purpose
- Yield: three gaps in this stream. An event rule was written a second time during the landing and asks another question. A test row was lost. The gates for hostile code still called the skeleton without the bytecode, so they left out its most expensive walks. In another stream, the CLI did the same, so nobody saw the types that two PRs had added
- Retry of: no
- Killed by: -
- Worth retrying: yes, after each landing of stacked PRs. It takes a minute, if somebody has kept a merge that was gated
- Evidence: `an_event_that_runs_is_found_behind_data` in `tests/events_behind_many_states.rs` and `creation_code_does_not_log_through_the_code_of_its_creator` in `tests/event_topics.rs` fail on 59c73d5d
- **Everything was green, because what was missing were the tests and the callers.** A PR that needs a change elsewhere after the merge should bring a test that fails until then. "Needed after the merge" in a description is not enough: four of these were announced, and none arrived.
- Both event rules agree on 4,706 dev contracts and on 1,048 factories, so no score could tell them apart. They only differ in code that was written for it, in both directions: one hides an event that runs, and lists one that never does.
- **An address does not say whose code it is, but the way there does.** Creation code jumps to addresses of its own, and its creator has other code there. So ask where the walk entered the code, not where the `LOG` is.
