# 2026-12-26: A limit that is reached is a silent miss

- Tried: trace the two events that the merged engine missed in the sixteenth draw, although their constants are in the
  code.
- Scope: 3,755 dev contracts, and 4,037 blind ones in totals.
- Yield: the exploration that finds events stops after 24,000 states, or as much work in instructions, and nothing in the
  report says that something may be missing. At least 74 dev contracts reach the limit, and 59 of 3,772 blind ones.
  - **Every event that is still missed on dev is in a contract that was cut off**: 18 in eight contracts.
  - Selectors, labels, and storage lose nothing. The facts about storage come from a second exploration with a
    limit four times as high, which runs anyway.
  - Taking the events of that one, too, finds 12 of the 18, and 8 more on the blind set. By the ABIs or the sources
    all of them are right, and no other number of `eval` changes. Offered as a patch for #352.
  - The limit is not the whole cause. In one of the eight, the first exploration misses the event even with a limit that
    it does not reach. The second one tells functions apart and finds it. Of the 6 events that are left, 5 are in one
    contract that ten times as many states do not finish. Later that day: the engine did find them in code that it
    entered separately, and dropped them. See `2026-12-26-one-source-under-many-pipelines.md`.
  - Raising the first limit is worse: with ten times as many states, single contracts take up to 24 seconds.
- What such contracts have in common: many small functions that are called from many places, such as via-IR code with
  the optimizer steps cut down to `u`, routers, and settlement contracts.
- Retry of: no
- Killed by: -
- Worth retrying: yes. Look at whether a limit was reached before looking for a missing rule. An engine should
  report it.
- Evidence: `cfa_states_explored` in the output of `evm-atlas analyze`; `MAX_STATES_TOTAL` in the engine
