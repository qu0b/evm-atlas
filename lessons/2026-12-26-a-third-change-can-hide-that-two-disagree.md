# 2026-12-26: Two rules disagreed, and a third change hid it

- Tried: find out why a merge of #332, #348, and #352 reports events of a contract that is only deployed.
- Scope: events of code behind a jump whose target is not known.
- Yield: #332 leaves out copied code, because compilers copy only data. A test of #348 demanded an event from
  copied code behind such a jump. The two PRs fail together. With #352 on top this test passed, because
  #352 enters every block that it did not reach, and that broke two tests of #332 instead. So each merge
  showed a different fault, and the second one looked like a fault of #352 alone.
- Who is right was not decided by reading the tests, which were all written by hand. 1,032 factories
  that call a function pointer in storage, from 77 solc versions with and without via-IR, all have this shape. The
  merge reported 1,208 events of the deployed contract in 752 of them. With the rule of #332 it reports none, and
  none of the factory's own is missing.
- None of 13,735 mainnet and generated contracts changes, so no score would have shown it.
- Retry of: no
- Killed by: -
- Worth retrying: yes. If a test fails only on a merge, run each pair of the PRs as well. If two tests
  demand opposite answers, compile the shape and let the source decide.
- Limit: if the caller chooses the target of a jump, copied code can run, and its events are left out on the
  merge. Its calls, storage, and selfdestructs are still reported. No compiled contract is known to do this.
- Evidence: `an_event_is_reported_only_if_its_log_can_run` in `crates/evm-re/tests/appended_data.rs`.
