# 2026-12-25: Testing emitted function bodies with calls built from their own signature

- Tried: running emitted bodies next to the original code with random calls. The calls were built from the
  signature in the skeleton, which can come from a wrong name in the signature database.
- Scope: skeletons with function bodies for the dev and blind catalogs, then calls built from the verified
  ABI and run on the state of one mainnet block (`behavior-eval` on a catalog of verified contracts).
- Yield: random calls agreed for 21,283 of 21,283 bodies. Calls from the ABI find a wrong body in each of
  three deployments of Seaport, and none after the emitter was fixed. The test shared the mistake.
- Retry of: `lessons/2026-12-25-no-changed-report-is-not-no-fault.md` in spirit: agreement needs a check
  that could have failed.
- Killed by: test inputs that are derived from the assumption under test.
- Worth retrying: random calls are still useful for states that no real call reaches, but take the types
  from an ABI or from observed calls. Addresses that the contract returns from its own getters make good
  callers and arguments. Make calls through another contract, or `msg.sender` always equals `tx.origin`.
- Also tried: keys for mappings from the first events of the contract. No effect, 246 instead of 245 judged
  bodies. What helped was to fill the empty slots that the original code reads, for both codes, and to take
  functions with arguments first: 4 bodies of 280 show nothing, instead of 61, and 22 of 28 planted errors
  only show with filled slots.
- Traps: a node may refuse a tracer for the latest 128 blocks only. Then no call runs, and "0 wrong" looks
  like a good score, so a run that replays nothing is an error now.
- Evidence: `py/evm_atlas/abi_calls.py`, `py/tests/test_abi_calls.py`
