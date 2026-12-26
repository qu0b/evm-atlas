# 2026-12-26: Whoever is called has to look at the storage and change it

- Tried: notice function bodies that read or write a slot on the wrong side of a call to another contract, by
  running them next to the original code. This is what reentrancy guards and "checks, effects, interactions" are about.
- Problem: as long as nobody calls back, both orders give the same result, logs, and changes. Of 60 bodies with such a
  planted mistake, `behavior-eval` noticed 30, and those only because the wrong order also mattered later on.
- What helped, one after the other:
  - Everybody who is called makes the account change the slots that the original code uses: 34 of 60. A function
    of the contract that does this is not needed. The code that the harness puts in front of both versions does
    it when it gets a message that no caller sends.
  - It also **logs** these slots first, and gets one wei: 41 of 60. Without the log, `locked = true` behind the
    call instead of in front of it stays unseen, because the slot is set again at the end.
  - Only states in which a stand-in was called count. In my first version most calls went to the real contracts,
    and nobody called back.
- What is left: 13 bodies whose writes no call ever showed, which the report says. 3 have only a `transfer` behind
  the slot, which leaves 2300 gas, so no contract could tell them apart. 3 are missed.
- Bodies as the engine writes them (merge of the open PRs): 0 of 62 wrong on dev, 0 of 45 on the blind set.
- Trap: a `CALL` that sends ether halts the **caller** in a static call, it does not just fail. The stand-in died in every
  `balanceOf`, and the functions looked as if they refused. The interpreter of the tests did not know this rule
  either. A small contract on a real node showed it.
- Retry of: 2026-12-26-calls-end-at-the-first-contract.md, which named this as unseen
- Killed by: -
- Worth retrying: the changes of a function of the contract itself, if a body ever depends on how it is called back.
- Evidence: `replay_called_back` in `py/evm_atlas/behavior_truth.py`, and `py/tests/test_stand_ins.py`
