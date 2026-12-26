# 2026-12-26: Made-up calls end at the first other contract

- Tried: judge emitted function bodies that call other contracts with `behavior-eval`, which compared results, events,
  and changed slots on mainnet state.
- Problem: nearly every such function ends at its first call. The token refuses, or the address is a made-up argument
  without code. What a body sends along is then never compared, and what is behind the call never runs. Of 74 such
  bodies on dev, 28 were ever seen writing, and 15 of 61 planted mistakes were noticed.
- What helped:
  - Compare the calls themselves (target, value, data), not only what they cause. A failed call, or one that cannot
    change anything, is noticed by nobody and is left out.
  - Put stand-ins in the place of whom the **original** code asks: they return ones, return numbers that all differ,
    refuse, or are not there at all. Their answers are steered like storage. Ones alone hide a body that mixes two answers up.
  - Steer what only the code knows: a caller that is a constant or an immutable, and the ether that is sent.
  - Give the contract some ether, and steer comparisons with it again afterwards. They turn at another number then.
- A difference can come from the harness. The code that puts a skeleton in place costs gas, and a contract that sends
  ether to itself passes on only 2300. An access list makes that cheap since Berlin. For the rest, the original code
  runs behind the same code before a difference counts. If it differs as well, the call is refused and not `wrong`.
- What stays unseen: stand-ins return no valid `string` or array. Functions behind many conditions run out of rounds.
  They did not call back either, so a slot read behind a call looked the same as one read in front of it. They do since
  2026-12-26-whoever-is-called-has-to-look-and-write.md.
- Trap: a comparison is steered once per place. Whatever changes one side of it for good (here the ether of the
  contract) has to clear that note, or the turning point of the first, useless value is the only one tried.
- Evidence: `py/evm_atlas/stand_ins.py`, `py/evm_atlas/behavior_truth.py`, and `py/tests/test_stand_ins.py`
