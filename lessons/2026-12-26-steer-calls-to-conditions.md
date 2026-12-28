# 2026-12-26: Judging function bodies with conditions by calls that never meet them

- Tried: scoring bodies that depend on conditions with `behavior-eval`, whose calls come from the ABI with
  plausible arguments, on real state, with empty slots filled.
- Scope: emitted bodies with conditions on dev, 40 contracts for each kind of planted error.
- Yield: "0 wrong" said little. With `<` planted in place of `<=` and the like, 1 of 15 wrong bodies was
  noticed; with `&&` in place of `||`, 10 of 16. `==` in place of `!=` shows anyway, 44 of 45.
- What helped: trace what the original code compares, and write the value of one side into the argument or
  the slot where the other came from. Then 12 of 15, 16 of 16, and 45 of 45 are noticed, and two of
  the other three are minimums, where `<` and `<=` give the same result.
- What did not help at first:
  - Breadth first. The limit was used up before any second condition was reached.
  - Going on with each new pair of operands. Changed values are compared at the same place again, without
    end. Steering each program counter once ended that.
  - Taking any empty slot for the source of a zero. The slots that were read since the last branch come
    first now.
  - Changing one slot only. At the exact second of `unlock <= block.timestamp`, the amount that is returned
    was still zero, so both answers looked the same. The other empty slots are filled in half of the rounds.
- Killed by: test inputs that do not depend on what the code compares.
- Worth retrying: two values that have to be equal and a third one that is not (`a >= b || c < now`).
- Traps: ask only the original code what it compares. The skeleton does not compare what it forgot.
- Evidence: `py/evm_atlas/steering.py`, `py/tests/test_steering.py`
