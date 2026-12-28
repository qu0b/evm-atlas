# 2026-12-26: Judging function bodies at a few sizes that somebody had chosen

- Tried: scoring emitted bodies with calls whose texts and lists have 0 to 40 bytes, and steering only bodies that
  have a condition.
- Scope: 27 bodies that another agent had shown to be wrong (nine forms, three builds each), 20 natural conditions
  on sizes that were not used to design the change, and random ones from `generate-catalog --sizes`.
- Yield: "0 wrong" on thousands of real bodies, and 3 of the 27 noticed. A body that lost its condition has
  none, so nothing was steered where it mattered most.
- What helped:
  - Steer every function, and take what to steer from the original code alone.
  - Give each text and list a length of its own in the first call. A comparison then shows whose length it is.
  - Change values that are equal together, and alone. After `a.length == b.length`, changing one of them for
    `a.length == 9` breaks the first condition again.
  - Make all equalities true at once. `and(eq(a, b), eq(b, c))` has no branch in between.
  - Only change storage for comparisons behind a read, and answers for those behind a call. Without this, most
    rounds went into the checks of the ABI decoder.
  - Look at a place again once somebody answers. What the first round compared was the size of no answer.
- Now 27 of 27 are noticed, all 60 of the natural ones (20 in three builds each), and none of 60 pairs that do the
  same is called wrong.
- Found at once by the random ones: a condition on the sum of two lengths, which nobody had listed.
- Killed by: a score whose inputs do not depend on what is compared, and a precondition taken from the output that
  is judged.
- Traps: engines take parameter types from signature databases. Generated functions have names that no database has, so
  27 of 631 had a body, and their "0 wrong" said little. With the names of `abi-names` it is 214.
- Still unseen: lengths above 32 KB, and functions that need a text from one contract and a number from another.
- Evidence: `py/evm_atlas/arguments.py`, `py/evm_atlas/steering.py`, `py/evm_atlas/generated_sizes.py`,
  `py/tests/test_steering.py`
