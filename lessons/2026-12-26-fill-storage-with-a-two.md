# 2026-12-26: Filling empty storage with values that are valid for every type

- Tried: judging function bodies on storage whose empty slots are filled with ones, since a 1 is valid for a `bool`, a
  number, and an address alike.
- Scope: 17 small functions that use a `uint8`, an enum, or a counter, each against the same function that reads it as a
  `bool`, in three solc builds. 19 functions with a real `bool` against the same function that reads it as a
  number, in up to 19 builds from solc 0.4.4 to 0.8.35 (305 pairs).
- Yield: "0 wrong" on thousands of bodies, while `prices[level]` returned `prices[1]` for every level. What is valid for
  every type cannot tell two types apart.
- What helped:
  - Put a 2 wherever the storage held a 1, for functions that look right. No `bool` is ever 2, so ask the original code
    whether it matters: solc cleans a flag before it uses it and does the same for 1 and 2. Where the original does
    something else with the 2, the variable is a number, and a skeleton that differs is wrong.
  - Ask that for one byte at a time. A slot can hold a flag that the skeleton reads as a number, which does no
    harm, next to a number that it reads as a flag.
  - Leave out what the original refuses, such as a reentrancy lock at 2 or an enum with two members, and search on
    without that byte.
  - Fill the empty slots of all accepted calls, not only of those that returned zeros. `return 1 << bits;` is 1 with an
    empty slot, so nobody had looked at `bits`.
  - Then leave out what no compiler writes, because compilers do not agree on it: a slot of a text needs a valid text with
    nothing behind it, and ones make a list so long that via-IR refuses a `push` that legacy code accepts.
- Now 48 of 51 are noticed, 11 before. No real flag is a false alarm: in 220 of the 305 pairs the skeleton did something
  else with the 2, and the original code said that it does not matter.
- Found at once by random contracts (`generate-catalog --flags`): an engine that took 20 of 210 numbers for a `bool`, for
  shifts, products, and results as well as for the divisions that were known. Shrinking each case to the functions that it needs
  took seconds and showed two causes.
- Killed by: test values chosen so that nothing can go wrong with them.
- Still unseen: two numbers that are only compared with each other, since both are 2 at once. Vyper, which returns and logs
  a `bool` as it is stored. Solar is left out as well, although it cleaned the flag in the six functions where that showed.
- False alarm: assembly that uses a `bool` from storage as it is, as in `mul(amount, isOpen)`.
- Evidence: `py/evm_atlas/small_numbers.py`, `replay_doubled` in `py/evm_atlas/behavior_truth.py`,
  `py/evm_atlas/generated_flags.py`, `py/tests/test_small_numbers.py`
