# 2026-12-26: `&&`, `||`, and loops that are left without labels

- Tried: conditions as in the source, for the functions that `ir::ssa` lifts. solc leaves `a` on the stack if
  `b` is not needed and tests that value again. An edge on which the outcome is known now goes on behind that
  test, and `ir::structure` joins two branches with a common target. Loops have a `Break`.
- Scope: every function that the dispatcher analysis finds, in 1,667 dev and 1,700 blind contracts.
- Yield: 0 of 69,621 functions differ from their bytecode in 10 runs each.

  | labels that are left | before | now |
  |---|---|---|
  | dev, 34,502 functions | 38,344 | 5,700 |
  | blind, 35,119 functions | 55,685 | 9,204 |

  In a probe with 9 functions, unoptimized legacy code of solc 0.4.26 to 0.8.28 shows exactly the operators of
  the source.
- Retry of: -
- Killed by: -
- What made the difference: counting what the labels were for. Nearly all of them only served to leave a loop,
  which `&&` has nothing to do with. The next group led to a bare `return` or `revert(0, 0)`.
- Three faults of this change, and what showed them:
  - a loop at the start of a function, whose only counted way in was its own, became a condition of itself and
    was gone. 22,500 random programs ran without noticing it, 90,000 noticed it 14 times;
  - an empty block was skipped although it held the second operand of `&&`. All runs agreed, only the number
    of operators was wrong, so a probe with known conditions is needed next to the comparison of runs;
  - one scan of the stack per possible return address made a hostile program three times slower.
- An older fault: in unoptimized via-IR code, `lift_with_calls` kept the functions of all selectors, because an
  internal function gets the selector out of the calldata. The tests asked the dispatcher analysis for selectors,
  it finds none there, and so nothing was tested.
- Not joined, because the bytecode has it that way: the optimizer copies code that both branches lead to, and
  unoptimized via-IR calls `cleanup_bool` between two tests.
- Still open: `x = a && b` without a test of `x` stays an `if` with two assignments.
