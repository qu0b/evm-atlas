# 2026-12-27: My own examples flattered the scorer, another agent's generator did not

- Tried: measuring how many conditions on the encoding of a call `behavior-eval` notices, with random expressions over offsets,
  lengths, the size of the calldata, and the bytes behind the data. Another agent had written that generator to attack function
  bodies, and none of the rules here was designed for it. Each function ran against its twin without the condition.
- Scope: 90 functions whose special call makes a difference on the node (solc 0.6.12, and 0.8.28 with both pipelines).
- **Yield: 45 of 90 noticed.** The same scorer had noticed 107 of 108 functions of our own generator, and 52 of 60 that were
  written by hand. Those ask for one place or one length as it is, and these compute with it.
- **One cause is an order, not a missing idea, and it is not fixed.** For `if (calldataload(4) == 0x60)` the right call is made up, and
  then thrown away: a size check of the decoder asks for the same calldata as its second choice, and that rank stays. There is
  only room for 24 calls in a round.
- Killed by: the repeated controls. I tried two versions of a fix in which the best rank counts. The first noticed 3 more of the 90,
  and lost a form in three of four builds that had been noticed in all of them. The second lost it in both builds that I
  tried. All tests passed. A better rank for one call pushes out another, so the number of guesses has to go down first.
- What would help (not done): the value that the code compares is a function of what the caller chooses, such as
  `offset * 255`, `size ^ 64`, `size - end of the data`, or a sum of two of them. The rules guess a few forms of that. Two or
  three calls with other values would show whether it is linear, and with which factors, and then any number can be reached.
- Traps: two tests that I had made up for this order passed without the fix. Only the comparisons recorded from the real code
  gave one that fails.
- Rule: before a rate goes into a text, let a generator that somebody else wrote for another purpose measure it.
- Evidence: `other_arguments` and `MAX_CHANGES` in `py/evm_atlas/steering.py`, `corpus/README.md` (what `moved` does not notice)
