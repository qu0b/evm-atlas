# 2026-12-28: Conditions on numbers that the code computes are solved, not guessed

- Tried: judging function bodies with calls that are steered to what the original code compares. Until now the scorer looked for
  the compared number among the arguments, or for a multiple or a sum of a length. `size - end == 28` compares a number that is
  nowhere. Now the tracer follows each word back to the calldata and writes down a formula, which is solved for what the caller chooses.
- Scope: random conditions on the encoding (offsets, lengths, sizes, raw words, one or two operations on them) in three builds
  (solc 0.6.12, 0.8.28, and 0.8.28 with via-IR), each against its twin without the condition, all run on a node. The generator
  was written by another agent for another purpose.
- **Yield:**

  | noticed | guesses | formulas |
  | --- | --- | --- |
  | the 90 conditions that showed the gap, and one more fault on the way | 45 | 90 |
  | 90 others, drawn after the last change | not run | 87 |

  So 87 is the number to quote. Two of the three misses are products whose factors both have to change, and one divides a word
  that overlaps two offsets.
- Retry of: 2026-12-27-the-caller-also-chooses-the-place (its open points: sums of two places, and bytes between the values)
- What helped:
  - **Whoever writes the tests by hand writes the formula that the source has.** solc writes `size - (36 + x)` as
    `size - x + (2**256 - 36)`. The solver refused the negative number in between, all my tests passed, and 7 of 90 were
    missed. The compiled programs showed it, and random numbers for each operation did afterwards: some value of the operand gives
    this result, so one has to be found. That test also found the division by zero, which gives zero.
  - The solution is checked by computing the formula again, so a wrong way back costs a try and nothing else. A formula is
    only used if it gives the number that the code compared, as nobody follows all ways to write into memory.
  - A change can move what the formula reads. What misses the value is solved again, up to three times.
- **What nearly went out: a version with 90 of 90 that was worse on real code.** On 160 functions of real dev contracts, its
  calls reached 3,009 branch outcomes instead of 3,407 (474 lost, 76 won). Generated functions have one odd condition and little
  else, so nothing competes there for the 8 rounds of 24 calls. The causes:
  - Calls next to the limits of a condition were also made for conditions that nothing turns, such as most checks of a decoder.
    Each round found new ones, and they pushed out what leads on. Now limits are only tried where the outcome can change.
  - Solved calls and guesses shared the 24 places. In a loop over a list, 23 of them went to variants of its length, and a guess that
    is cut off never comes back. With groups of their own, a single solved call then used up a whole round of six. Now both have
    24 places, and each round takes some of both.
- Trap: a condition whose call was cut off counted as done, so it never came back.
- Planted mistakes that no test noticed asked two good questions. A special rule for conditions joined by `and` was not needed,
  because what misses the value is solved again anyway (1,473 of 1,539 formulas with and without it), so it is gone. Changing a call
  up to three times is needed (1,443 with one change), and has a test now.
- Still unseen: numbers that come from storage and are computed with, as in `block.timestamp >= last + 1 days`. The same way back
  would work there, with a slot in place of a word of the calldata.
- Evidence: `py/evm_atlas/formulas.py`, `py/tests/test_formulas.py`
