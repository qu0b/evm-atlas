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
  | the 90 conditions that showed the gap | 45 | 90 |
  | @@SECOND@@ |

  86 of the 87 that calls without unused bits can show are noticed in the first of eight rounds.
- Retry of: 2026-12-27-the-caller-also-chooses-the-place (its open points: sums of two places, and bytes between the values)
- What helped:
  - **Whoever writes the tests by hand writes the formula that the source has.** solc writes `size - (36 + x)` as
    `size - x + (2**256 - 36)`. The solver refused the negative number in between, all my tests passed, and 7 of 90 were
    missed. The compiled programs showed it, and random numbers for each operation did afterwards: some value of the operand gives
    this result, so one has to be found. That test also found the division by zero, which gives zero.
  - The solution is checked by computing the formula again, so a wrong way back costs a try and nothing else. A formula is
    only used if it gives the number that the code compared, as nobody follows all ways to write into memory.
  - A change can move what the formula reads. What misses the value is solved again, up to three times.
- Trap: a round has room for 24 calls. A condition whose call was cut off counted as done, so it never came back.
- Still unseen: numbers that come from storage and are computed with, as in `block.timestamp >= last + 1 days`. The same way back
  would work there, with a slot in place of a word of the calldata.
- Evidence: `py/evm_atlas/formulas.py`, `py/tests/test_formulas.py`
