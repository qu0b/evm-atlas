# 2026-12-28: Conditions on numbers that the code computes are solved, not guessed

- Tried: judging function bodies with calls that are steered to what the original code compares. Until now the scorer looked for
  the compared number in the arguments or in storage, or for a multiple or a sum of a length. `size - end == 28` and
  `now >= last + 1 days` compare a number that is nowhere. Now the tracer follows each word back to where it was read, and writes
  down a formula, which is solved for what the caller chooses, for a slot, or for what another contract answers.
- Scope: random conditions in three builds (solc 0.6.12, 0.8.28, and 0.8.28 with via-IR), each against its twin without the
  condition, all run on a node. Those on the encoding of a call (offsets, lengths, sizes, raw words) come from a generator that
  another agent wrote for another purpose. For those on storage (packed numbers, mappings, a list, the time, arguments) and on
  answers (prices, balances, reserves, and rates, computed with all of these), state and call were made first, and then a condition
  that they meet.
- **Yield:**

  | noticed | guesses | formulas |
  | --- | --- | --- |
  | encoding, 90 conditions with a fresh seed, before storage was added | 42 | 86 |
  | storage, 54 conditions each, of the same kind but not the same ones | 21 | 52 |
  | answers, 45 conditions with a fresh seed; before: formulas only for calldata and storage | 16 | 38 |

- Retry of: 2026-12-27-the-caller-also-chooses-the-place (its open points: sums of two places, and bytes between the values)
- What helped:
  - **Whoever writes the tests by hand writes the formula that the source has.** solc writes `size - (36 + x)` as
    `size - x + (2**256 - 36)`. The solver refused the negative number in between, all my tests passed, and 7 of 90 were
    missed. The compiled programs showed it, and random numbers for each operation did afterwards: some value of the operand gives
    this result, so one has to be found. That test also found the division by zero, which gives zero.
  - The solution is checked by computing the formula again, so a wrong way back costs a try and nothing else. A formula is
    only used if it gives the number that the code compared, as nobody follows all ways to write into memory.
  - A change can move what the formula reads. What misses the value is solved again, up to three times.
  - **An answer is no third kind of unknown.** Whoever writes the state in front of a call also writes what the stand-ins say. So its
    words are slots with numbers above 2**256, all rules for slots hold as they are, and the solver changed in two lines.
    A library is not a stand-in: after a `DELEGATECALL`, `RETURNDATACOPY` copies something that nobody chooses.
- **Three times a version with nearly all generated conditions was worse on real code.** Generated functions have one odd condition
  and little else, so nothing competes there for the 8 rounds of calls. The measure that showed it needs no bodies: which
  branch outcomes of real functions do the calls reach?
  - The first version reached 3,009 instead of 3,407 in 160 functions (474 lost, 76 won). It made calls next to the limits of conditions
    that nothing turns, such as most checks of a decoder, and new ones in each round. Solved calls also shared 24 places with
    the guesses, and a guess that is cut off never comes back. Now limits are only tried where the outcome can change, both
    kinds have 24 places, and each round takes some of both.
  - The first version for storage lost 49 of 105 branches of one `transferFrom`. Six calls with other arguments share a round, but
    each change of a slot takes one or two rounds for itself. Changing a slot only where no argument helps, and no guess that is
    tried anyway, was not enough: 41 were still lost there. Filling all empty slots opens new parts of a large
    function, and one solved condition mostly does not. Now solved storage has a queue of its own behind the usual rounds, with up to 4 more
    rounds. So it cannot take anything from them, and a test compares the usual rounds with and without it.
- Traps:
  - More ways to change storage are more ways to make a state that no contract can have. Of 100 right bodies of real contracts, one looked
    wrong: the word that solved a condition on a stored text was no valid text, old code returned 33 bytes of it, and the
    skeleton panicked. All generated conditions were on numbers, so only real bodies showed it. Formulas with a text are left out now.
  - Compare two versions on the same block. In one function, 21 branches seemed lost, and both versions made the very same calls:
    the first had run 45 minutes earlier, and the contracts that the function asks had changed.
  - A node that limits the rate looks like a missed condition if its refusals are not counted. 47 workers were too many, 12 are not.
  - A generator that asks for the time writes other conditions in each run, whatever the seed is.
  - A generator should count the conditions that their own call does not meet. 8 of my first 54 were not met: a call that is
    replayed "in front of block N" sees the number and time of block N - 1.
  - A condition whose call was cut off counted as done, so it never came back.
  - The last state that waited was replayed, but nobody looked at what it had reached, so a second condition behind a solved one stayed
    unseen. The review found it. In my tests, other states were always waiting behind it.
- Planted mistakes showed that the first test for answers did not need them. Its condition was `price * amount`, and the amount is an
  argument, which is tried first, so answers in the wrong place went unnoticed. The test has no argument now.
- Planted mistakes that no test noticed asked two good questions. A special rule for conditions joined by `and` was not needed,
  because what misses the value is solved again anyway (1,473 of 1,539 formulas with and without it), so it is gone. Changing a call
  up to three times is needed (1,443 with one change), and has a test now.
- Still unseen: conditions on hashes and on what a library returns, and those that need two numbers to change at once. Setting one
  factor of a product to one, so that the other one can be all of it, solves 5 more of 731 random conditions. It is not in, as
  nothing shows that real code asks for it.
- Evidence: `py/evm_atlas/formulas.py`, `py/tests/test_formulas.py`
