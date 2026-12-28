# 2026-12-26: a cause found on blind is spent

- Tried: find out why 3 of 20 mappings that an engine patch adds on the blind holdout are values by the completed layouts.
- Scope: `refine-layouts`, `eval`, 2,466 cached dev sources, 56 builds of hand-written programs.
- **The mistake:** totals did not tell which side was wrong, so a script printed the shapes of the syntax around those places, without names or
  numbers. That is still a diagnosis on blind: the rule for the truth that came out of it would have turned exactly these three into right
  answers, and it changed no score of any dev contract. A score on blind after that would have confirmed itself.
- What to do then: the contract left the holdout for dev, so no later draw can bring it back, and the rule had to stand without it.
- The rule: assembly can hash the slot of a struct with more bytes, `mstore(4, SEED) mstore(0, set.slot) keccak256(0, 0x24)`, as the sets of
  Solady do. A layout shows only the unused word in that struct. With a key it is a mapping, with a constant it is none. So a mapping there
  is now neither right nor wrong. The first version counted it as right, which would have paid the engine for a case that nobody checked.
- Without a blind contract the question about the engine had a short answer: hand-written programs show that it already reports such a hash as a
  mapping at slot 0, and the patch does the same at a hashed slot. The controls (the slot alone, a part of it, bytes on both sides) stay silent.
- **If blind totals disagree with dev, write programs for the suspected mechanism first.** If the contract itself has to be read, move it to dev
  before that, and count it as lost for the holdout.
- Killed by: -
- Worth retrying: no
- Evidence: `py/tests/test_layout_truth.py`
