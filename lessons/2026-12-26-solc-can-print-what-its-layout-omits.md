# 2026-12-26: solc can print what its layout omits

- Tried: judge the structs that real contracts keep in diamond storage, and explain every variable that is missed.
- Scope: 2,466 cached dev sources, of which 161 contracts place 453 structs in assembly; draw 18 (236 dev and 236 blind contracts).
- Yield: `refine-layouts`. The syntax tree has the struct and its constant slot, and a contract that declares the struct makes solc print the
  layout. On dev, 850 slots of such contracts were not judged before, all of them right for the merge of the open PRs. `main` finds 6 of the 255 mappings among them.
- It showed a fault that no score had seen: with via-IR, mappings with a `string` key at a plain `keccak256("..")` were lost. See
  `corpus/idioms/storage/string-key-at-a-hashed-slot.toml`. The engine accepted any small number there, and refused a number that nobody
  could mistake for anything but a hash. **Look for rules that take the weak evidence and refuse the strong one.**
- "Attainable" had meant that the number of a slot occurs in the code, which 1, 2, and 3 always do. Now a function that can run has to mention
  the variable. Of 17 dev contracts of the draw with missed variables, that leaves two, and both have one known reason: `_nameFallback`.
  That reason was taken for harmless, and it was a fault of the engine: it treated an immutable like a literal and dropped one side of the
  condition (#352 fixes it). **"This deployment never reads it" explains why nobody misses a slot, not why the engine does.**
  A list of misses that is short enough to read is worth more than another digit of recall.
- The first versions of the truth were wrong, and each time a list of misses showed it, not a test:
  - solc names the most derived contract with each variable, not the one that declares it. Every variable looked unused.
  - `IERC20(x).balanceOf(..)` names a function that the contract inherits itself, but it calls another contract.
  - Two contracts of one family can each have a private `s_owner`.
  - `slot = keccak256(abi.encodePacked(key, slot))` changes a local variable, whose first value is no place then.
- **Dev alone would have passed the engine patch for that fault without a question.** All 19 mappings that it adds on dev are right. On blind it
  added 20, and for 3 of them this truth had a value. The truth was incomplete, see `2026-12-26-a-cause-found-on-blind-is-spent.md`.
- Retry of: 2026-12-26-the-sources-know-slots-that-no-layout-lists
- Killed by: -
- Worth retrying: yes, for solc before 0.6 because its syntax tree has assembly as text.
- Evidence: `py/tests/test_layout_truth.py`
