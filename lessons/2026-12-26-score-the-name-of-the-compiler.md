# 2026-12-26: Score the name of the compiler, since rules depend on it

- Tried: find out why rules for one compiler, worth thousands of types on recompiled contracts, changed almost nothing on mainnet.
- Scope: 4,006 dev and 4,273 blind contracts with verified sources (blind by totals only), 2,561 generated or recompiled ones,
  and 118 active contracts from dev whose compiler is unknown.
- What it showed: the rules ask the metadata for the compiler. All open engine changes together name the right one for 3,292 of 4,006 dev
  and 3,459 of 4,273 blind contracts, and never a wrong one. Of Solar they name 2 of 20 and 0 of 12, of Vyper 76 of 570 and 70 of 652.
  No score said so. `eval` has `compiler` and `version` for it now, per stratum.
- The version differs 5 times on dev, and the analysis is right each time. Sourcify calls these a `match` and not an `exact_match`: another
  version compiled to the same code. My first guess, metadata of a deployed contract, was wrong; its offset said so at once.
- **All 32 real contracts of Solar can be told from the code, and none of 8,247 others is taken for one.** The sign is not a habit of the
  code generator but of the assembler: labels of one and two bytes in one contract. See `corpus/idioms/codegen/labels-of-two-widths.toml`.
- The first try compared bytes at the start of the code and said that 381 contracts of solc have no free memory pointer. Running
  the code at the start with a stack says 5. The optimizer writes the same two constants in several ways.
- With the compiler known, one real contract of Solar still had 9 wrong mappings of 23 judged ones on dev. Eight had one cause: a `bytesN`
  key is checked by a shift to the left, and only the shift to the right was known. See
  `corpus/idioms/abi/check-of-fixed-bytes-by-a-shift.toml`.
- The first version of the rule changed nothing in compiled code. Solar combines the check with that of the length by an `or`, and the two
  share no byte after a shift to the left, so the walk had put them together into one word. Run a rule on compiler output first.
- A test had asserted the opposite, "low bytes that are zero prove nothing". 744 builds with every width and two versions of the compiler
  settled it. Ask the compiler before you defend or change such a test.
- The ninth was `members[i] = members[last]`, whose store looks like clearing a variable next to the address. See
  `corpus/idioms/storage/element-moved-with-a-mask.toml`. While its counter-examples were compiled to check the text of the idiom, one of them
  showed a fault in the new rule. **Compile the counter-examples too, do not only write them down.**
- Both rules together, with the compiler known: 14 to 21 of 23 mappings right on dev, and 2 to 7 of 15 on the blind holdout. These used the
  analyses of one engine change alone. With all of them merged, and with the compiler told from the code, it is 21 of 24 and 8 of 16.
- **Correction: the first numbers here were called those of all open engine changes, but the program was built from one of them.** It could not
  even find the slot of a `public` mapping that Solar compiled for a fork before Shanghai. The totals differ by one contract per set, too little
  to notice. A plain program with a known answer showed it. Write down which changes are in a build when it is made, next to the program.
- Retry of: 2026-12-26-wrong-answers-that-share-a-contract
- Killed by: -
- Worth retrying: no. A missing name costs Vyper nothing in the types: no open engine change asks for it, and the one that is to come knows
  Vyper by its dispatcher. That finds 493 of 494 dev and 581 of 582 blind contracts without a name, and none of 7,057 others. What it missed
  on dev is Venom, Vyper's other code generator. See `corpus/idioms/dispatch/selector-table-of-vyper.toml`.
- Evidence: `py/evm_atlas/eval_loop.py`, `py/tests/test_eval_loop.py`
