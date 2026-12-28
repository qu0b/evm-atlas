# 2026-12-26: several words need no types either

- Tried: bodies for functions that return a known number of words, some of a type that nothing shows. One such
  word already had a body. Several are encoded with `abi.encode` and returned in `assembly`; no type is claimed.
- Scope: `crates/evm-re/src/emit/bodies.rs`; 1,667 dev contracts, 1,700 of the blind holdout, active and
  generated ones.
- Yield: 112 more bodies on dev, 95 on the holdout, 88 on active contracts, 30 on generated ones. None lost,
  none changed.
- How it was checked: all 255 changed skeletons compile, and 3,858 functions in them return the same as the
  original code for random calls in random storage. With two words swapped in the generated set, 26 differ.
- Found by counting why functions have no body. The next groups are larger and not about types: calls to other
  contracts, and results whose size is not fixed.
- Limits: at most 12 words, and the rule of `count-the-stack-where-it-is-used`. Both hold for solc 0.8.4 and
  0.8.28.
- Not covered: words whose number is not known either, because they may encode a text or an array.
- Retry of: `2026-12-25-a-known-word-needs-no-type.md`
- Killed by: -
- Worth retrying: no
- Evidence: `work/re-emit-vyper-returns`, `words_without_types_are_returned_together`
