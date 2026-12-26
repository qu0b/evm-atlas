# 2026-12-26: a slot is any expression

- Tried: bodies for functions that read storage at a computed place. These are mostly elements of arrays:
  `unchecked { if (arg0 >= _load(8)) { assembly { invalid() } } return _load(uint256(keccak256(abi.encode(8))) + arg0); }`.
- Scope: `crates/evm-re/src/emit/bodies.rs`, `follow.rs`; dev and blind holdout, 9 builds from solc
  0.5.17 to 0.8.28.
- Where to look came from counting: 499 view and pure functions on dev were followed to their end, and
  only the word that they return had no expression. By their ABIs, most take an index.
- The code for sums existed already. It was only never asked about a slot, because slots had a writer of
  their own that knew hashes and constants. One line replaced the refusal.
- `INVALID` came with it. solc before 0.8 checks the index of an array with it, so without it only newer
  contracts would have gained.
- Yield: 82.6% -> 85.3% of the view and pure functions on dev have a body, 82.7% -> 85.6% on the holdout.
  None was lost, and none of the new ones gives another result than the original code.
- **A sum of places is not checked by the code,** so the body is `unchecked`. Three of four random
  mistakes of this kind are not noticed by running both, because a sum has to overflow for that. A unit
  test asks for it directly.
- **What a body may use is limited by the `pragma`.** `tload`, `block.basefee`, `block.prevrandao`, and
  `.code.length` do not exist in every release of solc 0.8, so functions with them keep an empty body.
- **A test that fails anyway hides what the others miss.** While one new test was broken, all of 11 broken
  rules were "noticed". Two of them only by that test, and one had no test of its own yet. Run the control
  without a broken rule first, and stop if it fails.
- A list of functions that have no body is a list of limits, not of truths. Four entries became wrong,
  and the tests demand their bodies now.
- Limit: elements of packed arrays, whose place in the word depends on the index.
- Evidence: `work/re-emit-static-calls`, `tests/placed_bodies.rs`
