# 2026-12-26: a slot number is enough to read storage

- Tried: bodies for functions that read storage in a way that no declared variable does. Most are getters
  of mappings in Vyper, which hashes the slot before the key. The skeleton gets one private function,
  `_load(slot)`, and bodies such as `return _load(uint256(keccak256(abi.encode(1, arg0))));`.
- Scope: `crates/evm-re/src/emit/bodies.rs`, `follow.rs`, `functions.rs`; dev and blind holdout, 10
  builds from Vyper 0.2.4 to 0.4.3, 12 builds from solc 0.4.26 to 0.8.28.
- Yield: 40.4% -> 45.2% of all functions on dev have a body, 39.9% -> 45.4% on the holdout, and 77.8% of
  the view and pure ones on both. For Vyper alone 781 -> 1,604 on dev. None was lost or changed, and all
  give the same results as the original code.
- The rule is about slots and not about Vyper, so it also covers solc builds in which the analysis finds
  no mapping or no type.
- Where to look came from counting again: 718 view functions of Vyper on dev were followed to their end,
  and only the words that they return had no expression.
- An `address` in Vyper is returned as the whole word. `return slot_0;` in Solidity drops the upper bits,
  so these bodies return the word in `assembly`.
- Vyper clears memory with `CALLDATACOPY` from `CALLDATASIZE`. That is zero for calls of any size. A
  number that is the size of one call is not: such a call is followed with several sizes.
- **Hashes need stack.** One of 1,667 skeletons on dev did not compile any more: seven results and two nested
  hashes. The limit follows from what is on the stack while the innermost operand is computed: one word
  per hash or sum, three per load. The first version of the rule counted loads as one. Real contracts
  did not show that, but 179 of 350 random expressions at the limit did not compile. Now all 230 do, with
  solc 0.8.4 and 0.8.28.
- Limit: arithmetic (`a + b`, `x / 2`), elements at a computed index, and texts of Vyper have no body.
- Worth retrying: arithmetic. About 190 view functions of Vyper on dev end with a computed word.
- Evidence: `work/re-emit-vyper-returns`, `tests/vyper_bodies.rs`
