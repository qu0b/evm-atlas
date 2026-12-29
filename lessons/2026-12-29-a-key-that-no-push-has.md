# 2026-12-29: a key that no `PUSH` has

- Tried: running the claims "only read" of a report against a node. A variable of an OpenZeppelin token at
  `0x67be87c3..` was 0 before a call and 1 after it. (Found by the audit, in a contract that no rule had seen.)
- Scope: `resolve_precomputed` in `crates/evm-re/src/ir/storage.rs`
- Yield: the slot is `supported[0x01ffc9a7]`, an element of the mapping at slot 0 that everybody can write. The optimizer computes the
  slot of an element with a constant key, and the report finds the mapping again by hashing the literals of the code as keys. This key
  was no literal: `PUSH4 0x01ffc9a7 PUSH1 224 SHL` is shorter. The exploration computes such constants anyway, so what it sees stored
  at memory 0, where solc hashes a key, is tried as well. That needs no list of the ways to write a constant.
- Retry of: no
- Killed by: -
- Worth retrying: an element of an element, `roles["system"]["admin"]`, stays a variable of its own. The second key overwrites the first
  one in memory, so the optimizer drops the first, and nobody can know it.
- **Ask how the compiler writes a constant before looking for it.** "All literals of the code" are the operands of `PUSH`, not its
  constants.
- Evidence: `crates/evm-re/tests/computed_keys.rs`, wrong in 7 of 12 builds before
