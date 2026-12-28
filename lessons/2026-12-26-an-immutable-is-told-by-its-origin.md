# 2026-12-26: an immutable is told by where it comes from, not by how it looks

- Tried: a rule for the walks behind return types and storage types: no condition on an immutable may hide one side of
  a branch. One that fills its word (a hash, a short text) looks like a literal. The first version asked each word
  whether it begins with something other than `00` or `ff`.
- Scope: `crates/evm-re/src/emit/returns.rs`, `emit/storage_types.rs`, `emit/immutables.rs`; whole skeletons of 4,482
  dev and 4,739 blind contracts (blind by count)
- Yield: 44 variables of 22 dev contracts are a `string` now instead of a `uint256`, all of them right by their
  layouts: `_nameFallback` and `_versionFallback` of OpenZeppelin's `EIP712`. Nothing else changes on dev.
- Retry of: no
- Killed by: the first version was wrong. Compilers compute `1 << 248` for the mask of a `uint248`, and that word begins
  with `01`. So the mask was unknown, and the variable a `uint256`.
- Worth retrying: no
- Evidence: `a_condition_on_an_immutable_hides_no_path` in `tests/storage_types.rs` and `tests/return_types.rs`

## What was learned

1. **The question was about the origin of a word, and the test was about its value.** A `PUSH32` can be an immutable, and
   so can what is computed from one. A word that the code computes from short literals cannot. The walks keep the set of
   those words now.
2. **The complete gate passed for return types with the wrong rule.** Only the storage types have random contracts whose
   expected result comes from solc's own layout, and a `uint248` among them. Each rule about constants needs a program
   that computes such a constant.
3. **The same word can be both.** For many runs, solc pushes the `bytes1` constant `0x01` in full, and that is `1 << 248`
   again. One dev contract lost a `bytes1` that way. A word that the code also computes from literals is one.
4. **Read each difference before calling a change neutral.** The fault and the gain were in the same list, which I had
   first taken for a list of changed block counts.
