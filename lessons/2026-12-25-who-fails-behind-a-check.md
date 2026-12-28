# 2026-12-25: Which constants and which copies belong to the check of an index

- Tried: Finding arrays of fixed size in via-IR code, where the length is not part of the check, or the
  address is not computed from the number that was checked.
- Scope: `crates/evm-re/src/cfa/**`, `ir/storage.rs`; 993 builds of small contracts with solc 0.5.17 to
  0.8.33, the generated and the mainnet catalogs.
- Yield: The execution oracle refutes the storage of 110 of the 993 builds before, and of none now.
  Unoptimized via-IR code since 0.8.24 lost every array that is accessed by index. Generated contracts gain
  55 accesses and lose none; the 43 with a published layout all belong to arrays. Mainnet hardly changes.
- Retry of: 2026-12-25-array-bounds-and-hash-order.md
- Killed by: -
- What works:
  - A constant that an earlier block pushed may be a length or the end of a loop over slots. What the check
    leads to tells them apart: a loop goes on behind its end, and an index out of bounds makes the call
    fail. So the constant counts if the other side of the check can only revert.
  - solc checks `x & 0xff` and computes the address as `((x << 1) & 0x1fe) + slot`. No check covers `x`, but
    the mask bounds the sum just as well. A masked number without a slot added to it proves nothing, so
    ranges remember whether they come from a check or from a mask.
  - The last element of an array is at `hash - 1 + length`, and the optimizer folds `hash - 1` into a literal.
    It looked like a variable of its own.
- Does not work: taking every constant from an earlier block for a length. All probes are found, but a
  pointer that runs over slots becomes an array at the offset of a member. Counting computed bounds as well,
  if the other side reverts, finds no more arrays; it splits the states of ABI decoders and lost one read.
- A fixture has to fail without the rule it is for. The first version of `narrow_index_probe.sol` passed
  without the mask rule, because solc only uses the other copy if the index is widened explicitly.
- Worth retrying: no for numbers of 128 bits. Slot + number may then be as long as a hash.
- Evidence: `crates/evm-re/tests/storage_regions.rs`, `tests/fixtures/storage/narrow_index_probe.sol`.
