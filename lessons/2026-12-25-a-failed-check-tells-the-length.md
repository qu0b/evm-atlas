# 2026-12-25: a failed check tells the length of an array

- Tried: declaring arrays of fixed size, of which skeletons declared only the first element (re-emit
  stream, no issue). solc compares each index with the length, and an index that passed this check, added to
  a slot, addresses an element.
- Scope: 592 dev, 524 blind holdout, and 288 generated contracts with a storage layout; one fixture with 12
  builds from solc 0.4.26 to 0.8.28.
- Yield: see the pull request for the scores.
- What made it reliable:
  - **The check is the evidence, not the comparison.** If it fails, solc's own check goes to `INVALID`
    (before 0.8), `Panic(0x32)`, or, in getters, an empty revert. A `require` can look the same, but the
    check of the array follows it, so the last check of an index counts.
  - **What an index is, depends on the path.** The first argument of every function is the same
    `calldataload(4)`, so lengths that are stored per value mix up functions. An array in slot 0 is
    addressed by the bare index, which another function adds to something else.
  - **The optimizer adds in any order.** It folds the place of a member into the slot, sums up indices before
    the address, and computes `3 + i` long before it adds the hash of the mapping. Alone, `3 + i` looks like
    an array in slot 3. Behind a pointer that is not known, it is none.
  - **Breaking the rules one at a time.** Five of 20 broken rules passed the first tests. One of the sharper
    tests that this led to found a real error.
- Dropped on the way: `bytes20` for a variable that is moved to or from the high end of a word. Code does that
  with addresses to pack or hash them, and every variable of this kind that I looked at was an address. For
  the key of a mapping it holds, because solc hashes `bytes20` at the high end and addresses at the low end.
- Retry of: the open end of `2026-12-25-every-access-tells-the-type.md`
- Killed by: -
- Worth retrying: loops over an array. Their index is a word that nothing is known about, so the check cannot
  be tied to the access.
- Evidence: `work/re-emit-storage-types`, `crates/evm-re/tests/storage_types.rs`
