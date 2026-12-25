# 2026-12-25: Functions that share their end need contexts of their own

- Tried: contexts of a block were told apart by the return addresses on the stack. The optimizer of solc keeps
  one copy of equal ends of functions, such as `m[key] = value` for several mappings. There, all return addresses
  are equal and only the slot differs, so from the fourth arrival on the slots were joined and lost. Now the
  function that the dispatcher found is part of the context (re-flow stream)
- Scope: `crates/evm-re/src/cfa/**`; 104 builds of generated probes with solc 0.5.17 to 0.8.28; dev and blind sets
- Yield: of 12 mappings with string keys that are written and read by 24 equal functions, optimized builds showed
  1 to 6, and now show 12. On 3,731 active mainnet contracts, 10 gain accesses (74 in all), mostly writes that were
  taken for reads only. Verified contracts hardly change, because their functions differ more than those of probes
- What it uncovered: **a constant that survives longer can be the wrong one.** For a text of unknown length, the
  word stored last was taken for the slot. With known memory, this can be the pointer to free memory, and
  StarkNet's contracts had dozens of "mappings" at 0x121 and the like, before this change too. A slot is part of
  the range that is hashed, so if its address is known, it has to lie in it
- Does not work:
  - More precise visits per context. Loops over arrays are then followed for longer, and every element looks like a
    variable
  - Function contexts for a part of the usual limit on states. The largest contracts then pass the limit that they
    just met before, and lose what needs a complete exploration, such as errors. A first try with a quarter of the
    limit, and the old way if it does not finish, loses nothing and bounds the cost
- The execution oracle now knows arrays of mappings: slot 8 belongs to an array at slot 7 if the execution computed
  it as 7 plus an index from the input
- Not found: `mapping(string => ..)` in a struct in an array with optimized via-IR before 0.8.28, and anything in
  arrays with unoptimized via-IR
- Retry of: 2026-12-25-storage-slots-need-call-context.md
- Killed by: -
- Worth retrying: sets of a few constants instead of joining them, for one function that uses two slots in one place
- Evidence: `functions_that_share_their_end_keep_their_slots` and `a_slot_lies_in_the_range_that_is_hashed` in
  `crates/evm-re/tests/storage_regions.rs`, `SharedTailProbe` in its compiler matrix
