# The word that was stored last is not the slot of a mapping by itself

**Tried:** `keccak256(p, n)` with an unknown length counted as the address of `mapping[key]` at the slot that was stored
last, if that was a small number. solc stores the slot last, right behind a `string` key.

**What was wrong:** nothing said that the hash covers that word. `mstore(0, 7); keccak256(0, calldataload(4) & 0xff)`
was reported as a mapping at 7. No test noticed, because random programs were only checked for reachable code, events,
and errors, and never hashed a slot. The first 16,000 random programs that did (`tests/storage_execution.rs`) refuted 438
of 2,800 reported variables. Several unit tests even demanded the guess: their program stored 7 at one argument and
hashed at another.

**What is evidence:**

- The range ends with the word, by sums of the same values in one block. Then the length may be known as well, and a
  range that is only the word is an array, not a mapping.
- via-IR takes the pointer from an earlier block, and nothing can be proven. The length is still a difference of
  addresses, or shares the length of the key with the address of the slot. A length of another origin is none.
- The range begins with the word, and a seed follows (Solady's sets).

Asking for one of these changes none of 78,464 slots in 7,792 mainnet reports. Asking for proof only loses 6 true ones
in 4 development contracts, all of them from via-IR.

**Assumed, not proven:** a range does not begin within the slot, and nobody hashes everything between two unrelated
addresses from earlier blocks. The test leaves out exactly these runs and says so.

**Rule:** for every kind of claim in a report, there has to be a random program that can refute it. A unit test that was
written from the implementation repeats its guess, so run its program and look at what it accesses.
