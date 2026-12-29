# Half a constant names a variable

**Problem:** 38 of 296 dev contracts whose stores the exploration could not place have mappings of hand-written code, mostly
Solady's: `mstore(0x0c, seed); mstore(0, key); keccak256(0x0c, 0x20)`. The second store overwrites the front of the first
word. The state only knew whole words, so it forgot all of it, and the address was unknown.

**What works:** the state remembers which bytes of a constant are left behind a later store. They are the same for every
key, so they name the variable: `0x87a211a2` for balances, `0x389a75e1` for a pending owner.

**Wrong on the way:**

- The first version called a mapping `0x7a250d56..`, the address of a router. That constant was a key. What is left of an
  address is longer than any seed, so more than eight bytes are no name.
- The first version also hid a write. If the caller chooses the last 32 hashed bytes, they can be `2`, and the store goes to
  an element of the mapping at slot 2. The program for it was found by asking which other variable hashes the same bytes,
  not by any contract. The seed has to be within these 32 bytes, and then they are no number of a variable.

- The second version compared what a store behind a seed can reach, but only for one hash and in one direction. The audit
  hid a write behind a second hash, and behind the end of a hash: the caller tries keys of an outer mapping until the hash
  ends with a seed of four bytes. The repair showed the other direction, a mapping whose author chose a slot that ends with
  the seed. Whoever compares two addresses has to ask at every depth, and which of the two is written.

**Refuted before it was written:** the namespaces of ERC-7201 looked like the next cause of such stores. Without any doubt
about them, 3 of 507 contracts would have changed. Counting the reasons took one build with switches and four minutes.

**Still open:** `mstore(0x0c, or(shl(96, from), seed))`, as in `transferFrom`. No part of that word is a constant for the
state.
