# Texts that Vyper keeps in storage

**Context:** bodies in skeletons (`crates/evm-re/src/emit/bodies.rs`). `name()` and `symbol()` of Vyper tokens had
none, because the code copies as many words as the stored length says.

**What the compilers do** (compiled with ten releases from 0.2.4 to 0.4.3):

- A text is its length in one slot, and its content in the slots right behind it. solc packs both into one
  slot or hashes it, so a Solidity `string` at the same slot reads something else.
- Before 0.2.16 the length is at `keccak256(slot)`, for an element of a mapping at the hash of the hash.
- A text longer than declared can only come from elsewhere. From 0.3.3 on the loop reverts for it. Earlier
  releases, and all releases for texts of one word, return the length as it is and zeros for what does not fit.
- `CALLDATACOPY` from the end of the calldata clears what is behind the text.
- 0.2 rounds with `(length - 1) % 32`. For an empty text that is a remainder of `2**256 - 1`, which has to be
  computed exactly.

**What worked:** follow the code for each length around each limit, and write a body only if all of them end as
a function of three lines does. No pattern of instructions is needed, so all ten releases are one rule.

**What went wrong:** the first comparison in an interpreter found no difference, and could not have. Its random
storage had only lengths that are valid for solc, or far too large ones, so no text that fits was ever returned.
Two planted mistakes ("the last word is missing", "the limit is one lower") passed. Plant mistakes before
trusting a comparison, and count how many calls returned something.

**Not covered:** a choice between two texts, parts of texts (`slice`), joined texts (`concat`), and texts of more
than 1,024 bytes. If the stored length is close to `2**256`, the code can run out of gas where the body reverts.
