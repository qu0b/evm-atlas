# A length is small because the call went on

**Problem.** The lifter shows that the free memory pointer of Solidity never leads into the scratch space. solc
before 0.8 adds lengths to it that it never checks: `p = mload(0x40); mstore(0x40, p + 32 + round(len))`. With
`len = 2^256 - 64` the new pointer lies before the old one. So nothing behind such an allocation was known: the
arguments of the next call, the next event, the next result.

**What helps.** Right after that, solc copies `len` bytes. Memory costs gas for its square, so with 2^64 gas no call
gets past a copy of 2^42 bytes. Behind the copy, `len` is small. The same is true for every address that was used.

**The copy comes after the store, though.** That is fine as long as nothing loads the pointer in between: a call
with a large `len` ends before the wrong pointer matters. If something does load it, the proof has to fail, although
such a call is lost as well, because what it does until then would be described wrongly.

**A fact about a number needs a place.** "`len` is small" holds behind the copy on every way that passes it, until
something sets `len` again. A set of small values for a whole function would be wrong for each loop.

**What else was needed for strings in storage,** the largest group (509 of 2,951 stores on two dev sets):
- They are copied by a loop that ends when `end > to` fails. `end = p + 32 + len` is at most `to`, and `to` was used
  as an address. A part of a sum is at most the sum, but only if that does not exceed 256 bits. `len` is half of a
  word here, so it does not. For an array length `32 * n` that would be wrong.
- solc loads the length twice, and both are the same number only while nothing can write to storage.

**What went wrong on the way:**
- Once every address that was used counts as small, the pointer itself is small, too. `64 + p` then looked like the
  pointer 64 plus something small, and more than 1,000 stores were lost. What tells them apart is where the
  operands come from, not their size.
- A counter was given 64 bits in the first version. It has up to 129: 2^64 steps of 2^64.
- An existing test demanded that an event behind a string in storage has an unknown place. That was the limit of the
  proof, not of the program.

**Not covered.** 0.8 legacy code gets the length from an internal function that it calls twice. That both calls
return the same is not known.
