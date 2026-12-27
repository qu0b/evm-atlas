# A slot that is stored last is a mapping only if its length was computed

**Symptom.** `m[abi.encode(a, b)]` and `keccak256(abi.encode(a, b, 5))` hash the same bytes. solc stores a slot last,
while encoding ends with a length and the pointer to free memory, so the order of the stores tells them apart. With that
rule alone, one of 3,479 verified dev contracts got a mapping at slot 1 that it does not have.

**Cause.** Libraries that keep lists in one hash table write account, prefix, and previous entry with `mstore` and
hash them. The first entry follows a sentinel, 1. Nothing is stored behind it, so it looked like a slot.

**What holds.** solc computes the length of a key with its slot as `end - start`. Assembly that writes a few words has a
literal length. So a literal number of three or more whole words says nothing about the last one.

**Tried and left out.** A literal length of one word is exact if the range starts where the last word was stored, also at
an address that nobody knows. Counting it changes not one byte in the reports of 4,246 dev and 4,508 blind contracts.

**For the next one.** 18 small programs, 13 lookalikes, and whole reports of 4,868 active contracts did not contain this
case. The scores of the full set of verified contracts did, as one more "wrong" mapping. Read each of them, also if a
rounded precision does not move much.
