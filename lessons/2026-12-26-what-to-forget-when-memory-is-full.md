# What to forget when memory is full

**Tried:** the exploration keeps 128 known words of memory per state. When they were used up, new words were
not added. That is sound, because an absent word is unknown.

**Result:** a function that begins with a few large structs fills them with zeros, one store per word, at
addresses that are known. The slot of a mapping is written to `0x20` afterwards and was the word that did
not fit, so the mapping was missed. 16 of 27 builds of a small test contract (solc 0.4.16 to 0.9.0) lost both of
their mappings. Now the highest word is forgotten instead, and all 27 are right.

**How rare it is:** 1 of 4,246 dev contracts gains two mappings, none of 4,508 blind ones gains any, and
none loses anything. It is a fix for a kind of code, not for a score.

**Watch out:**
- "Sound" does not say which facts to give up. The newest ones at low addresses are the ones about to be used:
  operands of hashes, the pointer to free memory, return addresses.
- What is derived from the list has to forget with it. Return addresses are kept a second time, and one whose
  word was forgotten would have stayed.
- The first version of the test contract showed nothing: it wrote an unknown value to a struct first, which
  cleared one word and made room for the slot. Look at the state in the run that should fail, not only at its result.
