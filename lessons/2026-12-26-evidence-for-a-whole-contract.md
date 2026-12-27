# 2026-12-26: one hash that is read wrongly can turn all mappings of a contract around

- Tried: tracing the only wrong storage slot of a new draw (273 dev contracts), a mapping at slot 32 that nobody declared.
- Scope: the merged engine on 3,479 verified and 2,441 active dev contracts; Vyper 0.1 to 0.5 and solc 0.7 to 0.8.39.
- Yield: `keccak256(abi.encode(text))` of a string in storage hashes the constant 0x20 and the length if the string is
  empty. That looks like an element of a Vyper mapping at slot 32. Two consequences:
  - One mapping too many. This is all that the draw shows.
  - The engine takes such a hash as evidence that the whole contract puts the slot first. `fees[3]` and `caps[9]` are then
    mappings at slots 3 and 9. No contract in the catalogs shows that, because one ordinary mapping settles the order. A
    program of ten lines does, and `main` reads it correctly.
- What separates the two: Vyper pushes length and address right in front of `KECCAK256`, in all 442 dev contracts and in
  every optimizer mode, with and without Venom. solc hashes encoded data at the pointer to free memory. Idiom
  `hash-of-encoded-storage-text`.
- Also: the raw reports of active contracts, for which there is no layout, changed in 6 dev contracts, all from solc. The
  mappings that disappear are at slots 0 to 2. Storage accesses in traced blocks show other slots, so they were wrong too.
- Killed by: -
- Retry of: no
- Worth retrying: yes, for each rule that draws a conclusion for a whole contract. Ask what else can produce its evidence.
- Traps:
  - Scores of verified contracts moved by one mapping. Comparing whole reports on another set showed 16 more contracts.
  - The generator did not notice the fault when it only got the new hash, since nearly every generated contract has a
    mapping. Some have none now.
- Evidence: `corpus/idioms/storage/hash-of-encoded-storage-text.toml`; `generate-catalog --rare-settings`
