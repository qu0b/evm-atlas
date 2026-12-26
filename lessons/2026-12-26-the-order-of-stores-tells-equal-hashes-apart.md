# 2026-12-26: the order of stores tells equal hashes apart

- Tried: finding out why generated contracts lose 18 mappings that no mainnet contract loses
- Scope: five catalogs of rare contracts (solc 0.7.6 to 0.8.39), 18 small programs and 15 lookalikes in up to 11 builds each, 18 Vyper releases
- Yield: two causes, both with `string` or `bytes` keys. Keys of whole words (`m[abi.encode(a, b)]`) were left out on purpose, and slots that are no small number were only accepted in an ERC-7201 namespace
- Retry of: the idioms `mapping-keys-of-whole-words` and `constant-key-of-a-mapping-at-a-hashed-slot`. The first said that nothing in the code tells such a key from `keccak256(abi.encode(a, b, 5))`
- Killed by: -
- Worth retrying: yes, for other cases that were given up because "the bytes are the same"
- Evidence: PR #342, `corpus/idioms/storage/mapping-keys-of-whole-words.toml`

The bytes that are hashed are equal, but the code that writes them is not. For a mapping, solc stores the slot
last. For `abi.encode`, it stores the length and the pointer to free memory after the arguments. Before writing
down that two cases cannot be told apart, compile both with several compilers and compare the instructions,
not only the data.

Count first how often it matters. The verified dev contracts have 30 mappings in their layouts whose first key is a `string` or `bytes`, and
none was missed, so this is about being general, not about a score.
