# 2026-12-25: Telling the slot 0 behind a string key from the zero that ends a string

- Tried: `keccak256(key . slot)` with a `string` or `bytes` key has an unknown length, so the engine took the
  word stored last for the slot. A copied string ends with a stored zero as well, so slot 0 was left out.
  Now the distance from the last store to the end of the hashed range decides. Neither address is known,
  but as sums of the same few values their difference is.
- Scope: `crates/evm-re/src/cfa/**`, `crates/evm-re/src/ir/storage.rs`; 2,634 builds of small probes with solc
  0.4.4 to 0.8.39; 4,643 verified and active mainnet contracts (dev).
- Yield: A mapping with string keys at slot 0 was missed in all 674 builds that have one, and is found in 569.
  Three more causes turned up while looking at every changed report (22 of 4,643):
  - `keccak256("lido.Lido.fee")` as a slot was reported as a mapping at the text itself. solc before 0.6.12
    computes such hashes at run time. They are constants, so the slots are reported now.
  - A mapping that is only used with constant keys leaves nothing but literals. Hashing the literals with the
    slots near the known variables finds it.
  - A constant text that is padded with zeros passed for an ERC-7201 base.
- Retry of: 2026-12-25-storage-slots-need-call-context.md (its string keys)
- Killed by: -
- Dropped on the way:
  - Requiring that the range ends exactly behind the stored word. Solady's sets hash a slot and then a seed of
    four bytes, and five contracts lost real variables. What holds for all is that a slot is hashed whole.
  - Reading a small number next to a long literal as Vyper's order, slot first. In both dev contracts that have
    this, it is a small key and a Solidity slot that was chosen by hand or is a hash itself.
- Not found: unoptimized via-IR stores the slot in a function of its own (81 builds), and optimized via-IR of
  0.8.13 to 0.8.24 pushes the 32 before the loop that copies the key (24 builds). Strings of more than 32 bytes
  that solc 0.5.2 to 0.6.11 copies from the code. Constant keys that are nowhere in the code.
- Worth retrying: yes, if such code is seen on mainnet. The sums would have to outlive a block.
- Evidence: `crates/evm-re/tests/hashed_strings.rs`, `crates/evm-re/src/cfa/hash_end.rs`.
