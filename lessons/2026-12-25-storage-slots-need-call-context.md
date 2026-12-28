# 2026-12-25: Recovering storage slots from single basic blocks

- Tried: Matching `MSTORE key; MSTORE slot; KECCAK256; SLOAD` inside one basic block (the original
  `ir/storage.rs`), then replacing it with a "storage region of slot N" value in the RC-CFA domain.
- Scope: `crates/evm-re/src/{cfa,ir}/**`; 200 verified mainnet contracts whose compiler reported a
  `storageLayout` (dev), and 150 more scored blind.
- Yield: Mapping recall .78 -> .91 blind (via-IR .57 -> .93), flat-slot precision .96 -> 1.00.
  What the matcher could not see, or got wrong:
  1. The hash is built in a helper that receives the slot as an argument. Only a call context tells
     the callers apart; RC-CFA already has one, so no second tracer is needed.
  2. `SWAP` below the known stack was ignored, which left the wrong operand on top. That invented
     slots such as `0x20`, and it hid return addresses in functions entered with an unknown stack.
  3. solc evaluates `keccak256(slot)` and `keccak256(KEY . slot)` at compile time. Hashing the known
     slots with the literals in the code reproduces the constant, which is a proof, not a guess.
  4. Creation code embedded in a factory was read as the factory's own storage.
- Retry of: no
- Killed by: -
- Worth retrying: no for these variants:
  - reading `[constant, unknown]` as Vyper's `slot . key` for any constant: it turns Solidity role
    and node hashes into slots. Vyper numbers its variables, so only short constants qualify;
  - reading unreached code one block at a time: overflow checks split a read-modify-write, so the
    write is lost. Explore onward from each unreached block instead.
  Open: `mapping(string => ..)` hashes a slot stored behind data of unknown length, which needs
  symbolic pointers like those in `ir/errors.rs`. Many other misses are variables no code uses.
- Evidence: `crates/evm-re/tests/storage_regions.rs`, `crates/evm-re/tests/fixtures/storage/`.
