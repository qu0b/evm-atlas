# 2026-12-25: Finding variables behind a hashed base, and settling the hash order

- Tried: (a) Finding what lies at a hashed base: ERC-7201 bases that solc keeps as the last data word,
  `string` keys, arrays in place, and mappings in arrays. (b) Settling the hash order by contract.
- Scope: `crates/evm-re/src/{cfa,ir}/**`; 607 verified and 2,441 active mainnet contracts (dev),
  generated Solidity and Vyper contracts with exact layouts.
- Yield: see the pull request for scores. In 9 active dev contracts, mappings reported at 0 to 3 were
  keys next to an unknown slot.
- Retry of: 2026-12-25-array-bounds-and-hash-order.md (arrays at small slots only, unanimous evidence)
- Killed by: -
- Worth retrying: no for these variants:
  - counting the base of a namespace as accessed when a member is. In every ERC-20 that adds a value to
    the mapping there. A test on `main` asserted it and now lists each member with its own access;
  - every trailing zero of the last operand as code: it claims to know bytes of the metadata. One zero is
    enough for ERC-7201 bases;
  - an index alone as the slot of a mapping at 0: `keccak256(abi.encode(x, i))` looks the same;
  - letting the hash orders of a contract vote. Solidity hashes constant keys next to unknown slots, so
    two misread mappings outvoted a clear one. No Vyper contract in the catalogs shows Solidity's order;
  - finding the start of appended data in the symbolic pass too. The lowest source of a `CODECOPY` at
    which nothing can run is a good limit, but the CFG that the pass gets is the better place for it.
- Worth retrying: yes for reading unreached blocks always, not just where a jump is unresolved, once the
  CFG holds no appended data. It finds variables that a deployment never reads, such as the fallback of
  OpenZeppelin's `ShortStrings` (recall of values on verified dev .9319 -> .9348), and costs about a
  tenth more CPU.
- Still open: arrays in unoptimized via-IR; optimized via-IR before 0.8.28, which reads the index from
  calldata again after checking it, so the bound is on another copy.
- Watch out: a trace label can be wrong as well. It calls slot 0 of one diamond a mapping, but the key is
  `count >> 3`, and no hash in the code uses slot 0.
- Evidence: `crates/evm-re/tests/hashed_bases.rs`, `crates/evm-re/tests/fixtures/hashed_bases/`.
