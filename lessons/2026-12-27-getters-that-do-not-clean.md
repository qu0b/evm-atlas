# 2026-12-27: a raw word is evidence only if the compiler would have cleaned it

- Tried: up to solc 0.4.6, the getter of `mapping(address => uint) public balanceOf` uses its argument
  as it is. We took the raw word for a `uint256` key, although `msg.sender` was a key in the same
  contract. In code from before 0.4.7, such a word no longer counts against an `address`.
- Scope: `crates/evm-re/src/emit/storage_types.rs`.
- Yield: mappings whose keys all have the declared type, for contracts of solc before 0.5.13 (842 dev,
  1,065 blind, layouts derived from their sources): 39 more on dev and 52 more on blind, and no right
  one was lost. Solc 0.1 to 0.3: dev 32 -> 68 of 111, blind 52 -> 104 of 151.
- Notes for the next change here:
  - Nobody saw it, because solc before 0.5.13 prints no layout, so no score had these contracts. The
    average over all contracts was good.
  - 0.4.7 is also the first release that appends metadata. No metadata and no instruction that came
    later is a safe sign of the older ones.
  - `mapping(uint => uint) public m` with `m[uint(msg.sender)]` gives the same code as the address
    mapping, except for the selector of the getter. The code cannot tell them apart, so this one is
    declared with an `address` now. None of the 91 changed mappings was of that kind.
  - I first believed that the two differ, since the bytes did. Only the diff showed that it is the
    selector alone.
  - A narrow number is no such evidence: `m[uint8(x)]` is a `uint256` key after an implicit conversion.
- Not covered: a `bool` up to 0.2.2 is a `uint8`, and an address that only comes from an argument up to
  0.3.6 is a `uint256`.
- Retry of: no
- Killed by: -
- Worth retrying: no
- Evidence: branch `work/re-emit-storage-types`, `tests/fixtures/old_getters/`
