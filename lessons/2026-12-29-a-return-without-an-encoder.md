# 2026-12-29: A missing cleanup says nothing about a result that no encoder wrote

- Tried: find out why functions with an `address` as their result came out as `uint256` in code of old solc (standing
  `re-emit` role).
- Scope: `crates/evm-re/src/emit/returns.rs`; solc 0.4.16 to 0.8.1.
- Yield: solc before 0.8.2 cleans every result in the code that encodes it, so a word without a mask was called `uint256`.
  But a function can end the call itself: `assembly { mstore(0, sload(slot)) return(0, 32) }`. No encoder runs there, and
  nothing is cleaned, whatever the type is. In 52 builds of one contract (13 releases, 4 settings each), each `address`,
  `bool`, and `int8` that was returned like this had the wrong type.
  - The encoder has an ending of its own: it starts at the free memory pointer that was read last, and the size is the
    distance from there to the end of what it wrote. Up to 0.8.1, the optimizer turns `(p + 0x20) - start` into
    `(p - start) + 0x20`, so both forms count. A `RETURN` that ends in another way is from inline assembly.
  - If one path ends in the encoder and another one in inline assembly, the encoder still shows the type.
- Retry of: no
- Killed by: -
- Worth retrying: no. The general form is worth keeping: a habit of the compiler only says something about blocks that
  the compiler wrote, so ask that first when a rule reads something from what is missing.
- Evidence: `what_inline_assembly_returns_has_no_type_in_old_releases` with `raw_results.sol`, and
  `only_metadata_of_old_solc_shows_that_a_word_is_whole`.
