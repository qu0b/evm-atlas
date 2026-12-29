# 2026-12-29: A missing cleanup says nothing about a result that no encoder wrote

- Tried: find out why functions with an `address` or a `bool` as their result came out as `uint256` (standing `re-emit`
  role).
- Scope: `crates/evm-re/src/emit/returns.rs`; solc 0.4.16 to 0.9.0, both pipelines.
- Yield: solc before 0.8.2 cleans every result in the code that encodes it, so a word without a mask was called `uint256`.
  But a function can end the call itself: `assembly { mstore(0, sload(slot)) return(0, 32) }`. No encoder runs there, and
  nothing is cleaned, whatever the type is. In 52 builds of one contract (13 releases, 4 settings each), each `address`,
  `bool`, and `int8` that was returned like this had the wrong type.
  - The encoder has an ending of its own: it starts at the free memory pointer that was read last, and the size is the
    distance from there to the end of what it wrote. Up to 0.8.1, the optimizer turns `(p + 0x20) - start` into
    `(p - start) + 0x20`, so both forms count. A `RETURN` that ends in another way is from inline assembly.
  - We took this for a fault of the rule for old solc, and wrote so in a PR. Compiling the same source with newer releases
    refuted that in half a minute: all 36 builds from 0.8.2 to 0.9.0 had it as well. There the ending says nothing, because
    via-IR returns a word at the free memory pointer like assembly does. But the encoder writes nothing in front of the
    free memory, which starts at `0x60` up to 0.4.21 and at `0x80` since then. In 88 builds that were executed, each
    result of the encoder started there and each one from scratch memory at 0.
  - What it changes on real contracts is little, and right: on dev, 5 wrong types become open (`verifyProof` of Groth16
    verifiers is a `bool`) and 2 right ones as well; on the blind set 3 wrong ones become open, and none is lost.
  - If one path ends in the encoder and another one in inline assembly, the encoder still shows the type.
- Retry of: no
- Killed by: -
- Worth retrying: yes, for assembly that returns from the free memory pointer in code since 0.8.2. The older pipeline
  measures its results, so one measured `RETURN` could tell which pipeline built the contract. The general form is worth
  keeping: a habit of the compiler only says something about blocks that the compiler wrote.
- Evidence: `what_inline_assembly_returns_has_no_type` with `raw_results.sol`,
  `the_encoder_writes_no_result_into_scratch_memory`, and `only_metadata_of_old_solc_shows_that_a_word_is_whole`.
