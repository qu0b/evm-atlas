# 2026-12-29: The order of two reads shows which pipeline of solc wrote the code

- Tried: find out why results of via-IR contracts have a recall of .70 and those of the older pipeline .93 (standing
  `re-emit` role; the constants that fill a word are a rule of the `corpus-eval` role).
- Scope: `crates/evm-re/src/emit/returns.rs`; solc 0.5.17 to 0.8.39 in both pipelines with 0, 1, 200, and 1,000,000
  runs; all contracts of the dev catalog.
- Yield: one missing cleanup means two different things, and the code says which.
  - The older pipeline optimizes one basic block at a time. If a value comes from another block and the encoder does not
    clean it, its type is a whole word. That is certain. A number that was made from a `uint8` and a constant like
    `10000` had no type before.
  - The via-IR pipeline sees whole functions and keeps one of several equal cleanups. Whether that one is in front of the
    encoder depends on the number of runs, so there it says nothing about conversions.
  - Both write the version of solc into the metadata, and no byte of it names the pipeline. But the older one reads the
    free memory pointer once more behind the encoder, to get the size of the result, and via-IR has it in a variable. So:
    was the result stored behind the last read of `0x40`? In 32 builds of the older pipeline (8 releases, 4 numbers of
    runs) it never was. In the 9 optimized builds of via-IR from 0.8.19 on it always was. Without the optimizer, and in
    some functions of 0.8.13, both are in another block than the `RETURN`, and then nothing is said.
  - The order alone is not enough for the certain rule. `assembly { mstore(mload(0x40), v) return(mload(0x40), 0x20) }`
    has the same one and does not clean, and a `bool` became a whole word. So the `RETURN` also has to get what solc's
    encoder gives it: the pointer that was read last, and the distance from there to the end
    (`CompilerUtils::toSizeAfterFreeMemoryPointer`). Assembly that imitates this as well cannot be told from solc.
- Retry of: no
- Killed by: - . Not done for via-IR: `uint8` and the like that were cleaned early. On dev they are what the ABI says in
  230 of 271 functions, which is not enough.
- Worth retrying: yes, for code without the optimizer. There a value goes through several small functions on its way to
  the encoder, and looking back in one block does not see where it came from.
- Evidence: `the_pipeline_shows_what_a_missing_cleanup_means` and its `pipelines.sol`,
  `a_word_from_another_block_that_the_encoder_did_not_clean_is_a_whole_one`.
