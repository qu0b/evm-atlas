# 2026-12-25: what a calldata decoder tells about parameter types

- Tried: reading the parameter types of functions whose signature is in no database from the code that
  decodes them, by running each function with only its selector known (re-flow stream)
- Scope: solc 0.4 to 0.8 with both ABI coders, Vyper 0.2.4 to 0.4.0; the list of encodings of a whole
  function has to be right to count
- Yield: precision / recall .9925 / .9432 on the dev set and .9926 / .9498 on the blind holdout. What made
  the difference:
  - **Dropping a value is no use of it.** Early ABI coder v2 cleans a copy and pops the original, which
    looked like a value that is used with all bits.
  - **A check in the source is not the decoder.** One `require(x < 2**128)` made a contract look as if its
    decoder checked everything. Compare how many values are checked with how many are only cleaned.
  - **The same instructions mean different things.** `x >> 127 == 0` is a parameter `int128` in Vyper 0.2
    only if negative values are inverted first. Otherwise it is a conversion of a `uint256`. `x < 2` is a
    `bool`, or an index into two elements if the code goes on to calculate with it.
  - **Memory needs lengths.** Old Vyper stores the selector at 28 and overwrites the bytes from 32 on. A
    model that forgets the whole word mixes the parameters of all functions.
- Does not work, because the code does not show it: an enum next to an index (`?`), members of a struct in
  the calldata that are never read (`?`), elements that ABI coder v1 copies to memory (`?[]`), and
  parameters at the end that are never read, if the size of the calldata is not checked (missing)
- Retry of: -
- Killed by: -
- Worth retrying: elements in memory, with the pass that follows errors through memory. That is most of what
  is left for solc before 0.8
- Evidence: `crates/evm-re/tests/parameter_types.rs`, 41 builds of three repo-owned sources
