# 2026-12-25: what a calldata decoder tells about parameter types

- Tried: reading the parameter types of functions whose signature is in no database from the code that
  decodes them, by running each function with only its selector known (re-flow stream)
- Scope: solc 0.4 to 0.8 with both ABI coders, Vyper 0.2.4 to 0.4.0; the list of encodings of a whole
  function has to be right to count
- Yield: precision / recall .9931 / .9494 on 1,191 dev contracts and .9931 / .9560 on 1,214 of the blind
  holdout (.9925 / .9432 and .9926 / .9498 before arrays in memory and packed words). What made the
  difference:
  - **Dropping a value is no use of it.** Early ABI coder v2 cleans a copy and pops the original, which
    looked like a value that is used with all bits.
  - **A check in the source is not the decoder.** One `require(x < 2**128)` made a contract look as if its
    decoder checked everything. Compare how many values are checked with how many are only cleaned.
  - **The same instructions mean different things.** `x >> 127 == 0` is a parameter `int128` in Vyper 0.2
    only if negative values are inverted first. Otherwise it is a conversion of a `uint256`. `x < 2` is a
    `bool`, or an index into two elements if the code goes on to calculate with it.
  - **Memory needs lengths.** Old Vyper stores the selector at 28 and overwrites the bytes from 32 on. A
    model that forgets the whole word mixes the parameters of all functions.
  - **What is loaded from memory has not been cleaned.** ABI coder v1 copies arrays without a look at them,
    and solc cleans an element where it is used. Before 0.8 that is after a sum or a difference, and never if
    the whole array is copied on. Counting these as uses of all bits made `uint32[]` and `address[]` into
    `uint256[]`. A copy is recognized by one instruction that stores several elements in a row.
  - **The EVM cuts some operands itself.** `EXTCODESIZE` and the calls ignore the upper 96 bits, so an operand
    without a mask is an address, not a full word.
  - **A part of a packed word is not the parameter.** `x >> n == 0` is a check by the decoder in Vyper only.
- Three panics were in the first version although truncated programs had been tested: a length times zero as
  the size of an element, and two sums that left the number range. One of 3,634 active contracts had the
  first. Mutated contracts found the second in seconds. The third came from reading the arithmetic and
  asking what bounds each number.
- Does not work, because the code does not show it: an enum next to an index (`?`), members of a struct in
  the calldata that are never read (`?`), arrays of which only the length is read, or that are only passed on,
  with ABI coder v1 (`?[]`), and parameters at the end that are never read, if the size of the calldata is
  not checked (missing). A function that logs `calldataload(36)`, as DSNote does, seems to have a second
  parameter
- Retry of: -
- Killed by: -
- Worth retrying: a sum of elements in memory, followed to where the result is cleaned
- Evidence: `crates/evm-re/tests/parameter_types.rs`, 58 builds of four repo-owned sources
