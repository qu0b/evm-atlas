# 2026-12-25: the code that encodes a result shows its type

- Tried: reading return types from bytecode, which no signature database has because a selector does not
  cover them (re-emit stream, no issue). Each function is run from PC 0 with its selector fixed, and the
  words that memory holds at `RETURN` keep the last cleanup applied to them.
- Scope: 607 dev, 721 blind holdout, and 820 generated contracts; 15 fixtures from solc 0.4.26 to 0.8.28
  and Vyper.
- Yield: see the pull request for the scores. Nearly all wrong answers are types that have the same
  code, such as `bytes32` and `uint256`.
- What made it reliable:
  - **When a value was cleaned matters as much as how.** `return uint256(x)` with a `uint8 x` has the
    same mask as `return x`. In legacy code the encoder first loads the free memory pointer and then
    cleans. On 868 generated legacy functions, a cleanup before that load always belonged to a
    conversion and one after it was always the type.
  - **Which compiler may drop a cleanup.** Before solc 0.8.2 there is no inliner, so a constant reaches
    the encoder from another block and is always cleaned there. No cleanup then means a full word.
    Later versions and via-IR fold it, and then the type is really gone.
  - **Generated contracts and small fixtures.** Mainnet scores were 0.95 while `uint256(uint8(x))`,
    enums, and `string[]` were still wrong, because real contracts rarely return them.
  - **Look for the structure before the types.** `(bool, bytes)` of a known size is five words. Read one by
    one, the offset and the length became `uint256`. A word is an offset only if a length and that many
    bytes lie there and all words are accounted for.
- Dropped on the way:
  - Telling the pipelines apart by the first bytes. Legacy and via-IR code both start with `6080604052`.
  - Any claim about Vyper. It returns words as they are.
  - Arrays from ABI coder v1, of any size. It copies the elements without cleaning them, so `bool[3]`
    and `uint256[3]` have the same code. A value that the encoder itself loads from memory is an element.
  - Testing the work limit by time. It took minutes on a busy machine; counting the work takes
    milliseconds.
- Retry of: no
- Killed by: -
- Worth retrying: results with several dynamic parts and arrays of structs are not followed yet.
- Evidence: `work/re-emit-return-types`, `crates/evm-re/tests/return_types.rs`
