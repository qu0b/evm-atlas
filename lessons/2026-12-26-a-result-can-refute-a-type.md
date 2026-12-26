# 2026-12-26: Run functions to refute the types they are said to return

- Tried: random functions that compute words in any way, encode them like solc, and return them. An interpreter runs
  each one on 24 inputs, and every result must be a value of the type that `emit/returns.rs` declared.
- Scope: `crates/evm-re/tests/return_execution.rs`, `crates/evm-re/src/emit/returns.rs`.
- Yield: 323 of 6,000 programs contradicted their type before the fix, 0 of 200,000 after it. Comparing 15,470 mainnet
  contracts with their ABI had shown none of the causes.
- Retry of: no
- Killed by: does not apply.
- Worth retrying: yes, for other claims that a run can refute.
- Evidence: PR #351.

## What was wrong

1. **"Narrow" did not say how narrow.** `x >> 240` on one path confirmed the `uint8` that another path showed. An
   abstract value that stands for "fits something smaller" needs the bits it may use.
2. **A fact about the whole path was used as one about the result.** Any rounding to 32 bytes turned an array into a
   text. The rounded length has to be a part of the returned size, and only sums keep it: the length of an array is
   multiplied.
3. **`return (32, x, y)` was an array.** An array of unknown length is seen with several sizes, never with only one.
4. **A path that was hard to read was dropped.** `(x, 64, 0, y)` could hold the offset of a text, so it counted as "not
   understood", and another path alone decided that the second word is a `bool`. Dropping evidence is safe only if it
   cannot contradict the rest. This took 380,000 programs to find twice.

## What to do with such tests

- **Plant mistakes, and look at the ones that nobody notices.** The first generator missed 11 of 22. It never wrote to a
  result twice, on one path only, or through a call, and it cleaned values where cleaning does not count. Each of these
  is a named oddity now.
- **A failing test may demand the old guess.** The test for texts rounded a length and threw it away, so its program
  returned no text. Read what the program does before changing the engine back.
- A run cannot refute `uint256`, or show that a type is wider than needed. That takes the ABI.
