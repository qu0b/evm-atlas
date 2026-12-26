# 2026-12-26: Memory in front of the heap, and errors that a comparison chooses

- Tried: Keeping what is known about variables that via-IR moved to memory (`mstore(0x40, 0x160)` in the
  first block, variables from `0x80` on) when code writes to an unknown address. Following errors that
  hand-written code selects with a comparison instead of a branch.
- Scope: `crates/evm-re/src/cfa/**`, `ir/errors.rs`; the open mainnet catalogs, small contracts compiled with
  solc 0.8.13 to 0.8.28 and Vyper 0.3.1 to 0.3.10.
- Yield: 26 more errors in 5 of 2,369 dev contracts, 29 in 5 of 2,430 blind ones, all declared. In
  executions of 65 open contracts, 7 threw an error before that was not reported, and none does now.
- Retry of: 2026-12-25-error-payloads-span-blocks.md
- Killed by: -
- What works:
  - A comparison is 0 or 1, so what is computed from it has two values. Trying both finds
    `mstore(shl(2, iszero(to)), packed)` and `xor(mul(eq(x, 2), a), b)`. Behind a branch on the comparison
    only one of them is left.
- Does not work: taking the first constant stored at `0x40` for the start of the heap. A contract without
  functions has no dispatcher, so its fallback function begins in the first block. solc then drops the
  pointer's first value and stores the one behind the function's first array, which looks the same. An index
  reaches that array, and code that runs was called unreachable. All scores were fine with this mistake,
  because no contract in the catalogs has that shape. The execution oracle shows it with one contract of ten
  lines.
- The dispatcher's question whether the call data has four bytes tells the two apart: no code of a function
  runs before it. All 22 contracts of the open verified catalogs with such variables begin with nothing but
  the store and this question.
- A fixture has to reach the rule. The first two versions of the contract used `i & 3` and `i % 4`, for which
  the engine knows the bounds of the address, so both passed with the mistake in place.
- Worth retrying: no.
- Evidence: `crates/evm-re/tests/revert_errors.rs`,
  `crates/evm-re/tests/fixtures/const_prop/{fallback,reserved}_probe.sol`.
