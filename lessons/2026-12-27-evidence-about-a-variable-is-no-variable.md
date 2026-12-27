# 2026-12-27: evidence about a variable does not show that there is one

- Tried: `if (n == 0) return 9; return a << n;` declared the `uint8 n` as a `bool`, because the amount
  of a shift and a factor left no trace and only the zero check counted. Now both count as numbers.
- Scope: `crates/evm-re/src/emit/storage_types.rs`.
- Yield: 15 of 15 small builds (solc 0.5.17 to 0.8.35, via-IR) have the right type, 8 before. Of 210
  numbers in 42 generated contracts, 7 are a `bool` instead of 14, and no flag became a number.
- Notes for the next change here:
  - The first attempt recorded the operand like any other number. That also says "these bytes were read as
    a variable", and made three right types on dev wrong: bytes of packed elements go through shifts by a
    variable on their way to another place. All 7 builds were right, so only the layouts showed it.
  - What is known about a use (`counted`) is separate now from where variables are (`read`, `written`). It
    can turn a `bool` that something else has found into a number, and nothing else.
- Not covered: `return n` or an event with `n` behind a zero check, if several functions share that code.
  Counting what shared code does with the merged word as well fixes only one more of the seven.
- Retry of: the draft that this role had dropped a few hours earlier
- Killed by: -
- Worth retrying: no
- Evidence: branch `work/re-emit-storage-types`, `a_shift_amount_and_a_factor_are_numbers`
