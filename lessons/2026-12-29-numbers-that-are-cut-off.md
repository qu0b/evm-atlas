# 2026-12-29: a number that is cut off has to stay far away from what it is compared with

- Tried: the review of #384 said that a comparison with a constant of 2^100 or more counts as settled although a sum can get
  there. Its example has no wrong body, because a second check stops it. re-emit
- Scope: `emit/layout.rs` and `emit/lengths.rs`; ten conditions on places, lengths, and the length of a text in storage, in
  six builds from solc 0.5.17 to 0.8.28 via-IR, each met by a call in go-ethereum's `evm`
- Yield: two faults. 1. Both checks cut off numbers from 2^100 on, and neither asked if the other side can get there. With
  `gt(add(place, 2^100 - 0x800), 2^100 + 0x100)`, both saw no other result, and the body said `return 2` for a function
  that returns 1 if the data starts behind 0x900. 29 of 60 bodies were wrong. 2. The bounds of a quotient were computed from
  those of the quotients in it, each time again. Each round of `x / 2 + x / 4`, 9 bytes of code, doubled the time: 1.9 s of
  CPU for 12 rounds in a debug build, so 40 never end
- Retry of: no
- Killed by: -
- Worth retrying: yes, for each limit of the kind "larger numbers mean nothing here"
- Evidence: `crates/evm-re/tests/hidden_numbers.rs`; `marks_hold_through_long_computations` in `emit/layout.rs`
- **The example of a review can be harmless and the finding right.** Look for the program that gets through all checks before
  answering that another check stops it. Here it took two constants on different sides of the limit.
- **Two checks that share a constant share its hole.** The second one was there for what the first one misses, but both had the
  same `HUGE`, with the same meaning.
- **Enforce such a rule where the value is made, not where it is used.** Three places relied on it, and the review named one.
- **A random test has to use the numbers of the code that it tests.** The old one compared every mark with 256-bit
  arithmetic, but only for constants up to 2^32, one instruction at a time. With constants around the limit and ten
  instructions in a row, it finds the fault at once.
