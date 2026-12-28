# 2026-12-26: An example can be right by chance

- Tried: the engine follows jumps to addresses that code computes from constants, and keeps 64 bits of each.
  Ten hand-written programs tested the operations whose low bits depend on high bits of an operand,
  `EXP` among them: `to + 2 ** 2^64`.
- Scope: `constants` in `crates/evm-re/src/lib.rs` (#348).
- Yield: one rule was wrong. It cut the exponent of a power to `2^32 - 1`, as it is right for shifts. Code at
  `to + 3 ** (2^32 + 1)` ran, and the report left it out. No contract in the dev, blind, and generated sets
  computes an address like this.
- Killed by: the example had base 2. Both `2 ** 2^64` and `2 ** (2^32 - 1)` end in 64 zero bits, so the wrong
  rule gave the right address.
- Retry of: no
- Worth retrying: yes, in this form: let another implementation compute the same thing, with operands around
  the sizes where a number ends (32, 64, and 256 bits). Random programs found this fault in 0.1 s, but did
  not notice 11 of 29 planted ones. Most of these took a value for exact that was not, which only shows if
  another operation reads its high bits. With a test that lists such chains, and jumps in a block of their
  own, 27 are noticed. Older tests notice the last two, which are about branches.
- Evidence: `copied_code_at_a_computed_address_is_kept` and `large_constants_are_not_taken_for_small_ones` in
  `crates/evm-re/tests/execution.rs`.
