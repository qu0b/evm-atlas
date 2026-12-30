# 2026-12-30: A flag as a number, and when it is none

- Tried: writing a word that is zero or one as `uint256(x ? 1 : 0)` where a function body needs a number.
- Scope: `crates/evm-re/src/emit/bodies.rs`, `follow.rs`.
- Yield: functions of Vyper with a `bool` parameter have a body now (0 of 33 in 50 development contracts before), and so
  have functions that store a comparison.
- Retry of: no
- Worth retrying: the other small functions without a body, `SELFDESTRUCT` as an ending first.
- Evidence: `a_flag_can_be_a_number` in `emit/bodies.rs`, `a_quotient_is_zero_below_the_divisor` in `emit/follow.rs`,
  `set_minter` in `tests/vyper_bodies.rs` (ten releases of Vyper).

Vyper keeps a flag in a whole word. So `self.is_minter[who] = yes` writes a `bool` to a slot that the skeleton knows as a
number, and there was no expression for that: `setApprovalForAll` of each NFT from Vyper had no body. It was found by
listing the functions without a body that have the fewest blocks. Where there are only five to ten, something simple is
missing. Counts over all functions had shown the large ones, whose reasons have nothing in common.

That alone gave a body only for Vyper 0.2.4. Every later release asks with `x >> 1` whether an argument is a `bool`, and
the walk could not decide that for the bits that a `bool` does not have. `x / d == 0` is the same as `x < d`, and what
follows from that was there already.

Three things look right and are wrong:

- **`(x ? 1 : 0)` has the type `uint8`.** In `(x ? 1 : 0) << 160` nothing is left of it, and solc does not warn. It has to
  be `uint256(x ? 1 : 0)`.
- **A stored `bool` is no flag.** The byte of such a variable can be 2, which Solidity reads as `true`, while the code that
  adds or stores that byte gets 2. Only words that are certainly zero or one are written like this: comparisons, checked
  arguments, and whether a call has succeeded.
- **Not every `x / d == 0` should become `x < d`.** Contracts that divide by `supply / 10**18` check first that this is not
  zero. The writer knew from that check that the division cannot fail. With a comparison in its place it did not, and wrote
  both cases: right, but twice as long. No test and no count of bodies showed it, only the list of bodies whose text had
  changed. So the comparison is used where it decides something, and for the bits that a `bool` does not have.
