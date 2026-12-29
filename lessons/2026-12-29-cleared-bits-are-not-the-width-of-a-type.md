# 2026-12-29: The bits that a store clears are not the width of a type

- Tried: solc before 0.4.4 stores a value next to others in a slot as `old & ~(2^n - 1) | x`, and forgets to clean `x`. So
  nothing else shows that `setOwner(address)` takes an address. The first rule took `n` for the width of the parameter.
- Scope: `crates/evm-re/src/ir/params.rs`, all contracts of the dev and the blind catalog.
- Yield: 290 lists that were unknown became right on both catalogs together, and none became wrong. The rule was wrong all the
  same. For `isOpen = false; owner = next;` the optimizer clears both variables at once, so the address became a `uint168`,
  and with `amount = 0; until = to;` a `uint64` became a `uint192`. Only a compiled example with two assignments showed it.
- Retry of: no
- Killed by: a number has many widths, and the sum of two is often the width of a third. Now only 160 bits show a type, an
  address. That gives up 16 of the 336 types that the first rule had found.
- Worth retrying: yes, for numbers, if another function of the contract clears the same place on its own.
- Evidence: `shared_probe.sol` (`reset`, `restart`) and `packed_probe.sol` in `crates/evm-re/tests/fixtures/parameters/`,
  `old_storage` in `ir/params.rs`

The next rule, 160 bits for an address, had two holes as well, and again neither catalog showed them:

- Only the start of the cleared bits was compared, so whatever fills a slot up to its end was an address, like the upper
  one of two `uint128`. A right example with its two assignments exchanged showed it, among 15 such twins.
- A `uint128` and a `uint32` that are cleared at once have 160 bits together (found by the auditor). If the next mask
  clears some of them again, they are not one variable. If nothing follows, the code is that of an address.

No score could show this, because neither catalog has such a function. Before a rule reads a number out of a mask, ask what
the optimizer merges into it.
