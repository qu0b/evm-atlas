# 2026-12-26: Vyper compares all numbers except `uint256` with a sign

- Tried: random Vyper storage (types, nesting, uses, releases, code generators) against the source and
  `vyper -f layout`, with the layout that solc reports for the skeleton (re-emit stream, no issue).
- Scope: `crates/evm-re/src/emit/vyper.rs`; 20 releases from 0.2.3 to 0.5.0b1, all optimizer modes, Venom.
- Found: a variable of type `uint8`, `int128`, and so on lost its type as soon as it was compared by size,
  which most limits and counters are. The rule took `SLT` and `SGT` for signed arithmetic that it did not
  understand. All releases use them for every number except `uint256`, also for those without a sign, so they
  agree with each narrow type.
- What a comparison does show: a flag, an address, or bytes cannot be compared by size in Vyper (the compiler
  refuses it), so a word that looks like one was converted to a number. `address` with a signed comparison is
  a `uint160`.
- What it does not show: `LT` is no proof of `uint256`, because the compiler checks an index of any type with it.
- Nearly wrong: the first version blamed every value that a word can be where paths meet, and took the type of
  addresses that never were compared. Only a word with one origin can say something now.
- Also found: Vyper 0.5.0b1 with Venom was not recognized, as it tests the size of the calldata before it
  looks the selector up, and it joins all checks of a function with `OR`.
- Also found: `10 ** convert(decimals, uint256)` was declared `uint8`, as wide as its exponent. Three public
  getters of the dev catalog returned that. Vyper limits the exponent and not the result, so a narrow
  operand says nothing about a power.
- Why no catalog showed the first: hardly any deployed contract declares narrow numbers in Vyper, so the scores
  were above .96 and the misses looked like variables that only the constructor writes.
- Retry of: 2026-12-25-vyper-keys-have-one-type.md
- Killed by: -
- Worth retrying: `max` and `min`, which are spelled `y ^ ((x ^ y) * (x > y))`
