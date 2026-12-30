# 2026-12-30: the limit that nobody had tried

- Tried: function bodies whose words are nested up to 24 levels deep instead of 8, for formulas such as
  `earned(address)` and `convertToShares(uint256)`.
- Scope: 280 verified development contracts with 5,746 functions; six formulas in eight builds of solc 0.4.26 to 0.8.28.
- Yield: 27 bodies more, none lost, none changed; 48 of the 48 formulas instead of 8. All 75 were executed against
  the original code, 11,350 calls, without a difference.
- Retry of: no. An earlier count had said that raising limits wins next to nothing. It had raised the numbers of jumps and
  of steps, not this one, and had listed the functions without a text by the outermost reason. By the innermost word
  that could not be written, 49 of 105 had the same one: a word without a name.
- Killed by: -
- Worth retrying: the other words without a name, `MULMOD` first, which fixed-point libraries use for each share.
- Two things to take along: 1. The writer tries alternatives at each level, so its time doubles with each. A deeper limit
  needs a budget of words, which is new here. 2. Three of the 75 bodies looked wrong at first. The interpreter of the check
  gave two different numbers for `SELFBALANCE` and for `BALANCE` of the running account.
- Evidence: `crates/evm-re/tests/formulas.rs`
