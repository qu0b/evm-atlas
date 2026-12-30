# 2026-12-30: the limit that nobody had tried

- Tried: function bodies whose words are nested up to 24 levels deep instead of 8, for formulas such as
  `earned(address)` and `convertToShares(uint256)`.
- Scope: 280 verified development contracts with 5,746 functions; six formulas in eight builds of solc 0.4.26 to 0.8.28.
- Yield: 27 bodies more, none lost, none changed; 48 of the 48 formulas instead of 8. All 75 were executed against
  the original code, 11,350 calls, without a difference. More contracts showed that a body can be lost, see below.
- Retry of: no. An earlier count had said that raising limits wins next to nothing. It had raised the numbers of jumps and
  of steps, not this one, and had listed the functions without a text by the outermost reason. By the innermost word
  that could not be written, 49 of 105 had the same one: a word without a name.
- Killed by: -
- Worth retrying: the other words without a name, `MULMOD` first, which fixed-point libraries use for each share.
- Two things to take along: 1. The writer tries alternatives at each level, so its time doubles with each. A deeper limit
  needs a budget of words, which is new here. 2. Three of the 75 bodies looked wrong at first. The interpreter of the check
  gave two different numbers for `SELFBALANCE` and for `BALANCE` of the running account.
- Evidence: `crates/evm-re/tests/formulas.rs`

## One body more can cost another one

On 582 other development contracts, the deeper limit won 79 bodies and lost one, a small function behind larger ones. All
functions of a contract share what may be done for it, and only a function that can be written is tried with other sizes.
So a function that can be written now takes work that a later one had, or it uses that work up and still gets no body.

| 582 contracts, 10,012 bodies before | won | lost |
|---|---|---|
| deeper limit alone | 79 | 1 |
| and the functions with the fewest blocks come first | 124 | 3 |
| and twice the work for functions with many jumps | 136 | 1 |

The order costs nothing, and the skeleton still lists the functions as before. It wins the most, but what is lost then are
larger functions that come later now. The work for functions with many jumps is now as much as for all others, which gives
two of the three back. Code made to be slow takes 0.64 s instead of 0.44 s at most.
