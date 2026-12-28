# 2026-12-26: a compiler's source lists its idioms, a sample shows some of them

- Tried: tracing what the merged engine still got wrong in 160 generated Solar contracts, one cause at a time.
- Scope: 80 contracts each of Solar 0.3.0 and 0.3.1; then 6,451 mainnet contracts with ground truth and 4,868 that
  were active, to see what the fixes change there.
- Yield: three general causes, for which the solc catalogs score 1.0.
  - `RETURNDATASIZE` as zero, see `2026-12-26-quotas-hide-compilers.md`. All 594 missed functions are in the 29 of 80
    contracts that have it. Mappings found there: 39 of 170, in the others 280 of 288.
  - `array[x % n]` without a bound check. Tests with four elements pass, because `x % 4` becomes a mask. Idiom
    `remainder-as-array-index`.
  - Jump tables that are computed and not copied. The engine did not know the target, so it took the code of deployed
    contracts for running code and reported their events, errors, and storage. Idiom `jump-tables-of-solar`.
- Also: `eval` could have named this fault, but did not judge it. Solar's source maps tell where a contract's own code
  ends, and the check of that end asked for the `INVALID` that only solc writes there. Now closed code will do.
- What helped: a rule for the table in the failing contracts was done and tested when a small program of our own showed
  a second kind of table. The comment at the top of `indexed_jump.rs` in Solar lists all three kinds, and says that one
  is off by default. Read that before writing the rule.
- Not found: a change on mainnet. No score of the 6,451 contracts moves with both rules, and Solar has been used for
  32 of the verified contracts in Sourcify's export so far. So these rules are for contracts to come, not for today's totals.
- Retry of: no
- Killed by: -
- Worth retrying: yes, for each new major version of a compiler. The generated regression suite has eight Solar
  contracts now, so CI fails if these forms get worse.
- Traps:
  - A reproduction that is too small hides the fault. The first one deployed a contract with one function, whose code
    follows the dispatcher without a `JUMPDEST`, and nothing was reported wrongly.
  - `x % 4` and `x % 5` compile to different code. Use a length that is no power of two.
- Evidence: `corpus/idioms/control-flow/jump-tables-of-solar.toml`, `corpus/idioms/storage/remainder-as-array-index.toml`,
  `corpus/generated/contracts/2*-solar-*.json`
