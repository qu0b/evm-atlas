# 2026-12-26: count the stack where it is used

- Tried: limits on the number of parameters and results that a body may have, measured with simple values.
  One mainnet contract still failed with "stack too deep": the key of its mapping comes from another mapping.
- Scope: `crates/evm-re/src/emit/bodies.rs`, for solc's legacy code generator.
- Why: only reading a parameter reaches far down the stack. Above it are the later parameters, the results,
  and what waits for the expression that is written: two words for each mapping whose key is computed, one for
  the right side of a comparison, one for each earlier value of the same list. The sum is at most 16.
- Yield: with solc 0.8.28, 1,800 of 1,800 random bodies at the limit compile, and 1,800 of 1,800 one word above
  it do not. No body is lost on 1,667 dev, 1,700 blind, and 1,580 generated contracts.
- Also: more than 12 results that are assigned one by one never compile, not even constants.
- Watch out: a rule that fits a table is not tested. The first one agreed with every measured row, and more than
  a third of the random bodies with assigned results failed at its limit, because no row had a comparison.
- Test both sides of a limit. Only the failures above it showed where the rule was still too strict.
- Retry of: -
- Killed by: -
- Worth retrying: no
- Evidence: `work/re-emit-function-bodies`, `a_parameter_is_read_from_no_deeper_than_solc_can_reach`
