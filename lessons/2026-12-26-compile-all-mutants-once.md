# 2026-12-26: Compile all mutants once, then run only the tests that reach them

- Tried: finding untested rules of `evm-store` by a program instead of by planted mistakes. `cargo
  mutants` lists 1,246 mutants and builds the crate for each one, which takes hours. So one build
  contains every mutant behind a switch that an environment variable sets, and a first run records
  which tests reach which mutant.
- Scope: `crates/evm-store/src` without `sha256.rs`: 956 mutants (conditions, comparisons, `ensure!`,
  removed statements), judged by the 271 tests of the store and the CLI. Constants, `const fn`, and
  other macros are not mutated.
- Yield: 183 mutants that no test noticed. Many are equivalent (`>` or `>=` where both give the same).
  The others were rules without a test: the limits on ranges that a submitter declares, rows of other
  chains in a rollup, who is credited for a contract, which earlier result counts, `via_ir` of a
  bundle. One led to a fault. T3 needs an F1 of 0.80, computed from precision and recall, whose
  rounding gave 0.7999999999999999 in 1,020 of the 2,719 cases with less than 200 functions that reach
  it exactly, such as 6 common functions of 7 and 8. The report then said `selector_f1=0.8000` and
  refused. Planted mistakes had all been noticed before, because whoever plants one thinks of the
  rule that they just tested.
- Retry of: no
- Killed by: -
- Worth retrying: yes, for other crates, and after larger changes. A first run without a mutant has
  to pass, and the runner must refuse a build without tests: ours first "judged" all 956 mutants
  with no test binary at all.
- Evidence: PR #347
