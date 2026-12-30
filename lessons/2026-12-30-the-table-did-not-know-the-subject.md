# 2026-12-30: the table did not know what the change was about

- Tried: judge engine changes with `compare`, which counts right and wrong facts for each contract of both catalogs and fails if one gets worse or if a gain on dev does not show on the holdout.
- Scope: `main` against the 28 pull requests that were open, three of them about inferred types of parameters and results.
- Yield: on 175 dev contracts, no metric changed and "No contract got worse in what is judged". The same two builds, judged with `--scorers`: 18 contracts better for parameters (wrong functions 18 -> 3) and 22 for results.
- Killed by: the input. `compare` reads reports, and no report contains these types. The sentence was true, and nobody asked what "judged" leaves out.
- Worth retrying: no. A rule for types is judged with `--scorers`, and without them the output names what it did not judge.
- Learned on the way: a check for overfitting only protects the outputs that it reads. After a new kind of output, ask which command judges it by contract, and let the others say that they do not. A total for each catalog, as `type-eval` gives it, shows neither a loss that a gain hides nor a gain that only dev has.
- Evidence: `py/tests/test_compare.py::test_a_rule_for_types_that_only_helps_dev_is_a_finding`
