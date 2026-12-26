# 2026-12-26: a path must show which function it belongs to

- Tried: to read return types by running the code once per selector and trusting any path that reaches a
  `RETURN` with a result that is understood. A branch that cannot be decided is followed both ways, so this
  is only right if all branches of the dispatcher are decided.
- Scope: skeletons for 404 and 330 real sources compiled with Solar 0.3.1 and 0.3.0, 502 real and 265
  generated contracts from solc, and a proxy that compares the whole first word of the calldata.
- Yield: Solar for forks without `PUSH0` reads the selector with `CALLDATALOAD(RETURNDATASIZE)`. That was
  not recognized, so the walk went through all functions for each selector and gave them the type of one, or
  nothing. Now a path counts only if a comparison with the selector was decided on it, and
  `RETURNDATASIZE` is zero before the first call. Right return types: 2,347 to 4,160 of 6,915.
- Retry of: no
- Killed by: -
- Worth retrying: -
- For tests: a call before the dispatcher hides the functions from the analysis as well, and "no type" is
  then true for the wrong reason. The test takes the report from a twin of the program that is understood. In the
  same way, "is not a text" was true for every program with two variables, because the test compared the
  whole declaration. Break the rule and see that the test notices.
- Evidence: `work/re-emit-return-types` at `b227c27`, tests `a_path_that_did_not_read_the_selector_proves_nothing`
  and `the_length_of_a_text_is_taken_with_a_mask_from_the_same_word`.
