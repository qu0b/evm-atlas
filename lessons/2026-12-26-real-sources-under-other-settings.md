# 2026-12-26: Compile real sources again to test a compiler that mainnet hardly uses

- Tried: wait for contracts of rare compilers and settings to show up in mainnet samples, or generate small ones.
- Scope: 748 dev contracts compiled again with drawn solc settings, 404 with Solar 0.3.1, on the merge of all open PRs.
- What it showed for solc: nothing is lost. Each declared slot, event, and function that the new code has is found as in the original build
  (748 pairs). Of the 6 errors that only the original shows, 3 cannot be reached in the new build (the optimizer moved
  constant fees into the check) and 3 are behind the limit on states. Function bodies: 433 the same, 0 wrong.
- What it showed for Solar: facts are as good as for solc, but **declared types are not**. Mappings with exact types: 13%
  instead of 89%. Return types: precision .70 instead of .95. The few Solar contracts on mainnet had not shown that.
- The reasons: Solar uses an argument as it is once it was checked, where solc masks it. And metadata with a `solar` key has no
  version of solc, which was read as "solc before 0.5.9", whose encoder cleans every result. So a word without a mask
  was declared `uint256`. **"Unknown version" and "old version" are different answers.**
- **Compare pairs, not scores.** Each source is its own control: unused variables, incomplete ABIs, and assembly are the same in both
  builds. 748 pairs left 58 differences, few enough to read all of them.
- 82 function bodies looked wrong, all with `revertStrings: debug`: solc adds "Ether sent to non-payable function".
  `behavior-eval` compiles skeletons with the same setting now.
- A slot score that accepts more places accepts more mistakes. My first rule for `mapping[KEY]` at the hash of a text took every
  hashed text for a slot, so a hash with key and slot turned around passed. An existing test noticed.
- Retry of: -
- Killed by: -
- Worth retrying: no
- Evidence: `py/tests/test_recompiled.py`, `corpus/idioms/abi/checked-argument-without-mask.toml`
