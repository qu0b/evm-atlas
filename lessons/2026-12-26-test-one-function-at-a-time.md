# 2026-12-26: Putting a whole skeleton in the place of a contract to test one function

- Tried: `behavior-eval` replaced the code of the account by the compiled skeleton and called one function.
- Scope: function bodies that ask other contracts, on dev.
- Yield: right bodies counted as wrong. The asked contract sometimes calls back, for example for
  `balanceOf` of the contract itself. Then the answer came from the skeleton, where that function
  - had another selector, because its name is not known, so the call failed (found by the author of the
    bodies), or
  - had no body, so it returned zero.
- First fix, dropped: translate the selectors of all unnamed functions. That solves the first case only. It
  replaced one difference by another in the same function, and only reading that one showed the second case.
- What works: a small contract at the account sends calls of the tested function to the skeleton and all
  others to the original code, both with `DELEGATECALL`. A verdict then depends on one body.
- Also found: for an address that nobody has, the node's `prestateTracer` lists a `codeHash` of zero if code
  only looked at it. This counted as a change of the state. So bodies that fail earlier than the original,
  with the same result, were wrong, and calls that show nothing counted as right.
- Killed by: a test that replaces more than what it judges.
- Worth retrying: no.
- Evidence: `forwarder` in `py/evm_atlas/abi_calls.py`, `Skeleton` in `py/evm_atlas/behavior_truth.py`
