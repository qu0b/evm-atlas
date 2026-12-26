# 2026-12-26: A known selector does not prove the arguments

- Tried: run the function bodies of skeletons with calls that 126 traced blocks really made.
- Scope: 2,441 dev and 2,426 blind active contracts with code, verified or not; the merge of all open PRs with bodies
  that call other contracts.
- Result: 2,490 bodies do the same as the original, one on dev and one on blind did not. The one on dev is `callBytes(bytes)`
  with the body `return;`, in a router with 62 blocks behind that selector.
- The body is right. For any well encoded `bytes` the original returns at once, whatever they contain. Its callers send
  packed data instead, which the declared function has to refuse. The name comes from a signature list, and the contract
  reuses its selector.
- Now: a call is a `misfit` if its data cannot be read as the declared parameters and the skeleton refuses it without a
  reason. The function is judged by its other calls. A misfit is listed, because a wrong inferred type looks the same.
- **Test the claim that the skeleton makes before calling it wrong**: here five encoded arguments settled it.
- Retry of: -
- Killed by: -
- Worth retrying: no
- Evidence: `py/tests/test_behavior_truth.py`
