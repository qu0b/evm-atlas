# 2026-12-26: Group wrong answers by contract before looking for their causes

- Tried: read the commonest wrong types of all contracts together, as `bytes -> uint256[]` or `uint256 -> bool`. The largest groups were
  explained, and the small ones passed for noise.
- Scope: 330 dev contracts compiled again with Solar 0.3.0 and 404 with 0.3.1, 963 with drawn settings of solc 0.4 to 0.8.
- What it showed: 57 of the 71 return types with a wrong shape were in 5 contracts, and there **every function had the same type**, such as
  `string` for `balanceOf`. One cause per contract, not one per function.
- The cause: Solar reads the selector with `calldataload(returndatasize())` before Shanghai. The walk did not see that, decided no
  comparison, and went through all functions for each of them. It then used the rule "one result that is understood is enough",
  which only holds if every path belongs to the function.
- The fix has two parts, and the second one matters more. `RETURNDATASIZE` is zero before the first call. And a path that returns without
  having read the selector proves nothing, so the next unknown way to read it costs types instead of inventing them.
- **Most contracts with the same code start gave no types at all, and that hid the fault.** Right return types on Solar 0.3.1 went from
  2,252 to 3,805 of 6,915. A missing answer deserves the same question as a wrong one: why here?
- My own earlier patch for Solar made three more contracts fail like this, and its totals still looked better than before.
- `compile-rate` counts such contracts now (`returns.mostly_wrong_contracts`), which is safe to publish for a holdout too. Solar
  0.3.1: 26 of 404 before any patch, 5 with my first one, 0 with both parts of the fix.
- 963 contracts of solc with other settings: no declared type changes, and no slot, event, or function is lost.
- Retry of: 2026-12-26-real-sources-under-other-settings
- Killed by: -
- Worth retrying: no
- Evidence: `corpus/idioms/dispatch/returndatasize-as-zero.toml`, `corpus/idioms/abi/text-length-rounded-before-the-offset.toml`
