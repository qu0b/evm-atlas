# 2026-12-25: Tracking more return addresses to resolve more jumps

- Tried: telling RC-CFA contexts apart by the 16 innermost return addresses instead of 8. In solc 0.5
  staking contracts, nested SafeMath calls use up all 8, so two callers share a context and the
  return address of the outer function is lost.
- Scope: `main` plus the open engine PRs; 607 dev contracts, 488 and 233 blind ones, and the 2441 and
  2427 of the active sets.
- Yield: functions with an unresolved jump fell from 215 to 190 on dev. But dev lost 3 custom errors and
  5 storage slots, the holdout an event and 4 slots, and each active set 2 events that were logged on
  chain. Two false mappings on dev disappeared.
- Retry of: no
- Killed by: the losses. The likely cause, not traced: more contexts use up the state budget of the
  whole contract before all of its code is explored.
- Worth retrying: only together with a way to spend fewer states. A jump the engine calls unresolved is
  not evidence of missing results either. A different fix, which learns from `DUP1 ISZERO JUMPI` that the
  copy is zero, removed 50 of the 215 and changed no score on any of these five catalogs.
- Evidence: `corpus/idioms/control-flow/call-result-tested-twice.toml`

Related: on generated Solidity every function with recursion, or with `try` in legacy code, had such a
jump. Outside of these two and of function pointers, 0 of 8268 had one. All selectors were found anyway.
