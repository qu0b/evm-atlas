# 2026-12-25: random calls agree with wrong function bodies, real calls do not

- Tried: judge emitted function bodies by running them in place of the original code on an archive node
  (`debug_traceCall` with `stateOverrides`), with calls from traced blocks, and compare the result, the logs, and all
  changes of the state. No local EVM and no ABI are needed.
- Scope: 10,259 called functions of 7,059 contracts, 3,676 of the dev split and 3,383 of the blind one. Engine: `main`
  with the open engine pull requests and `work/re-emit-function-bodies` at 5d2e293.
- Yield: 1,583 of these functions have a body that could be judged, and 16 of them are wrong (dev 10 of 808, blind
  6 of 775). Random calls to 21,283 bodies in verified contracts, from the same emitter, had found none.
- Cause, all 10 on dev: `CALLDATASIZE` was taken for the size of the arguments in the signature. A selector stands
  for many signatures. If one with too few parameters is chosen, all calls that seem well-formed are refused, and
  the body becomes `revert();`. Random calls are built from the same wrong signature, so they are refused as well.
  Other callers append data on purpose. A body has to hold for any data behind the arguments: requiring this removes
  all 10 and keeps all 798 right ones.
- Yield of the control: 400 random functions against their own code never differ. Of the 366 that do something, a
  function that returns 0 and one that reverts are both noticed 366 times.
- Two traps in the harness: code compiled for the newest EVM fails at its first `PUSH0` in old blocks, which looked
  like 113 wrong bodies, and solc lists no contracts if it is only asked for the syntax tree.
- Retry of: no
- Killed by: -
- Worth retrying: yes, for each new kind of body. Take the test inputs from somewhere other than the assumption that
  is tested.
- Evidence: #342; `py/evm_atlas/behavior_truth.py`; `py/tests/test_behavior_truth.py`
