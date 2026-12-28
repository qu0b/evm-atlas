# 2026-12-25: functions missing from the ABI are not false, and some declared ones are not in the code

- Tried: judge the functions that the ABI does not list by calling the code on an archive node. A selector is known to
  the code if the call takes a jump that no call with an unknown selector takes. Before, `eval` counted every one of
  them as an error of the engine.
- Scope: engine `main` with the open engine pull requests. All functions outside the ABI of 3,845 verified contracts
  (1,903 of the dev split, 1,942 blind), and all functions of 4,740 active contracts without an ABI.
- Yield: no false function in the verified contracts. All 110 outside the ABI on dev and all 67 on the blind split exist, and
  the 3 declared ones that were missed (1 and 2) are not in the code. Without an ABI, 17 of 25,119 blind functions stay
  unconfirmed, and 20 of about 91,000 on dev, in 3 contracts. `main` has unconfirmed ones on verified contracts, mostly `0x00000000`.
- Causes on dev: solc's ABI of a library omits functions that change state or take storage pointers, and proxies compare
  `upgradeToAndCall` or `masterCopy` by hand. One declared function cannot be found by anybody: `claim()` did the same as the
  fallback, so solc dropped the comparison, and the selector is not in the code.
- Yield of the control: 1,526 true functions of 72 dev contracts in all nine compiler groups are confirmed, and none of 3,478
  others: random selectors, neighbours of true ones, and 4-byte constants that the code uses for something else. That
  was with calls by a stranger and by known addresses; the later circumstances were checked on fewer contracts (#342).
- Traps, each of which looked like an engine error at first:
  1. A proxy compares the selector only if its admin calls, a bot only if `tx.origin` is its owner or the caller is on a
     list. Ask as everybody whom the code or its storage names, and with the empty slots filled.
  2. Calls that share a transaction share transient storage, so a lock that the first one sets stops the others.
  3. Addresses must be read from the code as they are. A helper that drops trailing zero bits, right for hashes, loses
     half of them.
  4. Unknown selectors have to take the same way through a binary search. Those above a selector are not enough.
- Retry of: no
- Killed by: -
- Worth retrying: no. An unconfirmed function is not proved false: one contract answers callbacks only in the middle of its
  own transaction, and another serves ranges of selectors, for which any member is reported.
- Evidence: #342; `py/evm_atlas/dispatch_truth.py`; `py/tests/test_dispatch_truth.py`
