# 2026-12-28: A body that asks once what the original asks twice

- Tried: showing in `behavior-eval` that a function body asks another contract once and uses the answer twice, where the original code
  asks twice. An audit found such bodies on a branch that is not merged: `if (t.price() >= cost) paid = t.price();` came out like the
  version with one call.
- Scope: `py/evm_atlas/stand_ins.py` and `replay_asked_again`; bodies of eight functions in two builds
  (solc 0.6.12 and 0.8.28) by that branch, and after its repair, on a node.
- Yield: all 10 bodies that ask once instead of twice are noticed. The other 6 stay right, among them one that asks for a balance
  before and after a transfer, and one that asks two different questions. After the repair, none of 8 is wrong. Before this
  step, `behavior-eval` called none of the 10 wrong.
- Retry of: no
- Killed by: -
- **Why nothing showed it before:** a stand-in gave the same answer to the same question, and `STATICCALL`s are left out of what is
  compared, because they change nothing. So both codes agreed in every run. The number of runs says nothing if all of them
  share an assumption about others: here, that a `view` function is a function.
- **What a contract can do in a `STATICCALL`:** it cannot write, but it can measure. Reading a slot costs 2,100 gas, and 100 once it
  has been read in the same transaction (EIP-2929). So it knows whether it was asked before, and no limit on the gas changes that.
- The slot is the hash of the question. With one slot for each function, a body that asks two different questions in another
  order would get other answers, too. Nobody could blame it for that in practice, so only a repeated question changes its answer.
- The second answer is zero, or one in place of a zero. "One more" would not fit where the first one was the largest number of its type
  or a `bytes4`: old compilers ignore the bits that are too many, new ones refuse them, and right bodies would look wrong.
- Limits: a text stays the same. All calls of a group share one transaction, so only the first call that asks a question gets both
  answers. Before Berlin, both readings cost the same, and nothing changes.
- Worth retrying: yes, for answers that depend on what the contract itself has changed in between.
- Evidence: `py/tests/test_stand_ins.py`
