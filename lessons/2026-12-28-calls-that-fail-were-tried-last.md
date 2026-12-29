# 2026-12-28: Calls that fail were tried last, so hardly ever

- Tried: finding out what the made-up calls of `behavior-eval` never reach in real functions, before adding more ways to solve
  conditions. Each branch of which all calls took the same way was listed with the formula of what it tests, and sorted by cause.
- Scope: 71 functions of random dev contracts, all rounds of `replay_steered`, the original code only.
- **Yield:** the largest cause that is no dispatcher or decoder needed no better formula. Of 47 places that ask whether a call has
  succeeded, 42 only saw one answer, and 19 of 22 functions that ask others had a call that never fails. So a body that ignores a
  failed call looked right. With a step for it, 19 of 36 such places in 91 other functions are seen both ways, 5 before, for 6 more
  rounds in each function that asks others. All 25 right bodies of real contracts are still called right.
- Retry of: 2026-12-28-conditions-on-computed-numbers (what is still unseen there)
- Why it happened: a refused call was among the tries from the start, but with the lowest rank, behind three kinds of answers and all
  comparisons. The tests had small functions, in which every try gets its turn. A large function has used up its 14 rounds before.
- What helped: a step of its own behind the usual rounds, like the one for questions that are asked again. It starts from the state in
  which the function did the most, and one kind of question fails at a time, so what the others lead to stays reachable.
- **A limit on rounds is also a list of what is never tried.** Whatever has the lowest rank needs a budget of its own, or a test with a
  function that is large enough to use up all rounds.
- Traps:
  - My first version left out the caller, as no stand-in is there. But whoever calls can refuse ether, which is what
    `payable(msg.sender).transfer(..)` asks.
  - The first list of branches had "lost" ones that were no such thing: the node had refused the request that counts them. A measurement has to
    wait and ask again, or to say what it did not get.
- Evidence: `replay_failing` in `py/evm_atlas/behavior_truth.py`, `failing` in `py/evm_atlas/stand_ins.py`
