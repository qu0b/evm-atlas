# 2026-12-26: Code that nothing calls is no truth

- Tried: take every instruction that a source map lists as something the contract can do (`code` in `eval`).
- Scope: 3,050 dev and 3,215 blind contracts with a source map; 460 generated contracts of solc and Solar.
- Result: wrong in few cases, and always against the better engine. solc leaves functions in the code that no other
  code calls. An engine that follows jumps does not report their calls, and was charged with a miss.
- Now: an operation is undecided if it only occurs behind addresses that no code pushes. 1 of 4,245 operations on dev
  and 4 of 4,399 on blind. It is not "absent": the constructor can store a pointer to such a function, and the runtime
  code does not show that.
- The first version applied to Solar as well, and 22 of 156 operations there silently stopped being judged. Solar takes
  addresses from tables in the data. Reading those tables left 14, because it also packs addresses into one constant
  and computes them from an index. So the rule is for solc only. **Count how much a new exception takes away on each
  compiler, not only that the scores look right.**
- The opposite case: a generated contract showed a `CALL` that its code does not have. The hash in the metadata of
  a contract that it embeds started with `0x5b`, a `JUMPDEST`, and `0xf1` followed. Truth was right there, and the engine
  is as well since it keeps only the blocks where jumps land.
- Retry of: -
- Killed by: -
- Worth retrying: no
- Evidence: `py/tests/test_code_truth.py`
