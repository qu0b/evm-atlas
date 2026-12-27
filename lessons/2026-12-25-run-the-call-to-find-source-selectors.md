# 2026-12-25: run the call to find selectors that source code tests

- Tried: finding selectors tested outside the compiler's dispatcher, such as `msg.sig == X` in a
  fallback. The dispatcher walk collects every constant compared with the selector. Each one is then
  decided by running the call and a call with an unmatched selector: it is a function if it can
  succeed after doing something that the unmatched call never does.
- Scope: `crates/evm-re/src/selector/**`; 607 dev and 488 blind holdout verified contracts, 2441 and
  2427 contracts active in random blocks, and 80 runtimes from solc 0.4.26 to 0.8.28.
- Yield: the admin functions of transparent proxies, token receiver callbacks, Safe's `masterCopy()`,
  and hand-written dispatchers. No function or label was lost.
- Notes for the next change here:
  - One branch rarely proves such a match. `A || B` joins two tests, and `require(msg.sig != A)` or
    `A || msg.sender == owner` names a constant that is not a function. Running the call decides all
    of them with one rule.
  - The selector may not be in the code. solc 0.8.28 via-IR compiles `msg.sig == C` to
    `msg.sig + (-C)`, and all versions drop trailing zero bits of `C`. Searching for the constant
    is not a valid check of recall.
  - `msg.sig` is zero if there is no calldata. Model a call with a selector as at least four bytes,
    or `receive()` turns into a function `0x00000000`.
  - A state change does not end the dispatcher: some contracts take a lock first.
  - ABI precision falls slightly, because the ABI omits these functions. Execute them before calling
    a new selector false.
- Not covered: a selector that only picks a value for code shared with unmatched calls, and callbacks
  whose expected selector is read from storage.
- Retry of: 2026-12-25-dispatchers-need-evaluation-not-patterns.md
- Killed by: -
- Worth retrying: no
- Evidence: branch `work/re-emit-semantic-dispatcher`
