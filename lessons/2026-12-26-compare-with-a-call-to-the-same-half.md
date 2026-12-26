# Compare with a call that goes to the same half

A selector that source code tests (`msg.sig == a` in a fallback) is found by running two calls, one with it and
one with a selector that matches nothing. The function begins at the first block that only the first call enters.

solc searches for the selector in halves if a contract has more than about four functions. The call that matches
nothing always used the same selector, so for candidates in the other half the first different block was the
dispatcher itself. Of 32 builds of a contract with `msg.sig == a || msg.sig == b` (solc 0.6.12 to 0.8.28), 18
reported a `view` function that rejects value as `payable`. No score showed it: only the entry of a listed function
is wrong, and hardly any verified ABI lists such functions.

- `tests/dispatcher_execution.rs` found it: random dispatchers, and an interpreter that calls every constant.
- Three more faults of the same kind: selector 0 that is compared as `selector ^ 0` was missed, a call without data
  that gets into function `0x00000000` did not count as accepted, and one that is still open, see below.
- The first two versions of the fix lost 20 of 33 functions of one mainnet contract, because the right comparison
  has to follow each function further. Now the old answers are made first, and a second pass with its own budget
  only improves them. Compare the number of functions, not only the entries that a fix is about.
- Most of the first disagreements were faults of the checker. Turn on one feature of the generator at a time.

Open: `if (x) emit E(); if (msg.sig == a) return;` can be reported as `view` or `pure`, because only the shortest
path to a function counts for what a call does before it. Following all paths costs too much.
