# 2026-12-25: a function with one way through can be written down

- Tried: bodies for functions that only return something or always revert, instead of empty ones for
  all functions. A call with unknown but well-formed arguments is followed from PC 0. It is given up at
  the first jump that depends on something unknown and at the first effect, so that what is left holds
  for all arguments and every state of the chain.
- Scope: `crates/evm-re/src/emit/follow.rs` and `bodies.rs`; 1,431 dev and 1,458 blind holdout
  contracts, 684 generated ones, 12 compiler builds from solc 0.4.26 to 0.8.28.
- Yield: a body for 33.2% of all functions on dev and 32.2% on the holdout, or 57.4% and 55.6% of those
  that are `view` or `pure`. About 4% more CPU time per skeleton.
- How it was checked: every skeleton was compiled, and the original and the compiled skeleton got the
  same random calls in the same random storage, 24 per function (12 if it returns a text). All results
  are equal: 10,586 functions on dev, 10,697 on the holdout, 595 on generated contracts.
- Why arguments are well-formed from the start: if a `uint8` is a word with one unknown byte, the
  checks that solc makes on it compare a word with itself. No rule for any of these checks is needed.
- A text in storage has a branch for its length. Following it for some lengths that cover both ways of
  storing it is enough to tell `name` from "`name` if it is short". One of the lengths must be 0.
- Compare in states that can exist. Random words are mostly no valid texts, and solc before 0.8 does
  not check that, which looked like 493 wrong bodies.
- One body was wrong before the comparison: a byte that is somewhere used as a flag, and here returned
  as a number, was declared `bool` and converted. There is no such conversion now.
- solc's legacy code generator runs out of stack for more than five or six values in one `return`.
  Assigning named results one by one allows about twice as many.
- Not covered: a type that the code does not show (`returns=?`), such as that of a small constant;
  elements of arrays, because the check of the index is a second way; and everything that computes.
- Retry of: -
- Killed by: -
- Worth retrying: no
- Evidence: `work/re-emit-function-bodies`, `tests/emitted_bodies.rs`
