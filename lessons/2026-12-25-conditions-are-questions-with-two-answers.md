# 2026-12-25: a jump on something unknown is a question with two answers

- Tried: bodies for functions that choose what to return, such as `ownerOf`, `supportsInterface`, and
  `hasRole`. Until now a call was given up at the first jump that depends on something unknown. Now it
  goes on in both directions, and the question becomes `require`, `if`, `||`, or `&&` in the body.
- Scope: `crates/evm-re/src/emit/follow.rs` and `bodies.rs`; dev, blind holdout, active dev, and
  generated contracts, and 12 builds from solc 0.4.26 to 0.8.28.
- Yield: 498 more functions with a body on dev (33.2% -> 34.5% of all) and 391 on the holdout (32.4% ->
  33.4%). None was lost or changed. All of them give the same results as the original code. 5% more CPU
  time per skeleton.
- What makes it work: all ways to ask the same (`x`, `!!x`, `0 < x`, `x < 1`) lead to one question. A
  later jump on it takes the known side, and values computed from it before are replaced. Without that,
  one `require` splits the call again at each use.
- Random calls prove little here: with them alone, most conditions only ever go one way. The words that
  the original code compares show what to put into arguments and storage. With that, 266 of 266 planted
  errors that change something were noticed in the fixture, and 494 of 525 on dev. The others there
  are mostly `<` for `<=` in `min(a, b)`, or need another block time.
- That comparison found two mistakes. A function with named results went on after the `if`,
  because assigning a result does not leave it. And `Error(string)` from assembly may lack the zeros
  behind the text, which `revert("...")` always writes.
- Limit: 16 questions per call. A loop asks a new one in each round, so it ends there too.
- Not covered: conditions on something computed (`total % 2 == 1`), custom errors, and panics.
- Retry of: -
- Killed by: -
- Worth retrying: no
- Evidence: `work/re-emit-function-bodies`, `tests/emitted_bodies.rs`
