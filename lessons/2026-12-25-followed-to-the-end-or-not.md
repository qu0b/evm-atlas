# 2026-12-25: an analysis must say whether it finished

- Tried: label a function `view` or `pure` from the blocks that a bounded exploration reached, and patch the cases where it had stopped early (`re-emit`, #332). Each patch inferred the stop from the result: a block without a reached successor, as many blocks as states, an unresolved jump. After each patch a review or a test found another way to stop.
- Scope: mutability of every function in 6747 mainnet and generated contracts, checked against ABIs and against what the functions did on chain.
- Yield: follow every path with a merging walk that returns nothing if it could not finish. About 96% of the dev functions finish, and then the label needs no caution. For the rest, every address that the function wrote counts as a possible jump target. Functions seen writing on chain but labelled `view` or `pure`: 19 -> 0 of 2674 on dev, 20 -> 0 of 2538 on the holdout.
- Retry of: [`2026-12-25-what-a-cut-off-walk-can-still-do.md`](2026-12-25-what-a-cut-off-walk-can-still-do.md)
- Killed by: "every jump that was seen is resolved" does not mean that every state was seen. Ten nested helpers that each call the next one twice were enough to lose a write without any sign.
- Also dropped: counting every written address in all functions. Numbers such as `10000` equal a `JUMPDEST` address by chance, which broke 33 correct dev labels and fixed 1.
- Watch out for: constants that deployment fills in. Taken at face value they prove that this copy never runs a branch, which is true, but the label describes the function and not one deployment.
- Worth retrying: no
- Evidence: `crates/evm-re/tests/function_bodies.rs`, #332
