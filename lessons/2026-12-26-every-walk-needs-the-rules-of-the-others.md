# 2026-12-26: a rule that the engine follows everywhere was missing in one walk

- Tried: asking each walk of the engine how it treats an `immutable`, after #352 found variables that hide behind one (re-core stream)
- Scope: the walk of #348 that decides what counts as code; 4,246 dev and 2,001 generated contracts, and a small contract compiled in four ways
- Yield: one fault. Since #330 an immutable decides no branch, because the constructor chose its value and the source has both sides. This walk read it as a number. Behind a branch on an immutable `false`, a function that returns to its caller lost the code after the call, and what it does with storage was not reported
- Retry of: 2026-12-26-check-where-the-rule-can-fail
- Killed by: the first version, not the idea. It called such a value unknown, so a jump to one that is no `JUMPDEST` could land anywhere, and all data came back. An older test with random programs noticed, and no report of 10,755 contracts did. The value is known as a target and open as a condition
- Worth retrying: yes, whenever one walk learns a rule. The checks against executed code could not show this: in the deployed copy the hidden code never runs. No report of the dev or generated contracts changes either, because static edges are kept anyway, and mostly the walk is skipped. What shows it is an invariant: the blocks that count must be the same whatever value the constructor writes
- Evidence: `code_behind_a_branch_on_an_immutable_is_kept` in `crates/evm-re/tests/appended_data.rs`, which fails for one of four builds without the fix
