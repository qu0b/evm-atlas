# 2026-12-25: Running both codes refutes a source, but does not prove it

- Tried: how well tier T2 (compare executions with `revm`) would work, with a prototype outside the repository (store-cli). It runs original and candidate on the same random calls, arguments, and storage, answers external calls alike, and compares success, returned data, logs, storage writes, and calls. Half of the calls come through another contract.
- Scope: 139 Solidity contracts from an off-git mainnet dev catalog, 40 random sequences of three calls per function, `revm` 43.0.3. No holdout data.
- Yield: a source that lists the selectors and does nothing was refused for all 137 contracts that completed at least one of the calls. The same source compiled with other optimizer settings or via IR was accepted in 162 of 170 cases. But 132 of 349 sources with one small edit (`<` to `<=`, a removed `require`, another constant) were accepted too. Some of these edits change nothing that can be seen; how many was not determined.
- What limits it is code that never runs. The calls reached 66 percent of the branch directions. Where less than half was reached, 32 of 37 edits were missed; above 80 percent, 28 of 114.
- Killed by: more calls and better calls did not help much. Ten times as many calls found 17 of 89 edits missed before. Choosing calls by the coverage they add, with values that the contract compares against, reached 10,174 instead of 10,094 of 15,132 branch directions and found no more edits.
- The 8 refused cases are 5 contracts. Two return compiled code, which depends on the settings. In the first difference of the other three, both calls fail with different error data; the cause was not traced.
- Worth retrying: with calls and state of real transactions, which was not tried. A T2 built this way should mean "not refuted", state the share of code that ran, and give no tier if no call succeeded.
- Cost: `revm` without default features adds about 118 package names to `Cargo.lock`. That is a decision for the owner of the lockfile, so nothing was added.
- Watch out: calling only directly makes `msg.sender` and `tx.origin` the same, and all 4 such edits in the first run looked right.
