# 2026-12-25: Running both codes refutes a source, but does not prove it

- Tried: how well tier T2 (compare executions with `revm`) would work, with a prototype outside the repository (store-cli). It runs original and candidate on the same random calls, arguments, and storage, answers external calls alike, and compares success, returned data, logs, storage writes, and calls. Half of the calls come through another contract.
- Scope: 139 Solidity contracts from an off-git mainnet dev catalog, 40 random sequences of three calls per function, `revm` 43.0.3. No holdout data.
- Yield: a source that lists the selectors and does nothing was refused for all 137 contracts that completed at least one of the calls. The same source compiled with other optimizer settings or via IR was accepted in 162 of 170 cases. But 132 of 349 sources with one small edit (`<` to `<=`, a removed `require`, another constant) were accepted too. Some of these edits change nothing that can be seen; how many was not determined.
- What limits it is code that never runs. The calls reached 66 percent of the branch directions. Where less than half was reached, 32 of 37 edits were missed; above 80 percent, 28 of 114.
- Killed by: more calls and better calls did not help much. Ten times as many calls found 17 of 89 edits missed before. Choosing calls by the coverage they add, with values that the contract compares against, reached 10,174 instead of 10,094 of 15,132 branch directions and found no more edits.
- The 8 refused cases are 5 contracts. Two return compiled code, which depends on the settings. In the first difference of the other three, both calls fail with different error data; the cause was not traced.
- Real transactions find other edits than random calls, but soon stop finding more. Whole mainnet transactions were replayed on their real state, once with the code from the chain and once with the candidate at the same address. As a control, all 1,618 replays with the code from the chain gave the logs, status, and gas of the receipt. Compared on the 82 of the 139 contracts for which such transactions were found:

  | Calls | Branch directions reached | Edits noticed, of 209 |
  |---|---|---|
  | random | 67% | 128 |
  | random, two seeds | 69% | 133 |
  | up to 12 real transactions per contract | 23% | 71 |
  | up to 30 real transactions per contract | 24% | 74 |
  | random calls on the real state | 54% | 90 |
  | random, and up to 12 real | 72% | 147 |
  | random, and up to 30 real | 72% | 150 |
  | all of these together | 74% | 156 |

- Correct recompilations were refused in 6 of 96 cases with all methods together. In the replays, 5 were refused at first. Two of these only because `GAS` depends on the compiler settings; when both codes read the same falling numbers instead, they pass and no edit is lost. The other 3 are 2 contracts whose behavior does depend on the settings: one returns a `CREATE2` address made from compiled code, one passes a memory pointer to itself.
- Limits: the transactions were found through logs, so calls without an event are rare among them, and contracts without events are missing. Of the 53 edits that nothing noticed, at least 12 did run. Three of those turn a check for `address(0)` into one for `address(1)`.
- Calls aimed at the difference did not help either. A verifier has both codes, so arguments and storage can be taken from their literals and the values next to them, with those that only one code has more often. Of 81 edits that random calls had missed, 40 such calls per function noticed 2, and 40 ordinary ones noticed 1.
- For a T2: use random calls and about 12 real transactions per contract, with the same numbers for `GAS`. It should mean "not refuted", state the share of code that ran, and give no tier if no call succeeded.
- Cost: `revm` without default features adds about 118 package names to `Cargo.lock`. That is a decision for the owner of the lockfile, so nothing was added.
- Watch out: `cargo build | grep` hides a failed build, and the previous binary then gives plausible numbers. Calling only directly makes `msg.sender` and `tx.origin` the same, and all 4 such edits in the first run looked right.
