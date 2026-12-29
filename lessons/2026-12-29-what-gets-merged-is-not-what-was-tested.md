# 2026-12-29: what gets merged is not what was tested

- Tried: the whole gate on `main` with the 28 open pull requests and nothing else, re-core. Every merge that had been tested before also contained up to 13
  branches without a pull request, and those are not what lands
- Scope: all steps of `scripts/check.sh`, the CPU times that the tests of `evm-re` compare with a limit, and the CI logs of the 28 pull requests
- Yield: every step passes but one, with 1,963 Rust and 2,124 Python tests. The one is hygiene: three commits of Dependabot have an email address that the rule does not allow, and they are red on GitHub
  for the same reason. So nothing that waits breaks anything else that waits
- Retry of: no
- Killed by: -
- Worth retrying: yes, whenever many pull requests wait at once
- Evidence: the pull requests as of 14:27Z, six of them with the commits that were still in their own gates
- **One gate stands for every order.** Eight random orders, merged with `git merge-tree --write-tree` and `git commit-tree`, had no conflict and ended with the same tree. That takes 30 s and
  needs no worktree. It says nothing about the states in between: a pull request that repairs a test still has to land before the ones that need it.
- **A gate stands for the commits that it ran on.** Three hours later, three of the 28 pull requests had newer commits. `git merge-base --is-ancestor HEAD TESTED` for each head tells that in a second, before
  anybody calls the merge safe. Only what is new has to be merged on top and tested again.
- **The time of the CI job adds up, although each pull request looks harmless.** The job may take 30 minutes. `main` needs 9 for its tests, and all 28 together 14 to 16 on the same runner, 21 on
  the slowest one. The logs of the single runs show that in a minute: take the times of each test program, divide them by the speed of the runner (the median ratio of the programs that
  `main` has as well), and add them up.
- **A green run says nothing about the room that a time limit has left.** On the merge, 14 of 15 programs of `analysis_time.rs` and all other timed tests keep at least 1.7 times their time. The one that does
  not is `source_selectors`: 4.1 of 5 s in a run that was green, because two pull requests gave it a quarter more to do and the runner was 1.3 times as slow. Compare the slowest run in the logs with the limit.
- **Put both engines into one binary to compare their speed on a busy host.** Each program runs through one and then the other, so the load hits both alike.
