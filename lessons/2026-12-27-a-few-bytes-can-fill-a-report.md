# 2026-12-27: a few bytes can fill a report

- Tried: one loop of 21 to 55 bytes for each list that a report has. Each turn adds 1 to a number and uses it as a selector, topic, error, slot, or address (re-core stream)
- Scope: 105 programs on `main`, on a local merge of all open PRs, and on #336 alone, with other steps (doubling, hashing) and with an exit in the loop
- Yield: one list grew without a limit of its own, the `targets` of a proxy (#336). 18 bytes gave a report of 494 KB and a skeleton of 488 KB, since the walk follows a loop for 100,000 steps and lists each address that a `DELEGATECALL` gets. Everything else stays at 2 KB, because other walks join the states of a loop after a few turns. With a limit of 64 per kind of call, and `targets_incomplete` behind it, at most 10 KB. The 86 dev proxies have one or two targets
- Why the existing limits did not show it: the steps, the memory, and the time were bounded, and 1 MB is far below the 8 MiB that a contract of 24 KB may print. But a contract of 18 bytes costs next to nothing, so a limit on output has to look at small code as well
- Retry of: no
- Killed by: nothing
- Two of my own programs said that all is well at first: they called addresses below 65,536, which count as precompiles, so the list stayed empty. Look at what a program gets into the list before trusting its size
- My mistake: I first wrote that the commit of that morning had caused it. Only one form was new, any `DELEGATECALL` in a loop had done it since the list exists
- Worth retrying: yes, for each new list in the report, with the test `a_loop_of_a_few_bytes_does_not_fill_a_report`
