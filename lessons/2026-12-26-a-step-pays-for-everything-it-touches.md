# 2026-12-26: a step pays for everything it touches

- Tried: asking of every loop inside a counted step who pays for it, in the walks of the dispatcher (#332),
  the return types (#351), and the proxies (#336). All of them had budgets and had been run on dozens of
  hostile programs.
- Yield: five costs were free. The numbers are for one contract each.
  - Paths share their memory until one writes to it. The copy was free: 1.3 GB for 1.3 KB of code.
  - A proven selector is checked against everything that its path assumes, and an assumption about a hash
    of the selector takes up to eight operations: 1.5 s for 16 KB.
  - A table of all `JUMPDEST`s was built again for each function and each of three rounds.
  - States were hashed with every step of every hash in them, and again whenever the set of whole states
    grew: 2.2 s for 3 KB.
  - In the return types, words stored at unknown addresses belong to the state of each block, but only the
    other words were counted: more than a minute for 22 KB.
  - The proxy walk had none: 0.04 s at most.
- What works: test the charge and not the time. The same dispatcher keeps all of its functions with little
  memory and runs out of budget with much, on any machine.
- Pitfall: three of the first programs were fast because they did not get there. `ADD` on a selector is a
  comparison and not a hash, a path ended at its first assumption, and a walk returned early because the
  code had no `DELEGATECALL`.
- Pitfall: a charge must leave room for real code. 2,200 comparisons in one chain still have to give 2,200
  functions, which ruled out the first price for checking assumptions.
- Retry of: no
- Worth retrying: yes, for each new walk.
- Evidence: `a_path_pays_for_its_copy_of_the_memory` and `checking_a_long_path_is_paid_for` in
  `crates/evm-re/tests/dispatcher_semantics.rs`
