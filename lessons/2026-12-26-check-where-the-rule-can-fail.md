# 2026-12-26: Compare with real executions where the rule can fail, not where it cannot

- Tried: comparing the blocks that `runnable_cfg` leaves out with what mainnet runs, again at 29ed1ca. The last
  comparison was made before the walk over the stack was changed.
- Scope: `runnable_cfg` in `crates/evm-re/src/lib.rs`, #348.
- Yield: 0 hidden.
  - 385,220 jumps of traced calls to 4,855 contracts. Nearly all of these contracts lose blocks, but most lose
    only the bytes behind the last instruction, and no jump can show anything there. 530 lose a `JUMPDEST`.
  - The walk had no say in most of them, because code that names each `JUMPDEST` is kept without it. With this
    shortcut switched off, 1,270 lose a `JUMPDEST`. Still 0.
  - Of the 294 dev contracts that lose a `JUMPDEST`, only 6 were among the traced ones. The other 288 were called on
    an archive node, each function with likely and random arguments: 48,405 jumps.
  - An interpreter with random storage ran all 1,973 contracts that lose a `JUMPDEST` with the shortcut off, 0.67
    million times, and half of them another 1.46 million times. It got to 56 to 66% of the instructions.
  - Control: if the walk forgets some of the places where a jump lands, 1,909 of the traced contracts show it.
- Dropped: a test in CI with compiled contracts that hold no data, and a `JUMPDEST` behind them that nothing names,
  so that the walk has to decide. It passed. Of 15 planted faults, the older tests notice 13 and the new one 7,
  all of which the older ones notice too. The fixture had 36 KB.
- The mistake on the way: a second round of calls got through 175 contracts, and the first round had called 169 of
  them already. It printed no error. Only counting distinct contracts over both rounds showed it.
- Retry of: 2026-12-25-data-is-not-code.md
- Killed by: -
- Worth retrying: yes, after each change of the walk. Count first in how many cases the rule does anything.
- Evidence: the table of checks in #348.
