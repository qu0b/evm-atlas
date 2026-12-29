# 2026-12-29: to know where old Vyper keeps its return addresses changes no report

- Tried: teaching the walk that tells code from data (`gets_to`) how internal functions of Vyper 0.1.0b16 to 0.2.16
  return. They keep the address at a fixed place in memory (`PUSH slot; MLOAD; JUMP`). The walk gives up there, and then
  everything counts as code. re-core
- Scope: the 116 of 5,365 dev contracts where the walk gives up, 114 of them because of this, and 82 of 83,477 random
  codes of mainnet
- Yield: 0 reports that would say something else
- Retry of: no
- Killed by: there is next to no data and no dead code in these contracts, see below
- Worth retrying: no. That everything counts as code is right for them
- Evidence: the numbers below, from prototypes on `work/re-core-dense-tables`

| What the walk assumes | Followed, of 116 | Blocks that no longer count as code |
|---|---|---|
| nothing: a write to an address that is not known can change the slot | 16 | 8, in 4 contracts, 16 bytes in all |
| such a write never changes the slot, which is wrong | 68 | 3,144, in 32 contracts |

- **Most of the 3,144 blocks do run.** In 7 of the 9 contracts that lose the most, executions enter blocks that the walk
  leaves out, and the other two are from the same template. Before a call, old Vyper saves its variables on the stack,
  the return address among them, and afterwards it writes them back in a loop, to an address that is not known.
- **What is left is `JUMPDEST; STOP` and `if False`.** Two places held more, one of them an event, and with 8,000 calls
  each, executions enter both. So none of the rest is an event, a function, or a variable that a report names.
- **The content of the slot belongs to the state of the walk.** One set of addresses per slot for the whole contract does
  not work, because other functions keep other variables there.
- **Ask for the upper limit first.** A rule that assumes too much is quick to write and says how much a sound one can gain
  at most. It has to run against executions as well, or its gain looks real: 3,144 blocks sounded like a reason to go on.
