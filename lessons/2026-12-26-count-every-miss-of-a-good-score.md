# 2026-12-26: Giving a cause to every event and error that is still missed

- Tried: listing all declared events and errors of 2,366 dev contracts that the merged engine misses although
  their constant is in the code, and reading the code that leads to each group.
- Scope: 67 items in 19 contracts.
- Yield:

| cause | contracts | items | a miss? |
|---|---|---|---|
| variables that via-IR moved to memory, one of which holds 0 and is used as an address: idiom `scratch-pointer-in-spilled-memory` | 3 | 20 | yes |
| the search runs out of states | 5 | 17 | yes, not traced further |
| code that nothing leads to | 1 | 10 | no |
| selectors that are encoded into data and not thrown there | 3 | 8 | no |
| two selectors packed in one constant: idiom `one-of-two-packed-selectors` | 2 | 6 | yes |
| constants in the creation code of other contracts | 4 | 5 | no |
| not traced | 1 | 1 | ? |

- What a fix gains, offered to the owner of the engine code: errors +26 on dev (all of the two
  idioms), +29 on the blind set, all declared, none lost. In code that ran in recent blocks +64 on dev; 62 of these are in the ABIs that Sourcify
  has of the same contracts, and the other two have names that a widely used library declares.
- Why nothing had shown this before: one of the two idioms was on record without a generated contract that
  has it, so the generated scores said 1.0. `--rare-settings` writes it now: recall of errors on an unseen seed is
  .83 without the fix and 1.0 with it.
- Killed by: -
- Worth retrying: yes, after each larger engine change. With so few misses left, reading all of them takes less
  time than guessing which mechanism is common.
- Traps:
  - `attainable_recall` cannot reach 1.0. A constant that is only encoded into data still counts.
  - An idiom on record is not covered until something generated or scored contains it.
