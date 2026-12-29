# 2026-12-29: a share of the visits is not a share of the work

- Tried: `revert(0, 0)`, `INVALID`, and the two blocks of `Panic(0x11)` end the call whatever ran before them, but the exploration in `cfa/` visits them
  again for each stack that leads there. In 47 larger contracts of the dev set, these are 68,364 of 612,850 visits (11 %), and 2,624 would do. So a state that enters
  such a block forgot its stack, its memory, and its function
- Scope: `crates/evm-re/src/cfa/` (a prototype outside of the repository)
- Yield: none. 4 to 5 % fewer states, but 1 % more instructions (five contracts each: 122.1M to 123.3M, 270.5M to 273.2M). In 791 contracts, among them the 48 largest of the dev
  set, the slots, the writes to unknown slots, and the events are the same as before. Two of them do not reach the limit of 24,000 states any more
- Retry of: no
- Killed by: the count of instructions
- Worth retrying: no
- Evidence: -
- **These visits are cheap.** The blocks have a few instructions and lead nowhere, while the work lies in the keys and joins of the others. Finding out which blocks are such endings
  cost more than it saved, also when only blocks were looked at whose last instruction allows it.
- **The states that this frees show nothing new.** A contract at the limit spends them on more stacks of the same functions.
- So measure what a visit costs before you count visits, and ask of a limit what is found behind it.
