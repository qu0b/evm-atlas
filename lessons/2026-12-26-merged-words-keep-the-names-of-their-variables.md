# 2026-12-26: a merged word keeps the names of the variables that it was

- Tried: types for variables that only shared code cleans. solc keeps one copy of the code that masks and returns an
  `address`, and the walk behind the storage types tells few states of that code apart. The others were merged, the word
  became unknown, and a variable that is cleaned nowhere else was a `uint256`. Found by the auditor role.
- Scope: `crates/evm-re/src/emit/storage_types.rs`; whole skeletons of 4,482 dev and 4,739 blind contracts (blind by
  totals), judged by the storage layouts of their sources
- Yield: 43 declarations of dev are right now, and none that was right is lost; 11 have no layout, and 2 slots are in
  none. Blind: 52 right, 0 lost, 1 wrong before and after.
- Retry of: no
- Killed by: -
- Worth retrying: no
- Evidence: `tests/shared_types.rs`, `shared_code_that_keeps_a_part_of_a_slot_does_not_write_all_of_it` in
  `tests/storage_types.rs`

## What was learned

1. **Not more states, but less forgetting.** Telling more states apart costs too much. A merged word now lists the
   variables that it was, and what is done to it counts only for those of which nothing else is known. Taking it as
   certain made 4 right types wrong.
2. **Each question that treats "unknown" in a special way has to be asked again for the new kind of unknown.** Shared
   code that writes one part of a slot computes `value | (word & mask)`. With an unknown word, that was unknown as a
   whole. With a named one it became an operation, which looked like a write of the whole slot, and a `uint248` next to
   a `uint8` was lost.
3. **Two judges had called that contract "wrong before and after".** Both kept one declaration for each slot, so the
   second variable of the slot replaced the first one. A script that compares declarations needs the byte as well, and
   should stop if two of them have the same key.
4. **A condition that no program can make fail does not belong in the code.** The first form of the fix also looked for
   the slot itself among the variables of the word. Two programs written for it showed other rules at work, so it is
   gone.
