# 2026-12-30: write the program for the guard, and rebuild a program before you change it

- Tried: programs that need the guards of the engine against numbers that do not fit (`checked_add`, `saturating_sub`, ..)
  and against divisions by zero. First a systematic search next to the random one of `changed_programs.rs`: one number or
  operation of a compiled program changes at a time, at every place. Then programs written by hand. re-core
- Scope: 262 guarded operations in 252 lines, on `main` merged with all 28 open PRs, overflow checks on; 1,593 compiled
  programs of up to 1,024 bytes, 360,651 single changes, of which about 10,000 were tried
- Yield: no panic in the engine, one fault in `changed_programs.rs`, and `numbers_near_the_end.rs`
- Retry of: no; `2026-12-28-change-compiled-programs-instead-of-bytes` has the random search
- Killed by: -
- Worth retrying: yes, the systematic search with the repaired harness, on the few programs that have a new rule in them
- Evidence: `crates/evm-re/tests/numbers_near_the_end.rs`, `a_program_that_nobody_changes_stays_the_same`

| One minute each, before the repair | Programs | Lines whose guard is needed |
|---|---|---|
| several random changes | 2,690 | 98 of 252 |
| one number, at every place | 4,515 | 71 |
| one operation, at every place | 5,753 | 62 |
| all three | 12,958 | 107 |

- **A real fault that a search does not find is a question about the search.** Another role had made a rule for code of Solar
  that divides by a number of the contract, and had found that with single changes. My search went through all 11,376 of
  them on the programs that came with the rule, and found nothing. With every number set to zero in the bytes themselves, 3
  of 872 programs panic.
- **The harness changed the programs before it changed anything.** It wrote every jump target as a `PUSH2`. Solar writes short
  ones, and with the others the engine does not take the code for Solar's. Of 1,601 fixtures, 27 got other parameter types
  or fewer functions that way, 23 of them code of Solar. Now a program that nobody changes comes back byte for byte, a test
  demands that, and none of the 1,601 differs. The same search over the same 11,376 changes finds the fault now.
- **My first two explanations were wrong,** each plausible enough for this file: that single changes are worth less than
  random ones, and that I had skipped the place because its instructions occur elsewhere as well. A direct try took a
  minute each time.
- **A guard says which number it is afraid of, so nobody has to search for it.** `lib.rs` has 18 operations in that merge
  that a number in the code can push out of their range. The searches needed 8 of them. 47 programs of 82 bytes, one row
  each, need all 18, and all 25 in the `lib.rs` of `main`, in one second.
- **Exchange each guard for the plain operator, and count which tests fail.** My first 44 programs looked complete and missed
  7 of the 25: they added a number to what they had loaded, and `main` only knows a table if the jump goes to the entry
  itself.
- **Say where such a program really jumps, and let an EVM check that.** That it does not panic is the weaker half. The same rows
  show that no block that runs counts as data.
