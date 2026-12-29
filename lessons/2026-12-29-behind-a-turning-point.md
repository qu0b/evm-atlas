# 2026-12-29: What code does behind a size at which something turns was never seen

- Tried: show with a few calls that a body is right for a text of any length in storage, and for an answer of any size
  of another contract. Three calls tell where a comparison turns, and the sizes around it were tried.
- Scope: `crates/evm-re/src/emit/lengths.rs`, `emit/layout.rs`, `emit/bodies.rs`
- Yield: 74 of 90 functions that do something else for a long text or a large answer had a body without it (15 functions
  in six builds), now none of them has one. The 30 twins keep theirs.
- Retry of: 2026-12-26-ask-the-code-which-lengths-matter.md
- Killed by: -
- Worth retrying: functions that do ask for the length of a text, such as a limit with a message of its own. They have no
  body now
- Evidence: `tests/hidden_turns.rs`, each condition met by a call in go-ethereum's `evm`

## What was learned

1. **Trying both sides of a turning point says nothing about what is behind it.** `if (length > 1000) { if (length > 2000)
   .. }` ends the same way for 999, 1,000, and 1,001 bytes. The second comparison exists only on a way that no sample
   takes. For a proof, either nothing turns, or each side needs samples of its own.
2. **A review can be right about the place and wrong about the example.** `gt(sub(1000, length), 2000)` never had a wrong
   body, because the subtraction turns by itself. Answering only that would have left 74 wrong bodies.
3. **Three points on a line do not make a line.** `length ^ 1000` is 968, 904, and 840 for 32, 96, and 160 bytes. The half
   of the length leaves the rest 16 for all three, and 0 for 64. A quotient is 0, 1, and 2 for 1, 16, and 31 bytes, and
   not a line in between. Each operation needs a reason why its result grows evenly, for all sizes and not for the three.
4. **A number that has left its range is another number.** Below zero it is a large one, above a mask it is a small one.
   So a line has to stay in its range from the shortest to the longest size, or nothing follows from it.
5. **Marks are the better proof where they work.** The size of an answer is a choice like the length of an argument. With a
   mark of its own it needs no rule for turning points at all. Loops over the words of a text still need the lines.
6. **A random test finds the shapes that it knows.** Random expressions around a size found none of this in 528 functions.
   A generator that writes the shapes above with random constants found it in nearly every function.
