# 2026-12-26: Bodies were wrong for sizes that nobody tried

- Tried: make "a body does what the code does for all arguments and in every state" true for sizes. An audit had shown
  six ways to a wrong body, in contracts written for that purpose. No body of a real contract was wrong.
- Scope: `crates/evm-re/src/emit/lengths.rs`, `emit/follow.rs`, `emit/bodies.rs`
- Yield: all nine functions of the audit have no body now, and their five twins without the condition keep theirs
- Retry of: 2026-12-26-ask-the-code-which-lengths-matter.md
- Killed by: -
- Worth retrying: a body that says what happens at the size where the code turns, instead of none
- Evidence: `tests/hidden_sizes.rs`, three builds

## What was learned

1. **Every size that somebody else chooses is an input:** the data behind the arguments, the data behind the words of an
   answer, each answer for itself, and the length of a text in storage. Lists of typical sizes were left for those, and
   `msg.data.length == 101` was on none of them.
2. **One length at a time misses joint conditions.** `and(eq(a.length, b.length), eq(b.length, c.length))` is false
   whichever length is changed alone. So the result of a comparison that turns may only lead to a jump, which the
   comparison of the ways sees. If anything else uses it, there is no body. The same goes for a comparison whose sides
   change with two sizes.
3. **A multiplication wraps.** `length * (3 << 250)` is the length modulo 64. Products are even only while they are small.
4. **"Memory from 0x80 on" was a rule about solc, not about memory.** Vyper returns texts from 0x40. The question is
   whether a text that grows reaches memory that another instruction uses. The length at which it does is one to try,
   also for a write far behind a text of solc, which nobody had looked for.
5. **31 bytes are special for solc:** the last one is next to the length, and a shift by one bit mixes them. That byte is
   known in two runs, `55` and `aa`, which differ in every bit, and both have to decide the same.
6. **Trying all lengths is no substitute.** It took 148 s for the unit tests, and it only shows what happens at those
   lengths. With one word at a time and three lengths for each, it takes 4 s and holds for the lengths between them.
7. **Where the data of an argument lies is chosen by the caller, too.** Compilers put it right behind the head, in order,
   and solc accepts any other place. A condition on the place was lost, also the check of contracts that hash their
   calldata as it is. So the bytes in front of each piece of data are one more size, and the pieces are tried in the
   other order as well: numbers that change sides there are equal for some call.
8. **A rule that refuses what it cannot describe also refuses the ordinary case, and says nothing.** Since additions that
   wrap count as decisions, no text of solc had a body: the loop that copies it adds 1 to a slot, and that slot is a
   hash plus a counter, which is no line through small numbers. The number may move if it starts far away from the other
   one and from where numbers wrap (2^100), and its steps are small. A suite of ordinary functions has to run with each
   new reason to refuse, not only the programs that the reason is for.
