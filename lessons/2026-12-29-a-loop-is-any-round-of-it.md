# 2026-12-29: A loop is any round of it, and what a round changes is found out by following it

- Tried: bodies of functions with a loop whose number of rounds only a call shows. The walk followed each round as a way
  of its own, so it never ended.
- Scope: `crates/evm-re/src/emit/follow.rs`, `emit/layout.rs`, `emit/bodies.rs`
- Yield: 10 bodies more in 2,330 functions of 107 random contracts of dev, and 10 in 2,342 of 107 blind ones. None is
  lost, none has changed. 47 functions written for this have the right body or none in 11 builds each
- Retry of: -
- Killed by: -
- Worth retrying: loops over a list among the arguments, loops that write a list to memory, and loops that move the free
  memory pointer. They have no body yet, and they are most of the 198 of 849 functions that were given up in a loop
- Evidence: `tests/loops.rs`, with 60 calls of each function compared in an interpreter of its own

## What was learned

1. **A higher limit for jumps was no answer, twice.** With 300 jumps instead of 16 and a hundred times the work, 17 of
   2,336 functions more have a body. What is left at 300 are loops.
2. **The places that a round changes cannot be read from one round.** In `a = b; b = c; c = 7`, the first round changes
   only `c`. So the round is followed again with any word at the places found so far, until nothing else changes. That is
   a proof for all rounds, and no sample.
3. **The same is true for the size of a word.** What begins as an address may be a larger number in the second round. A
   variable gets the type that all words need which a round can leave there.
4. **Most places that change do not matter.** The key of a mapping is written to the same place in memory in each round.
   Only places that something depends on become variables, which needs a look at the finished round.
5. **What is equal may be equal by chance.** The length of a text is 32 in the first call that is tried, and so is a
   constant. Calls of other sizes show it. A word that follows from a size is refused at the end of a round as well, but
   that is a second line: without it, the eight functions written for this still have no body. No test needs it, and it
   costs loops that write to memory next to a text their body.
   A flag that is computed from known numbers is another matter: its use is written down like any other, and only calls of
   other sizes show whether it matters. The first version refused it, and `on = !on` had no body.
6. **A function that is called twice is no loop.** The same jump is reached twice at the same height of the stack. What
   tells them apart is where the functions return to.
7. **The loop that copies a text from storage is not one of these.** It is followed for some lengths, to its end. The
   first version took it for a loop, and texts would have lost their bodies.
