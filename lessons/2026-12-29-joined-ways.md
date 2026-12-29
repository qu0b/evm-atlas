# Ways that meet again: fold the text, and count the ways and their depth apart

A body is found by following each way that a call can go to its end. A condition whose two ways both go on doubles what
comes behind it, so a function with five flags had 32 ways, and none with more than 16 jumps had a body.

- **What both ways do in the end is written once.** `if (c) { A; T } else { B; T }` does the same as
  `if (c) { A } else { B } T`, whatever the statements mean, so this cannot make a right body wrong. The only condition
  is about names: `T` must not use a variable that is declared in `A` or `B`. Compare statements, not text: a tail that
  begins in the middle of a block is no tail.
- **The limit on jumps was two limits.** All ways together cost time, which the work budget limits already. The jumps on
  one way cost stack, because each way is followed inside of the one that it has split off from. Now there may be 64
  jumps, and 16 of them on one way.
- **More work for one function is less for the others.** All functions of a contract share a work budget. With 64 jumps
  for everyone, three of 240 contracts lost 22 bodies, `name()` among them, because functions with many ways had used
  it up. So each function is tried with 16 jumps first, and those that need more have a budget of their own. The first
  41 contracts of the comparison had shown gains only: look at what is lost in the whole sample.
- **An old measurement had gone stale.** This morning, a limit of 300 jumps instead of 16 won 17 bodies among 2,336
  functions, and what still split were loops. Bodies with loops were built since. A similar experiment (400 jumps, work
  budgets 40 times as large, another sample) now won 44 among 2,902, and 37 of these need no more than 64 jumps. Repeat
  a measurement that has closed a question when the reason that it found is gone.
- What is not joined: ends that differ in a word, such as `amount - fee` on one way and `amount` on the other. That needs
  a variable for the word, as loops have, and one walk behind the place where the ways meet.
