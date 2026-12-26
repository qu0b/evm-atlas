# What waits costs memory, even if it is never looked at

**Context:** the trace of custom errors in `ir/errors.rs` follows at most 64 blocks from each start and has a budget of
instructions. Since it also follows the known return addresses of shared code, one block can have thousands of successors.

**What went wrong:** each successor got its own copy of the path, stack and memory log included. A program of 23 KB, one
block that returns to 2,730 places that jump back to it, made 32 rounds of 2,730 copies: 611 MB for a trace that ends
after 64 blocks. Both limits held all the time, because they count what is taken from the list and not what is put there.
The hostile programs in the tests had many blocks and long blocks, but none with many targets for one jump.

**What works:** the successors share one path, and a block copies it when it is entered, which the limits do count. The
result is the same, and the program needs 18 MB.

**Also learned**
- The first two versions of the hostile program were harmless. One was run on a binary without the change in question, the
  other was led astray by the order in which the trace takes its successors. Print whether the place is reached before
  believing that a program shows nothing.
- `error_execution.rs` compares the trace with an interpreter on random programs of one block, where nothing but that
  block can be meant. Rules about pointers that may alias are hard to test with examples: after breaking 44 of them that no
  test had noticed, 4,000 random programs noticed every one that made a reported error wrong.

**Later the same day, twice more**
- What is known at the start of each block was written out for all 24,000 blocks before the first one was read, 1,000 words
  of stack each: 215 MB. When some contracts began to be explored twice, nobody measured again, and it was 426 MB. The
  words are now looked up for the block that is asked for.
- The budget of a trace counts instructions, but a `CALL` on an empty stack makes seven unknown words, and all of them are
  kept until the trace ends: 192 MB. They have a limit of their own.
- A change that runs an existing step twice needs the hostile programs again, behind whatever makes it run twice. Here
  that is a prologue like solc's, which none of them had.
