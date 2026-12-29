# 2026-12-29: a turn costs gas

- Tried: give the slot of a loop a limit, because a loop over `string`, `bytes`, or a list counted as a write to any slot.
- Scope: `cfa/`; 32 compiled programs, 2,700 random loops against an interpreter, all of dev before and after.
- Yield: of 5,782 dev contracts, 712 admitted writes to unknown slots before and 591 do now (4,700 and 3,960 such writes). The
  exploration also follows more: a loop that fills an array no longer "overwrites" the return address in front of it.
- Killed by: -
- Worth retrying: the packed copy of solc before 0.8.32 (`uint128[]`), which computes the next slot from a byte offset.

**What a loop compares does not matter.** The first idea was to read the end of each loop: `i < length`, `slot < end`,
`i != n`. solc alone has seven forms, and one of them compares the number of bytes and never the slot. All of them have the same
limit without a comparison: a number that starts small and only grows by small steps stays below 2^97, because an `ADD` costs gas
and no transaction has 2^64 of it. That is one rule instead of six, and it holds for code of any compiler.

**The rule is about the operation, not about the number.** "At most 2^97" alone would be wrong after `x := add(x, x)`. So the limit
has a state of its own, "counted", which only the addition of a small number keeps. Every other operation makes an exact number of
it, too large to start counting again. A mask or a division may make it small, and then it is small.

**A loop joins twice.** The slot was known at the head of the loop and unknown in its body: the first turns arrive there as
constants, `H + 1`, `H + 2`, `H + 3`, over an edge that goes forward, and two constants next to each other are usually two
members of a struct. They are "several constants" now, which counts as unknown until an array arrives that covers them.

**A join in a loop has a direction.** Backwards (`slot := sub(slot, 1)`), every turn finds a lower first slot, and the exploration
would never come to an end. So the state of the turn before comes first, and only what lies behind it extends an array.

**Two tests demanded that the engine does not know something.** Both kept a return address in memory in front of an array that a
loop fills from its first element on, and asked for an unknown jump, "because nothing bounds the index". Nothing has to: the index
counts up from 0. They ask for the right target now, and have a twin whose index is a word of the caller or doubles.

**What disappears has to be executed, not explained.** Two contracts of solc 0.1.6 lost a write. It looked like a bug of the new
rule, because the store is the purpose of the contract. In 6,000 runs, none gets there: the function writes into a `bytes` in memory
that never got a length, and always fails. The old engine had forgotten that length in a loop.
