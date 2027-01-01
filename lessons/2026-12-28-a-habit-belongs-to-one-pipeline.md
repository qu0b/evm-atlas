# 2026-12-28: a habit of a compiler belongs to one of its pipelines

**Area:** `ir/params.rs`, parameter types of Vyper

## What happened

`convert(x, uint8)` in the source of a Vyper contract is checked with the same instructions as a `uint8` parameter. The
order tells them apart: the decoder runs before anything else, so a check behind a storage read is in the source. That was
true for 176 random contracts, for all 1,265 real ones, and for every build of the normal pipeline.

It is wrong for the experimental pipeline of 0.4. It moves a check behind a log or a storage write, because a revert undoes
both. Two builds of an older test source showed it, not one of the new random programs, although 88 of them came from
that pipeline: they rarely used one parameter before the others were checked.

## What to do

- Ask for each fact about order: may the compiler change it without changing what the code does? A check in front of an
  effect may move behind it, and a load may be repeated or merged with others.
- Then find what tells the pipelines apart, and use the fact only where it holds. Here it is the order of operands:
  `calldatasize < 36` or `36 > calldatasize`.
- Run a new rule on the sources of the older tests in all pipelines first. They have uses that a generator written for the
  rule does not think of.
