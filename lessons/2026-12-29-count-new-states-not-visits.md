# 2026-12-29: a limit on visits has to count new states

**Area:** `ir/params.rs`, parameter types of old Vyper, any walk with a limit on visits

## What happened

The walk for parameter types follows single paths and enters a block at most 12 times. `add_liquidity(uint256[4],uint256)`
of a Curve pool has a loop over four coins with a few choices in each round. Vyper before 0.3.0 loads a parameter where
the source uses it, and the last one is used behind that loop. All 12 visits were gone in the second round, so nobody got
to the end, and the function seemed to take nothing.

- **Raising the limit** to 48 made 92 lists right and 47 right ones unknown: the paths then used up the steps.
- **Forgetting what changes in a loop** (widening) helped little. The loops are short, their paths are many.
- **Newest path first** made right lists wrong. It gets to the end of one path and leaves the others out.
- **Not following a state twice** only gained. Many of the 12 visits had arrived with the same stack and memory, because a
  choice had changed nothing that the walk knows.
- **Letting the paths that were cut go on** once nothing else is left gained the most. What was shown before stays, also if
  the steps run out later.

Together: 99 wrong lists of Vyper are right on dev and 79 on the blind set.

## What to do

- Before a limit is raised, count how many visits bring a state that was there before. A hash of the state costs less than
  the block.
- Paths behind a limit can wait in place of being dropped. Then the limit decides the order and not the result.
- What the late paths use up must not count against what the first ones have shown. Without that, 23 right lists of dev
  became unknown.
- Calling every list unknown whose run ended early looks honest and costs 706 right lists on dev, for 129 wrong ones.
- A test for a limit on visits needs a path that ends in each round, such as a failed check. My first two tests passed on
  the old engine as well: a path without such an end runs through the loop in one go.
