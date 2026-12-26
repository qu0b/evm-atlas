# 2026-12-26: Data of which only the start is known, endings that errors share, and loops that copy

- Tried: naming more of what an instruction reads from memory in the functions that `ir::ssa` lifts. The plan was
  to recognize loops as copies. A trace of each unknown read, with the write that had made it unknown, showed
  other causes first.
- Scope: every function that the dispatcher analysis finds, in 1,667 dev and 1,700 blind contracts.
- Yield: 0 of 69,621 functions differ from their bytecode in 10 runs each. With internal functions kept apart, the
  number of reads of which not even the first 4 bytes are known:

  | what reads memory | dev, before | dev, now | blind, before | blind, now |
  |---|---|---|---|---|
  | errors | 15,069 | 9,598 | 14,938 | 9,858 |
  | calls | 10,340 | 7,991 | 13,288 | 9,396 |
  | results | 4,504 | 4,489 | 6,298 | 5,775 |
  | events | 2,175 | 1,856 | 2,696 | 2,378 |
  | hashes | 2,339 | 2,096 | 2,440 | 2,311 |

  Before, everything that was not known completely counted as unknown.
- Retry of: 2026-12-26-copies-of-unknown-length.md
- Killed by: -
- "All or nothing" was the largest cause. solc copies the text of an error without the bytes that fill its last
  word. Those are whatever was there before, so the whole error counted as unknown, with its selector and its
  text. Data now has a known start and a rest, and the rest can be unknown.
- The optimizer keeps one copy of `revert(mload(0x40), end - mload(0x40))`, and all errors of a contract jump to
  it. Whatever joins states there mixes them up. Such an ending has a copy for each edge now. Only code that
  does nothing else is copied, so the order and number of effects stay the same.
- After a copy, solc clears the word behind it: `mstore(p + 32 + length, 0)`. With an unknown length that could be
  anywhere, but the copy had enough gas, so the sum cannot wrap around. A write behind a copy leaves it alone.
- A loop writes at `p + 32 + i`, and nothing in its state says that `i` is small. It is, because it starts small
  and grows by small numbers, and no call has the gas for enough turns. This only shows when the whole
  function is known. So it is assumed first and checked on the result, as for the free memory pointer.
- A rule for addresses that are a loop variable themselves looked as useful, made 1,235 assumptions that failed on
  476 contracts, and gained nothing. It is not in.
- 3 of 13 planted mistakes were noticed by no test at first, although 180,000 random runs agreed. Random programs
  run a loop a few times, so they cannot show a counter that would only wrap around after 250 turns. Each of
  the three has a small program of its own now.
- When endings are copied, the number of errors grows, so percentages before and after are not of the same
  thing. Compare the number of reads that stay unknown.
- Not known: anything behind memory that was allocated with a length from memory or storage. The new pointer is
  `p + length`, and only the copy that follows shows that the length is small.
- Worth retrying: yes, with that bound. `i >= length` holds behind the loop, so the length is as small as `i`.
