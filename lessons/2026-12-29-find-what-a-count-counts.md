# 2026-12-29: Find what a count counts without building the engine

- Tried: naming the code behind `unresolved_storage_writes`, of which a report has only the number.
- Scope: 300 random verified contracts of solc 0.8.20 and later, 47 of them with such stores; the merge of all open branches.
- Yield: 21 of the 47 have them only in loops, and in the masked last word behind one. In 29 of the 47, each such store was looked
  up: 38 of the 45 in loops are in blocks that only copy or clear, as solc does for text and lists. See
  `corpus/idioms/storage/slot-moved-by-a-loop.toml`.
- Retry of: no
- Killed by: nothing
- Worth retrying: yes, for every count in a report, such as `unlisted_logs`.

Replace one instruction at a time by another one that takes the same words off the stack and is not counted, `SSTORE` by `LOG0`.
Analyze all variants in one run. If the count drops, that instruction was one of them. This named 48 of 48 stores in 12 contracts
in 20 seconds. Taking out all stores of one mechanism at once shows how many contracts it is responsible for.

Rules:

- Test the pattern that sorts the places. "Jumps back by less than 90 bytes" missed the loops of the IR pipeline and said 14 of 47.
  "The block can reach itself over direct jumps" says 21, and is right for 15 of 16 stores that were read before.
- Compile the pattern in every release. The same source has no such store in legacy code up to solc 0.8.31, two from 0.8.32 on, and
  four with `--via-ir`. The share in real contracts grows with each new one, and no single build shows why.
- Read the head of each loop before saying what it compares. "The slot is never compared" was true for one of the three loops.
- Ask the source map, Sourcify has one for each contract. It turned 103 places in 15 contracts into statements of the source
  in five seconds. In code of the IR pipeline, it names the whole contract for a helper function, and then the last
  statement in front of it helps.
- A small program that shows a gap does not show how often it matters. Lists in an ERC-7201 namespace have such stores in each
  of six builds (`corpus/idioms/storage/list-in-a-namespace.toml`). To measure it, the namespaces in the code of 84 real
  contracts were replaced by numbered slots: 4 had no such store any more, and 46 instead of 37 without the loops as well. Another
  random namespace, as the control, changed none.
- A guess about real contracts is cheap to refute. `list[list.length - 1]` stood at many of the places and looked like the cause.
  In 31 small contracts with it and its relatives, up to nine builds each, only lists in a namespace have such a store, and
  loops that end with `break` in code of the IR pipeline of 0.8.24 (none in 0.8.28 and 0.8.35).
- Follow the odd build. One release of the last form had a store without a place, and that led to the largest exact cause so far:
  the optimizer writes the start of a list as a literal, and a loop over the list is then not recognized. To measure it, each
  such literal in the code of 397 real contracts was replaced by code of the same length that computes it. 34 of 283
  contracts of the IR pipeline have no such store then, 32 have fewer, and none of the 252 contracts without the literal changes.
  An exchange that keeps the meaning of the code is worth more than taking stores out: it shows what a repair would bring.
- That one store which can break the length of a list drags all its pushes along was plausible, too, and true for 1 of 29
  contracts.
