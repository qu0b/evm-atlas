# 2026-12-27: the same blocks in another order

- Tried: let solc export its assembly, put the blocks in a random order with dead code between them that looks like functions, events, errors, slots, proxies, and selfdestructs, assemble it again, and compare the reports (re-core stream)
- Scope: 48 dev contracts compiled by their own release of solc (0.8.22 or later), 36 random contracts of `generate-catalog` (#342), and 4 builds of one of my own. Three new versions of each: only the order, only the dead code, both. `main`, #348 alone, and a local merge of all open PRs. No labels are needed, the report on the original is the reference
- Yield: on `main`, all 88 reports change with the dead code: false errors in 88, false events, delegatecalls, and slots in 87, false proxies in 79. #348 alone reports no instruction of it. `tests/reordered_blocks.rs` keeps that
- What still depends on the order:
  - #348 alone, as on `main`: slots or calldata offsets in 25 contracts, because the old storage pass takes return addresses for numbers, and one label (`view` or `nonpayable`)
  - The merge: of the 88, the number of writes to unknown slots in one, and the types of variables in 3. Of 16 dev contracts compiled by 0.8.28, whatever their own release was: a slot in one, such a number in another, and types in 2
- The slot and the number in those 16 each came down to one block that moved. The exploration (#352) takes waiting blocks by address, and it gives up the range of an index where an edge does not go to a higher address, since each loop has such an edge. But code that jumps back is often no loop. That explains the number. The slot is not explained
- Tried and dropped: an order that follows the control flow (reverse postorder) instead of the addresses. All 88 contracts have the same slots and numbers in any order then. But on 4,706 dev contracts as they are, it changes 9 reports, in both directions: fewer writes to unknown slots in 4, more in 4, and one loses true slots of a `uint256[6][3]`. It explores as many states. So for solc's own order the address is as good a guess as the control flow, and a rule that needs neither would be better than both
- Retry of: no
- Killed by: that comparison, for the other order
- My mistake: a draft of this lesson said that 2 of 48 contracts differ with the merge. It was one contract in two versions, seen when I counted contracts instead of rows
- Worth retrying: yes, for each new pass. Compare it on dev contracts before believing that a report that depends on less is a better one
- Evidence: `tests/fixtures/reordered_blocks/make.py` writes such versions of any contract. Compilers before 0.8.22 cannot import their assembly
