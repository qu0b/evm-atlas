# 2026-12-30: What lies behind an empty list belongs to the next one

- Tried: a list of addresses that a function gets in memory became `uint256[]`, after a rule was added that a sum uses all
  bits of its operands. The rule looked guilty, and a limit for it would have hidden the case.
- Scope: `crates/evm-re/src/ir/params.rs`, code of solc with ABI coder v1
- Yield: the rule was right. The sum belonged to a second list, `uint256[] memory sums;`, that nothing was assigned to on
  this path. solc lets such a list begin at 0x60 and keeps a zero there since 0.4.22, so it has no elements. The walk did
  not know this word, went into the loop over the list, and read its elements from 0x80 on, where the first list is.
  With the zero, 15 lists of both catalogs that were wrong or unknown are right, and none got worse.
- Retry of: no
- Killed by: -
- Worth retrying: yes, in the walks of `cfa/`, which do not know the word either. Not measured there.
- Evidence: `a_list_that_nothing_was_assigned_to_has_no_elements` and `empty_probe.sol` in `crates/evm-re/tests/`

The first instruction that contradicts a right answer is rarely the cause. Here a trace of the evidence showed the sum, and
only a trace of the loads in front of it showed that the word came from the wrong list.
