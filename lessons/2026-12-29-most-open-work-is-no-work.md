# 2026-12-29: Most open work is no work

- Tried: list the contracts that nobody has a source for, those at the most addresses first (`progress unresolved`).
  Until now, reports only said how many there are.
- Scope: `crates/evm-store/src/progress/unresolved.rs`, with an index of 24,000 blocks in eight periods from 2017 to
  2026, made with public files of Xatu and Sourcify.
- Yield: 3,215 different codes without a source, at 168,658 addresses.
  - **The segments alone give a useless list.** 1,215 of the codes are exact EIP-1167 clones, and they have 95 % of the
    addresses. No compiler writes them and they have no functions, so no submission can be about them. 13 of the first
    20 lines were clones. A segment does not say what a code is, only a catalog does.
  - **Leaving them out is only half of it.** A clone runs the code of another contract, so its addresses count there.
    One contract with a single address is second in the list then, because 450 clones call it. By its own addresses it
    would never have been found.
  - **The first version only counted the clones that call a contract outside of the index.** The most important
    contracts were behind that number: one without a source on Sourcify has 40,780 clones, 90 times more than any in the
    index. They are listed by their address now.
  - Grouping the list by program does not pay. With zeros in every `PUSH32`, where solc puts immutables, only 71 of
    3,196 codes are the same as one with a source in this index, and the other 3,125 are 2,976 programs. (Codes that a
    blind catalog has were left out before counting.)
  - Without a catalog, the first version wrote `"clones": 0`, which says that there are none. The field is absent now.
- Retry of: no
- Killed by: -
- Worth retrying: yes, with an index of all blocks. In this one, 160,388 of the clones call a contract that was created
  in some other block.
- Evidence: `progress_unresolved_lists_what_to_work_on_first` in `crates/evm-atlas-cli/tests/cli_progress_verify.rs`.
