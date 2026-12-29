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
  - **"Grouping by program does not pay" was wrong, and stood here for a day.** A factory gives each contract other
    immutables, so each has another hash, and one source proves them all. In this index, only 71 of 3,196 codes are the
    same program as one with a source, and the other 3,125 are 2,976 programs. That answered another question, on an
    index that is too small: repeats need two contracts of one program in it, so their share grows with its size. Of
    1,000 random mainnet codes, 12 % are a program that is counted already, of 10,000 23 %, and of 40,702 29 %. There,
    786 codes are one program without a source. They were 786 lines at the end of the list, and are its first line now.
  - **Not every operand of 32 bytes is an immutable.** solc pushes short strings of the source like that as well. The
    first version took them for the same program: 59 of 1,964 groups, most of them traps that each hide another address
    in eight strings, and tokens with other names. One source proves none of the others. No test and no comparison had
    shown it, because all of them had the same rule. Writing a source for the eleventh entry of the list did. An operand
    that is a text counts now, and so does one with zeros behind it: 4 more groups, 61 codes, differ in the selector
    of a function that they call, or of an error, such as OpenZeppelin's `FailedInnerCall()` and `FailedCall()`.
  - **What stays open: a hash in the source and an immutable hash look the same.** In 107 groups such a value differs.
    25 of them have a source on Sourcify that I found, with the list of immutables that solc made. If something else
    differs as well, such as an address, the hashes are immutables in 12 of 14 groups. If nothing else does, they are
    constants in 7 of 11, such as the keys of a verifier. So `source_of` is a hint, and the list says "most likely".
  - Without a catalog, the first version wrote `"clones": 0`, which says that there are none. The field is absent now.
- Retry of: no
- Killed by: -
- Worth retrying: yes, with an index of all blocks. In this one, 160,388 of the clones call a contract that was created
  in some other block.
- Evidence: `progress_unresolved_lists_what_to_work_on_first` and
  `progress_unresolved_lists_the_contracts_of_a_factory_once` in `crates/evm-atlas-cli/tests/cli_progress_verify.rs`,
  `crates/evm-store/src/program_tests.rs`.
