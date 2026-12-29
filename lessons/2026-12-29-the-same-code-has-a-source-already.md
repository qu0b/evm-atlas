# 2026-12-29: the same code has a source already

- Tried: before anybody writes a source for a contract, look if another contract has the same code and a source.
  "The same" leaves out what the source does not decide: the metadata at the end, and the operands of `PUSH32`,
  which is where solc puts immutables.
- Scope: 30,589 random mainnet codes of 500 bytes or more that Sourcify has no source for (no code of a blind
  catalog) against 6,403 contracts of a catalog and 30,183 codes of the same sample that have one.
- Yield: 4,507 of them (14.7 %) have the code of a contract with a source, 4,089 with other operands of `PUSH32`
  and 418 with other metadata only. The largest group has 1,720 codes; without it, the share is 9.7 %. With the
  catalog alone it is 6.4 %. Each contract with a source that a catalog gets adds to it, so all of Sourcify
  has more. How much more was not measured.
- Checked with the lists of immutables that solc made for the known sources: 89 groups, 257 contracts. All
  differences are immutables in every group from solc 0.6.5 on. The only 13 contracts with another constant were
  of one group from solc 0.5.0, which has no immutables. So an operand is only left out if the compiler of the
  known contract can have put an immutable there.
  Then the real way: for 27 random groups, the public source of the known contract went to `new-submission` for
  one without a source. 20 are T1. Four of these only with the release of solc that the contract's own metadata
  names, not with the one that the known contract was verified with. For three the license does not allow it,
  and in four the source or its settings do not allow that release.
- **Corrected on the same day: not every operand of `PUSH32` is an immutable.** solc pushes short strings of the
  source and selectors like that as well, and the source of a contract with another one does not prove it. Of 40,702
  random mainnet codes, 278 are in groups that differ in one, such as traps that each hide another address in strings.
  All checks above had missed it, because none of the 1,963 contracts that they proved has such a difference. An
  operand that is a text or has zeros behind it counts now, and the own address of a library does not. The rule is
  the same function as in `progress unresolved`. The numbers under "Yield" are those of the first version. Counted
  again with the final rule, 4,424 of the 30,589 codes (14.5 %) have the code of a contract with a source, 9.4 %
  without the largest group, and 6.4 % with the catalog alone. 177 that the first version listed are gone.
- Killed by: this replaced the plan of the day, a program that changes the numbers in a known source until the
  code is the same. The source map names the expression of each number, so that works, but of 40 contracts
  that are at least 90 % known, it was needed for two. 25 were the same without any change.
- Worth retrying: yes. The program that changes numbers and texts, for those two of 40; names of functions, the
  number of optimizer runs, and functions that somebody removed are the other differences.
- A test of the tests: 21 planted mistakes, and one went unnoticed. No test had an address in a `PUSH20`, so
  leaving these out as well, which would mix up contracts with other constants, changed nothing.
- Evidence: `crates/evm-store/src/same_code.rs`, `crates/evm-store/src/program.rs`, `evm-atlas similar --all`.
