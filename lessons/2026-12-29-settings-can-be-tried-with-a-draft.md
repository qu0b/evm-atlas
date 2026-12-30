# 2026-12-29: how a contract was compiled can be tried, also with a draft

- Tried: find the settings of the compiler for an author who has a source with mistakes. 41 % of 40,702 random mainnet
  codes do not name the release of their compiler, and no code names the optimizer, its runs, `viaIR`, or the EVM
  version. `new-submission` asked for the first one and only said "may be wrong" about the others.
- Scope: `crates/evm-store/src/verify/settings.rs` (`new-submission --find-settings`). Random contracts of the dev
  catalog with their public sources, given to the command without release and settings: as they are, and as drafts with
  one to three mistakes (a statement is gone, or a number is another one). The judge is the original source, compiled
  with what was found: it has to give the code of the contract (T0 or T1).
- Yield: 32 of 36 contracts were right at once, and the other four with the repairs below. A search needs one to some 50
  compilations, a few seconds for most sources of up to 60 KB.
- Trap: a random sample says little here, because 74 % of the optimized contracts have 200 runs, the first number that
  is tried. The first 23 contracts were all right. Of 13 with other runs, `viaIR`, or an older EVM version, four were
  not, for three reasons:
  1. Twelve usual numbers of runs are not enough. A contract with 690 runs has neither the code of 500 nor that of 800.
     Now the numbers between the best one and its neighbors follow, as long as that helps.
  2. The order matters. With 200 runs instead of 700, a constant is shifted into its place. An EVM version without
     shifts writes it out, as 700 runs do, so the wrong version looked better, and the search never left it. The runs
     are tried before the EVM version now.
  3. Some sources do not compile with the usual settings: one that asks for `chainid()`, or one whose stack is too deep
     without `viaIR`. The search had ended before it began.
- Trap: the comparison that authors see is no measure for this. It counts a block of the contract once for each block
  that it is compared with, so code with more blocks got more points, up to "101 % the same". With it, 4 of 8 drafts got
  wrong settings, such as an EVM version with `PUSH0` for a contract without one. A ranking needs a number with a
  maximum in which both codes count. Now it is the share of all runs of four instructions that are in both. With runs
  of 1, 2, 3, 6, or 8 instructions, the same 12 of 13 drafts were right.
- Trap: a first harness deleted statements at random and did not look if the result compiles. 10 of 18 drafts did not,
  and every one of these searches ended with an error. That says nothing about the search.
- Trap: all these sources compile, so nobody saw what the most common mistake costs, a typo. The search then tried every
  EVM version of each release that refused the source, and asked each Vyper twice, the second time only for its release:
  30 starts of almost a second each, for a single release, before the author read the error. Vyper names its release
  next to its errors, and an EVM version if that is the reason (read in the source of 15 releases, 0.1.0-beta.16 to
  0.5.0b3), so it is started once now. solc refuses in milliseconds and has no such words: a function of assembly that
  the EVM version lacks is "not found". There every version is still tried.
- Trap: the pragma was only seen as something that the compilers check. 418 of 501 sources for Vyper name exactly one
  release, and still all 26 were started, some of them again in every round. The releases that a source names come first
  now, and one that has refused the source is not started again. To look for the number in the text is enough for that:
  it only changes the order, so nothing has to understand a pragma.
- Trap: the first form of that ended at any proof, and all 26 tests were green. But `^0.4.23` names a release that gives
  the instructions of a contract from 0.4.24, and only the digest behind the code is another one: T1, where the search
  had found T0 before. A shortcut needs a test in which the first answer is good and a later one is better. My first
  test for it passed with the flaw as well: its metadata named the release, so the wrong one was no proof at all. Only
  the planted mistake showed that.
- What stays open: a mistake that changes much more than itself. In one draft, the code without the lost statement was
  so different with `viaIR` that the best way had only half in common with the contract, and its number of runs was
  wrong. The share is in the output, so an author sees that this one is not certain.
- Retry of: 2026-12-29-the-tool-was-silent-where-it-was-needed.md
- Killed by: -
- Worth retrying: yes, for settings that a single file cannot have in this command: the details of the
  optimizer, and `optimize` of Vyper.
- Evidence: branch `work/store-cli-find-settings`, `crates/evm-store/src/verify/settings_tests.rs`.
