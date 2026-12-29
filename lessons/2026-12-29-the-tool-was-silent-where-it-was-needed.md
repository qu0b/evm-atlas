# 2026-12-29: the tool was silent where the author needed it most

- Tried: write a second source from bytecode, with the disassembly to start from and the output of `new-submission` as
  the only help after that, but for three names, which a public signature database had. Then check on real contracts if
  that output names the right place. For the check, one number or operator in one function is changed, or functions get
  the mistakes of a first draft (a statement is missing, twice, or in another order, a modifier is missing, `calldata`
  instead of `memory`). The truth is the place of the change.
- Scope: `0x3ccb891089d53e2faaf0decde04b41c3fce1a107` (1,483 bytes, solc 0.8.16, 5,010 clones call it), and random
  contracts of the dev catalog with their public sources: 25 with one change, 52 with 111 first drafts.
- Yield: T1 with the fifth draft. Three faults of the comparison, none of which its own tests had shown:
  1. Data behind the code. solc puts long texts and constants that are needed often there, and copies them. If any
     function gets longer, all of that is at another place, and each place was a difference. 307 of 696 random contracts
     have such data. The reverse was hidden: another text of the same length at the same place was the same.
  2. An instruction does not say what to change. solc knows the line of each one (`sourceMap`), so it is shown now. In
     17 of 25 contracts the first line is the changed one, in 4 more it is among the first ten.
  3. A function whose name nobody knows was compared with one of the source only if 75 % of their instructions are the
     same. A first draft that took its argument from `calldata` and not from `memory` had 73 %, and the output said
     nothing at all. Of 111 first drafts, 19 had no partner and 4 a wrong one. Now all 111 have the right one.
- Then a third source, for `0x3d8062f9126f6904d387c0eac611f044afe11f88` (2,627 bytes, solc 0.8.24 with `viaIR`), an
  account that belongs to an NFT. 179 of 40,713 random mainnet codes are the same but for immutables and metadata, and
  no source is on Sourcify. In the first draft, 1,542 of 1,545 instructions were the same. The others are the
  selectors of two custom errors, whose names I had made up, and exactly there no line was shown: with the optimizer,
  solc writes the selector of an error with instructions of its own, and they come from no line. Those behind them,
  which use it, do. So the nearest line around a difference is shown now if it has none itself. In 15 real contracts,
  one custom error got another name: of 18 differences, 5 were at the line that throws it and 13 had none. Now all 18
  are there.
- It also asked for something that it could know. `new-submission` wanted the release of the compiler for each source
  file, though 23,874 of 40,702 random mainnet codes (59 %) name their release of solc behind the code. That one is used
  now if nobody gives another. Before 0.5.9, solc does not write it there, and Vyper does only from 0.3.4 to 0.3.9: of
  594 verified contracts of Vyper in the dev catalog, 79 name it.
- Trap: "the fewest different instructions first" is not "the most alike first". Two short functions with little in
  common have fewer than two long ones with much, take each other's partner, and both pairs are wrong.
- Trap: without a minimum, two functions that have nothing to do with each other are compared as soon as the source
  lacks one function and has another one. No number tells these cases apart: right partners start at 17 %, and more than
  half of all other pairs are above 50 %. So below 75 % the output says that it is a guess, shows it last, and leaves it
  out of the totals.
- Trap: two new tests had a wrong expectation (a number of characters that I had counted, and a constant that was the
  tested number by chance). Nobody had run them before the gate.
- Retry of: 2026-12-29-the-first-source-from-bytecode.md
- Killed by: -
- Worth retrying: yes, with a contract that has mappings and arrays. All three sources so far had one variable at
  most. If the change is in a contract that this one creates, only the size of that code is another number, and
  nothing says so.
- Evidence: `crates/evm-store/src/verify/source_lines.rs`, `Code::copied` and `Comparer::alike` in `comparison.rs`.
