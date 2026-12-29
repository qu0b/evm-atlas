# 2026-12-29: Ask a tool that shares nothing with this one

- Tried: EVMole 0.10.2 (MIT) and `parameter_types` on the same contracts, judged by the same rule. Then only the functions
  in which EVMole is right and this engine is not, grouped by what this engine says.
- Scope: all 5,362 verified contracts of dev, 62,530 functions with parameters. Selectors also on 5,000 codes from random
  blocks, labels and storage on 1,385 contracts of dev.
- Yield: The averages say that there is nothing to learn. `main` (f1cc7da4) gets 95.5 % of the lists right and 1.0 %
  wrong, EVMole 93.4 % and 6.6 %. The 1,153 functions in which only EVMole is right say something else:
  - **`withdraw(uint256)` without a parameter, in Vyper up to 0.3.0.** The code computes where an internal function returns to
    as `PUSH 6; PC; ADD`, and this pass does not evaluate `PC`, although the walk, the dispatcher, the lifter, and the types
    of results do. It is lost at the first return and takes what it has seen until then for all there is. One line makes
    166 wrong lists on dev and 167 on blind right. None that was right becomes wrong, and 8 become unknown.
  - **A `bool` that nothing but `if` looks at, in solc up to 0.7.** The old ABI coder clears its unused bits with two
    `ISZERO` before it goes on to the function, and a number that the source compares with zero gets there as it is. All
    208 words of dev that arrive like this are a `bool`. The engine says `?`.
  - **`calldataload(msize())` instead of `calldataload(0)`.** Two of the 5,000 random codes are tokens that use `MSIZE` as a
    zero, and the engine finds none of their 12 functions. No catalog of verified contracts has one.
  - Selectors, labels, and storage of verified contracts: one variable in 1,385 contracts.
- What had hidden the first one: an explanation. A parameter that nobody reads leaves no trace in old Vyper, so the lesson of
  2026-12-28 and the text of its pull request called all 81 contracts with missing parameters documented. The gate over
  generated contracts had three of these functions as known errors all along. The explanation holds for the other 14 of
  its 17, and EVMole sees no parameter there either. On dev, what is left after that line are mostly pools of Curve, whose
  long loops run into the limit of visits per block (all ten that were traced), so it does not hold there.
- **Round two, 46,000 random codes.** The 259 selectors that only this engine reports are all real: the code treats each of them
  unlike its neighbors, or compares with it. EVMole was wrong about six codes, always because a jump target is no `JUMPDEST`.
  19 of 83,477 codes lose their functions to a zero that is not evaluated, 17 of them to `MSIZE`.
  - **Agreement says nothing about a function that the other tool does not see.** Where EVMole contradicted a `view`, `pure`,
    or `payable`, this engine was right about all 13 functions that were read, and "no false label" was written down. Five
    false `payable` of an open branch were in the same codes, in functions that EVMole does not list. They were found by
    comparing `main` with the merge and executing what changed.
  - **Count a cause by removing it.** Seven codes read calldata at `CALLVALUE` and get no functions in the report. That looked
    like seven lost interfaces. With `PUSH0` in its place, two of them have functions.
  - **Calls with ether need a sender that has some.** The first run of them "refuted" 12 right labels, because no call had
    started. Three small programs are the control now: one takes ether, one refuses it, one writes.
- What did not work:
  - Taking over what the other tool guesses. It says `uint256` where nothing is known. Of the 4,510 words that the engine
    leaves open on dev, 37 % are one, and 29 % are an `address`.
  - Only raising the limit of visits. With 48 instead of 12, 42 wrong lists of half of the Vyper contracts of dev become
    right, and 25 right ones become unknown or wrong.
- Retry of: no
- Killed by: -
- Worth retrying: yes, after larger changes and with other tools. EVMole needs a minute for a catalog, and random code
  needs no ABI: two tools that disagree about a selector are enough to look.
- Evidence: the counts of `evm-eval known-errors` for `28-vyper-0.2.8-0d78b55a` and `34-vyper-0.2.4-efc09ccf`; both are
  about functions that call an internal one first.
