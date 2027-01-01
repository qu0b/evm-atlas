# 2027-01-01: Half of the open parameters are never loaded

- Tried: find out what would raise the recall of inferred parameter types, by naming the reason for each open word instead
  of trying rules, as for the results two days before. In a copy of the pass, each `?` carries the place that makes it and
  what is known about the word. No decision depends on that.
- Scope: the engine with all open pull requests, on the whole dev catalog: 84,993 functions with parameters in 7,235
  contracts, 82,897 right, 143 wrong, **1,953 open**.
- Yield, by what is open:
  - **900 (46 %): only words that no instruction loads.** With via-IR it is 683 of 847 (81 %), and in 546 of these it is a
    member of a struct in the calldata, like the pool that every hook of an exchange gets and most hooks ignore. solc checks
    such a member where the source reads it, and not in the decoder, so the code has nothing about it.
  - 609 (31 %): contracts of solc 0.1 to 0.3, which neither checks a value nor always cleans it.
  - 23: the walk did not get to its end.
  - 421 (22 %): causes that a rule can reach. The largest was **a text inside of other data that is never copied as a
    whole**: 56 functions in 34 contracts. `abi.decode(order.data, (..))`, `order.data[4:]`, `order.data[0]`, and
    `order.data.length` all left a `?`, in each release and pipeline that was tried (0.7.6 to 0.8.35), although the same
    text as a parameter of its own was found. solc asks `elements > calldatasize - length * size` wherever it gets a list
    out of other data, and that names the size of an element. A rule for it makes 36 more functions of dev right and 18 of
    the holdout, loses none, and adds no wrong type. It is with the owner of the pass.
  - Next are enums, which look the same as a limit in the source if nothing behind them is checked.
- How the first number was checked: "no instruction loads it" is what the engine says about itself. The syntax tree of solc
  shares nothing with it. For 587 functions of via-IR with 2,891 such words at the top level, it says about 2,807 words
  (97 %) that neither the function nor anything that it hands the value to reads them. My first version said 94 %, because it
  took `amount;` for a use, a statement that only silences a warning. 75 words in 18 functions are read by the source. I
  looked at seven of these and have not explained them all: one is `id = id`, and two stand behind a condition on an
  immutable, which can fail in every call of one deployment.
- Retry of: 2026-12-30-half-of-the-missing-types-are-not-in-the-code.md, which did the same for results
- Killed by: rules for members that nobody reads. Nothing in the code tells `uint24` from `bytes32` there.
- Worth retrying: the enums, yes. A check in front of the check of a later parameter belongs to the decoder.
- Learned on the way: a score that counts what the code does not contain as a miss sends people after it. And a cause is
  found faster by comparing forms than by reading contracts: four sources had `abi.decode` in common, but twelve small
  functions showed in a minute that decoding had nothing to do with it.
- Evidence: counted with the scripts of this role outside the repository; the check is `accessCalldataTail` in solc's
  `YulUtilFunctions.cpp`.
