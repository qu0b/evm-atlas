# A jump that nobody can follow lands anywhere

`view` is a claim about everything that a function can run. If a jump cannot be followed, the claim used to count the
addresses that the code writes down as literals, because compilers do that. Hostile code does not have to:

| Where the target comes from | Label before | In go-ethereum's `evm` |
|---|---|---|
| `mstore(64, calldataload(4)) jump(mload(64))` | `view` | stores the caller |
| the same with `CALLDATACOPY`, or the output of a call | `view` | stores the caller |
| `jump(x ? calldataload(4) : literal)` | `view` | stores the caller |
| the dispatcher loads it before it looks for the function | `view` | stores the caller |
| an argument, behind twelve helpers that call each other twice | `pure` | not run |

Most of these had been left out by a rule with a good reason. Memory: Vyper before 0.3 keeps return addresses there.
A literal on another way: both ways through a legacy `try` meet with stacks of different heights, and then a variable
looks like the return address. Nobody had thought of the last two. In the very last one no walk gets to the jump
before its budget ends, so nothing looks unresolved. A walk that ran out of work therefore counts everything, too,
and the answer of the second walk counts only if it got to the jump at which the first one stopped.

**The rule without exceptions is shorter.** Such a jump may land on every `JUMPDEST`. Telling the kinds of targets
apart, and a budget to search for the worst kind, are gone. What the exceptions were for has to be solved where it
comes from:

- **`try`:** solc tests the result of the call twice, with a copy. If a branch shows that the result is zero, all
  copies are zero, so only the right half of the code runs behind the second test. With this fact, the exception for
  shared jumps can go and none of 98,083 labels changes. An older result of the same instruction is another word. A
  copy of it on the stack must be forgotten when the call runs again.
- **Long chains of calls:** the walk kept 64 words of the stack and lost the return addresses below. With 128, ten
  labels come back and the CPU time is the same. An earlier measurement had said that longer stacks change no label.
  That was true while the literals hid the loss.
- **Memory of old Vyper:** only the analysis with ranges for memory offsets can follow it. Until that is merged,
  these functions are `nonpayable`, which says less, but nothing false.

Three tests had asserted the old belief. One of them stored a word from storage in memory, jumped to it, and demanded
`view`. When a test contradicts a fix, run its program before deciding which of the two is wrong.

The rule was first measured on the merge of all open branches, and an older note said "127 labels, so wait for the
merge". The cost was real, but nobody had asked how much of it a better walk would save.
