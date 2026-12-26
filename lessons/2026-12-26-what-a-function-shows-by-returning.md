# What a function shows by returning

**Problem.** solc 0.8 encodes strings in functions of their own: `end = encode(p, text)` calls `copy(len, to, from)`,
and `len` is never checked. The lifter lost all that stands in front of a string: the selector of an error, the first
words of an event, of a result, and of a call. In a probe with five such functions, 43 of 58 cases
were unknown before.

**What was missing, in the order in which it was found:**
- In `mstore(a + b, 0)`, only the callers know which argument is the pointer. Now the other one is tried when the
  first one cannot be shown.
- `copy` only returns if `len` was small. So `len` is small for its caller behind the call, if every way to a return
  shows it. A call of the function to itself shows nothing.
- `length(sload(slot))` is called twice, to allocate and to copy. Both are equal if the function depends on nothing
  but its arguments, and if nothing between the two loads can write to storage.
- A function that hashes writes to the scratch space. That took away what it had written behind its argument, because
  nothing said that the argument is a pointer. That is assumed now, and shown for all callers.
- A length that was loaded from memory was never tried as something small.

**Each of these is a guess that is checked afterwards,** so a wrong one costs a round of lifting, not a wrong
answer. Fewer functions than before need a second round, and none reaches the limit of rounds.

**What went wrong on the way:**
- The first idea alone changed nothing. The check for writes asked whether a number counts up in small steps, and
  never what branches show about it. Only a trace of the doubts of each round told that.
- Taking `p + len` for "somewhere behind `p`" made calls worse, 76% to 71%: a second write at `p + len + 4` took the
  first one at `p + len` away, although their distance is known. A write keeps both descriptions now.
- Six of the first 14 planted mistakes were noticed by no test. All were about functions that call others, two
  different earlier answers, and which argument or result is meant.
- One run said that all mistakes were noticed, and the control as well. The copy of the sources had old timestamps,
  so the last broken build was tested again. Look at the control first.

**Not a gap.** About a third of the errors that are not known completely are texts that old compilers copy out of the
code: `codecopy(p + 68, .., 43); revert(p, 132)`. The bytes behind the text were never written, so nobody knows them.

**Not covered.** `target.call(abi.encodeWithSignature(..))` copies its data in a loop. What a loop copies is not known.
