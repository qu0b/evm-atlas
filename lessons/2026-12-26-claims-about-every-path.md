# "On every path" is not true when the budget ran out

**Symptom.** A function that takes ether was reported as guarded against it. One way to it was tested for
`CALLVALUE == 0`, the other one was not, but it was still waiting when the exploration reached its limit on states.

**Cause.** `callvalue_guarded_blocks` was the conjunction over the paths that had been explored. Facts of the form "some
path does this" stay true when an exploration stops early. Facts of the form "every path does this" do not.

**What holds.** At the limit, follow the states that still wait without contexts, which takes time linear in the code
size, and drop the claim for every block that they can lead to. The addresses they return to are in the states, not in the
code ahead of them, so the stacks and the memory have to be searched as well. The random check against execution left out
programs that reach the limit, so it could not notice.

# Call data offsets need the callers of the decoder

**Symptom.** `calldata_offsets` was empty for 990 of 997 verified contracts of solc 0.5 to 0.7, and for more than half of
those of solc 0.8. Some of what it did list was never read.

**Cause.** It came from a second, older interpreter that looked at one block at a time. ABI decoders are functions that
add an offset to a start they are given, so the place is only known with the caller. That interpreter also ignored
`SWAP` below the known stack, calculated with 64 bits, and did not notice when one write overlaps another.

**What holds.** The whole-contract exploration has the value already. Collecting it there took fifteen lines and
replaced three hundred.

**Does not work.** `calldata_offsets` does not tell which function reads a place. An index into an array of the call data is
a range and not listed, although the start of the range is a constant.

**For the next one.** When two interpreters answer the same question, the weaker one hides its faults behind a field that no
score covers. Look for output that nobody scores.
