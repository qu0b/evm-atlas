# A loop that copies is a copy, if each turn proves it

**Context:** `ir::ssa` lists what a call passes on as pieces of values. Before `MCOPY`, solc passes on
`abi.encodeWithSelector(..)` with a loop, so the selector of such calls was unknown.

**What works:** an induction over the turns. At the start of a loop whose variables change by 32, assume that the first
`n` bytes are copied. Each way back has to show that one more word was copied from the matching address and that nothing
else was written. Check that once nothing changes any more, and never try the loop again if it fails. What is copied is
then read once, where the loop ends.

- **Values from within the loop** must not be part of the first addresses: they are other values in each turn.
- **The source must survive the writes.** Each store of a turn erases all that it can reach, so what is still known where
  the loop ends was not hit. That needs no check of its own.
- **Follow the way into a loop first.** With the exit first, everything behind the loop ran again for each thing that
  was found out about it.
- **A function that only copies knows nothing about its source.** It tells its caller where the bytes were. The length
  is often loaded two functions deeper, so "what was in memory when I was called" needs a name of its own, which only
  addresses may use.

**What went wrong on the way:**

- `self.x = self.x.take().filter(|_| self.x == other.x)` compares with `None`: `take` runs first. The states went back
  and forth until the limit on work, and only the time showed it, because the result was "too large" and not wrong.
- Letting a caller evaluate `mload(0x40) + size` for a free memory pointer that a function has moved lost facts. An
  expression has to be shown to be a pointer wherever it is used, a loaded word only where it was stored. The existing
  tests noticed that. The totals over 476 contracts moved by less than 1 % and hid it.
- A probe with one function per case showed three causes that these totals did not: loads of words that are made of
  two values, constant first bytes, and lengths that come from another function.
