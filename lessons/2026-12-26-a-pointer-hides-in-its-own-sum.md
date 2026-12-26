# A pointer hides in its own sum

**Area:** `ir/ssa` (free memory pointer), 2026-12-26

- **What went wrong:** legacy solc finds the word in which a string ends with `to + length - (length & 31)`. The lifter
  did not see that this is behind `to`, so the write there could have hit the free pointer, and every later read
  through the pointer was lost. In a sample of 9,660 functions, more than 280 failed for this reason first.
- **What works:** `x + n - (n & mask) = x + (n & ~mask)` holds for all numbers of 256 bits and every mask. A rewrite that
  is exact needs no rule of its own in the proof, which already knows sums of a pointer and a small number.
- **Second cause:** after an allocation of `n` bytes the pointer is known, `0x80 + round(n)`. Taking constants off an
  address first leaves `round(n)`, which nobody recognizes as a pointer. Look for the pointer on the way.
- **What did not work:** splitting an address that is a pointer itself into an older pointer and a rest. It needs no
  assumption, and the split makes the write look as if it hit everything behind the older one.
- **How it was found:** count the *first* claim that fails in each function. Counting all rounds showed only consequences.
