# The lowest address of an element is not where its array starts

**Symptom.** `numbers[at + 1]` with `uint8 at` and `numbers` at slot 3 was reported as a variable at slot 4, by every
compiler from solc 0.4.26 to 0.8.35. `numbers[1 << (at & 3)]` was slot 4 as well, and `numbers[9 / ((at & 3) + 1)]` slot 5.

**Cause.** An index was a number between two bounds, and the slot was the lowest possible address. That is the same thing
only for an index that can be zero. All tests used an argument as the index, whose lower bound is always zero.

**What holds.**
- A bounds check compares the index and not the address. So what is compared counts from zero, whatever its bounds are,
  and constants that are added later belong to the address.
- An address is an index times a constant, plus constants. Anything else that is computed from an index, such as
  `90 >> x` or a product of two numbers, counts from zero itself and is no address.
- So a number needs its bounds and, apart from them, the value for index zero. One cannot be read from the other.

**Does not work.** Optimized via-IR code turns `(at + 1) + 3` into `at + 4` and checks `at + 1`. The address alone does not
show the slot any more. The check would have to be matched with the address, as two expressions of the same argument.

**For the next one.** Real contracts hardly show this: 14 of 8,516 whole reports change, and for one verified contract a
slot that does not exist is gone. No score had pointed to it. It was found by asking what the random test of constants
meant by "`1000 >> x` is slot 250". When a rule uses the end of a range, write the program in which it is not zero.
