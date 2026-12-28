# 2026-12-28: What the caller chooses needs a mark, not a list of values to try

- Tried: make "a body does what the code does" true for every call that the ABI allows, not only for encodings that
  compilers make. The sizes and places of the arguments were tried one after another, and each audit found a call that
  was not on the list.
- Scope: `crates/evm-re/src/emit/layout.rs`, `emit/follow.rs`, `emit/bodies.rs`
- Yield: of 960 functions with a random condition on the encoding or on unused bits, none has a wrong body any more;
  before, 10 of 38 bodies were wrong. What real contracts lose is in the PR.
- Retry of: 2026-12-26-sizes-that-nobody-tried.md
- Killed by: -
- Worth retrying: loops over the elements of a list, which have no body now. Both checks have to allow them
- Evidence: `tests/hidden_layouts.rs`, eleven builds from solc 0.4.26 to 0.8.28

## What was learned

1. **A list of values never covers a choice.** Two arguments may share their data, the second of three may come last, and
   `offset - 64 == -31` holds for one offset only. Each fix added values to try, and the next condition needed others.
2. **A word that follows from a choice carries what it is: a sum.** The offset of an argument, its length, and the size of
   the call are unknowns, and the word is a number plus a factor for each. A comparison may decide something only if its
   result is the same for all calls that the ABI allows, and that is a question about the sum: the data of an argument
   ends before the call does, and the call has at least the head.
3. **That tells the checks of a decoder from conditions that look like them.** `calldatasize() < 36` is false for every
   valid call of `f(bytes)`, and `calldatasize() < 37` is not: with an offset of zero, one word is both the offset and
   the length. No list of known shapes is needed.
4. **Marks have to follow the address, too.** `mstore(add(0x300, offset), 1)` and then `mload(0x340)` never computes with
   the offset, and still depends on it. A load that may reach such a write in another call has a mark.
5. **A rule that nothing shows to work does not work.** Loops over a list were meant to be allowed if two rounds in a
   row do the same. An older check behind it compares calls with two, three, and five elements, whose loops make
   more or fewer decisions, and refused them all. The rule was right and had no effect, so it is gone. The test that
   asked for such a body had been written, but nobody had run it.
6. **Bits that a type does not have are bytes that nobody knows.** One more call has them in every argument. A jump on
   them is the check of a decoder if its other way is refused; and if a decoder ignores them, they never show up in what
   the function does. A `bool` is special: old decoders take every number but zero for `true`.
7. **Both kinds of proof stay.** The sizes that were tried before see what the marks may miss, and cost little.
8. **Look at the ordinary contracts before believing in a rule that refuses.** The first version lost 557 bodies, all in
   contracts of Vyper: old releases copy the first word of the call to memory and load the selector from there, which had
   the mark of the whole word. No program that I wrote for the rule showed it.
9. **Work that a rule adds has to cost something.** Each load looks at everything that was written before, and nothing
   counted that: 7.7 s of CPU time instead of 0.3 s for a program of 18 KB with many places in memory.
10. **A label says what the ABI allows, not what the code refuses.** The walk set the call value to zero for each function
    that is not `payable`. The functions of a library never are, no compiler makes them refuse a value, and they run with
    the one of their caller: `return msg.value` had the body `return 0`. The report knows both facts, and only the check
    in the code may decide.
