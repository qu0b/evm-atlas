# A random test that finds nothing may not be able to

**What happened.** The rules for loops that copy memory (`ir/ssa/copy_loops.rs`) had a generator of random programs, and
1,500 of them showed no difference between the lifted function and its bytecode. Then 41 mistakes were planted in the
rules, one at a time. **31 went unnoticed**, among them leaving out the whole proof.

**Why.** Each program had several small chances of something odd. Most programs were ordinary, some had two oddities
that hid each other, and what was read afterwards often did not contain the bytes about which the claim was wrong.

**What helped.**
- Name the ways in which a program can differ (`Odd`), and give half of the programs exactly one of them.
- Make a wrong claim visible: fill the target with something that is not zero, keep source and target apart, and read
  from where the wrong claim would start.
- Plant the mistakes again after each change, and run the control without a mistake first.

**What the rest showed.** Some rules could be removed without any test failing. That is a question, not an answer: for
some of them, another rule already covers the case, and they are gone now. For another (a function that is called in each
turn ends what is known), no program needed it. One was written by hand, and without the rule its result is wrong.

**Not every survivor is a gap.** Two rules can cover for each other, so remove both before calling them needless. The
program must fail for the pair.
