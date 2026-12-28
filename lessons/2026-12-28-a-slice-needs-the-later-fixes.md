# 2026-12-28: The first slice of a finished branch did not have the fixes that came later

- Tried: a branch of 13,400 lines (the SSA lifter) in slices that can be reviewed. The first one was the state before
  the next feature began, with two limits that were added later written in by hand. All of its tests passed.
- Scope: `ir/ssa.rs`. Not used by the pipeline yet.
- Yield: a diff of the slice against the finished file, read hunk by hunk, showed a third fix that was missing. How
  large an address can be depends on up to 255 sums, and each of them was compared with all that branches had shown.
  Asking "who pays for this loop?" for every other loop found three more. The first and the last of them are in the finished
  branch, too:
  - `ISZERO` 20,000 times and `DUP1` 1,000 times: each value on the stack was followed through the whole chain, at every
    edge. `!!!x` is `!x` now, so there are no chains;
  - each `MSTORE` looked at all words in memory that are known, up to 256. Only those that it hits are looked up now;
  - each jump compares the possible return addresses with the whole stack. That counts as work now, and a quotient of
    constants as several instructions.
- Retry of: `2026-12-26-calls-instead-of-copies.md`
- Killed by: -
- Worth retrying: no; prevention: take each file of a slice from the finished branch and remove what belongs to later
  slices, or read the diff between the two before the first test run.
- Watch out:
  - all 43 tests of the lifter passed with the faults in, among them hostile programs of 24 KB. Those were written for the
    limits that somebody had thought of;
  - a program for such a fault can miss it. At first, both ways of a branch led to the same block, an empty stack ended the
    call, and without a loop nothing multiplied what was not counted. Put the fault back and see the test fail.
  - the comparison with the bytecode was the last test to be run and failed at once: contracts of newer Vyper releases had
    joined the fixtures since the slice was cut, and only a later slice can follow their jump tables.
- Evidence: `crates/evm-re/tests/lifter_memory.rs`, `single_steps_that_look_at_much`.
