# 2026-12-30: A fixture knows only the form that its author knew

- Tried: a check of a parameter whose failure is answered with a text was taken for one of the source, because the decoder
  of solc reverts without data. The first version of that rule looked for the zero length that the code pushes.
- Scope: `crates/evm-re/src/ir/params.rs`, code of solc since 0.5.9
- Yield: it passed all nine builds of its own fixture, and made 176 right lists of the dev catalog wrong. Via-IR code takes
  the zero for `revert(0, 0)` from the stack or from the memory, which the fixture did not do. An hour later, a second rule
  that had been measured on 406 contracts broke a list of one of the other 6,600.
- Retry of: no
- Killed by: -
- Worth retrying: the rule holds since it asks what a length can be, and not how it is written (`may_refuse`).
- Evidence: `a_decoder_reverts_without_data_and_the_source_can_do_anything_else` and `the_length_of_another_list_is_no_index`
  in `crates/evm-re/tests/parameter_types.rs`

Both faults showed only in a comparison of the old and the new rules on every contract that is at hand, which takes a minute
with stored analyses. The first test that was written for the second fault passed on the faulty version as well, so it proved
nothing. Run each new test on the version that it is meant to catch.
