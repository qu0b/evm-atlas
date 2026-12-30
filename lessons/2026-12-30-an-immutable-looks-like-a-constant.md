# 2026-12-30: an immutable looks like a constant, to an author and to the search for settings

- Tried: write sources for programs of a random mainnet sample that have none, of kinds that no author had tried with
  `new-submission`: solc 0.4 and 0.5, libraries, `viaIR` code of 64 to 397 bytes. Eleven programs, all T1, seven of
  them with the first draft. Four are from solc 0.4 and 0.5, and two of these do not name their release.
- Scope: `crates/evm-store/src/verify/comparison.rs` and `settings.rs`.
- Yield: the comparison names immutables. It showed `PUSH32 0x000...` with an address in the contract and `PUSH20` with
  the same address in the draft, and left it to the author to know what that means. solc writes a constant with as few
  bytes as it needs, so a zero in front of 32 bytes is an immutable. In the random sample, 7,042 of 20,558 codes of solc
  0.6.5 or later have one, and none of 1,134 codes of 0.5.9 to 0.6.4. Five of 5,423 older codes have one as well, and it
  was filled in when the contract was created there, too.
- Not repaired: the search for the settings compares runs of four instructions. An immutable has its value only in the
  contract, so each run with one is a difference under every setting. A proxy of 41 instructions with four immutables,
  `viaIR`, and 200 runs is called "42 % alike" without the optimizer. This is rare: of 88 generated drafts of four small
  contracts with two to four immutables, compiled with random settings, the search gets 86 right.
- Killed: let an immutable of the compiled code equal any push of the same size whose value the compiled code lacks. The
  proxy was right then, and every test was green. But of the 88 drafts, it won 2 and lost 3. All immutables are the same
  then, so a draft with other mistakes looked a little more like the contract with 200 runs than with 1 (0.8567 against
  0.8552). One real case and tests made for it are no measurement.
- Trap: the samples that the search was tested with could not show the fault. In 4 % of random codes of solc 0.6.5 or
  later, more than a tenth of all runs have an immutable, but in none of the 644 contracts with a public source that the
  samples were drawn from.
- Trap: a test of one branch asked for an error that another branch had turned into an answer. Both were green alone,
  and a merge without a text conflict would not have shown it. Only the tests on the merge did.
- Trap: the sample is sorted by the number of copies, and what is copied most without a source is often there to take
  money: the largest program that was left checks if `blockhash(block.number - 1)` is zero, which it is in the preview
  of a wallet, and pays only then. Read what a program does before writing its source.
- Retry of: 2026-12-29-settings-can-be-tried-with-a-draft.md
- Killed by: a comparison of the old and the new search, draft by draft
- Worth retrying: yes, with the sum of both measures. Among the settings that are true or that one of the two searches
  found, it ranks the right ones first for all 88 drafts. It was picked with these drafts, so it needs fresh ones. To
  keep the immutables apart, by the order in which they are used first, is no better alone: 3 of 88 are wrong.
- Evidence: branch `work/store-cli-find-settings`, `an_immutable_has_any_value_but_a_constant_does_not` and
  `a_push_that_is_cut_off_is_no_immutable`.
