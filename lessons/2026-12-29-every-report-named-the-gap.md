# 2026-12-29: every report named the gap, and nobody closed it

- Tried: giving each contract of both shared catalogs a storage layout that the scorer can read. solc before 0.5.13
  prints none, and Sourcify has those of Vyper in Vyper's own format. `refine-layouts` repairs both since 2026-12-27.
- Scope: 6,403 dev and 6,651 blind contracts; `main` (f1cc7da4) against the merge of all open branches (f2c7e1df)
- Yield: a third of both catalogs was in no score of storage, and no Vyper contract at all. `eval` printed how many
  (`without_layout`) and `compare` said `NOT JUDGED`, and still 28 draws went in without the command that repairs it.
  With the layouts that existed already, 5,750 dev contracts can be judged instead of 4,326, and 6,055 blind ones
  instead of 4,319.
- In the 2,882 contracts with variables that were judged for the first time, `main` has all 6,552 mappings right and
  20,930 of 20,941 other slots. Eight of the 11 are right as well: before solc 0.5, a local variable without a data
  location points to slot 0. So the gap hid nothing bad. Nobody could know that.
- **It hid a difference between two engines.** The merge finds one variable less among the blind contracts of solc 0.1.
  A script traced it and printed only kinds of instructions: it replaced one comparison after the other by something
  that no engine can know, then one literal after the other by its neighbor, and looked when the variable came back.
  The cause is a comparison that no number meets, so the read never runs and the new engine is right.
- Two checks before that proved nothing, although they looked like an answer. 180 calls ended without an error,
  because the contract has no code any more. With its code put back, no call came as far as the comparison. **Count the
  instructions that ran before you believe a zero.**
- **A number in a report is no repair.** It has to stand where somebody can still act, so `sample-catalog` counts these
  contracts for each draw now.
- **The repair is not free for others.** `refine-layouts` asks Sourcify's API once for each contract. After about a
  thousand lookups in a quarter of an hour the API refused: it is for single lookups, as `corpus/README.md` has said
  all along. The run was stopped with five of six parts done. Look up where a command gets its data before you
  start it on a thousand contracts.
- Retry of: no
- Killed by: the limit of Sourcify's API, for the contracts that still have no layout
- Worth retrying: yes, once `refine-layouts` can read the sources from Sourcify's Parquet export
- Evidence: `test_sampler_counts_contracts_whose_storage_no_score_can_judge`, "Building a catalog" in `corpus/README.md`
