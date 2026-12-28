# 2026-12-25: tell old reports from new ones by pass versions that people raise

- Tried: an engine fingerprint over the id and version of every pass, as in #30 and #32.
- Scope: `pipeline.rs` in `evm-re`; 912 dev contracts, `main` against the merge of all open engine
  PRs, both with the envelope of #30.
- Yield: 710 of 912 reports differ in selectors, mutability, events, storage, proxy, or operation
  counts. The fingerprint is the same for all of them.
- Retry of: no
- Killed by: the changes are in the selector, RC-CFA, and symbolic code below the passes. Nobody
  raises the version of a pass for that, and no test asks for it.
- Worth retrying: no, not as the only sign. The fingerprint now also contains a digest of the crate's
  source. It changes for a comment too, so a report may be called old although it is not. The other
  mistake, calling an old report current, does not happen for changes in this crate.
- Also: a pull request can be green and merge without a conflict, and still not compile. #30 and #32
  both list every field of `SymbolicSummary`, and `main` got two more after their last CI run. Build
  the merge before relying on the checks of an old branch.
- Evidence: `fingerprint_tracks_the_source_of_the_engine` in `crates/evm-re/src/pipeline.rs`
