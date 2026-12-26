# 2026-12-26: a hash is not a copy

- Tried: follow `docs/verifiable-submissions-and-progress.md` with one real bundle, then look at what
  is left when `staging/` has expired
- Scope: `dataset promote`, five places in `staging/`, solc 0.8.28
- Yield: two ways to lose a good submission.
  - An accepted bundle left a record with its SHA-256, and no copy. The record said "exact match",
    nobody could check it, and staging the bundle again was skipped as a duplicate. Now it is copied to
    `segments/bundles/<artifact_sha256>.json` before its record is written.
  - The document lets contributors write to `staging/<contributor>/` only, but `promote` looked at
    `staging/bundles/` and four other fixed places. It reported "0 checked" with exit code 0 for the
    rest. Now both places work, and files that are not recognized are listed as rejected.
- Retry of: no
- Killed by: n/a
- Worth retrying: yes, for each documented workflow. The tests staged files where the code looked for
  them and compared tiers and counts, so none of them could notice either gap.
- Not covered: `verify-submission --record-out` writes a record without a copy, because the submitter
  still has the bundle.
