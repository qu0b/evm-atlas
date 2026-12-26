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
- Second look, an hour later: publishing the staged file as it was gave its owner a place for text that
  no check had seen. JSON parsers drop unknown fields, and of two sources with the same name only the
  last one counts, so a file with a forbidden license went through next to a good one. Bundles of old
  records were even copied without any check. Now the parsed bundle is written again, without the fields
  that a recompilation does not use, and a bundle that has no copy yet is always checked first. This is
  the same mistake as in `2026-12-26-a-compressed-file-holds-more-than-its-content.md`.
- Retry of: no
- Killed by: n/a
- Worth retrying: yes, for each documented workflow. The tests staged files where the code looked for
  them and compared tiers and counts, so none of them could notice either gap.
- Not covered: `verify-submission --record-out` writes a record without a copy, because the submitter
  still has the bundle.
