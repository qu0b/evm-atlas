# 2026-12-26: a digest in a record is a path

- Tried: put other texts than a digest and a name into the rows of a submission segment, then run
  `dataset promote` and `progress rollup`
- Scope: `SegmentKind::Submissions` in `segment.rs`
- Yield: `"artifact_sha256": "../../index/progress"` leads from `segments/bundles/` to a file that
  always exists, so the contract disappeared from `contracts_without_bundle`. A named pipe made
  `promote` wait forever. 56,000 bytes of source code as `submitter` got into `progress.json`, and so
  did an escape sequence. Such rows are refused now, as in the other two kinds of segments.
- Cost: none that can be measured
- Retry of: n/a
- Why it was missed: bundles were checked, and `promote` writes only rows that come from bundles. But a
  mirror also reads segments of others, and `progress rollup` takes any file. The rule belongs where
  a row is read. A review pointed to the texts; asking where each field is used led to the path.
- Killed by: n/a
- Worth retrying: no
