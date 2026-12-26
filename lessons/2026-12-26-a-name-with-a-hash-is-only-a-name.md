# 2026-12-26: a name with a hash is only a name

- Tried: flip one bit in the promoted segments of a mainnet dev catalog (2,848 contracts), 200 times,
  then run `dataset promote` again
- Scope: `segments/**/<sha256>.ndjson.zst` and `segments/bundles/<sha256>.json`
- Yield: 128 of 200 ended with exit code 0 and another `progress.json`. The manifest then listed the
  digest of the damaged file, as if it were right. Our zstd frames have no checksum, and a changed
  hex digit in an address or a codehash is a valid row. All commands compare the digest with the name
  now, also for staged segments that are named after one, and all 200 are refused.
- A kept bundle only had to exist. An empty file counted as published, so staging the bundle again was
  skipped as a duplicate and could not repair it. It is an error now, before anything is compiled.
- Cost: 1 s of CPU for 200 MB of kept bundles in each promotion.
- Retry of: 2026-12-26-stored-code-has-no-checksum.md found the same in the catalog, and nobody
  asked where else a hash is stored but not compared. Search for all such places at once.
- Killed by: n/a
- Worth retrying: no
- Not covered: a segment that is missing. `promote` on an incomplete copy of `segments/` publishes a
  smaller index without a word.
