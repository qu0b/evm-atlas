# 2026-12-26: an index cannot show what it lost

- Tried: remove one of the two promoted segments of a mainnet dev catalog (2,848 contracts), then run
  `dataset promote` again. Also `progress rollup` without `--sourcify`
- Scope: `index/manifest.json` and `index/progress.json`
- Yield: exit code 0 both times, and the published coverage fell from 99.89 % to 0.00 %. Each file that
  was left is valid, so no check of files can notice this. The previous manifest lists what there has
  to be, and both commands were about to overwrite it. They compare with it now, and refuse.
  `--withdrawn <SHA256>` names a segment that was removed on purpose. It is needed once.
- `promote` compares twice: file names before the bundles are compiled, which can take hours, and
  digests just before the index is replaced.
- An existing test used one index for two directories with segments. That is the mistake that is
  refused now, so the test has two indexes. Its assertions are the same.
- Killed by: n/a
- Worth retrying: no
- Not covered: a copy that lacks `index/manifest.json` as well looks like a first run. A kept bundle
  that is missing still makes its record count, because records of older versions never had one.
