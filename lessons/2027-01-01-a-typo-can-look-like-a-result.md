# 2027-01-01: A typo can look like a result

- Tried: 68 commands with one mistake each (a path with a typo, another chain, the wrong kind of file, a wrong line in a
  file), and the same commands with a reader that goes away and with a full disk. That takes seconds to run and a few
  minutes to read. For each answer: does it say what was wrong, and is the exit code not 0?
- Scope: `dataset`, `progress rollup` and `show`, `import-signatures`, `ingest-jsonl`, `reanalyze`
- Yield, eight answers that looked like a result or did not help. All tests were green, because they check that a wrong
  input is refused, and not what the user reads:
  - `export-indexed --chain-id 10` and `export-sourcify-refs --chain-id 10` wrote a segment without rows from a catalog
    of chain 1, exit code 0. `ingest-jsonl` refuses the same mistake.
  - `progress rollup` said 0 of 0 contracts for a directory without segments, and for another chain.
  - `promote --staging stagin` said that nothing was staged, as if the directory was there.
  - `ingest-jsonl typo.jsonl` failed, but left a new and empty catalog behind, which later commands read.
  - An address that the catalog refuses ended `ingest-jsonl` without the number of the line, in a dump that can have
    millions of them. The same for a full disk.
  - `import-signatures` only counted the lines that it refused if it refused all of them, so `mint(uint)` and
    `burn(uint256 amount)` got no reason.
  - `import-signatures names.txt | head` failed after the import had succeeded, and if nobody read its warning either, it
    panicked. The test for that had a list of nine commands, and this one was not in it.
- Two existing tests refuted the first place for the check of the chain, the library: its exports give no rows for another
  chain, and a verified contract without an address is exported for every chain. So the commands check it, with the same
  call as `ingest-jsonl`. Only the whole suite showed that, not the tests of the changed files.
- Left as it is: a missing `--staging` is no error, only a note, because copying an empty bucket creates no directory.
- Checked: both exports of a catalog with 7,259 addresses are the same as before, byte for byte. Each new test fails with
  the old program.
- Killed by: n/a
- Worth retrying: yes, for each new command, and for each list of commands in a test: is the newest one in it?
- Not covered: `promote` with another chain than its segments, which reports 0 of 0 contracts, and then the index is
  about that chain.
