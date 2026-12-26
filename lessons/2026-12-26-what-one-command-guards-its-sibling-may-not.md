# 2026-12-26: What one command guards, its sibling may not

- Tried: reading commands that do similar work next to each other, and asking for each precaution in
  one of them whether the other has it. An independent model and 1,100 mutants had found nothing here
  before: a mutant can only change a rule that exists.
- Scope: `progress show --db`, `progress rollup`, `dataset promote`
- Yield, three faults:
  - `stats` reads all its numbers from one snapshot of the catalog, `progress show --db` did not. It
    reads one table after the other, so next to an `ingest-jsonl` it reported states that the catalog
    never had: 6 contracts and 4 addresses, where every address had been added with a contract of its
    own and another one without an address.
  - `promote` lists segments by their path in the bucket, `progress rollup --manifest-out` as they
    were given. With an absolute path, the public manifest showed the directories of the machine that
    wrote it.
  - Both compare a new manifest with the old one, but neither compared the reports. `--chain-id` is 1
    by default, so forgetting it replaced the report of chain 10 by one of chain 1, exit code 0.
    `promote` notices that now before it compiles anything, and again when it has the lock.
- A report that cannot be read is written again. Unlike a manifest, it says nothing that the segments
  do not say.
- The first idea for a test of the snapshot, one contract at one address for each write, cannot fail
  for the report: a contract that is only in the later table is counted as well, so both numbers
  still agree. Think of the state that must not exist, and check that the old code shows it.
- Killed by: n/a
- Worth retrying: yes, for each new command that reads a catalog or writes to `index/`.
- Not covered: segments outside of `segments/` next to the index have no path in the bucket and are
  listed as they were given. An index has one report, so other chains need a file or directory of
  their own.
- Evidence: PR #347
