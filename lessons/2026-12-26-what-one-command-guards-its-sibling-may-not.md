# 2026-12-26: What one command guards, its sibling may not

- Tried: reading commands that do similar work next to each other, and asking for each precaution in
  one of them whether the other has it. An independent model and 1,100 mutants had found nothing here
  before: a mutant can only change a rule that exists.
- Scope: `progress show --db`, `progress rollup`, `dataset promote`; then `verify-submission` next to
  `promote`, and `ingest-jsonl` next to `fetch` and to the reader of segments
- Yield, six faults:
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
  - `promote` takes bundles of up to 16 MiB, `verify-submission` any size. A contributor could see
    `ACCEPTED`, tier T0, for a bundle that is always rejected later. Both use one reader now.
  - `fetch` asks the node for its chain, and segments state the chain and the codehash of each row.
    `ingest-jsonl` ignored both fields: a row of chain 10 became a contract of mainnet, and a row
    whose code does not have the stated hash, as after a truncated copy, was stored with that code.
    Unknown fields are ignored by default in `serde`, so a dump that says more than expected is not
    contradicted by anything. A row that does not fit ends the run now.
  - Segments name the line of an invalid row, `ingest-jsonl` called every one "line 1". It also
    refused every row of a BigQuery export with a block number, because BigQuery writes integers as
    text there, although the architecture document names these exports as a source.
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
