# 2026-12-28: What Python reads from the catalog is one statement

- Tried: list every SQL statement in `py/evm_atlas`, to see which commands the NDJSON contract needs before Python can stop
  opening `atlas.db`.
- Scope: all 30 reads of `bytecodes`, `addresses`, and `verified_ground_truth`, in 18 modules.
- Yield: 28 of them are the same join, a contract with its verified record. `export` answers it, and `analyze --input`
  replaces the stored analysis, which can be from an older engine. Two are left: which codehash an address has
  (`sourcify.py`), and which contracts have no decompilation (`llm.py`). So is all writing.
- One fault of the first version of the parallel `analyze --input`, which all its tests passed: the loop that prints the
  records ended when the channel from the reading thread was closed. A thread that panics closes it as well. The client
  would then have got a normal summary, with fewer items and exit code 0. The end of the input is a message of its own now,
  and a missing one leaves the stream without a summary.
- Another one, found in review: that statement was not the only one. `export` first prints a record about the catalog, which
  comes from other statements, and each of them saw the catalog at another moment. If a second process added the first
  contract with an address in between, the output said that there is no chain, and then had a contract of one. `stats` and
  `progress show --db` read everything in one transaction, with a comment that says why, and nobody had compared the new
  command with them.
- Retry of: no
- Killed by: -
- Worth retrying: for every loop over a channel or a stream, list the ways it can end, and what the reader of the output
  concludes from each. For every new command, list the precautions of those that read the same thing.
- Evidence: `only_the_end_of_the_input_looks_like_one` in `crates/evm-atlas-cli/src/cmd/analyze.rs`, and
  `all_records_are_from_one_moment` in `crates/evm-atlas-cli/src/cmd/export.rs`.
