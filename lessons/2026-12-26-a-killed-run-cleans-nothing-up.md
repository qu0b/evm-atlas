# 2026-12-26: a killed run cleans nothing up

- Tried: reading `progress.rs`, `segment.rs`, and `promote_staging` of #347 a second time, then
  stopping `dataset promote` with a signal at three points of a run over 1.5 million rows.
- Scope: `crates/evm-store`.
- Yield: one fault. Temporary files are removed in `drop`, which does not run after a signal, Ctrl-C
  included. One of the three stopped runs left a partial segment in `segments/`. That directory is
  public and append-only, and no later run removed the file. Readers were never affected, because the
  name is not one of a segment.
  - A promotion now removes temporary files in its output directories that nobody wrote to for a day.
  - The process id in the name cannot tell whether the owner still runs: ids belong to one host or
    container, and the directory can be shared. A file lock could, but there is a moment between
    creating a file and locking it, and not every shared file system has locks.
- Not covered: `dataset export-*` and `progress rollup` write next to an output path that the user
  names. What a killed one leaves there stays, since that directory is not ours to clean.
- Retry of: no
- Killed by: -
- Worth retrying: yes, stopping other commands in the middle and looking at what is left.
- Evidence: branch `work/store-cli-segment-streaming`, tests
  `only_old_temporary_files_are_abandoned` and `a_promotion_removes_what_a_killed_one_left`.
