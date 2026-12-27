# 2026-12-27: "Cannot tell" is not "fine"

- Tried: letting every system call of every command fail once, one per run (store-cli). `strace -f -b execve -e inject=CALL:error=EIO:when=N` does that to any program without changing it. A run is right if it fails and the same command recovers afterwards, or if it gives the same output and files as without the fault. What a command refuses, it has to refuse with every fault, too.
- Scope: every command of `evm-atlas` except `fetch`, 3,053 failing calls in 30 command lines, 20 that succeed and 10 that have to refuse.
- Yield: nothing in `ingest-jsonl`, `reanalyze`, the exports, `emit`, `stats`, and `verify-submission`, whose errors all go through `?`. Three checks turned an error into "fine", each with `.ok()` or `is_ok_and`:
  - A `progress.json` that could not be read counted as "not of another chain", and was replaced by the report of another chain.
  - A `-wal` file that could not be looked at counted as "no changes", so an outdated catalog was read as if it were complete.
  - A segment whose path could not be resolved was listed in the public manifest by its local path.
- Found on the way: a link to a directory that is not there was left out of a rollup without a word. And `eprintln!` panics if stderr cannot be written, so `evm-atlas fetch A B 2>&1 | head -n 1` ended at a note about A and never stored B.
- Left as it is: `stats` and `query-selector` create a missing catalog. If that fails halfway, they refuse the file without tables from then on, until `ingest-jsonl` or `fetch` completes it. Existing tests want both, creating a missing one and refusing one without tables.
- Killed by: looking for such places by reading. A review of all these files on 2026-12-26 found none of the three, because `.ok()` looks deliberate, and one had a comment that explained why a damaged report is fine. An unreadable one is not a damaged one.
- Rule: a check that compares with something on the disk has three results. Only "not found" may count as "there is none".
- Worth retrying: yes, after each new command or new check. It takes three minutes in four shards. Take a compiler that remembers its answers, and detach from it (`-b execve`), or its own errors look like ours.
- Evidence: PR #347; `a_report_that_cannot_be_read_is_not_replaced`, `refuses_a_snapshot_if_it_cannot_look_for_unmerged_changes`, `a_segment_whose_place_is_not_known_is_not_listed_by_its_local_path`, `a_link_that_leads_nowhere_is_not_left_out_of_a_rollup`, `closed_pipes_for_both_outputs_are_no_error`, `fetch_goes_on_when_nobody_reads_its_notes`.
