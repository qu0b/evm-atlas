# 2026-12-27: An error while reading says nothing about what is in the file

- Tried: letting single system calls on single staged files fail while `dataset promote` runs (store-cli). A preloaded library makes the n-th `lstat`, `realpath`, `open`, `dup`, `read`, `opendir`, or `readdir` of one path return an error, for six errors.
- Scope: `segment.rs`, `dataset/staging.rs`, `dataset/bundles.rs` in `crates/evm-store/src`; found by a review of #347, for segments only.
- Yield: 46 of 54 cases with two of the errors rejected a good file with exit code 0, which is the signal to clean up `staging/`. A directory that could not be opened took all files below it along. One that failed while it was listed did the opposite and ended the whole promotion. Now each of them is "not checked" with exit code 1, the other files are promoted, and the next run takes the rest.
- Retry of: 2026-12-26-a-full-disk-is-not-a-bad-submission.md. It asked whose fault an error is for the compiler, the disk, and the catalog, and not for the staged file itself, because that belongs to the contributor. Its content does; whether we can read it does not.
- Killed by: the obvious rule, "an I/O error is ours". The errors of the zstd decoder have the same type, and they are the fault of the file. Only errors with a number come from the system.
- Not a host fault: a path that is longer than the system accepts. No later run can read it either, so it would keep the exit code at 1 forever.
- Found on the way: the listing kept one directory open for each level, so 200 nested directories failed with a limit of 64 open files. That error looks like a problem of the machine, and the contributor makes it.
- Worth retrying: no.
- Evidence: PR #347; `an_error_of_the_system_does_not_refuse_a_staged_file`, `staged_files_that_cannot_be_read_stay_staged`, `deep_staging_directories_do_not_need_an_open_file_each`.
