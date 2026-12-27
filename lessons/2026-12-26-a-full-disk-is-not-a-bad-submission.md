# 2026-12-26: a full disk is not a bad submission

- Tried: `dataset promote` with good bundles on a machine that has a problem
- Scope: what `promote` does with a bundle that it cannot check
- Yield: 11 problems of the machine rejected good bundles, with exit code 0. The design document lets
  staged files expire after a rejection, so the submission would be lost. Now such a bundle is neither
  accepted nor rejected. It is listed with its reason, the rest of the run is finished, and then the
  exit code is 1.
  - Found first: no directory for temporary files, a compiler killed by the system, a damaged row in
    the catalog.
  - Found by asking what else can go wrong: a busy machine that reaches the time limit, a disk that
    fills up while Vyper unpacks itself, a compiler that is not installed, not executable, half
    downloaded, or another release than its name says, and a run without `--vyper` or `--db`.
  - The most ordinary one: `--solc solc`, as in the README, rejected every bundle for another version
    than the installed one.
- Retry of: no
- Killed by: n/a
- Worth retrying: no
- How to tell: after a failure, ask the same compiler for `--version`, with the same limits and
  directories. If it is another release, or gave no output and cannot do this either, the failure says
  nothing about the submission. This also finds causes that nobody listed. The versions printed by 111
  releases of solc (0.4.4 to 0.8.39) and Vyper (0.2.4 to 0.4.3) are those of their file names.
- Time: only CPU time counts against a submission (10 minutes). The clock allows three times as much,
  and reaching that limit means that the machine was busy.
- Why the run goes on: a bundle can cause the problem itself, by using all memory of a small machine.
  If that ended the run, one contributor could stop everyone.
- Why only SIGKILL counts: a compiler that reaches a limit that we set for it ends in another way, so
  such a bundle is still rejected. The limit of CPU time is a soft one for this reason: at a hard one
  the system sends SIGKILL.
- The price: a bundle for a version that does not exist is never rejected, because nothing here knows
  which versions exist. Somebody has to delete it.
- Not covered: a contract that is missing in the catalog is still a rejection.
- Later, the same fault for staged references: with `--confirm-refs`, one damaged page in our own catalog
  rejected a whole honest export, also with exit code 0, and so did a copy that could not get its final
  name. Bundles had been fixed, segments had not. Now the run ends with an error and names the file, as it
  already did when the disk was full. Tests: `a_damaged_catalog_is_not_the_fault_of_a_reference`,
  `a_copy_that_cannot_be_kept_is_not_the_fault_of_the_segment`.
- Rule: a function that returns "rejected" may only return it for what the sender controls. List every `?`
  below it and ask whose fault it is.
