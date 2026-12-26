# 2026-12-26: a full disk is not a bad submission

- Tried: `dataset promote` with good bundles on a machine that has a problem
- Scope: what `promote` does with a bundle that it cannot check
- Yield: before, no directory for temporary files, a compiler killed by the system, and a damaged row
  in the catalog each rejected good bundles, with exit code 0. The design document lets staged files
  expire after a rejection, so the submission would be lost. Now such a bundle is neither accepted
  nor rejected. It is listed with its reason, the rest of the run is finished, and then the exit code
  is 1.
- Retry of: no
- Killed by: n/a
- Worth retrying: no
- Why the run goes on: a bundle can cause the problem itself, by using all memory of a small machine.
  If that ended the run, one contributor could stop everyone.
- Why only SIGKILL counts: a compiler that reaches the limit that we set for it ends in another way,
  so such a bundle is still rejected.
- Not covered: a compiler that is only slow because the machine is busy still reaches the time limit,
  and a compiler that reports a full disk itself exits like after any other error. Both are
  rejections.
