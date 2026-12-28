# 2026-12-26: Telling whether reported errors that no ABI lists are wrong

- Tried: explaining an error precision of 0.932 on a new blind draw (32 of 473 are in no ABI), against 0.980
  on dev (10 of 507), without looking at a blind contract.
- Scope: all 42 unlisted errors of 235 dev and 244 blind contracts, totals only for the blind ones.
- Yield: none of the 42 is wrong. 26 are declared as an `error` in the contract's own sources, 16 are the
  hash of a signature text there. The 32 blind ones come from 5 contracts.
- What did not help:
  - Looking the names up. The signature database has none of the 42, but it also has only 5 of the 36 errors
    that the ABIs of the same dev contracts do list.
  - Asking whether another verified contract declares them: 3 of the 32 blind ones, against 64% of the listed
    errors. That made them look wrong, but errors of one project are declared nowhere else.
- Killed by: checks that also reject most of what is known to be right.
- Worth retrying: the same for unlisted events and functions, where the sources are available.
- Traps: rare items cluster. Count the contracts that a changed score comes from before calling it a
  regression.
