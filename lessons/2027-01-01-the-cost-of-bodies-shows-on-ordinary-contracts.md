# 2027-01-01: the cost of the function bodies shows on ordinary contracts, not on the families of hostile programs

- Tried: the CPU time of `main` and of a merge of all open branches, report and skeleton apart, on families of hostile
  programs (short pieces of code repeated to 24 and 64 KB, one program per costly instruction) and on real contracts.
- Scope: about 400 hostile programs that begin like code of solc, 200 that begin like code of Vyper, 528 dev contracts.
- Yield: no hostile program took longer than the slowest one on `main`. The real contracts took 45 ms each on `main` and
  83 ms on the merge, nearly all of it for bodies. Two fifths of what the bodies add were one line: `moved_places` looked
  for each place of each log in all logs. A function that returns a text has hundreds of logs, and no budget counted
  these searches. 202 bytes of code took 6.02 s of CPU time. Now each log is compared with the first one alone, the same
  set: 0.084 s, and the skeletons of ordinary contracts are the same and take about three quarters of the time.
- Retry of: no
- Killed by: -
- Worth retrying: yes, after each new walk: profile ordinary contracts as well. None of the families has a text in
  storage, so none of them got to this line. And measure each change alone: two others that looked just as good in the
  code (operands that were cleared for each instruction, bytes that were compared part by part) gave 1 to 2 % and were
  dropped.
- Evidence: `crates/evm-re/tests/text_lengths.rs`, `a_place_moves_if_one_log_differs_there` in `emit/lengths.rs`, #384
