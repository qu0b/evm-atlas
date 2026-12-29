# 2026-12-29: a right answer looked like overfitting, because the truth was silent

- Tried: reading what all open engine PRs together change in the scores of both whole catalogs. Labels got worse for
  8 functions on dev and for 65 on the blind holdout, all of them compiled by solc 0.3.
- Scope: `eval`, `compare`, and `compile-rate`; 600 contracts from before solc 0.4 with 4,945 functions
- Yield: the engine was right. It had learned to see `if (msg.value > 0) throw;`. Before 0.4.0 there was no `payable`,
  every function took ether unless its own code refused it, and the ABI says neither. The scores had filled the gap
  with `payable`. Our rule for a change that helps dev and hurts the holdout would have sent two right PRs back.
- **A gain that turns into a loss on the holdout asks two questions: is the rule too narrow, and is the truth true?**
  Scores cannot answer the second one. So each function ran up to 48 times with ether and as often without: 60 of the
  73 returned without it and never with it, and none took ether against its new label. Only sums left the holdout.
- What an ABI does not say is not judged any more, unless the code cannot do it: without `CALLVALUE` nothing is refused.
  That leaves out 1,183 of 2,474 such labels on dev. The reports say how many, so that nobody takes them for right.
- Retry of: no
- Killed by: -
- Worth retrying: yes, for truth about the labels that are left out. The sources have it, and so has execution.
- Evidence: `test_an_old_abi_does_not_say_which_functions_refuse_ether`
