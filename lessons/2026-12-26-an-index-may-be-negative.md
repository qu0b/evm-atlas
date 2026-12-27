# An index may be negative

- **Tried:** the trace of custom errors assumed that a pointer plus an unknown length is not in front of the pointer. The
  lower bound of an index was an unsigned number, so `index - 32`, `0 - index`, and `not(index)` were all "at least 0".
- **Refuted by:** random programs that move a pointer by such an index and store something there. The write in front of
  the error counted as one behind it, and the engine reported a selector that no run returned. The old generator only
  had indexes that were added, so more than 100,000 programs agreed.
- **Now:** the lower bound is signed. `index - 32` is at least -32, and a negation has no bound. 180,000 programs agree
  with the interpreter, and none of 7,792 mainnet reports changes.
- **Still assumed:** a word from call data or a difference of two unknown words is no negative number. A run with
  `calldataload(4) == not(0)` can overwrite any error, but the same code returns the error with another word.
- **Take with you:** saturating at zero looks careful, but a lower bound that is too high is a claim. Ask for each kind of
  value in a generator which sign it can have.
