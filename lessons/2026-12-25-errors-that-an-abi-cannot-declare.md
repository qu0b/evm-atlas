# 2026-12-25: Finding errors that were encoded as `bytes`, and a score that cannot see them

Measured again on 2026-12-27, after the branch was brought up to date with the engine of #352.

- Tried: Following custom errors that are built with `abi.encodeWithSelector` or `encodeWithSignature` and
  reverted with by `revert(add(data, 32), mload(data))`, the usual way before solc 0.8.4.
- Scope: `crates/evm-re/src/ir/errors.rs`; 4,479 verified and 3,731 active mainnet contracts (dev), 4,739 and
  3,440 blind ones by totals only, 24 builds of two probes with solc 0.4.22 to 0.8.28.
- Yield: Of the errors that random calls to active contracts throw, the report lacks 7 instead of 38 (of 4,810,
  dev) and 8 instead of 49 (of 4,102, blind). Verified contracts gain 15 errors on dev and 29 on the blind set,
  active ones 119 and 117. None is lost, and nothing else changes in 16,389 reports. The sources of the three
  verified dev contracts build all 15.
- Retry of: 2026-12-25-error-payloads-span-blocks.md (it required a constant word)
- Killed by: Error precision against published ABIs falls: dev .9485 to .9472, blind holdout .9635 to .9609,
  with the same recall. The rule for engine changes does not allow that, so there is no pull request.
- Why the score falls: an ABI has no errors before solc 0.8.4, and all 44 new errors are in contracts of such
  compilers. Without those compilers, precision is the same: .9490 on dev and .9636 on the blind set.
- What such code looks like, each with a build in `tests/fixtures/revert_errors/`:
  - the selector is ORed into a word that already holds arguments, so only its first four bytes are known;
  - a `bytes4` constant stays a whole hash until it is stored, or is hashed from its text at run time;
  - newer compilers push the selector only after the arguments;
  - a condition chooses the selector, so no block that uses it knows which one it is (`chosen_probe.sol`);
  - a function that encodes an error returns to several callers, so its return address is no constant.
- A guess that had to go: the first version followed up to four callers of any function. That finds one more
  build of the probe, but in two hand-made programs of `tests/shared_errors.rs` it reports the selector of a call
  as an error. Now a caller is only followed if it runs after the start of the trace.
- More to follow can find less: a trace has 64 blocks, and paths that only may get a selector used them up. Four
  errors of blind contracts were gone, and one of a build that the engine without these rules reads completely.
  Such paths are followed after all others now, with limits of their own.
- Not an error: a selector that is logged as `bytes` in an event, or sent in a call. Two dev contracts log five
  such selectors, and they stay out of the report.
- Worth retrying: yes, once errors of contracts before solc 0.8.4 are scored against execution or not at all.
- Evidence: branch `work/re-flow-encoded-errors`, `crates/evm-re/tests/revert_errors.rs`, `error_execution.rs`.
