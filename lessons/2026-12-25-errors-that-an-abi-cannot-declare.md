# 2026-12-25: Finding errors that were encoded as `bytes`, and a score that cannot see them

- Tried: Following custom errors that are built with `abi.encodeWithSelector` or `encodeWithSignature` and
  reverted with by `revert(add(data, 32), mload(data))`, the usual way before solc 0.8.4.
- Scope: `crates/evm-re/src/ir/errors.rs`; 909 verified and 2,441 active mainnet contracts (dev), the blind
  sets by totals only, 16 builds of one probe with solc 0.4.26 to 0.8.28.
- Yield: Against execution, thrown selectors that the report lacks fall from 32 to 6 of 3,564 on active dev
  and from 44 to 4 of 3,102 on the active blind set. On active dev 82 errors are new and none is lost.
- Retry of: 2026-12-25-error-payloads-span-blocks.md (it required a constant word)
- Killed by: Error precision against published ABIs falls: dev .9729 to .9684, blind holdout .9837 to
  .9781. The rule for engine changes does not allow that, so there is no pull request.
- Why the score falls: an ABI has no errors before solc 0.8.4. On dev all 14 selectors that count as wrong
  are in two contracts of solc 0.5.16. Random calls throw 9 of the 12 in one of them. The other 5 were not
  thrown, which proves nothing either way. The holdout contracts were not looked at.
- What such code looks like, each with a build in `tests/fixtures/revert_errors/`:
  - the selector is ORed into a word that already holds arguments, so only its first four bytes are known;
  - a `bytes4` constant stays a whole hash until it is stored, or is hashed from its text at run time;
  - newer compilers push the selector only after the arguments;
  - a function that encodes an error returns to several callers, so its return address is no constant.
- Worth retrying: yes, once errors of contracts before solc 0.8.4 are scored against execution or not at all.
- Evidence: branch `work/re-flow-encoded-errors`, `crates/evm-re/tests/revert_errors.rs`.
