# 2026-12-28: what the emitter declares needs a gate of its own

- Tried: judging return types in `evm-eval known-errors`, the CI gate over generated contracts with exact truth.
  It compared functions, labels, events, errors, and storage. Return types came to `main` later, and nothing in
  CI looked at them, although every fixture had them in its ABI.
- Scope: 28 contracts from 21 releases of solc, Vyper, and Solar; 529 functions.
- Yield: three wrong types that `main` had declared all along, all in code from Solar. It does not clean a value when
  it encodes it, so `uint256(x)` of a `uint128` looks like a `uint128`, and `int24(b ? 1 : 0)` like a `bool`. 144
  more words are unknown, 70 of them in code from Vyper, whose results nothing reads yet.
- Retry of: no
- Killed by: -
- Worth retrying: yes, for storage variables and parameters, once the engine returns their types and not only the
  text of a skeleton.
- Evidence: `corpus/generated/known-errors.json`, items named `result`

To keep in mind when the emitter declares a new kind of fact:

- Add it to this gate in the same change, before scores on large catalogs. An average of .998 can hide a rule that is
  wrong each time it applies.
- Not every error gets better in the same direction. A function with a wrong label is better than a missed one, but
  a wrong type is worse than none, because whoever reads the source believes it. The gate has both orders.
- Compare types by their encoding. `bytes32` where the code shows a `uint256` is no error, and counting it as one
  buries the real ones.
- A gate only sees the forms that its programs have. An open branch declared `uint256` for each `-x` and each
  `convert(block.timestamp, int128)` of Vyper, a fault that was known, and all 28 contracts passed: the generator put
  every conversion behind a `% 100`. It writes these forms now, and on six new contracts the same branch makes
  36 words wrong. When a fault is found by other means, ask first why the gate did not.
- Generated code must not check a value that is in the code itself. An immutable that does not fit into a `uint8` makes
  a function fail always, and then the engine is right not to report it.
- This gate judges results. A change can pass it and still break the types of variables and mapping keys.
- A rule that exists in Rust and in Python needs one table that both read. "This is the rule of `encoding`" was a
  comment, and the two differed for `string[2]` and for `byte`. Now `crates/evm-eval/tests/encodings.json` has groups of
  types with one encoding, and each side has to tell all groups apart.
