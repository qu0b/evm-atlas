# 2026-12-28: what the emitter declares needs a gate of its own

- Tried: judging return types in `evm-eval known-errors`, the CI gate over generated contracts with exact truth, and
  then the types of variables and mapping keys. It compared functions, labels, events, errors, and slots. Types came
  to `main` later, and nothing in CI looked at them, although the compiler had told us all of them.
- Scope: 28 contracts from 21 releases of solc, Vyper, and Solar; 529 functions.
- Yield: three wrong types that `main` had declared all along, all in code from Solar. It does not clean a value when
  it encodes it, so `uint256(x)` of a `uint128` looks like a `uint128`, and `int24(b ? 1 : 0)` like a `bool`. 144
  more words are unknown, 70 of them in code from Vyper, whose results nothing reads yet. In storage it is worse: of
  571 values in 34 contracts, `main` declares 50 with a wrong type and two that do not exist.
- Retry of: no
- Killed by: -
- Worth retrying: yes, for parameters.
- Evidence: `corpus/generated/known-errors.json`, items named `result` and `type of`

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
- While the gate judged results only, a repair of that branch made more of them right and 14 mapping keys of real
  contracts wrong. Judge every kind of thing that a change declares before calling it better.
- The skeleton says `uint256` for a variable whose type is not known. Reading its text cannot tell that from a claim;
  the result of a getter can. So each form in the generator gets a public variable that nothing else uses.
- Whoever reads a text that others write has to fail on a line that is not understood. Otherwise a new way to declare
  a variable looks like a type that nobody knows, and those are allowed.
- An ABI does not always say what the code does. Vyper 0.2.4 returns `convert(keccak256(x), address)` as the whole
  hash, so `uint256` is right for four words that the list calls wrong. The gate compares with the ABI all the same.
- A generator has to say why a compiler refuses a program while it draws. An argument was called `caller`, which Vyper
  up to 0.2.16 refuses, and the draw went on for 15 minutes as if the compilers were slow. No program could pass.
- A rule that exists in Rust and in Python needs one table that both read. "This is the rule of `encoding`" was a
  comment, and the two differed for `string[2]` and for `byte`. Now `crates/evm-eval/tests/encodings.json` has groups of
  types with one encoding, and each side has to tell all groups apart.
