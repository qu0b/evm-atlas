# 2026-12-26: Ask the code which lengths matter

- Tried: bodies for functions with arguments that have any length (`bytes`, `string`, arrays, structs with them), which had none before. A body has to be right for all lengths, but a call is only followed with one.
- Scope: `crates/evm-re/src/emit/lengths.rs`, `emit/follow.rs`, `emit/bodies.rs`
- Yield: together with errors that have no known name, 365 bodies more on 1,667 dev contracts, 381 on 1,700 blind ones, and none lost. On mainnet state 211 of 211 (dev) and 194 of 194 (blind) in samples of 40 contracts are right.
- Retry of: no
- Killed by: -
- Worth retrying: loops over the elements, and what a body could say about `arg.length`
- Evidence: `tests/sized_bodies.rs`, 24 functions in 5 builds that depend on a length or on the content

## What was learned

1. **A list of typical lengths proves nothing.** `data.length == 65` looks the same as no check at all unless 65 is on the list. The code itself tells which lengths matter: write down both sides of each comparison for three lengths, take the line through them, and try the lengths around the point where it turns.
2. **Numbers grow evenly only between lengths with the same rest divided by 32,** because of padding. My first version sampled the rests 0, 1, and 31, and wrote `return 2;` for `data.length % 32 == 7 ? 1 : 2`. If the code computes a rest, all 32 are tried now. A test written to break the rule found this, no real contract did.
3. **Whatever does not grow evenly has to end the attempt,** such as `% 1000`, `/ 20`, or `uint8(length)`. The same goes for calls that take another way through the code, and for memory below 0x80 at an address that depends on the length.
4. **A comparison with an unknown word hides a turning point.** `flag < data.length` is always true for the lengths that are tried, and not for zero. The bounds of the unknown word are written down instead.
5. **Data that is known needs no name.** Functions that fail with an undeclared custom error had no body, although its selector and arguments were known. That was the larger half of the yield, also for functions without any argument.
