# 2026-12-26: Count contracts with mostly wrong types, then look into the code generator

- Tried: the count of contracts in which most declared types are wrong, first made for return types, for storage
  variables and mappings too.
- Scope: 404 dev contracts compiled again with Solar 0.3.1, 439 contracts of solc with drawn settings as a control.
- What it showed: 0 of 439 for solc, but 57 (values) and 38 (mappings) of 404 for Solar, with an engine whose totals had
  just gone up by a third. The scores per variable had called this "75 % right".
- The largest group had one cause. Every `string` whose length is read was declared as `uint256[]`, because Solar takes
  the length out of the slot in a third way: `and(shr(1, w), or(0x7f, sub(0, and(w, 1))))`. The engine knew the two forms
  of solc. One function in the compiler's source shows it, and 112 of 112 small contracts (2 versions, 4 optimizer
  settings, 2 forks) contain it.
- A rule about arithmetic needs no compiler name. This one proves the length of a text whoever wrote it, if each step
  uses the same word.
- A fact of the whole program has to be asked for the paths that matter. `RETURNDATASIZE` is zero until something is
  called, and for functions behind a jump table my first version asked "was anything called anywhere?". The right question
  is whether a call was made in front of the jump that could not be followed.
- **The recompiled contracts all had metadata, and 30 of 32 real ones of Solar have none.** Every rule for Solar asked the
  metadata for the compiler, so on mainnet hardly any of them ran. With the compiler known, right return types go from 13
  to 74 of 145 on dev and from 0 to 68 of 122 on the holdout. `recompile-catalog --no-metadata` shows this now. After any
  gain on compiled code, score the few real contracts of the same compiler too.
- **Two comparisons were worthless, and both looked like results.** One command did not pass the code to the emitter, so
  every engine gave no return types at all. Then the compiler's name came from stored analyses of an older engine, which
  switched all rules for Solar off. What gave them away: equal numbers for engines that must differ, and a number far
  below the one of the day before.
- Retry of: 2026-12-26-wrong-answers-that-share-a-contract
- Killed by: -
- Worth retrying: yes, the same count after each new version of a compiler
- Evidence: `corpus/idioms/storage/text-length-masked-by-the-lowest-bit.toml`,
  `corpus/idioms/codegen/panic-from-scratch-memory.toml`
