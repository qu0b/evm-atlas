# 2026-12-26: Vary where a key comes from, not only its type

- Tried: find out why 4 of 15 judged mappings of real Solar contracts on the blind holdout still had a wrong key, without looking at them.
- Scope: 18 sources of an `address` key (argument, sender, storage, array, struct, helper, call, immutable, ..), three forks, three types of
  value, Solar 0.3.1; 404 dev sources compiled again; 32 real contracts, the blind ones by totals.
- Yield: two causes. A key that a call returned is checked in memory, and an immutable shows its type only by the width of its `PUSH`. See
  `corpus/idioms/abi/returned-word-checked-by-a-shift.toml` and `corpus/idioms/storage/immutable-as-mapping-key.toml`. Among the real
  contracts of Solar, 10 of 20 on dev and 10 of 12 on blind have the first form, 7 and 5 the second one. That shows how common the forms are,
  not that they explain each wrong key: of 8 recompiled contracts with a wrong key, 6 have one of them, 2 have neither.
- An earlier probe declared one key of each type, always as an argument, and everything was right. **The type was varied, the way to it was not.**
- The first run of the probe found nothing at all for forks before Shanghai. That was no fault of the engine: the program under test lacked
  most open changes. See the correction in 2026-12-26-score-the-name-of-the-compiler.md.
- One counter-example was wrong until it was compiled: without the optimizer, a constant looks just like an immutable.
- Retry of: 2026-12-26-score-the-name-of-the-compiler
- Killed by: -
- Worth retrying: yes, for the two contracts that have neither form.
- Evidence: the two idioms, with source and runtime
