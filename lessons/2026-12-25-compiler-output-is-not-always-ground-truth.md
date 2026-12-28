# 2026-12-25: Trusting what a compiler prints about its own output

- Tried: scoring `evm-re` on generated Vyper contracts against Vyper's ABI and printed storage layout,
  and calling every difference an engine error.
- Scope: 1728 generated contracts, 16 Vyper versions from 0.2.4 to 0.4.3, five versions of
  the generator.
- Yield: the first run showed 155 wrong mutabilities and 28 extra value slots in 320 contracts. Three
  mistakes in the ground truth explain nearly all of them:
  - A default argument is a constant for the selector that omits it. `assert x > 7` with `x = 3` makes
    that selector revert always, so it is not a writer, whatever the declaration says.
  - Vyper 0.2.16 and 0.3.0 give each `@nonreentrant` function its own lock slot but print one per key.
  - Vyper 0.3.9 emits 0xb3 and 0xb4, the draft opcodes for transient storage, when it targets Cancun.
    On mainnet such a function halts at once.
- Retry of: no
- Killed by: the compiler describes what the source declares, not what the bytecode does.
- Worth retrying: no. When a new source of truth disagrees with the engine, shrink a few cases and read
  the code before reporting them. On three new seeds no mutability is wrong and 3 value slots are
  extra. Most of what is left, mappings and fixed-size arrays, was traced to real engine errors.
- Evidence: `py/evm_atlas/generated_vyper.py`, `py/tests/test_generated_vyper.py`,
  `corpus/idioms/storage/slot-first-mapping-keys.toml`
