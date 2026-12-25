# 2026-12-25: making emitted skeletons compile

- Tried: feeding verified ABI signatures (tuples, events, errors) through `emit_solidity_skeleton`
  and compiling every result with solc, instead of only checking the text in unit tests.
- Scope: `crates/evm-re/src/emit/**`; 713 verified mainnet runtimes (362 dev, 351 unseen).
- Yield: about 15% of skeletons did not compile. Causes: tuple types written inline (Solidity has
  no such syntax), and "Stack too deep" on wide signatures. Fuzzing also found reserved words and
  function/event/error names sharing one namespace.
- Notes for the next emitter change:
  - The legacy decoder fits 11 parameter slots with ABI coder v2 and 16 with v1, the same on solc
    0.8.0, 0.8.13, and 0.8.28. A `calldata` slice takes two slots, everything else takes one.
  - ABI coder v1 rejects structs and arrays of dynamic elements, also in events and errors.
  - `--optimize` does not reliably fix "Stack too deep"; `--via-ir` does.
- Follow-up: compiling is not the same as being right. Comparing solc's own ABI and storage layout
  with the analysis showed two errors that no compile rate can see:
  - Events had no `indexed` parameters, so about 65% of them compiled to a LOG with too few topics.
    The LOG opcode gives the exact count. It does not say which parameters, so the leading ones are
    assumed; that matches about 97.6% of verified events.
  - State variables were declared back to back, so every gap, hashed slot, or duplicate moved the
    ones after it. About a fifth of them ended up at the wrong slot.
- Second follow-up: a public signature database is a better test set for an emitter than contracts.
  Emitting all 916,713 known function signatures as functions, events, and errors takes a few minutes
  to compile. It found a solc rule that no contract, unit test, or fuzzing run had hit: an `error`
  cannot have the selector `0x00000000` or `0xffffffff`. It also showed that errors which lose a name
  clash were printed without their known signature.
  - Not done: `function` as a parameter type (12 signatures). solc accepts `function() external`, but
    it takes two stack slots, which the decoding plan does not model.
- Retry of: no
- Killed by: -
- Worth retrying: no
- Evidence: branch `work/re-emit-compilable-skeletons`
