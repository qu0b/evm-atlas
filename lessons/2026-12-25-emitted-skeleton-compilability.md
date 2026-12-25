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
- Retry of: no
- Killed by: -
- Worth retrying: no
- Evidence: branch `work/re-emit-compilable-skeletons`
