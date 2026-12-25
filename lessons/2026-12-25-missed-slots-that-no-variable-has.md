# 2026-12-25: Most storage slots that traces show and the engine misses are not the contract's own

- Tried: Tracing each variable that `activity-eval` counts as missed back to its bytecode, on a fresh draw.
- Scope: 1,290 active mainnet contracts (dev) from 70 random blocks, sampled after all engine changes that
  were scored on them. The blind draw of 1,013 contracts by totals only.
- Yield: 17 of the 22 missed variables were errors of the ground truth, not of the engine.
  - 13 are small slots in deployed libraries. A library has no variables; it reads members of structs that
    its caller passes. Legacy solc from 0.4.20 on starts a library with `PUSH20 <own address> ADDRESS EQ`,
    in all 9 versions tried up to 0.8.35, and never a contract. With via-IR the check is elsewhere.
  - 4 are hashes of a constant key and a large constant base, such as `keccak(role . base)` of
    `AccessControl` in OpenZeppelin 5, which solc evaluates. Only small bases were tried before. In two of
    the four, the base is not in a `PUSH`: it is in solc's data section, at an offset that is pushed.
- Retry of: 2026-12-25-lost-items-can-be-dead-code.md
- Killed by: -
- Worth retrying: yes, for libraries built with via-IR.
- Evidence: `is_library` and `_constant_bases` in `py/evm_atlas/slot_trace.py`, with counterexamples in
  `py/tests/test_slot_trace.py`.
