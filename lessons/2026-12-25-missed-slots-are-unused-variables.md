# 2026-12-25: the storage slots that `eval` calls missed are not used

- Tried: treating declared variables whose slot number occurs in the code, but which the analysis does
  not report, as the storage recall that is left to gain.
- Scope: 302 verified contracts that no engine change had been measured on, solc and Vyper. 32 of them
  had 58 such variables. Each was checked against the verified source and the bytecode.
- Yield: 0 engine errors.
  - 32 are never used after their declaration: 15 `__gap` arrays, and leftovers of copied token
    templates such as `_previousOwner`.
  - 16 belong to one contract that hands its structs to external libraries. Their code accesses them.
  - 6 are the fallback strings of OpenZeppelin's EIP-712 base, which short names never reach. **Corrected on
    2026-12-26: this was an engine fault.** Only an immutable decides which way the code takes, and an analysis must not
    decide by it. The engine did if the immutable filled a whole `PUSH32`. #352 fixes it.
  - 4 appear in the source, but the deployed code has no access to them.
- Retry of: 2026-12-25-lost-items-can-be-dead-code.md
- Killed by: `attainable` asks whether the slot number occurs in the code. For slot 1 it always does.
- Worth retrying: no, not for contracts with a compiler layout. Reading code that nothing reaches
  raises this recall and finds nothing real. Executions and generated contracts have no such variables,
  so measure recall there. `__gap` arrays no longer count as attainable.
- Evidence: `py/evm_atlas/storage_truth.py`, `corpus/README.md`
