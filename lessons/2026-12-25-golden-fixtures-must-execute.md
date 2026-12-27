# 2026-12-25: golden fixtures scored only against the engine they were tuned on

- Tried: judging hand-assembled golden bytecode by its `eval-gate` score alone.
- Scope: all 21 golden contracts with a dispatcher, 69 declared functions, executed in an EVM.
- Yield: 67 of 69 functions reverted on ordinary calldata without value. The `CALLDATASIZE < 4`
  check and the `CALLVALUE` guard were reversed in every contract, and both binary-search
  dispatchers sent each half to the wrong side. Selector scores were still 1.0, because the
  engine ignored the polarity of these branches too.
  A second pass found that 5 of the 6 proxy fixtures with code delegated to `CALLER` and dropped the
  implementation they had loaded. The first version of the test missed it, because it accepted any
  `DELEGATECALL`: assert the target and the calldata, not that the opcode was reached.
- Retry of: no
- Killed by: a guard check that respects branch polarity scored 0.0435 mutability on the old
  fixtures and 0.9855 on the repaired ones, so the gate rejected the correct rule.
- Worth retrying: no. Execute a fixture before trusting it, or compile it from source.
- Evidence: `crates/evm-eval/tests/golden_semantics.rs`; branch `work/corpus-eval-golden-guard-polarity`
