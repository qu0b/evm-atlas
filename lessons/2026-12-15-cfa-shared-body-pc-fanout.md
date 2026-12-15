# 2026-12-15: RC-CFA reachability recomputed per selector for shared entry_pc

- Tried: Analyzing an adversarial 24 KiB (24,576-byte) dispatcher with 2,457 `PUSH4 <selector> EQ PUSH2 0x0000 JUMPI` entries, all jumping to the same `JUMPDEST` at `pc = 0`, through `analyze_dispatch_and_events` in `crates/evm-re/src/selector.rs` (issue #47, PR #54).
- Scope: `crates/evm-re/src/selector.rs` dispatcher analysis (`infer_function_mutability`) and per-selector `CfaResult::reachable_from_context_sensitive` reachability in `crates/evm-re/src/cfa.rs`.
- Yield: Debug-mode analysis took ~70 s because `reachable_from_context_sensitive(insns, cfg, entry_pc, 2_048)` was recomputed for all 2,457 selectors even though every selector shared the exact same `entry_pc` (`0`). `run_rc_cfa` itself already ran once per contract.
- Retry of: no
- Killed by: Per-selector RC-CFA reachability ran freshly for each selector instead of reusing results for an already-analyzed entry point, turning O(B) work per unique entry into O(N * B).
- Worth retrying: no; prevention: memoize `CfaResult::reachable_from_context_sensitive` results per `(entry_pc, max_states)` inside one contract analysis so N selectors sharing an `entry_pc` cost one exploration plus N-1 lookups; keep the 2,048-state cap and add shared-target dispatcher stress tests asserting a tight debug-mode time budget.
- Evidence: issue #47, PR #54.
