# 2026-12-15: RC-CFA reachability recomputed per selector for shared entry_pc

- Tried: Analyzing an adversarial 24 KB dispatcher with ~2,457 `PUSH4 <selector> EQ PUSH2 0x0000 JUMPI` entries, all jumping to the same `JUMPDEST` at `pc = 0`, through `analyze_dispatch_and_events` (issue #47, PR #54).
- Scope: `crates/evm-re` dispatcher analysis and per-selector RC-CFA reachability.
- Yield: Debug-mode analysis took ~70 s because reachability was recomputed for every selector even though every selector shared the exact same `entry_pc`.
- Retry of: no
- Killed by: Per-selector RC-CFA reachability ran freshly for each selector instead of reusing results for an already-analyzed entry point.
- Worth retrying: no; prevention: memoize RC-CFA reachability summaries by `entry_pc` (and any relevant entry context) within a single contract analysis, and add shared-target adversarial stress cases to `evm-re` tests.
- Evidence: issue #47, PR #54.
