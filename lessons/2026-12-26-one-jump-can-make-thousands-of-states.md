# 2026-12-26: one jump can make thousands of states

- Tried: hostile jump tables against a local merge of the open engine PRs, after #352 began to follow jumps to a bounded address (re-core stream)
- Scope: RC-CFA of #352 at 652c013 and the dispatcher walk of #332 at 5338382; `main` follows no tables and is not affected
- Yield: 445 MB and 5.6 s of CPU for a contract of 9 KB, in a release build. Each block that a table leads to was charged like 16 instructions, a quarter of a state, with the reason that entering a known block takes about that long. But a block that is entered with a new stack is not known: it makes a state that stays in memory until the exploration ends. Charged as a whole state: 116 MB and 0.7 s, and no report of 16,810 contracts changes
- The dispatcher walk has the same shape: a fork was charged by its number of branches, not by the stack that each of them copies, up to 64 words. 244 MB, just below the limit of the test
- Retry of: 2026-12-25-a-limit-on-states-is-not-a-limit-on-memory.md
- Killed by: -
- Worth retrying: yes, for each step that has many successors. Charge it for the worst successor, not for the usual one, and charge when the state is made
- Evidence: `jump_tables_that_lead_to_jump_tables` in `crates/evm-re/tests/analysis_memory.rs` and `analysis_time.rs`
- The first programs had one table and stayed at 67 MB, because all its entries stop. It took a second table behind the first, so that every entry brings a stack of its own
