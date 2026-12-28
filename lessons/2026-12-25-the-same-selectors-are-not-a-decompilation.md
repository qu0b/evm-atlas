# 2026-12-25: The same selectors are not a decompilation

- Tried: bundles that say nothing about a contract, against `dataset promote` with a real compiler (store-cli). Earlier rounds had only verified the original sources.
- Scope: 300 contracts drawn at random from an off-git mainnet dev catalog of 912, solc 0.8.28.
- Yield: skeletons as `evm-atlas emit` writes them, with empty function bodies, got T3 for 177 of 300. A fallback whose `switch` lists the selectors and stops needs no function names, and got T3 for all 278 contracts with selectors. The other 22 were refused. No false claim got a higher tier. T3 counts as covered, so `progress` can come close to 100 percent without any decompilation. `progress show` now says how much of the coverage is only T3.
- Retry of: no
- Killed by: -
- Worth retrying: not with more static checks (events, mutability, storage writes). They refuse empty bodies, but one dummy statement per function gets past them. Only comparing executions (T2) shows what a source does. Whether T3 should count as covered until then is the owner's decision.
- Evidence: branch `work/store-cli-segment-streaming`; test `the_summary_says_how_much_coverage_is_only_t3` in `crates/evm-store/src/progress.rs`.
