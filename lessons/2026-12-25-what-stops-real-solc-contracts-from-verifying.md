# 2026-12-25: what stops real solc contracts from verifying

- Tried: recompiling Sourcify-matched mainnet contracts that no earlier round had used (store-cli).
- Scope: 232 solc contracts of the off-git dev catalog, and 185 solc and Vyper contracts drawn at random from the active dev catalog; `verify-submission` with one compiler per version.
- Yield: no contract got a lower tier because of the comparison itself. Every failure came before it:
  - solc before 0.4.11 has no `--standard-json` (4 of the 185). It reads one file from stdin and has `--combined-json`, which is now used.
  - Contracts built with a nightly (3 of the 232). They were refused as "invalid compiler_version", now a compiler directory can contain prereleases. The official Linux list has no build of these three, only the JavaScript list does, so the entry has to be a script that starts `node`.
  - Absolute source paths (2 of the 232, 2 of the 185). Still refused, see the path rule in `verify/compiler.rs`.
  - The published input does not give the published bytecode (1 of the 232, solc 0.8.26 with `viaIR`). Sourcify's own recompiled code has 8043 bytes, its published input compiles to 7242, and the AST IDs differ. Probably files that the contract does not use were left out of the published input. A submission has to keep every file of the original compilation.
  - The published input lacks a file it imports (1 of the 185).
- Retry of: no
- Killed by: -
- Worth retrying: yes, for solc before 0.4.11 with several files. None of the 5 such contracts seen here had more than one.
- Evidence: branch `work/store-cli-vyper-verify`; tests in `crates/evm-store/src/verify/solc_before_json_tests.rs`.
