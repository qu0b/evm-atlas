# 2026-12-25: what stops real solc contracts from verifying

- Tried: recompiling Sourcify-matched mainnet contracts that no earlier round had used (store-cli).
- Scope: 232 solc contracts of the off-git dev catalog, 185 solc and Vyper contracts drawn at random from the active dev catalog, and later the 302 contracts (32 of them Vyper) that were added to the dev catalog, and last another 522 (14 of them Vyper) from two newer dev draws; `verify-submission` with one compiler per version.
- Yield: no contract got a lower tier because of the comparison itself. Every failure came before it:
  - solc before 0.4.11 has no `--standard-json` (4 of the 185). It reads one file from stdin and has `--combined-json`, which is now used.
  - Contracts built with a nightly (3 of the 232). They were refused as "invalid compiler_version", now a compiler directory can contain prereleases. The official Linux list has no build of these three, only the JavaScript list does, so the entry has to be a script that starts `node`.
  - Absolute source paths, or paths with `..` (2 of the 232, 2 of the 185, 7 of the 302). They are still refused, see the path rule in `verify/compiler.rs`, but this loses no contract: with the files renamed to relative paths in the same order, all 7 reach T1. The names are only in the digest of the source.
  - `settings.experimental` (1 of the 302). solc has it since 0.8.35, and the SSA code generator needs it. Now accepted. Expect new settings with new compiler releases: solc refuses unknown ones, so a list that is too short only refuses too much.
  - The published input does not give the published bytecode (1 of the 232, solc 0.8.26 with `viaIR`). Sourcify's own recompiled code has 8043 bytes, its published input compiles to 7242, and the AST IDs differ. Probably files that the contract does not use were left out of the published input. A submission has to keep every file of the original compilation.
  - The published input lacks a file it imports (1 of the 185).
  - The last 522: 506 verify as they are. 14 have absolute source paths and reach T1 without the leading `/`. One lists a test file that does not compile and that the contract does not import; without the unused files it reaches T1. One is on chain with solc 0.8.30 in its metadata, but its published source has `pragma solidity 0.8.29`; with 0.8.30 in both it reaches T1. The report now names the compiler of the target in this case.
- Not found by any of these contracts: Vyper before 0.4 wants a JSON interface as `{"abi": [..]}` and not as `{"content": ".."}`, so every submission with one was refused. None of the 14 or of the 119 Vyper contracts before them imports one. A sample only shows what its contracts use; a small contract for each input form, compiled with every release, showed it.
- The same for solc, with 95 releases from 0.4.4 to 0.8.39 and about 35 forms of settings, imports and file names (the most common ones on every release, the rest on 5 to 11). The target was what the creation code returns in an EVM, so it does not depend on the rules of the verifier. The comparison was right everywhere. Two forms were refused before it, and no mainnet contract had shown them:
  - `libraries` as metadata files have it, `{"File.sol:Name": address}`. solc writes this form but only reads `{"File.sol": {"Name": address}}`. Before the file name was added, it wrote the name alone (0.4.11 to 0.5.0 at least).
  - A contract in a file with a URL as its name, for the 7 releases from 0.4.11 to 0.4.19. They split `https://example.org/File.sol:Name` at the first colon.
- Retry of: no
- Killed by: -
- Worth retrying: yes, for solc before 0.4.11 with several files. None of the 5 such contracts seen here had more than one.
- Evidence: branch `work/store-cli-vyper-verify`; tests in `crates/evm-store/src/verify/solc_before_json_tests.rs`.
