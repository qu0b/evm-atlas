# 2026-12-27: nothing made a submission

- Tried: following a contributor with a Foundry project from `forge build` to an accepted submission (store-cli). Verifier, promoter, and progress index had been hardened for days, and all of them start from a JSON file that no command and no script wrote. Every harness of ours had put it together by hand.
- Scope: `evm-atlas new-submission`, for the input of `solc` or `vyper --standard-json`, a build-info file of Foundry or Hardhat, and a single source file.
- What a hand-made bundle gets wrong, all seen in our own scripts: a build has the whole project in it, so files of others and of another license are staged; `outputSelection` and `compilationTarget` are no settings of the code; the version is in another file than the settings.
- Yield: a Foundry project with a library, a remapping, an immutable, and an unrelated file under another license: accepted by the unchanged promoter, without the unrelated file. The file that is written is byte for byte the one that is published.
- Only the compiler knows which files belong to a contract. solc names them in its metadata, so those are tried first, and all files only if that is better: with `viaIR`, the code can depend on a file that nothing imports.
- Killed by: -
- Worth retrying: a build of Hardhat 3 and one of Vyper in Foundry were not tried. Their formats were only read.
- Evidence: branch `work/store-cli-new-submission`; `crates/evm-atlas-cli/tests/cli_new_submission.rs`.
