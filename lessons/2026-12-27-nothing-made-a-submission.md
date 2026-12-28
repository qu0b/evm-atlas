# 2026-12-27: nothing made a submission

- Tried: following a contributor with a Foundry project from `forge build` to an accepted submission (store-cli). Verifier, promoter, and progress index had been hardened for days, and all of them start from a JSON file that no command and no script wrote. Every harness of ours had put it together by hand.
- Scope: `evm-atlas new-submission`, for the input of `solc` or `vyper --standard-json`, a build-info file of Foundry or Hardhat, and a single source file.
- What a hand-made bundle gets wrong, all seen in our own scripts: a build has the whole project in it, so files of others and of another license are staged; `outputSelection` and `compilationTarget` are no settings of the code; the version is in another file than the settings.
- Yield: a Foundry project with a library, a remapping, an immutable, and an unrelated file under another license: accepted by the unchanged promoter, without the unrelated file. The file that is written is byte for byte the one that is published.
- Only the compiler knows which files belong to a contract. solc names them in its metadata, so those are tried first, and all files only if that is better: with `viaIR`, the code can depend on a file that nothing imports.
- Killed by: -
- **A format that is only read is not known.** Hardhat 3 and Vyper in Foundry were on the list of what nobody had tried. The first real build of each (2026-12-28, Hardhat 3.25.0, forge 1.5.1 with Vyper 0.4.3) showed a fault: Hardhat 3 shows `contracts/A.sol:A`, but its input has `project/contracts/A.sol`, and Foundry keeps the interfaces of Vyper in a section of their own, which was ignored.
- Worth retrying: a build of Ape. (Foundry with an interface of Vyper as a JSON file was tried: forge 1.5.1 refuses the import itself.)
- Evidence: branch `work/store-cli-new-submission`; `crates/evm-atlas-cli/tests/cli_new_submission.rs`.
