# 2026-12-25: A stored analysis is as old as the engine that wrote it

- Tried: `emit` from a catalog against `emit` of the same bytecode, with the engine that wrote the catalog and with a later one (store-cli).
- Scope: a mainnet dev catalog with 1,903 contracts, written by the engine of `main`; the later engine is a merge of seven open branches.
- Yield: `emit --address` and `--codehash` printed the stored analysis without saying so. With the later engine 1,805 of 1,903 skeletons differed, with the same engine none. They analyze the stored bytecode now, and all 1,903 agree.
- Retry of: no
- Killed by: -
- Worth retrying: no. Commands that need the code of a contract use `bytecode_by_address` and `bytecode_by_codehash`.
- `disasm`, `verify-submission --db`, and `dataset promote` need only the bytecode, but failed if the analysis next to it did not parse.
- `query-selector` and `stats` still answer from the stored index. Run `reanalyze` after changing the engine.
- `reanalyze` itself read the stored analysis next to the bytecode until 2026-12-26, so it stopped at the first
  row that the new engine could not parse: the one case that needs it. No test noticed that, or that it could
  leave out every write, because the only test ran it on a catalog that was already right. A test of a repair
  needs something broken.
- A test that writes and reads a catalog with one binary cannot notice any of this. Store the analysis of another contract, or one that does not parse.
- Evidence: `crates/evm-atlas-cli/tests/cli_stored_code.rs`.
