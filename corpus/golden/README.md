# Offline Golden Eval Corpus

This directory holds the deterministic, network-free golden ABI corpus scored by the standalone
`evm-eval` crate and gated by `scripts/ci/eval-gate.sh`.

## Provenance and licensing

- `provenance = "synthetic"`: runtime bytecode is hand-assembled to exercise compiler-family
  dispatcher and proxy idioms, and its expected ABI is authored alongside it as ground truth.
- `provenance = "compiled"`: bytecode and ABI are solc output for a repo-owned MIT source in
  `sources/`. Prefer this for new entries. Settings: standard JSON, `optimizer.runs` 200,
  `metadata.bytecodeHash` `none`; the entry's description names the mode.
- No verified contract source text, verified source file, or mainnet address is included.
- Each manifest entry records a permissive SPDX license (`MIT`) and its provenance under the
  in-git bytecode policy in `ARCHITECTURE.md`.
- `evm-eval` rejects any manifest entry with a non-permissive license, a path escaping this
  directory, or a bytecode `codehash` that does not match the manifest.
- Hand-assembled bytecode must also *behave* as its ABI declares: every function succeeds on
  zeroed arguments, and only `payable` ones accept value. `tests/golden_semantics.rs` in
  `crates/evm-eval` executes each fixture to check this, because the scorer cannot notice it. A proxy
  must pass unknown calldata on unchanged to the implementation its storage names.

## Files

- `manifest.toml`: schema version, per-contract compiler family/version, `via_ir`, category,
  proxy kind, license/provenance, optional `codehash`, and relative contract file path.
- `contracts/<id>.json`: `{ "name", "bytecode", "abi" }`, where `abi` is the expected Solidity
  ABI JSON array (functions, events, and errors, including legacy `constant`/`payable` mutability fields
  and nested tuple components).
- `baseline.json`: recorded current metric scores and enforced minimum thresholds. The gate exits
  non-zero if any current score falls below its threshold; raising a threshold above the current
  score therefore fails the gate by design.
  A test also fails if a score is better than the recorded one. Then run
  `cargo run --release -p evm-eval -- --record` and commit the file. It raises every number to the
  current score, and refuses to if any score is below its threshold.

## Coverage

The 28 entries span:

- Solidity 0.4–0.8 legacy dispatchers (linear `EQ` and `LT`/`GT` binary-search pivot forms),
  including legacy ABI `constant`/`payable` mutability fields and minimal-width selector pushes.
- Solidity 0.8.20–0.8.26 `via_ir` inverted-branch dispatchers (`PUSH0` runtime), nested tuple ABI
  signatures, and declared-but-unemitted events.
- Vyper 0.2, 0.3, and 0.4 scratch-memory selector extraction (`MLOAD`), with the Vyper 0.2
  constant-true skip-over-helpers preamble.
- Proxy runtimes: EIP-1167 minimal clone, EIP-1967 transparent/UUPS-style, EIP-1967 beacon,
  EIP-1822 UUPS, EIP-2535 diamond loupe, and custom `DELEGATECALL` forwarding.
- EIP-7702 delegation designators (`0xef0100 || address`).
- `sources/CustomErrors.sol` in four compiler modes: the common ways solc encodes a custom error, next
  to an external call that stores a selector the same way and must not be reported.

The baseline intentionally records current engine behavior, including a `view`-declared getter
whose optimized body reads no state (recovered as `pure`) and two events declared in the ABI but
never emitted in runtime bytecode. It also records that only 2 of the 28 custom errors are recovered.
