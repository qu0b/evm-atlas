# evm-atlas

A from-scratch Ethereum smart contract reverse-engineering engine and deduplicated mainnet contract library.

`evm-atlas` combines:
1. **Rust core (`crates/evm-re` & `crates/evm-eval`)**: a step-by-step EVM bytecode reverse-engineering engine (const 256-entry opcode table through Pectra/Osaka, hardened CBOR metadata parser, CFG + dominator/loop builder, dispatcher/selector/event/proxy recovery, inter-block CFA, symbolic stack/storage/ERC-7201/error lifter, Solidity skeleton emitter) paired with an offline golden-corpus ABI evaluator (`evm-eval`).
2. **Deduplicated contract store & verifiable progress layer (`crates/evm-store`, `crates/evm-atlas-cli`)**: SQLite + zstd bytecode catalog keyed by `keccak256(runtime_bytecode)`, optional `redb` 4-byte/event signature database (`EVM_ATLAS_SIGS_DB`), deterministic submission verification (`T0`–`T3` with `solc --standard-json`), zero-duplication Xatu/Sourcify segment export/promotion, and an overarching coverage progress dashboard.
3. **Python orchestration & ground-truth evaluation (`py/evm_atlas`)**: bulk bootstrapping from Sourcify and public contract datasets, Ethereum JSON-RPC enrichment (`ETH_RPC_URL`), an automated ground-truth benchmark loop that scores `evm-re` against verified mainnet contracts, and a pluggable async LLM router for optional semantic lifting and failure diagnosis.

## Quickstart

### 1. Build and test the Rust workspace
```bash
cargo build --release
cargo test --workspace
```

### 2. Analyze a contract directly from mainnet RPC or hex
```bash
# Fetch & analyze WETH9 from any Ethereum JSON-RPC endpoint and store in data/atlas.db
ETH_RPC_URL=http://127.0.0.1:8545 \
  cargo run --release -p evm-atlas-cli -- fetch 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2 --db data/atlas.db

# Emit Solidity-like reverse-engineered skeleton (optionally pass --sigs-db or EVM_ATLAS_SIGS_DB)
cargo run --release -p evm-atlas-cli -- emit --address 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2 --db data/atlas.db

# Inspect catalog statistics & local overarching progress
cargo run --release -p evm-atlas-cli -- stats --db data/atlas.db --summary
cargo run --release -p evm-atlas-cli -- progress show --db data/atlas.db
```

### 3. Verifiable submissions, zero-duplication dataset segments & global progress
See [docs/verifiable-submissions-and-progress.md](docs/verifiable-submissions-and-progress.md) for the full bucket layout, Xatu/Sourcify reference schemas, and deterministic `T0`–`T3` verification tiers:
```bash
# Deterministically verify a decompilation/source submission (precompiled hex or live `solc --standard-json`)
cargo run --release -p evm-atlas-cli -- verify-submission \
  --submission submission.json --db data/atlas.db --solc solc --json

# Export zero-duplication Xatu/RPC indexed refs and Sourcify verified refs (no duplicated bytecode or source)
cargo run --release -p evm-atlas-cli -- dataset export-indexed --db data/atlas.db --ref-kind xatu --out staging/indexed/batch.ndjson.zst
cargo run --release -p evm-atlas-cli -- dataset export-sourcify-refs --db data/atlas.db --out staging/sourcify-refs/sourcify.ndjson.zst

# Promote verified staging/ segments & submissions into immutable segments/ + atomic index/progress.json
cargo run --release -p evm-atlas-cli -- dataset promote \
  --staging staging/ --segments segments/ --index index/ --db data/atlas.db --solc solc

# View overarching coverage from local SQLite, a promoted progress.json, or a public bucket URL
cargo run --release -p evm-atlas-cli -- progress show --file index/progress.json
cargo run --release -p evm-atlas-cli -- progress show --url https://example-bucket.org/index/progress.json
```

### 4. Bootstrap verified ground truth from Sourcify & score `evm-re`
```bash
cd py
uv run pytest
uv run evm-atlas-py bootstrap-sourcify --db ../data/atlas.db --no-rpc \
  --addresses 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48
uv run evm-atlas-py eval --db ../data/atlas.db
```

### 5. Optional pluggable LLM lifting & failure diagnosis
Configure any OpenAI-compatible, Anthropic, or Gemini backend via environment variables (`EVM_ATLAS_LLM_PROVIDER`, `EVM_ATLAS_LLM_URL`, `EVM_ATLAS_LLM_MODEL`, `EVM_ATLAS_LLM_API_KEY`):
```bash
cd py
uv run evm-atlas-py llm-status
uv run evm-atlas-py llm-lift --db ../data/atlas.db --limit 8 --concurrency 4 --effort low
uv run evm-atlas-py llm-diagnose --db ../data/atlas.db --max-cases 3 --effort high
```

## Documentation & Roadmap

- [ARCHITECTURE.md](ARCHITECTURE.md) — system layers, `evm-re` passes, scaling plan, and data boundary.
- [docs/verifiable-submissions-and-progress.md](docs/verifiable-submissions-and-progress.md) — zero-duplication Xatu/Sourcify references, outsourced bucket staging, `T0`–`T3` deterministic submission verification, and overarching `index/progress.json` rollup.
- [docs/stage3-ssa-decompiler.md](docs/stage3-ssa-decompiler.md) — Stage-3 SSA decompiler RFC.
- [docs/compiler-idioms-field-guide.md](docs/compiler-idioms-field-guide.md) — Solidity/Vyper bytecode idioms field guide.
- [docs/security-threat-model.md](docs/security-threat-model.md) — concrete security & DoS threat model.

Staged roadmap:
- **Stage 1 (Implemented):** Complete EVM opcode table (through Cancun/Pectra/Osaka), hardened CBOR metadata parser & embedded scanner, CFG with dominator tree & natural loops, dispatcher/selector/event/proxy idioms registry, deduplicated `codehash` store, offline golden-corpus CI gate (`evm-eval`).
- **Stage 2 (Implemented — Foundation):** Inter-block stack-return jump resolution (`cfa/`), per-block symbolic stack/storage lifter (`ir/`: Solidity & Vyper mappings, ERC-7201 namespaces, revert custom errors), mutability inference, modular Solidity skeleton emitter (`emit/`), deterministic `T0`/`T1`/`T3` submission verifier, zero-duplication Xatu/Sourcify segment promoter, and overarching progress tracker.
- **Stage 3 (In Progress):** Inter-block SSA & abstract interpretation (path-sensitive jump resolution, internal function boundary detection, `JUMPDEST` call-graph recovery, memory & dynamic ABI decoding).
- **Stage 4:** Control-flow structuring (dominator trees, loop & `if/else` recovery, revert-reason extraction) and full Solidity/Yul AST emitter.
- **Stage 5:** `revm`-backed differential fuzzing & recompilation equivalence verification (`T2`) against verified contracts.
- **Stage 6:** Full-mainnet backfill from bulk contract dumps (Xatu/Cryo) + live block head sync + swarm bucket submissions + optional semantic naming pass.

## Contributing

Read [SWARM.md](SWARM.md) and [LESSONS.md](LESSONS.md) before opening or claiming work.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
