# evm-atlas

A from-scratch Ethereum smart contract reverse-engineering engine and deduplicated mainnet contract library.

`evm-atlas` combines:
1. **Rust core (`crates/evm-re`)**: a step-by-step EVM bytecode reverse-engineering engine (metadata-aware disassembler, CFG builder, dispatcher & selector extractor, event/proxy detector, inter-block control-flow analyzer, symbolic stack/storage lifter, Solidity skeleton emitter).
2. **Deduplicated contract store (`crates/evm-store`)**: SQLite + zstd-compressed bytecode catalog keyed by `keccak256(runtime_bytecode)`, mapping millions of Ethereum addresses onto unique codehashes, plus optional read-only integration with a local `redb` 4-byte/event signature database (`EVM_ATLAS_SIGS_DB`).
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

# Inspect catalog statistics
cargo run --release -p evm-atlas-cli -- stats --db data/atlas.db
```

### 3. Bootstrap verified ground truth from Sourcify & score `evm-re`
```bash
cd py
uv run pytest
uv run evm-atlas-py bootstrap-sourcify --db ../data/atlas.db --no-rpc \
  --addresses 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48
uv run evm-atlas-py eval --db ../data/atlas.db
```

### 4. Optional pluggable LLM lifting & failure diagnosis
Configure any OpenAI-compatible, Anthropic, or Gemini backend via environment variables (`EVM_ATLAS_LLM_PROVIDER`, `EVM_ATLAS_LLM_URL`, `EVM_ATLAS_LLM_MODEL`, `EVM_ATLAS_LLM_API_KEY`):
```bash
cd py
uv run evm-atlas-py llm-status
uv run evm-atlas-py llm-lift --db ../data/atlas.db --limit 8 --concurrency 4 --effort low
uv run evm-atlas-py llm-diagnose --db ../data/atlas.db --max-cases 3 --effort high
```

## Decompiler Roadmap

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full design and staged roadmap:
- **Stage 1 (Implemented):** Complete EVM opcode table (up to Pectra/Cancun), CBOR metadata stripper & parser, basic-block CFG builder, dispatcher/selector/event/proxy detection, deduplicated `codehash` store, Sourcify ground-truth eval harness.
- **Stage 2 (Implemented — Foundation):** Inter-block stack-return jump resolution (`cfa.rs`), per-block symbolic stack lifter (expression DAG), calldata slice & storage slot (`SLOAD`/`SSTORE`/`KECCAK256`) extraction, mutability inference (`pure`/`view`/`payable`/`nonpayable`), Solidity-like interface & skeleton emitter.
- **Stage 3 (In Progress):** Inter-block SSA & abstract interpretation (path-sensitive jump resolution, internal function boundary detection, `JUMPDEST` call-graph recovery, memory & dynamic ABI decoding).
- **Stage 4:** Control-flow structuring (dominator trees, loop & `if/else` recovery, revert-reason extraction) and full Solidity/Yul AST emitter.
- **Stage 5:** `revm`-backed differential fuzzing & recompilation equivalence verification against verified contracts.
- **Stage 6:** Full-mainnet backfill from bulk contract dumps + live block head sync + optional semantic naming pass.

## Contributing

Read [SWARM.md](SWARM.md) and [LESSONS.md](LESSONS.md) before opening or claiming work.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
