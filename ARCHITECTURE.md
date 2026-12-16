# Architecture & Scaling Plan

## Why Deduplicate by `codehash`?

Ethereum mainnet has tens of millions of deployed contract addresses, but the vast majority share identical runtime bytecode (EIP-1167 minimal proxies, ERC-20/721/1155 factories, Safe wallets, CREATE2 smart accounts).

By normalizing the library around **`codehash = keccak256(runtime_bytecode)`**:
- **Storage shrinks ~20–30x** (and zstd compression shrinks raw bytecode another ~3–4x).
- **Reverse engineering runs once per unique bytecode**, automatically covering every clone/deployment address.
- **Per-address state** (deployment block, proxy implementation slot, beacon target, Sourcify match) stays lightweight in an `addresses` table joined on `codehash`.

## System Layers

```
┌───────────────────────────────────────────────────────────────────────────┐
│ Python Orchestration & Learning Loop (py/evm_atlas)                       │
│  • Sourcify bulk/API verified ground-truth ingester                       │
│  • Bulk dataset importer (Parquet/JSONL contract & bytecode dumps)        │
│  • Archive RPC enricher (eth_getCode, EIP-1967/Beacon storage slots)      │
│  • Eval loop: scores evm-re output vs verified ABI/source -> failure list │
└───────────────────────────────┬───────────────────────────────────────────┘
                                │ CLI / JSON / SQLite
┌───────────────────────────────▼───────────────────────────────────────────┐
│ Rust Core Workspace (crates/)                                             │
│  • evm-re:         opcode table, CBOR metadata parser, disassembler,      │
│                    CFG + domtree/loops, inter-block CFA, proxy registry,  │
│                    selector/event extractor, symbolic IR, Solidity emit   │
│  • evm-eval:       offline golden-corpus ABI scorer & CI regression gate  │
│  • evm-store:      SQLite + zstd codehash library, sigs.redb, T0-T3       │
│                    submission verifier, dataset promoter & progress math  │
│  • evm-atlas-cli:  disasm / analyze / emit / fetch / ingest-jsonl /       │
│                    reanalyze / stats / query-selector / verify-submission │
│                    / dataset / progress                                   │
└───────────────────────────────┬───────────────────────────────────────────┘
                                │ HTTP JSON-RPC (ETH_RPC_URL)
┌───────────────────────────────▼───────────────────────────────────────────┐
│ Ethereum Archive / Full Node JSON-RPC (optional for offline/Sourcify)     │
└───────────────────────────────────────────────────────────────────────────┘
```

## Reverse-Engineering Engine (`crates/evm-re`)

1. **`metadata.rs`** — Parses trailing CBOR auxdata emitted by `solc` (`ipfs`, `bzzr0`, `bzzr1`, `solc` semver, `experimental`) and `vyper` so non-executable metadata bytes are cleanly separated from executable code.
2. **`opcode.rs` & `disasm.rs`** — Complete EVM instruction table (Homestead through Cancun/Pectra: `PUSH0`, `TLOAD`, `TSTORE`, `MCOPY`, `BLOBHASH`, `BLOBBASEFEE`, etc.) with exact stack pop/push effects and control-flow terminator flags.
3. **`cfg.rs` & `cfa.rs`** — Splits executable code into basic blocks at `JUMPDEST`s and terminators (`JUMP`, `JUMPI`, `STOP`, `RETURN`, `REVERT`, `INVALID`, `SELFDESTRUCT`), resolves static `PUSH <target> + JUMP/JUMPI` edges, and performs stack-tracked control-flow analysis to resolve dynamic/internal return jumps.
4. **`proxy.rs`** — Detects bytecode-level delegation patterns:
   - EIP-1167 minimal proxy clones (extracts embedded 20-byte target directly from bytecode)
   - EIP-7702 EOA delegation designators (`0xef0100 || address`)
   - EIP-1967 implementation & beacon storage slot constants
   - EIP-1822 UUPS slot constant
   - General `DELEGATECALL`-forwarding proxies
5. **`selector.rs`** — Recovers public function entrypoints and event topics directly from bytecode patterns:
   - Linear & binary-search selector dispatchers (`PUSH4 <sel>` compared via `EQ`/`SUB`/`XOR`/`GT`/`LT` with `JUMPI` to target `JUMPDEST`, including `PUSH3` zero-leading selectors)
   - Function-body reachability from each selector entrypoint to infer mutability (`pure`, `view`, `payable`, `nonpayable`), state-changing opcodes (`SSTORE`, `TSTORE`, `CREATE`, `CREATE2`, `CALL`, `DELEGATECALL`, `SELFDESTRUCT`, `LOG*`), and `CALLVALUE` payable guards
   - Static `PUSH32` event topic0 extraction feeding `LOG1`–`LOG4`
6. **`ir.rs`** — Per-block symbolic stack engine producing an expression DAG (`Const`, `CalldataLoad`, `CalldataSize`, `Caller`, `CallValue`, `SLoad`, `Keccak256`, `BinOp`, `UnaryOp`, `Unknown`), tracking:
   - Calldata offsets accessed (argument slot discovery)
   - Storage slot reads/writes (distinguishing flat slots vs. `keccak256(key || base_slot)` mappings)
   - Dynamic array / nested mapping patterns
7. **`emit.rs`** — Renders a clean Solidity-like interface/skeleton annotated with recovered compiler metadata, proxy classification, resolved 4-byte names (when a signature database is provided), mutability, storage slots, and events.

## Data Sourcing Strategy for Full Mainnet

1. **Bulk bootstrap (fast, zero RPC load):**
   - Ingest Sourcify verified contracts (instant ground-truth `(codehash, bytecode, ABI, source, compiler)` for hundreds of thousands of contracts).
   - Import public mainnet contract deployment dumps (e.g., Ethereum ETL / Cryo / BigQuery Parquet/JSONL exports of `(address, codehash, bytecode, block_number)`) via `evm-atlas ingest-jsonl` (streaming bulk insert + parallel Rayon analysis).
2. **Targeted archive RPC (`ETH_RPC_URL`):**
   - Fetch bytecode for newly discovered or missing addresses (`eth_getCode`).
   - Resolve live proxy implementations (`eth_getStorageAt` on EIP-1967 / Beacon / Admin slots).
   - Follow new mainnet blocks incrementally (`evm-atlas-py sync-blocks`).

## The Learning / Evaluation Loop

Every time we add a new reverse-engineering pass to `crates/evm-re`, we run:
```bash
cd py && uv run evm-atlas-py eval --db ../data/atlas.db
```
This compares `evm-re` against Sourcify verified ground truth across all stored verified contracts and prints:
- Selector precision, recall, and F1
- Event topic0 precision and recall
- Mutability classification accuracy
- Top failure cases (address, codehash, compiler version, missed selectors) so each failure guides the next engine improvement.

## Parallelism & Pluggable LLM Integration

1. **Multi-Core CPU Parallelism (`rayon` in Rust):**
   - `evm-atlas ingest-jsonl` and `evm-atlas reanalyze` execute `evm_re::analyze_bytecode()` + `zstd` compression in 1,024-contract parallel batches across all available CPU cores.
   - Designed to scale to high-throughput `solc` recompilation and in-process `revm` differential equivalence verification.
2. **Pluggable LLM API Router (`py/evm_atlas/llm.py`):**
   - Provider-agnostic async client supporting **OpenAI-compatible APIs** (OpenAI, OpenRouter, DeepSeek, local vLLM), **Anthropic Messages API**, and **Google Gemini API** (`--provider openai|anthropic|gemini`, `EVM_ATLAS_LLM_URL`, `EVM_ATLAS_LLM_MODEL`, `EVM_ATLAS_LLM_API_KEY`).
   - Supports diagnosing `eval` misses into new deterministic Rust rules (`llm-diagnose`) and optional semantic naming/lifting passes (`llm-lift`).

## Engine Pipeline & Schema Versioning

- **Versioned `ContractAnalysis` envelope (`crates/evm-re/src/analysis/`):** Every serialized
  analysis carries `analysis_version: u32` (v2; legacy v0.1 JSON without the field migrates from
  v1), an `engine` stamp (`crate_version` + deterministic 16-hex `fingerprint` over pass/idiom
  versions), `sections` (`BTreeMap<String, Section>` for Stage 3/4 extension passes), and
  `diagnostics` (pass errors, exploration caps, and caught panics).
- **Forward-only migrations:** Readers call `ContractAnalysis::from_json`; older JSON migrates
  forward in memory, while newer JSON fails loudly with `SchemaError::TooNew`. Frozen samples per
  version guard backward compatibility.
- **Zero-touch registries (`crates/evm-re/build.rs`):** Directories named `passes` or `idioms`
  under `crates/evm-re/src/` are scanned at compile time so new passes and compiler idioms add a
  file without editing shared lists. See [`crates/evm-re/PASSES.md`](crates/evm-re/PASSES.md).

## Engine Boundary (Rust ↔ Python CLI Contract v1)

- **Single source of truth:** Rust (`crates/evm-re`, `crates/evm-store`, `crates/evm-eval`,
  `crates/evm-atlas-cli`) owns `atlas.db` (all SQLite DDL, migrations, and queries) and all
  deterministic analysis and ABI evaluation. Python (`py/evm_atlas`) owns external HTTP/RPC
  orchestration and optional LLM passes, talking to Rust exclusively through `py/evm_atlas/engine.py`.
- **Versioned NDJSON wire protocol (`contract_version = 1`):** Machine-mode CLI commands emit
  UTF-8 NDJSON on `stdout` framed by a leading `header` record and trailing `summary` record
  (truncated streams fail even on exit 0), with human logs on `stderr` and fixed exit codes
  (`0` ok, `1` fatal, `2` usage, `3` item errors, `4` schema/version refusal).
- **Drift prevention:** Wire DTOs in `crates/evm-atlas-cli/src/api/v1.rs` generate
  `schemas/cli-v1.schema.json` via `schemars`, verified by both Rust tests and the CI `contract`
  job (`EVM_ATLAS_REQUIRE_ENGINE=1`). Once Python migrates to `engine.py`, `sqlite3` and direct
  `subprocess` imports are banned in `py/evm_atlas/` (except `engine.py`) via ruff `TID251`.

## Data Boundary, External References & Verifiable Progress

See [`docs/verifiable-submissions-and-progress.md`](docs/verifiable-submissions-and-progress.md) for the full bucket layout, schemas, and verification rules.

- **In git (small, human-reviewable):** Source code, `crates/evm-re/tests/fixtures/*.toml`,
  `corpus/idioms/<category>/<slug>.toml` (compiler idioms & failure patterns), the offline golden
  eval corpus (`corpus/golden/`), generated wire schemas (`schemas/`), and dataset **manifests**
  (`datasets/manifests/<dataset>/<release>.json`).
- **Off git (zero-duplication references & content-addressed segments):**
  - Canonical on-chain contract indexes (`segments/indexed/`) reference **Xatu** / **Sourcify** /
    RPC provenance by `codehash` instead of duplicating raw bytecode blobs already stored upstream.
  - Upstream verified contracts (`segments/sourcify-refs/`) store **Sourcify reference records
    only** — never copying verified third-party source code into git or published buckets.
  - Decompiled/reconstructed source submissions (`staging/` -> `segments/submissions/`) carry an
    explicit permissive SPDX license and are only promoted after deterministic verification
    (`evm-atlas verify-submission`, optionally invoking `solc --standard-json` with automatic
    `immutableReferences` extraction) assigns an objective tier (`T0 bytecode_exact`,
    `T1 bytecode_exec_match`, `T2 revm_equivalent`, `T3 candidate_compiled`).
  - Contributor upload authentication is outsourced to an external bucket CLI (such as a scoped
    `panda bucket` subcommand writing only to `staging/<contributor>/`), while `segments/` and
    `index/{manifest,progress}.json` are public read-only HTTPS/S3/IPFS artifacts with portable
    bucket-relative paths and dual `sha256` / `content_sha256` digests.
  - Overarching coverage (`evm-atlas progress rollup` / `show`) deduplicates strictly by `codehash`
    so each contract counts at its single highest tier (`S > T0 > T1 > T2 > T3 > unresolved`),
    tracking both unique `codehash` coverage and address-weighted coverage across indexed blocks.
- **In-git bytecode licensing policy:** Only (a) synthetic/hand-assembled bytecode, (b) bytecode
  compiled from repo-owned MIT/Apache-2.0 source, or (c) mainnet bytecode whose verified source has
  a permissive SPDX license (`MIT`, `Apache-2.0`, `BSD-*`, `CC0-1.0`, `Unlicense`) may be committed
  to git. All other contracts are cited by `codehash` and live off-git.
- **Local store scaling (`crates/evm-store`):** SQLite WAL + zstd deduplication by `codehash`
  (`AtlasStore::stats` and `AtlasStore::progress_report`), batched ingestion, `sigs.redb` lookup,
  and deterministic `dataset export-indexed | export-sourcify-refs | verify-segment | promote`.
