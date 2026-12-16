# Verifiable Submissions, External References & Overarching Progress

## 1. Motivation

`evm-atlas` aims to build a complete, deduplicated reverse-engineering catalog of Ethereum smart contracts keyed by `codehash = keccak256(runtime_bytecode)`.

To scale across a public contributor swarm without duplicating gigabytes of chain data or trusting unverified decompilations, the storage and progress layer follows three design principles:

1. **Zero data duplication via canonical references:** Never re-upload raw bytecode or verified third-party source code that already lives in **Xatu** or **Sourcify**. Store lightweight, verifiable reference records keyed by `codehash`, and only upload new artifacts for the unverified gap.
2. **Deterministic verification before promotion:** Contributors submit reconstructible source + exact compiler settings (or compiled artifacts). A stateless promoter verifies every submission deterministically against the target runtime bytecode (exact match, CBOR/immutable-masked match, or ABI/behavioral equivalence) before promoting it into the immutable index.
3. **Outsourced contributor authentication:** `evm-atlas` stays transport- and auth-agnostic. Contributors package and verify deterministic `.ndjson.zst` segments locally and upload them through an external authenticated bucket CLI (such as a `panda bucket` subcommand using existing contributor auth, or any presigned-URL / IPFS-mirror workflow). Reads from `segments/` and `index/` are public and unauthenticated.

---

## 2. Bucket & Mirror Layout

All objects are immutable and content-addressed by lowercase hex SHA-256 so the same layout mirrors cleanly across S3-compatible buckets (Cloudflare R2, AWS S3, MinIO, Tigris) and content-addressed networks (IPFS/Filecoin):

```text
staging/<contributor>/<sha256>.ndjson.zst
segments/indexed/<chain_id>/<from_block>-<to_block>/<sha256>.ndjson.zst
segments/sourcify-refs/<chain_id>/<sha256>.ndjson.zst
segments/submissions/<tier>/<sha256>.ndjson.zst
index/manifest.json
index/progress.json
index/snapshots/<utc_timestamp>-<sha256>.json
```

### Trust & Write Isolation

| Prefix | Writers | Readers | Retention / Mutability |
|---|---|---|---|
| `staging/<contributor>/` | Authenticated contributors (scoped to own prefix, size-capped PUT) | Promoter | TTL-expired after promotion or rejection |
| `segments/` | Promoter only (after deterministic verification) | Public (HTTPS / S3 / IPFS) | Immutable, append-only |
| `index/` | Promoter only | Public (HTTPS / S3 / IPFS) | Atomically replaced (`manifest.json`, `progress.json`) + immutable `snapshots/` |

---

## 3. Zero-Duplication Reference Schemas

All segment files are UTF-8 NDJSON (optionally zstd-compressed as `.ndjson.zst`). Every promoted segment is pinned in `index/manifest.json` by both:
- `sha256`: SHA-256 of the compressed `.ndjson.zst` transport bytes (or raw `.ndjson` bytes if uncompressed).
- `content_sha256`: SHA-256 of the decompressed UTF-8 NDJSON stream (reproducible across zstd versions).
- `cid` (optional): IPFS CIDv1 for decentralized mirroring.

### 3.1 Indexed Contract Reference (`segments/indexed/`)

Defines the on-chain universe (denominator for global progress) without requiring raw bytecode copies when Xatu or another public dataset already stores the blob:

```json
{
  "chain_id": 1,
  "address": "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2",
  "codehash": "0xd0a06b12ac47863b5c7be4185c2deaad1c61557033f56c7d4ea74429cbb25e23",
  "block_number": 4719568,
  "bytecode_ref": {
    "kind": "xatu",
    "network": "mainnet",
    "table": "canonical_execution_contracts",
    "partition": "2017-12-12"
  }
}
```

Supported `bytecode_ref.kind` values:
- `"xatu"`: canonical Xatu dataset reference (`network`, `table`, optional `partition` / `url`).
- `"sourcify"`: Sourcify repository reference (`chain_id`, `address`, optional `match_type`).
- `"rpc"`: Ethereum JSON-RPC provenance (`block_number`, optional `tx_hash`).
- `"blob"`: content-addressed bytecode blob (`sha256`, optional `url` / `cid`) when not yet available in Xatu/Sourcify.

### 3.2 Sourcify Verified Reference (`segments/sourcify-refs/`)

Marks a `codehash` as already having upstream verified source on Sourcify. **Zero verified source code is copied into git or the bucket:**

```json
{
  "chain_id": 1,
  "address": "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2",
  "codehash": "0xd0a06b12ac47863b5c7be4185c2deaad1c61557033f56c7d4ea74429cbb25e23",
  "match_type": "exact_match",
  "compiler": "solc",
  "compiler_version": "0.4.18+commit.9cf6e910",
  "metadata_cid": "Qm..."
}
```

### 3.3 Decompilation / Source Submission Bundle (`staging/` -> `segments/submissions/`)

Submitted only for `codehash`es not already verified on Sourcify (or when upgrading an existing lower-tier candidate):

```json
{
  "schema_version": 1,
  "codehash": "0x...",
  "submitter": "contributor-handle",
  "license": "MIT OR Apache-2.0",
  "language": "solidity",
  "compiler": "solc",
  "compiler_version": "0.8.26+commit.8a97fa7a",
  "evm_version": "cancun",
  "optimizer_runs": 200,
  "via_ir": false,
  "sources": {
    "Contract.sol": "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.26;\n..."
  },
  "contract_name": "Contract",
  "immutable_ranges": [
    { "offset": 42, "len": 32, "label": "WETH" }
  ],
  "compiled_runtime_hex": "0x...",
  "pass_name": "stage3-llm-lift",
  "model": "optional-model-id"
}
```

**License, compilation & promoter hardening rules:**
- Every decompiled submission MUST carry an explicit permissive SPDX license (`CC0-1.0`, `MIT`, `Apache-2.0`, `MIT OR Apache-2.0`, `Apache-2.0 OR MIT`, `BSD-2-Clause`, `BSD-3-Clause`, `Unlicense`).
- When `--solc <BIN>` is supplied to `verify-submission` or `dataset promote`, `compiled_runtime_hex` may be omitted: `evm-atlas` builds a deterministic Solidity Standard JSON Input from `sources` (rejecting path traversal, NUL bytes, compiler errors, and unlinked library placeholders) and automatically extracts `evm.deployedBytecode.immutableReferences` when `immutable_ranges` is empty.
- Before writing any new object to `segments/submissions/`, the promoter checks existing `segments/sourcify-refs/` and `segments/submissions/` and skips bundles whose `codehash` is already verified on Sourcify (`Tier S`) or already covered at an equal-or-higher tier (`bundles_skipped_duplicate`), preventing redundant bucket writes.
- Corrupted or schema-invalid staged segments under `staging/` are isolated and recorded in `rejected_details` (`segments_rejected`) without aborting promotion of other valid staged files.
- Published `index/manifest.json` entries always normalize `path` to portable bucket-relative keys (`segments/<kind>/<sha256>.ndjson.zst`), never leaking local runner filesystem paths.

---

## 4. Deterministic Verification Tiers

Each `codehash` is assigned its single highest achieved tier (`S > T0 > T1 > T2 > T3 > Unresolved`):

| Tier | JSON Value | Verification Criteria |
|---|---|---|
| **S** | `sourcify_ref` | Upstream Sourcify verified reference (`exact_match` or `match`); no source upload needed. |
| **T0** | `bytecode_exact` | Deterministically compiled runtime bytecode satisfies `keccak256(compiled_runtime) == target_codehash` bit-for-bit (including CBOR auxdata). |
| **T1** | `bytecode_exec_match` | Executable runtime code (after stripping valid Solidity/Vyper trailing CBOR auxdata via `evm_re::metadata::parse_metadata`) matches target executable code bit-for-bit outside declared, bounded `immutable_ranges` (each range must be <= 32 bytes, non-overlapping, in-bounds, and total masked bytes capped at <= 25% of executable length to prevent wildcard abuse). |
| **T2** | `revm_equivalent` | Compiles cleanly, passes `evm-re` ABI consistency (selectors, events, mutability), and passes differential `revm` execution equivalence testing against the original bytecode. |
| **T3** | `candidate_compiled` | Compiles cleanly to valid runtime bytecode whose `evm-re` recovered function selectors are a superset/match of the target's recovered selectors (with exact `selector_f1` recorded). |
| **—** | `rejected` | Fails compilation, exceeds immutable mask limits, has mismatched `codehash`, or has zero selector overlap; never promoted. |

---

## 5. Overarching Progress Indicator (`index/progress.json`)

The rollup command (`evm-atlas progress rollup`) merges all verified segments using exact deduplicated `codehash` sets (no double-counting across overlapping contributors or segments) and computes both **unique bytecode coverage** and **address-weighted coverage**:

```json
{
  "schema_version": 1,
  "chain_id": 1,
  "indexed_blocks": {
    "min_block": 46147,
    "max_block": 21500000,
    "ranges": [[46147, 21500000]],
    "gaps": []
  },
  "totals": {
    "unique_codehashes": 1500000,
    "total_addresses": 42000000,
    "unverified_unique_codehashes": 1100000,
    "covered_unique_codehashes": 520000,
    "covered_addresses": 31500000,
    "unique_coverage_pct": 34.6667,
    "address_coverage_pct": 75.0,
    "unverified_backlog_covered_pct": 10.9091
  },
  "tiers": {
    "sourcify_ref": { "unique_codehashes": 400000, "addresses": 28000000 },
    "bytecode_exact": { "unique_codehashes": 25000, "addresses": 1200000 },
    "bytecode_exec_match": { "unique_codehashes": 45000, "addresses": 1800000 },
    "revm_equivalent": { "unique_codehashes": 30000, "addresses": 350000 },
    "candidate_compiled": { "unique_codehashes": 20000, "addresses": 150000 },
    "unresolved": { "unique_codehashes": 980000, "addresses": 10500000 }
  },
  "by_bytecode_source": {
    "xatu": 41500000,
    "sourcify": 400000,
    "rpc": 100000
  },
  "contributors": [],
  "models": [],
  "dedup_stats": {
    "duplicate_submissions_skipped": 0,
    "sourcify_superseded_submissions_skipped": 0
  }
}
```

### CLI Workflow

```bash
# 1. Deterministically verify a submission (offline precompiled hex OR live `solc --standard-json`)
evm-atlas verify-submission \
  --submission submission.json \
  --db data/atlas.db \
  --solc solc \
  --json

# 2. Export zero-duplication Xatu/RPC indexed refs & Sourcify refs from local SQLite
evm-atlas dataset export-indexed --db data/atlas.db --ref-kind xatu --out staging/indexed/batch.ndjson.zst
evm-atlas dataset export-sourcify-refs --db data/atlas.db --out staging/sourcify-refs/sourcify.ndjson.zst
evm-atlas dataset verify-segment --kind indexed staging/indexed/batch.ndjson.zst

# 3. Run the promoter: verify staging/ -> promote content-addressed segments/ -> write index/progress.json
evm-atlas dataset promote \
  --staging staging/ \
  --segments segments/ \
  --index index/ \
  --db data/atlas.db \
  --solc solc

# 4. Or roll up verified segments directly into progress.json & manifest.json
evm-atlas progress rollup \
  --indexed segments/indexed/ \
  --sourcify segments/sourcify-refs/ \
  --submissions segments/submissions/ \
  --out index/progress.json \
  --manifest-out index/manifest.json

# 5. Render the overarching progress bar from local SQLite, local progress.json, or a public bucket URL
evm-atlas progress show --db data/atlas.db
evm-atlas progress show --file index/progress.json
evm-atlas progress show --url https://example-bucket.org/index/progress.json
```
