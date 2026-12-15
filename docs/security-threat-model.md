# Security & DoS Threat Model

Status: working draft (owner-gated paths are noted where relevant).
Scope: the `evm-atlas` repository (Rust workspace, Python orchestration, local data stores, and
GitHub/CI policy). This is a defensive threat model for a public, offline-first reverse-engineering
toolchain; it does not describe live exploit payloads against deployed contracts.

## 1. Assets, Trust Boundaries, and Attacker Model

### Assets to protect

1. **Host integrity and availability** of the machine/CI runner running `evm-re`, `evm-store`,
   `evm-atlas`, or Python orchestration (CPU, memory, files, credentials).
2. **Local database integrity** of SQLite `atlas.db` and optional `sigs.redb` (no silent
   corruption, no injected analysis/signature content).
3. **Secrets and private environment data**: RPC/API keys (`ETH_RPC_URL`,
   `EVM_ATLAS_LLM_*`, provider keys), local paths, hostnames, usernames, internal identifiers.
4. **Public repository integrity**: `main` history, CI policy, workflow definitions, ownership
   boundaries, claim/lease state, and dataset/source licensing boundaries.
5. **Correctness of published artifacts**: deterministic analyses, emitted skeletons, evaluation
   scores, and dataset manifests must not be attacker-controlled by untrusted chain data.

### Trust boundaries

| Boundary | Untrusted side | Trusted side |
|---|---|---|
| On-chain bytecode | Any runtime bytecode, CBOR metadata tail, revert data, log topics, storage values, or calldata-derived content fetched from RPC/Sourcify/datasets | `crates/evm-re` parser, CFG, RC-CFA, symbolic lifter, emitter |
| Local persistence | Untrusted or tampered `atlas.db`, `sigs.redb`, JSONL inputs, dataset shards | `crates/evm-store`, CLI commands, local operator |
| Network ingestion | Malicious/spoofed JSON-RPC, Sourcify, redirect targets, LLM API responses, HTTP errors | `py/evm_atlas/{rpc,sourcify,llm}.py`, `crates/evm-atlas-cli` fetch/util code |
| LLM prompts/completions | Untrusted artifact text, signature DB strings, Sourcify metadata, model output | Prompt construction, local logs/status output, persisted `decompilations` |
| Repository & CI | Fork PRs, issue/PR comments, contributor commits, untracked local files | Base-commit CI policy, read-only `GITHUB_TOKEN`, `github-actions[bot]` claim markers, `.github/CODEOWNERS`, owner gate |

### Attacker capabilities assumed

- Can supply arbitrary runtime bytecode (including malformed/truncated `PUSH`, crafted CBOR tails,
  adversarial jump patterns, huge symbolic expression chains) through RPC, Sourcify, JSONL, or a
  dataset.
- Can return arbitrary HTTP/JSON-RPC bodies, status codes, and JSON strings (including non-hex,
  non-ASCII, oversized, or deeply nested ABI JSON) from a malicious or compromised endpoint.
- Can open fork PRs, push commits with crafted metadata/messages, and comment `/claim` or other
  text on issues.
- Cannot write to the default branch, cannot obtain repository secrets through fork PRs (assuming
  the repository settings documented in `LEAD.md` remain enforced), and cannot impersonate
  `github-actions[bot]` or the base commit.

## 2. Untrusted EVM Bytecode Analysis (`crates/evm-re`)

### 2.1 Adversarial CBOR metadata tails (`crates/evm-re/src/metadata.rs`)

**Attack surfaces**

- A trailing 2-byte big-endian length field claiming up to `u16::MAX` bytes, or a crafted CBOR map
  with huge declared string/array/map lengths.
- Deeply nested CBOR arrays/maps in `CborCursor::skip_value` (recursive descent).
- Crafted CBOR maps containing a known key (`solc`, `ipfs`, `bzzr0`/`bzzr1`, `vyper`,
  `experimental`) so a bytecode tail is classified as metadata and stripped.
- Vyper post-CBOR immutable trailer scan: up to 2048 bytes scanned backward in 32-byte steps.
- Attacker-controlled `solc` version text (CBOR text string, major type 3) later interpolated into
  emitted comments/prompts.

**Current mitigations**

- `parse_metadata_at_end` requires `4 <= cbor_len <= 1024` and `cbor_len + 2 <= end`, then slices
  strictly inside the input; oversized headers are rejected before allocation.
- `CborCursor` uses checked arithmetic (`checked_add`) and slice `.get(...)`, returning `None` on
  truncated reads. `map_len` is capped at 16, top-level array length at 8.
- Metadata is accepted only if the cursor exactly consumes the slice (`cur.pos == slice.len()`) and
  at least one known compiler metadata key was parsed.
- `strip_metadata` returns the original bytecode unchanged when parsing fails.

**Residual gaps**

- `skip_value` recursion has no explicit depth counter. The 1024-byte CBOR window bounds nesting to
  roughly 1024 single-byte containers, but that many recursive frames can still hit small worker
  stacks (for example Rayon batch threads) and burns CPU per candidate.
- The Vyper immutable scan can call `parse_metadata_at_end` up to 64 times per bytecode; worst-case
  work is bounded but nontrivial for large batch untrusted inputs.
- False-positive stripping is possible: crafted or accidental trailing code that happens to parse as
  valid known-key CBOR (or a 32-byte-aligned Vyper-looking tail) is removed from executable code,
  degrading analysis correctness. There is no cross-check against code references to the tail.
- Arbitrary UTF-8 text is accepted for the `solc` version string (major type 3), including newlines,
  and flows into `evm-re/src/emit.rs` comment lines and therefore into LLM prompts.

**Verifiable regression tests**

- Existing: `cargo test -p evm-re metadata::tests::parses_solc_ipfs_metadata`.
- Add adversarial unit/fuzz tests (in the owning stream) asserting: no panic/overflow on
  `cbor_len` `0`, `3`, `1024`, `1025`, `u16::MAX`, truncated payloads, map/array lengths `u64::MAX`,
  and 1024-deep nested `0x81` containers; known-key maps with trailing bytes are rejected; only
  `offset <= bytecode.len()` is returned; `strip_metadata` never strips a tail whose parse fails.
- Run with `cargo test -p evm-re` and `cargo clippy --workspace --all-targets --locked -- -D
  warnings`; no `catch_unwind` should be needed for these inputs.

### 2.2 Pathological CFG / RC-CFA state explosion (`cfg.rs`, `cfa.rs`, `selector.rs`, `disasm.rs`)

**Attack surfaces**

- Shared `body_pc` / quadratic dispatcher fanout: many selectors discovered by
  `analyze_dispatch_and_events` (capped at 2048 dispatcher blocks) each trigger
  `infer_function_mutability`, which calls `reachable_from_context_sensitive` with its own 2048
  state cap. A shared body can be re-explored once per selector.
- Deep jump diamonds and context-key fanout in `run_rc_cfa`: `CfaContextKey` includes up to 8
  call-string return PCs and 4 static-memory return PCs; recursive/duplicated return frames can
  create many distinct keys.
- `const_mem` maps in RC-CFA can grow to all offsets `<= 0x4000` (16 KiB keys per abstract state).
- Truncated `PUSH` at EOF and embedded `0x5b` bytes inside `PUSH` immediates.
- Large bytecode (>24 KiB) with many `JUMPDEST`s and dynamic jumps.

**Current mitigations**

- `disasm::disassemble` is a linear sweep: immediate bytes of `PUSH1..PUSH32` are never decoded as
  opcodes, so embedded `0x5b` does not create a `JUMPDEST`. Truncated `PUSH` is right-padded to the
  declared immediate length and the loop terminates past EOF.
- `ControlFlowGraph::build` is linear in instruction count; `reachable_from` enforces a
  `max_blocks` cap.
- `run_rc_cfa` has a global `MAX_STATES_TOTAL = 24_000`, `MAX_VISITS_PER_KEY = 3`, call-string cap
  `MAX_CALL_STRING = 8`, memory-return cap `MAX_MEM_RETS = 4`, and a per-state operand stack cap
  of 128 values.
- `reachable_from_context_sensitive` is bounded by `max_states` (2048 per function) and a
  per-key visit cap.
- `analyze_dispatch_and_events` stops dispatcher traversal after 2048 visited blocks.

**Residual gaps**

- `CfaResult::hit_state_cap` is set when the global state cap is reached, but it is not propagated
  into `DispatchAnalysis` or `ContractAnalysis` (`crates/evm-re/src/lib.rs`), so partial/degraded
  analysis is not visible to callers or persisted diagnostics.
- Per-function reachability is recomputed for every selector even when selectors share an
  `entry_pc` (quadratic factor on selector-heavy dispatchers).
- `const_mem` is capped per offset but not by entry count; 16K entries per state across up to 24K
  states can create substantial memory pressure before the state cap is hit.
- RC-CFA instruction semantics are duplicated between `reachable_from_context_sensitive` and
  `run_rc_cfa`; drift between the two can cause inconsistent resource bounds.
- No wall-clock or allocation budget exists; the state caps bound counts but a single large basic
  block can still take nontrivial time.

**Verifiable regression tests**

- Existing: `cargo test -p evm-re cfa::tests::resolves_stack_return_jump_and_cross_block_log`,
  `cfg::tests::resolves_static_jump_edges`, `disasm::tests::disassembles_push_and_jumpdest`,
  `selector::tests::extracts_selector_and_nonpayable_guard`.
- Add generated fixtures that assert bounded behavior and no panic: (a) bytecode ending in
  `PUSH32` with fewer than 32 bytes remaining; (b) `PUSH32 0x...5b...` followed by `JUMP` (assert
  no false `JUMPDEST`); (c) a dispatcher with hundreds of selectors sharing one `body_pc` and a
  diamond-heavy body (assert `states_explored <= 24_000`, completion within a test timeout, and
  `hit_state_cap` surfaced once diagnostics are added); (d) looped/nested dynamic returns that
  would amplify context keys.
- Verify in CI via `cargo test --workspace --locked` and the offline eval gate
  (`bash scripts/ci/eval-gate.sh`) so resource caps do not silently regress recovery.

### 2.3 Symbolic expression tree blowup (`crates/evm-re/src/ir.rs`)

**Attack surfaces**

- `analyze_symbolic` clones `SymExpr` values on `DUP1..DUP16` and wraps expressions in new
  `BinOp`/`SLoad`/`Keccak256`/`UnaryOp` nodes. There is no node budget, sharing (`Rc`/`Arc`), or
  depth cap.
- Repeated `DUP1; ADD` (or `DUP1; KECCAK256` / `SLOAD` chains) in one basic block can double the
  tree size per instruction, producing exponential allocation/CPU from a short bytecode. `ADD`/
  `KECCAK256`/`SLOAD` chains without constants create arbitrarily deep trees.
- `SymExpr::format_short` is recursive and unbounded; if used on a large tree it can overflow the
  stack or produce huge strings.
- Per-block scratch memory `mem` is keyed by arbitrary constant `MSTORE` offsets (no range cap,
  unlike RC-CFA), and `calldata_offsets` only records static offsets in `4..=4096`.

**Current mitigations**

- Symbolic lifting is per basic block and resets stack/memory each block, so cross-block blowup
  does not occur.
- `fold_binop` folds constant pairs and avoids creating nodes for simple constant arithmetic.
- Output sets (`storage_slots`, `calldata_offsets`) are deduplicated `BTreeSet`s, and
  `record_slot` only records constants, `MappingSlot`, and mapping-plus-offset patterns, limiting
  serialized output size.
- `apply_generic_stack` replaces most opcode outputs with lightweight `Unknown` nodes.

**Residual gaps**

- No expression node/depth cap; deep DAGs remain a real CPU/memory DoS on untrusted bytecode.
- Deep-tree `format_short` recursion has no depth guard.
- `MSTORE` scratch map has no offset bound; many distinct offsets grow linear memory per block
  (bytecode-size bounded, but amplified by high instruction counts).

**Verifiable regression tests**

- Add a synthetic bytecode test with a block containing `SLOAD` followed by repeated
  `DUP1; ADD` (and a `KECCAK256` chain) asserting completion under a short timeout with bounded
  expression size / memory, and that the lifter degrades to `Unknown` rather than growing
  unbounded.
- Add a stack-overflow guard test for `format_short` on a deep hand-built tree.
- Run `cargo test -p evm-re` and `cargo test --workspace --locked` in CI; include an
  adversarial-bytecode sample under `crates/evm-re/tests/fixtures/` in the owning stream.

## 3. Persistence & Local DB Integrity (`crates/evm-store`)

### 3.1 SQLite WAL schema initialization and future migration races (`crates/evm-store/src/lib.rs`)

**Attack surfaces**

- Concurrent processes opening/ingesting into the same `atlas.db` (for example `bootstrap-sourcify`,
  `sync-blocks`, `reanalyze`, or a local user) while WAL and DDL initialization run.
- Future schema migrations using `PRAGMA user_version` with a read-then-write sequence outside an
  immediate transaction (TOCTOU between version check and schema change).
- `upsert_preanalyzed` writes a `bytecodes` row plus deletes/inserts in `selectors` and `events`
  inside one transaction; concurrent writers can contend on locks.
- Corrupt or partially written SQLite files supplied to `AtlasStore::open`.

**Current mitigations**

- `SCHEMA_SQL` sets `journal_mode = WAL`, `synchronous = NORMAL`, `foreign_keys = ON`, and uses
  `CREATE TABLE IF NOT EXISTS` / `CREATE INDEX IF NOT EXISTS`, making initialization idempotent.
- `upsert_preanalyzed` wraps all row/index updates for a codehash in a single rusqlite transaction,
  preventing partial selector/event updates on normal errors.
- `open` reports SQLite errors via `anyhow` context; there is no panic on corrupt schema.
- `.gitignore` and the hygiene gate ban committing `.db`, `.db-wal`, `.db-shm`, and `.redb` files.

**Residual gaps**

- There is no `PRAGMA user_version` migration runner in the current tree (despite the target
  architecture in `ARCHITECTURE.md`); adding one must re-check the version inside a
  `BEGIN IMMEDIATE` transaction and must serialize writers.
- `Connection::transaction()` uses SQLite's default deferred transaction behavior, not
  `BEGIN IMMEDIATE`; there is no `busy_timeout` configured, so concurrent writers can fail with
  `SQLITE_BUSY`/lock errors rather than waiting deterministically.
- Concurrent schema initialization (`execute_batch(SCHEMA_SQL)`) has no global migration lock; WAL
  helps readers but DDL/schema writes can still race under simultaneous opens.
- Opening an untrusted SQLite path enables SQLite extension/locking behavior with default
  settings; there is no integrity check (`PRAGMA quick_check`) or size cap.

**Verifiable regression tests**

- Add a multi-process/multi-connection test that opens the same DB concurrently, runs
  `upsert_bytecode`, and asserts no panic and a consistent unique `bytecodes`/`selectors`/`events`
  state (with `busy_timeout` and immediate transactions in place).
- Add a migration test creating a DB at an older `user_version`, racing two writers, and asserting
  exactly one migration executes and the final `user_version` is the newest version.
- Run `cargo test -p evm-store` and `cargo test --workspace --locked`.

### 3.2 Zstd decompression bombs and bytecode blob bounds (`crates/evm-store/src/lib.rs`)

**Attack surfaces**

- A tampered or untrusted `atlas.db` row whose `bytecode_zstd` blob decompresses to a huge size,
  or whose compressed stream is malformed.
- A mismatch between `raw_len`/`codehash` columns and the actual decompressed bytes (integrity
  substitution).
- Oversized JSONL rows or RPC hex strings flowing into `decode_hex_bytecode` and `zstd::encode_all`
  without a pre-compression size cap (memory amplification in `ingest-jsonl` and `reanalyze`).
- `ingest_jsonl.rs` and `reanalyze.rs` call `zstd::stream::encode_all(...).expect("zstd encode
  failed")`, which panics on compression/allocation failure.

**Current mitigations**

- `get_by_codehash` returns a `Result` and propagates zstd decode / JSON parse errors via `?`; a
  corrupt row fails the read instead of panicking.
- `upsert_bytecode` stores `raw_len`, `exec_len`, and codehash alongside the compressed blob.
- Batch ingestion uses `BufReader::lines()` and a bounded in-memory batch of 1024 rows before
  flushing; writes are transactional per batch item through `upsert_preanalyzed`.
- Empty bytecodes are skipped during JSONL ingestion.

**Residual gaps**

- `zstd::stream::decode_all(compressed.as_slice())` has no maximum output size. A small malicious
  blob can allocate unbounded memory before any check.
- `raw_len` is stored but never used to bound or validate decompression; `keccak256(raw_bytecode)`
  is not re-verified against the requested `codehash` on read.
- No input bytecode size cap in CLI `decode_hex_bytecode`, `ingest-jsonl`, or RPC fetch; a single
  huge JSONL line or hex result can exhaust memory.
- `.expect(...)` in the Rayon batch closures turns an encoder/allocation error into a process
  abort/panic instead of a per-row error.

**Verifiable regression tests**

- Add a store test inserting a high-compression-ratio zstd blob with a small `raw_len` and
  asserting `get_by_codehash` fails gracefully with a size/bound error and bounded allocation;
  add a corrupt-blob test asserting error propagation (no panic).
- Add a CLI/ingest test with an oversized or malformed hex row asserting a per-row/graceful error
  rather than an `.expect` panic.
- Run `cargo test -p evm-store` and `cargo test --workspace --locked`.

### 3.3 Corrupt `sigs.redb` handling and signature injection (`crates/evm-store/src/sigs.rs`, `emit.rs`)

**Attack surfaces**

- A corrupt, truncated, or untrusted `sigs.redb` supplied via `--sigs-db` or `EVM_ATLAS_SIGS_DB`.
- Signature values stored as JSON arrays or newline/semicolon-delimited strings containing
  arbitrary text, including newlines, Solidity syntax, or prompt-injection text.
- Very large signature values / huge lists loaded into memory during lookup.

**Current mitigations**

- `SigLookup::open_optional` checks `candidate.exists()` and swallows open failures with `.ok()`,
  returning no database (`is_available() == false`) rather than failing analysis.
- All table access is through `begin_read()` and `open_table()`; errors and missing tables return
  empty maps, so corrupt DBs degrade to unresolved selector/event names.
- Lookups only iterate over selectors/topics already recovered from the analyzed bytecode.

**Residual gaps**

- `Database::open` is used (not an explicit read-only open); the wrapper only issues read
  transactions, but opening may still attempt file locking/recovery on a hostile file.
- Corruption is silent: there is no diagnostic distinguishing "no DB configured", "missing table",
  and "corrupt DB".
- `parse_sig_value` has no size limit and accepts arbitrary strings. `emit_solidity_skeleton`
  interpolates the first signature and alternatives directly into `function {sig}` / `event {sig}`
  and comments without validating a Solidity identifier/type grammar. This allows a malicious
  signature DB to inject arbitrary text into emitted Solidity and into LLM prompts.
- No integrity/ownership checks on `sigs.redb`; local path is operator-controlled, but the file is
  explicitly an optional untrusted extension point.

**Verifiable regression tests**

- Add tests creating a corrupt/truncated redb file and asserting `open_optional` yields an
  unavailable lookup with no panic, and that lookup returns empty maps.
- Add tests feeding signature rows containing newlines, `}`/`;`/comment breakers, and hostile
  prompt text, asserting the emitter escapes/rejects non-grammar signatures or emits them only in
  sanitized form.
- Run `cargo test -p evm-store` and `cargo test -p evm-atlas-cli` (or workspace tests).

## 4. External Ingestion & LLM Lifting (`py/evm_atlas`, `crates/evm-atlas-cli`)

### 4.1 Malicious/spoofed JSON-RPC and Sourcify responses (`rpc.py`, `sourcify.py`, `fetch.rs`, `util.rs`)

**Attack surfaces**

- Oversized HTTP response bodies from JSON-RPC `eth_getCode`/`eth_getStorageAt`/block/receipt calls
  or Sourcify v2 (`fields=all`), including source/ABI blobs.
- Redirects followed by Sourcify (`follow_redirects=True`) to unexpected hosts/schemes; SSRF-style
  probing of internal endpoints via a configured `--rpc`/`--llm-url` if operator-supplied URLs are
  untrusted (operator-controlled by design, but logging/redirect behavior matters).
- HTTP 429/5xx retry amplification (or lack of bounded backoff) on repeated ingestion.
- Malformed/spoofed JSON-RPC: missing `result`, wrong JSON types, non-hex or non-ASCII strings of
  length 66, mismatched or duplicated JSON-RPC `id`, non-standard error objects.
- Proxy-slot spoofing: a malicious RPC returns an arbitrary 20-byte value at the EIP-1967/EIP-1822
  slot, which is recorded as `proxy_impl_addr` without verifying code exists or that the slot was
  actually read from a trusted chain state.
- Malformed Sourcify ABI JSON (non-list, missing fields, deeply nested `tuple` components) or
  non-hex `runtimeBytecode` strings.
- RPC URL leakage via `rpc-check` printing the full URL (which may embed an API key) and via
  exception/error strings.

**Current mitigations**

- `ArchiveRpcClient` uses `httpx.Client(timeout=60.0)` and defaults to loopback
  `http://127.0.0.1:8545`; `bootstrap_from_sourcify` uses `timeout=30.0`.
- JSON-RPC `error` responses are checked and raised; HTTP errors propagate via
  `raise_for_status()`.
- Rust `util::rpc_call` checks `.error_for_status()`, parses JSON with serde, rejects `error`,
  and requires a `result` field; `fetch.rs` checks storage strings for length 66 and a non-zero
  suffix before slicing an address.
- `probe_proxy_impl` only considers EIP-1967 implementation and EIP-1822 slots and requires a
  66-character string with a non-zero 20-byte suffix.
- No retry loop is implemented, so there is currently no retry-storm amplification in the client.
- Rust CLI fetch uses `reqwest` with a 60-second timeout and explicit error contexts.

**Residual gaps**

- No HTTP response size limit or content-length check in either Python (`resp.json()` /
  `json.dumps` of Sourcify fields) or Rust (`resp.json()`), enabling memory exhaustion from an
  oversized body.
- No retry/backoff policy or `Retry-After` handling for 429/5xx; transient upstream failures abort
  a bootstrap/sync batch (fail-closed, but no bounded retry).
- `rpc.py` does not verify JSON-RPC response `id` matches the request, and does not validate the
  shape of `result` beyond caller-side checks; `fetch.rs` slices `s[26..66]` after only checking
  `s.len() == 66`, which can panic if the JSON string contains multi-byte UTF-8 crossing byte
  index 26 (malformed/spoofed RPC response). It also does not verify the value is hex.
- Proxy slot values are stored without validating the returned address syntax or checking that
  the reported implementation has non-empty code; a spoofed RPC can poison `addresses.proxy_impl_addr`.
- `sourcify.py` uses `follow_redirects=True` without restricting redirect targets, and passes
  fetched `runtimeBytecode`, `abi`, and source payloads straight into temp JSONL/SQLite.
- `eval_loop.py` recursively walks ABI `components` with no depth/size cap and assumes dict keys;
  deeply nested or malformed ABI JSON can raise `RecursionError`/`KeyError` or consume CPU.
- `rpc-check` prints `rpc.url` verbatim; if the URL contains a provider key, it leaks to stdout.
  Exception messages from HTTP clients can also include URLs/query parameters.

**Verifiable regression tests**

- Add Python tests with a mocked `httpx` transport returning oversized bodies, malformed JSON,
  wrong types, non-ASCII 66-byte strings, 429/5xx responses, and redirect responses; assert bounded
  behavior, explicit errors, and that no URL with query keys appears in status/error output after
  redaction.
- Add Rust tests for `rpc_call` / fetch parsing with malformed JSON and non-ASCII length-66
  storage strings, asserting an error (not a panic), and validate proxy address syntax before
  storage.
- Add ABI parser tests with deeply nested tuples and missing fields asserting a clean validation
  error (or safe skip) rather than recursion failure.
- Run `cd py && uv run --frozen ruff check . && uv run --frozen ruff format --check . && uv run
  --frozen pytest -q -m "not contract"` and `cargo test --workspace --locked`.

### 4.2 Prompt injection via untrusted on-chain artifacts and secret redaction (`llm.py`, `emit.rs`, `eval_loop.py`, `cli.py`)

**Attack surfaces**

- Data flowing into `LIFT_SYSTEM_PROMPT` / `DIAGNOSE_SYSTEM_PROMPT` user prompts:
  - `emit` output (skeleton): recovered selectors/events/storage slots (hex, bounded), signature
    strings from `sigs.redb` (untrusted free text), and metadata header fields (including the
    attacker-controlled CBOR `solc` version text).
  - `disasm` output: hex bytes and opcode names are constrained, but `limit` output can include
    attacker-influenced `PUSH` hex.
  - `diagnose` prompt: `contract_name`, compiler/version, and selector/event lists sourced from
    Sourcify ground-truth rows (`verified_ground_truth`), which are untrusted upstream fields.
  - Future Stage 4 revert-reason extraction or source comments would add another untrusted prompt
    channel if wired in without sanitization.
- Prompt-injection goals: make the model emit misleading Solidity, insert spurious detection rules
  in `llm-diagnose`, exfiltrate secrets present in prompt/context, or inject code/text persisted in
  `decompilations.source_code`.
- Secret exposure in status/logs: `check_llm_status` returns `llm_base_url` and an `llm_error`
  string; `resolve_llm_config` reads API keys from environment variables; `rpc-check` prints URL.
- LLM completions are persisted verbatim into `decompilations.source_code` and `summary_json`, and
  `llm-diagnose` prints model output to stdout.

**Current mitigations**

- `check_llm_status` reports only `api_key_configured: bool` (not the key) and only queries the
  models endpoint for `openai`-compatible providers with an `Authorization` header when a key
  exists.
- Prompts are built from fixed templates in `llm.py`; model output is truncated by
  `max_tokens` (default 4096, diagnose uses same) and stored in the local DB, not executed.
- Disassembly passed to prompts is bounded by `disasm_limit`/`--limit` (250 in lift, 200 in
  diagnose), and `_build_contract_prompt` uses argv lists to invoke the CLI.
- `emit` escapes most recovered fields as hex (`codehash`, selector, topic0) and does not currently
  include verified Solidity source text or decoded revert strings in prompts.

**Residual gaps**

- No prompt-injection guard or input delimiting/escaping for untrusted text fields. Signature DB
  strings and CBOR `solc` version text (including newlines) can inject arbitrary instructions or
  fake prompt sections into the `emit` header/body and therefore into LLM prompts. Sourcify
  `contract_name` is interpolated raw into the diagnose prompt.
- No output validation/redaction before persisting or printing model completions; model output can
  contain secrets echoed back if any are placed in context, or malicious content persisted for
  downstream use.
- `check_llm_status` captures `f"{type(exc).__name__}: {exc}"` in `llm_error`; `httpx`/provider
  exceptions may include full URLs with query-string keys (notably Gemini `?key=` parameters).
- `rpc-check` prints the configured RPC URL verbatim; URLs with embedded credentials/keys are not
  redacted.
- No redaction helper exists for logs, `--json` output, eval reports, or error traces; there is no
  secret-scanning of stdout/stderr in tests.

**Verifiable regression tests**

- Add unit tests with synthetic hostile metadata/signature/contract-name inputs (newlines, fake
  `##` headings, "ignore previous instructions", closing code fences) asserting prompts are
  structured with explicit delimiters/sanitization and emitted Solidity grammar rejects invalid
  signatures.
- Add tests that configure fake API-key env vars/URLs and assert `llm-status`, `rpc-check`, and
  raised error messages never contain the key (redacted URL/error handling).
- Add tests asserting `decompilations` output is bounded and not re-fed into later prompts without
  sanitization.
- Run the Python test/lint commands above; `scripts/check.sh` covers the combined gate.

### 4.3 Subprocess boundary safety (Python -> Rust CLI) (`sourcify.py`, `cli.py`, `llm.py`, `atlas-cli`)

**Attack surfaces**

- Python invokes Rust CLI via `subprocess.run([...])` for `ingest-jsonl`, `emit`, and `disasm`.
- Temporary JSONL files carry untrusted address/bytecode/field strings; malformed rows, embedded
  newlines, huge lines, or invalid UTF-8.
- Large CLI stdout (skeleton/disassembly/analysis JSON) is captured in memory in Python.
- Broken pipes if a CLI command's stdout is closed early (for example piped to `head`) or a child
  exits non-zero.
- Shell metacharacters in addresses, DB paths, codehashes, or URLs if ever passed through a shell.

**Current mitigations**

- All subprocess calls use argument arrays with `shell=False` (default), no shell interpolation,
  and explicit timeouts on HTTP calls; temp files are created with `tempfile.NamedTemporaryFile`
  (restricted permissions on POSIX) and unlinked in `finally`.
- Rust `ingest-jsonl` parses each line as JSON (`serde_json`) and skips empty bytecodes; malformed
  JSON returns an error rather than evaluating strings as code.
- CLI commands return `Result` errors with fixed-ish human output; Python checks `check=True` and
  propagates failures.
- `EVM_ATLAS_BIN` contract tests and `scripts/ci/contract.sh` exercise the binary boundary.

**Residual gaps**

- No NDJSON stream framing/validation yet in the current Python client: it does not stream or parse
  the versioned `header`/`summary` protocol described in `ARCHITECTURE.md` (no `engine.py` in this
  tree); it relies on `capture_output=True` and whole-string handling. When streaming lands, line
  splitting must be newline-only (not generic whitespace), partial final lines must fail, and
  `BrokenPipeError`/early child exit must be handled explicitly.
- Rust `println!`/`print!` can panic on broken pipe (Rust ignores `SIGPIPE` by default), so piping
  CLI output to a closing consumer may print a panic rather than exiting cleanly.
- No maximum size on temp JSONL lines or CLI stdout capture; a giant RPC/Sourcify result can be
  buffered repeatedly across Python temp file, Rust parse, and SQLite write.
- `ingest-jsonl` errors abort the entire batch on the first malformed row; no per-row skip/report
  accounting aside from empty bytecodes.
- `find_rust_cli` resolves a binary under the repository `target/`; developers must ensure local
  build artifacts are trusted (normal local dev boundary, not remote input).

**Verifiable regression tests**

- Add a Python test invoking the CLI with malformed JSONL lines (embedded newline, invalid UTF-8,
  oversized row) asserting clean non-zero exit/error and no partial-corrupt DB state.
- Add a CLI test piping output to a closed reader (or simulate `BrokenPipeError`) asserting clean
  exit/handling with no panic once fixed.
- Once NDJSON v1 is present, add contract tests for truncated streams (missing header/summary),
  non-newline separators, and exit code `4` schema refusal; run `bash scripts/ci/contract.sh` with
  `EVM_ATLAS_REQUIRE_ENGINE=1`.

## 5. Public Repository, Swarm & CI Supply-Chain Security (`.github/`, `scripts/ci/`)

### 5.1 Fork-PR isolation, workflow hardening, and policy staging

**Attack surfaces**

- A fork PR modifying workflows, `scripts/ci/hygiene.py`, tests, or build files to weaken checks or
  exfiltrate secrets.
- `pull_request_target` with checkout of PR code, workflow `secrets.*` on `pull_request`,
  unpinned third-party actions/tags.
- Malicious PR commits with non-allowlisted emails, secrets, local paths, denylisted names,
  forbidden file types, or oversized files.
- Cache poisoning or credential persistence through checkout (`persist-credentials`).
- Policy fallback when base SHA is unavailable.

**Current mitigations**

- `.github/workflows/ci.yml` is triggered by `pull_request` and `push` to `main` only, declares
  top-level `permissions: contents: read`, and has an explicit comment forbidding
  `pull_request_target`.
- All third-party actions are pinned to 40-hex commit SHAs (`actions/checkout`,
  `Swatinem/rust-cache`, `astral-sh/setup-uv`); checkout sets `persist-credentials: false`;
  `save-if` for the cache is disabled on PRs and only enabled on `refs/heads/main`.
- The hygiene job checks out full history (`fetch-depth: 0`), stages `hygiene.py` and
  `hygiene_denylist.sha256` from the PR base SHA via `scripts/ci/stage-gate.sh`, and runs the
  staged policy over the tree plus `BASE_SHA..HEAD_SHA` commits.
- `scripts/ci/hygiene.py` covers:
  - forbidden suffix/names (`.db`, `.db-wal`, `.db-shm`, `.sqlite`, `.sqlite3`, `.redb`, `.zst`,
    `.parquet`, `.pem`, `.key`, `.p12`, `.env`) and 1 MiB file limit (with explicit lockfile and
    `corpus/golden/` exceptions);
  - local-path, private-IP, private-host, private-key, GitHub/AWS/OpenAI/Google/Slack token,
    RPC-provider-key, and bearer-token rules; secret rules are non-waivable, only path/IP/host
    rules can be waived with an inline `hygiene: allow <rule>`;
  - salted-hash denylist matching for private names;
  - commit author/committer email allowlist (GitHub noreply or `.github/allowed-emails`);
  - workflow lint blocking `pull_request_target`, `secrets.` on `pull_request`, and unpinned
    actions.
- `scripts/ci/test_hygiene.py` unit-tests the scanner, including non-echo of secrets and workflow
  rules.

**Residual gaps**

- `hygiene.py` checks `%ae`/`%ce` for commit authors/committers, but does not parse
  `Co-authored-by:` trailer addresses against the noreply allowlist (the body is scanned only for
  path/token rules). A commit trailer can therefore carry a personal email and pass the scanner.
- The hygiene workflow runs `scripts/ci/test_hygiene.py` from the PR checkout, while
  `hygiene.py` itself is base-staged. A PR can weaken the self-test; owner review via
  `/scripts/ci/` CODEOWNERS is the compensating control, so branch protection must require Code
  Owner review.
- Files containing a NUL byte in the first 8192 bytes are skipped by content scanning, so a
  binary-named (but not banned-suffix) file could bypass text rules. `corpus/golden/` files are
  exempt from the size cap, and `hygiene_denylist.sha256` only covers three hashed names.
- `stage-gate.sh` falls back to copying policy from the PR head if the base SHA is unavailable or
  the policy file is absent at base; PR-only merges and branch protection are required to keep this
  path unreachable for normal branches.
- Hygiene scanning applies to tracked files and commits, not issue/PR comments or wiki content; the
  claim workflow validates agent IDs but does not run the full text scanner on comments.

**Verifiable regression tests**

- Existing: `python3 scripts/ci/test_hygiene.py` (self-scan, local path/waiver, secret
  non-waivability, denylist non-echo, workflow safety, commit email).
- Extend with tests for `Co-authored-by` trailer emails, NUL-containing file skip behavior, and
  base-staging fallback behavior; run the hygiene command exactly as CI does:
  `python3 scripts/ci/hygiene.py --root . --commits BASE..HEAD` (locally via `scripts/check.sh`).
- Verify workflow pins and absence of `pull_request_target`/`secrets.` via the hygiene workflow
  rule test.

### 5.2 Marker-authoritative `/claim` spoofing defenses and owner gates (`claim.yml`, `.github/CODEOWNERS`, `hold.yml`)

**Attack surfaces**

- Spoofing claim state via issue labels/assignees (non-collaborators cannot be assigned on
  personal repositories), forged comments, malformed agent IDs, HTML-comment breakout in marker
  strings, or race conditions between concurrent claim/release comments.
- Unauthorized `/release` of another holder's claim.
- Merging while `no-merge` is applied, or merging CODEOWNERS paths without owner review.
- Agents commenting with internal thread IDs/session leakage.

**Current mitigations**

- `claim.yml` triggers only on `issue_comment` created events for non-PR issues and serializes per
  issue with `concurrency: cancel-in-progress: false`.
- Claim state is read from the **last** `github-actions[bot]` comment whose first line matches
  `<!-- swarm:(claim|release) ... -->`; `issue.assignees` is only a fallback when no marker exists.
  User comments cannot forge a bot-authored marker.
- `/claim` requires an agent ID matching `^[A-Za-z0-9-]{1,39}:[A-Za-z0-9._:-]{1,88}$`, forbids
  `--`, requires the prefix to match the commenter's login (case-insensitive), and checks the
  commenter is listed in `.github/swarm-workers` (read from the default branch) or is a
  collaborator with `admin|maintain|write` permission.
- Claim/release workflows verify label/assignee state after mutation and roll back on closed-issue
  races; maintainers/admin can release after checking with the holder's human.
- `hold.yml` fails the `Merge hold` check whenever the PR carries the `no-merge` label, on opened,
  synchronize, reopened, labeled, and unlabeled events.
- `.github/CODEOWNERS` marks `.github/`, `scripts/ci/`, rule docs (`SWARM.md`, `LEAD.md`,
  `AGENTS.md`, `CLAUDE.md`), `rust-toolchain.toml`, `schemas/`, `datasets/manifests/`,
  `crates/evm-re/src/analysis/`, and `crates/evm-re/build.rs` as owner-only, matching the human
  gates in `SWARM.md`.

**Residual gaps**

- Markers are authoritative only if `github-actions[bot]` and the workflow on the default branch
  are trusted; branch protection must require owner review for `.github/` changes and required
  status checks (`Public hygiene`, `Merge hold`, Rust/Python/contract/corpus/eval-gate jobs) must
  be enabled in repository settings (documented in `LEAD.md`, not enforceable from repo files
  alone).
- `claim.yml` allows `/claim` when an issue has `swarm:ready` or `swarm:claimed`; it depends on the
  lead/owner applying `swarm:ready` correctly. Claim lease renewal and stale labeling rely on the
  external lead tooling documented in `LEAD.md` (`scripts/swarm/leases.py` is not present yet in
  this tree).
- `hold.yml` only fails when it runs; if branch protection does not require the `Merge hold` check
  (or if required checks are bypassed by an admin), the label alone does not block merges.
- Agent IDs/session IDs are validated for syntax but not checked against an authoritatively signed
  registry; a listed login can claim with any valid session suffix (by design). Thread IDs and
  internal identifiers are rejected only indirectly (`--` ban) and by denylist/review; there is no
  scanner over comments.

**Verifiable regression tests**

- Add workflow-script tests (shell) for `/claim` parsing: wrong prefix, invalid agent ID, `--` in
  ID, extra args on first line, non-listed non-collaborator, closed issue, duplicate claim by
  another agent, and `/release` by non-holder non-maintainer; assert no state mutation.
- Add a marker-selection test asserting only the last bot marker is authoritative and user
  comments mimicking markers are ignored.
- Verify `hold` fails with `no-merge` and passes without it; verify `CODEOWNERS` paths match
  `SWARM.md` human gates.
- Run `python3 scripts/ci/hygiene.py --root .` plus workflow lint tests; branch-protection
  settings remain a documented owner checklist verified manually against `LEAD.md`.

### 5.3 Secret/PII/commit-trailer leakage prevention and supply-chain integrity

**Attack surfaces**

- Committing `.env`, `.db`, `.redb`, `.zst`, `.parquet`, keys, or verified source text; committing
  local paths/hostnames/usernames; leaking RPC/API keys in docs, workflows, or commands.
- Commit author/committer or `Co-authored-by` emails revealing personal addresses; commit messages
  containing secrets or internal identifiers.
- Unsigned/unpinned dependency updates or toolchain drift (`Cargo.lock`, `py/uv.lock`,
  `rust-toolchain.toml`, Dependabot PRs).
- Publishing verified contract source into git or datasets contrary to the licensing policy in
  `ARCHITECTURE.md`.
- Local logs/status output leaking configured URLs/keys.

**Current mitigations**

- `.gitignore` excludes `/data/`, `*.db`, `*.db-wal`, `*.db-shm`, `*.redb`, `.env`, build/cache
  directories; hygiene enforces the banned suffix/name list on tracked files.
- `hygiene.py` checks commit author and committer emails against the GitHub noreply pattern (or
  `.github/allowed-emails`) and scans commit messages for secrets/paths/IPs/hosts; commit-message
  scans do not honor inline waivers.
- `Cargo.lock` and `py/uv.lock` are committed; CI runs `cargo ... --locked` and
  `uv run --frozen`; Rust toolchain is pinned in `rust-toolchain.toml`; Dependabot is configured
  (weekly) for GitHub Actions, Cargo, and uv.
- Workflows are SHA-pinned and use read-only default permissions; secrets are not referenced on
  `pull_request`; `hygiene.py` blocks `secrets.` on PR workflows and `pull_request_target`.
- `ARCHITECTURE.md` and `SWARM.md` document off-git dataset/content-hash policy and permissive-SPDX
  in-git bytecode policy; `contract.sh`/`corpus.sh` self-activate when generated schemas/corpus
  validators land.
- `llm-status` reports `api_key_configured` rather than the API key value.

**Residual gaps**

- `Co-authored-by` trailer emails are not checked as noted above; `.github/allowed-emails` is
  empty in this tree, so only noreply patterns pass.
- No automated secret scan of issue/PR comments, commit bodies for arbitrary PII beyond regex
  rules, or release artifacts; denylist only contains a few hashed names.
- `rpc-check` and exception strings can print sensitive URLs/keys; no general redaction utility in
  `py/evm_atlas/` or CLI error paths.
- No dependency vulnerability audit (`cargo audit`/`cargo deny`, `uv` lock audit) or SBOM/signature
  verification in `scripts/check.sh`; Dependabot alerts/review depend on repository settings.
- `sourcify.py` stores verified source text (`sources_json`) in local SQLite; it is off-git, but
  the DB is not encrypted and operators must keep it out of commits/uploads (covered by policy and
  file bans, not encryption).
- The licensing policy for in-git bytecode is a human/CI check (corpus/shared dataset manifests);
  there is no automated SPDX scanner in this tree yet.

**Verifiable regression tests**

- Extend `scripts/ci/test_hygiene.py` for trailer email checks, forbidden-file patterns, denylist
  hashing, and no-secret-echo; run `python3 scripts/ci/hygiene.py --root . --commits BASE..HEAD`.
- Add Python tests asserting `rpc-check`/error output redacts URL credentials/query keys; add CLI
  tests asserting errors do not echo API keys.
- Verify dependency/toolchain reproducibility with `cargo test --workspace --locked`, `uv run
  --frozen ...`, and `bash scripts/ci/contract.sh`/`corpus.sh`/`eval-gate.sh` via
  `./scripts/check.sh`; any future audit tool should be wired into CI with pinned actions.

## 6. Verification Matrix

| Threat area | Primary code/control | Existing checks | Recommended added checks |
|---|---|---|---|
| CBOR adversarial tails | `crates/evm-re/src/metadata.rs` | metadata unit test; workspace clippy/test | depth/length/fuzz tests, no-panic (no `catch_unwind`) |
| CFG/RC-CFA DoS | `cfa.rs`, `cfg.rs`, `selector.rs`, `disasm.rs` | CFA/CFG/disasm/selector unit tests | shared-body selector fanout, truncated PUSH, embedded `0x5b`, state-cap surfacing |
| Symbolic tree blowup | `ir.rs` | mapping-slot unit test | repeated `DUP1;ADD`/`KECCAK256` bounded-memory/time tests |
| SQLite WAL/migrations | `crates/evm-store/src/lib.rs` | in-memory dedup test (no concurrency/migration test) | concurrent open/upsert + `user_version` migration race tests |
| Zstd bombs / blob bounds | `evm-store` `get_by_codehash`, CLI ingest | error-propagation via `Result` (minimal) | high-ratio/corrupt blob bounded-decode test; oversized row test |
| `sigs.redb` corruption/injection | `evm-store/src/sigs.rs`, `emit.rs` | no direct tests | corrupt DB fallback test; signature grammar sanitization test |
| RPC/Sourcify spoofing | `py/evm_atlas/{rpc,sourcify}.py`, `fetch.rs`, `util.rs` | Python unit tests (limited) | mock transport: oversize/malformed/non-ASCII/429/redirect/redaction |
| Prompt injection/redaction | `llm.py`, `emit.rs`, `eval_loop.py` | no direct tests | hostile metadata/signature/contract-name prompt tests; secret redaction tests |
| Subprocess/NDJSON | `py/evm_atlas/*`, `atlas-cli` | `scripts/ci/contract.sh` (self-activating), Python tests | malformed/oversized JSONL, BrokenPipe, truncated NDJSON v1 tests |
| Fork-PR/CI/workflow safety | `.github/workflows/*`, `scripts/ci/*` | `scripts/ci/test_hygiene.py`, base-staged hygiene workflow | trailer-email test, NUL-file test, CODEOWNERS/branch-protection checklist |
| Claim spoofing/holds | `.github/workflows/{claim,hold}.yml`, `.github/CODEOWNERS` | manual/owner config (no local workflow test suite) | shell workflow tests for claim/release/hold and marker authority |
| Secret/PII/supply chain | `hygiene.py`, `.gitignore`, lockfiles, workflows | `scripts/check.sh`, hygiene workflow | redaction tests, dependency audit integration, release-artifact scan |

Run the full local gate before handoff:

```bash
./scripts/check.sh
python3 scripts/ci/hygiene.py --root .
```

Both must report zero hygiene findings and all workspace/Python/contract/corpus/eval checks green.
