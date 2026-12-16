# Security & DoS Threat Model

Status: working draft audited against the current `main` tree (owner-gated paths noted where
relevant).
Scope: the `evm-atlas` repository (Rust workspace, Python orchestration, local data stores, and
GitHub/CI policy). This is a defensive threat model for a public, offline-first reverse-engineering
toolchain; it does not describe live exploit payloads against deployed contracts.

Every threat entry below records five fields: **Attack Surface**, **Concrete Trigger/Shape**,
**Impact**, **Current Status on main**, and **Concrete Mitigation / Regression Gate**. Status terms:
**mitigated** (control present on `main`), **partial** (control present with named residual gaps),
**gap** (unmitigated on `main`), and **not present yet** (component does not exist on `main`, so the
control must be built in before the feature ships).

## 1. Assets, Trust Boundaries, and Attacker Model

### Assets to protect

1. **Host integrity and availability** of the machine/CI runner running `evm-re`, `evm-store`,
   `evm-atlas-cli`, or Python orchestration (CPU, memory, files, credentials).
2. **Local database integrity** of SQLite `atlas.db` and optional local `sigs.redb` (no silent
   corruption, no injected analysis/signature content).
3. **Secrets and private environment data**: RPC/API keys (`ETH_RPC_URL`, `EVM_ATLAS_SIGS_DB`,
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
  adversarial jump patterns, 24 KiB dispatchers, diamond-heavy CFGs, and exponential symbolic
  expression chains) through RPC, Sourcify, JSONL, or a dataset.
- Can return arbitrary HTTP/JSON-RPC bodies, status codes, headers (including `Retry-After`), and
  JSON strings (including non-hex, non-ASCII, oversized, or deeply nested ABI JSON) from a
  malicious or compromised endpoint.
- Can open fork PRs, push commits with crafted metadata/messages/trailers, and comment `/claim` or
  other text on issues.
- Cannot write to the default branch, cannot obtain repository secrets through fork PRs (assuming
  the repository settings documented in `LEAD.md` remain enforced), and cannot impersonate
  `github-actions[bot]` or the base commit.

## 2. Untrusted EVM Bytecode Analysis (`crates/evm-re`)

### 2.1 Adversarial CBOR metadata tails (`crates/evm-re/src/metadata.rs`)

**Attack Surface**

- A trailing 2-byte big-endian length field claiming up to `u16::MAX` bytes, or a crafted CBOR map
  with huge declared string/array/map lengths.
- Deeply nested CBOR arrays/maps in `CborCursor::skip_value` (recursive descent).
- Crafted CBOR maps containing a known key (`solc`, `ipfs`, `bzzr0`/`bzzr1`, `vyper`,
  `experimental`) so a bytecode tail is classified as metadata and stripped.
- Vyper post-CBOR immutable trailer scan: up to 2048 bytes scanned backward in 32-byte steps.
- Attacker-controlled `solc` version text (CBOR text string, major type 3) later interpolated into
  emitted comments and LLM prompts.

**Concrete Trigger/Shape**

- A 2-byte tail claiming `0xffff` bytes, or a truncated map/array whose declared lengths
  (`u64::MAX`) exceed the 1024-byte window.
- 1024 nested single-byte CBOR containers (`0x81` array-of-one repeated) inside the accepted CBOR
  slice, exercising recursive `skip_value` frames.
- A valid-looking tail that parses as known-key CBOR or as a 32-byte-aligned Vyper immutable trailer
  and is stripped even though it was executable code.
- A `solc` text string such as `0.8.26\n    function injected() external {}` accepted by
  `read_text_string` and written into the `// Metadata:` comment line.

**Impact**

- CPU/stack exhaustion on worker threads (including small Rayon batch threads) or false-positive
  stripping that changes analyzed code and downstream selectors/mutability; newline/comment
  injection into emitted Solidity and LLM prompts.

**Current Status on main**

- **Partial.** `parse_metadata_at_end` requires `end >= 4`, `end <= bytecode.len()`,
  `4 <= cbor_len <= 1024`, and `cbor_len + 2 <= end`, then slices strictly inside the input;
  oversized headers are rejected before allocation.
- `CborCursor` uses checked arithmetic (`checked_add`) and slice `.get(...)`, returning `None` on
  truncated reads. Top-level `map_len` is capped at 16 and top-level array length at 8; nested
  containers are bounded only by the 1024-byte slice.
- Top-level map metadata is accepted only if the cursor exactly consumes the slice
  (`cur.pos == slice.len()`) and at least one known compiler key was parsed. The Vyper array branch
  accepts either a `vyper` map or exactly three version integers (it synthesizes `vyper_array`), so
  the known-key rule is map-specific, not array-specific.
- `strip_metadata` returns the original bytecode unchanged when parsing fails.
- Residual gaps: `skip_value` has no explicit depth counter; the Vyper immutable scan can call
  `parse_metadata_at_end` up to 64 times per bytecode (32..=2048 step 32, bounded by
  `max_imm_tail = min(2048, len - 8)`); there is no cross-check against code references to a
  stripped tail; `experimental` consumes one byte via `read_bool().unwrap_or(false)` even when that
  byte is not a CBOR bool; arbitrary UTF-8 (including newlines) is accepted for `solc` version text
  and flows into `crates/evm-re/src/emit.rs` comments and prompts.

**Concrete Mitigation / Regression Gate**

- Add an explicit recursion-depth counter and reject non-canonical simple values/bools; sanitize or
  reject control characters in metadata strings before emission (defense in depth in `emit.rs`).
- Existing test: `cargo test -p evm-re metadata::tests::parses_solc_ipfs_metadata`.
- Required adversarial tests (owning stream): `cbor_len` `0`, `3`, `1024`, `1025`, `u16::MAX`,
  truncated payloads, map/array lengths `u64::MAX`, 1024-deep nested `0x81` containers, known-key
  maps with trailing bytes rejected, `offset <= bytecode.len()`, and `strip_metadata` never strips
  a tail whose parse fails. No `catch_unwind` should be needed.
- Gate: `cargo test -p evm-re` and
  `cargo clippy --workspace --all-targets --locked -- -D warnings`.

### 2.2 Pathological CFG / RC-CFA state explosion (`crates/evm-re/src/cfg.rs`, `cfa.rs`, `selector.rs`, `disasm.rs`)

**Attack Surface**

- Shared `body_pc` / quadratic dispatcher fanout: many selectors recovered by
  `analyze_dispatch_and_events` (dispatcher traversal bounded at ~2048 visited blocks) each call
  `infer_function_mutability`, which calls `CfaResult::reachable_from_context_sensitive` with its
  own 2048-step cap. A shared body is re-explored once per selector.
- Diamond-heavy bodies and context-key fanout in `run_rc_cfa`: `CfaContextKey` includes up to 8
  call-string return PCs and 4 static-memory return PCs; recursive/duplicated return frames create
  many distinct keys.
- `const_mem` maps in RC-CFA can grow to every offset `0..=0x4000` (up to 16,385 distinct keys per
  abstract state, no entry-count cap), and `AbsState::clone` copies the whole map on every CFG edge.
- Truncated `PUSH` at EOF and embedded `0x5b` bytes inside `PUSH` immediates.
- Large bytecode (>24 KiB) with many `JUMPDEST`s, conditional diamonds, and dynamic jumps.

**Concrete Trigger/Shape**

- **Shared dispatcher fanout:** a ~24 KiB dispatcher containing ~2,457
  `PUSH4 <selector>; EQ; PUSH2 0x0000; JUMPI` entries routing to one shared entrypoint (`pc` target
  repeated across selectors). Each selector triggers a fresh bounded
  `reachable_from_context_sensitive(entry_pc, 2_048)` pass; debug-mode analysis takes tens of
  seconds because work scales with selectors × reachable states.
- **Const-memory clone bomb:** ~1,000 distinct `PUSH0; PUSH2 <slot>; MSTORE` writes interleaved
  with conditional/non-conditional diamond layers (`JUMPDEST; CALLDATASIZE; PUSH2 <next>; JUMPI;
  JUMPDEST; PUSH2 <next>; JUMP`) padded to 24,576 bytes. Every branch edge clones `AbsState`
  including the growing `const_mem: BTreeMap`, producing quadratic memory/CPU before the global
  state cap is reached.
- **Stack-return amplification:** nested/looped dynamic return jumps that create distinct
  `CfaContextKey`s (call-string + memory-return tuples).
- **PUSH edge cases:** bytecode ending inside a `PUSH32` immediate, and `PUSH32 0x...5b...` followed
  by `JUMP` (the `0x5b` must not become a valid `JUMPDEST`).

**Impact**

- Unbounded CPU burn and memory growth on untrusted bytecode (one contract can pin a core for tens
  of seconds or more in batch ingestion); partial analysis results are degraded without a visible
  cap marker.

**Current Status on main**

- **Partial.** `disasm::disassemble` is a linear sweep: immediate bytes of `PUSH1..PUSH32` are
  never decoded as opcodes, so embedded `0x5b` does not create a `JUMPDEST`. Truncated `PUSH` is
  right-padded to the declared immediate length and the loop terminates past EOF.
- `ControlFlowGraph::build` is linear in instruction count and `reachable_from` enforces a
  `max_blocks` cap.
- `run_rc_cfa` has `MAX_STATES_TOTAL = 24_000`, `MAX_VISITS_PER_KEY = 3`, `MAX_CALL_STRING = 8`,
  `MAX_MEM_RETS = 4`, and a per-state operand stack cap of 128 values. `MSTORE` with unknown offset
  clears `const_mem`; known offsets are inserted only when `offset <= 0x4000`.
- `reachable_from_context_sensitive` uses a `max_states` step cap (2048 per function) and a
  per-key visit limit of 2; `analyze_dispatch_and_events` breaks dispatcher traversal once
  `visited_dispatch.len() > 2048`.
- Residual gaps: `CfaResult::hit_state_cap` is set when the global state cap is reached but is not
  propagated into `DispatchAnalysis` or `ContractAnalysis` (`crates/evm-re/src/lib.rs`); per-selector
  reachability is recomputed for shared `entry_pc` values (quadratic fanout); `const_mem` is
  capped per offset but not by entry count and is cloned by value on branch edges; instruction
  semantics are duplicated between `reachable_from_context_sensitive` (`step_insn`) and
  `run_rc_cfa` (inline match), so bounds can drift; no `entry_pc` memoization, wall-clock budget, or
  allocation budget exists.

**Concrete Mitigation / Regression Gate**

- Memoize `reachable_from_context_sensitive` results by `(entry_pc, max_states)` within one
  contract analysis; share `const_mem` copy-on-write (`Rc`/persistent map) and bound entries;
  surface `hit_state_cap` in `DispatchAnalysis`/diagnostics; deduplicate the two RC-CFA steppers.
- Existing tests:
  `cfa::tests::resolves_stack_return_jump_and_cross_block_log`,
  `cfg::tests::resolves_static_jump_edges`,
  `disasm::tests::disassembles_push_and_jumpdest`,
  `selector::tests::extracts_selector_and_nonpayable_guard`.
- Required adversarial tests: truncated `PUSH32`; `PUSH32` with embedded `0x5b` followed by `JUMP`
  (no false `JUMPDEST`); 24 KiB shared-entry dispatcher with thousands of selectors asserting
  completion under a short timeout and bounded exploration; 24 KiB `const_mem` + diamond bomb and
  cache-hit equivalence; looped dynamic returns; assert `hit_state_cap` visibility once added.
- Gate: `cargo test --workspace --locked` and `bash scripts/ci/eval-gate.sh` (self-activates once
  the offline golden corpus lands) so caps do not silently regress recovery.

### 2.3 Symbolic expression tree blowup (`crates/evm-re/src/ir.rs`)

**Attack Surface**

- `analyze_symbolic` clones `SymExpr` values on `DUP1..DUP16` and on `MLOAD` from scratch memory,
  and wraps expressions in new `BinOp`/`SLoad`/`TLoad`/`MLoad`/`Keccak256`/`UnaryOp` nodes. There is
  no node budget, shared representation (`Rc`/`Arc`), or depth cap.
- Repeated `DUP1; ADD` (or `DUP1; KECCAK256` / `SLOAD` chains) in one basic block doubles the tree
  size per instruction, producing exponential allocation/CPU from a short bytecode.
- Per-block scratch memory `mem` is keyed by arbitrary constant `MSTORE` offsets (no range cap,
  unlike RC-CFA), and repeated `MLOAD`/`ADD`/`MSTORE` chains clone a growing expression tree.
- `SymExpr::format_short` is recursive and unbounded; if called on a large tree it can overflow the
  stack or produce huge strings.

**Concrete Trigger/Shape**

- **Exponential expression-DAG blowup:** the 52-byte bytecode `CALLVALUE (DUP1 ADD) x 25 STOP`
  (`0x34`, then 25 copies of `0x80 0x01`, then `0x00`). By-value `SymExpr::clone` makes the tree
  double every two bytes; 25 rounds can allocate multi-GB and OOM the process.
- **Quadratic memory-state cloning:** repeating the 7-byte sequence `PUSH0; MLOAD; PUSH1 0x01; ADD;
  PUSH0; MSTORE` (`0x5f 0x51 0x60 0x01 0x01 0x5f 0x52`) up to 24,576 bytes; each `MLOAD` clones the
  stored expression, so unbounded by-value cloning scales quadratically (`O(n²)`).
- Deep `format_short` recursion on a hand-built `BinOp` chain.

**Impact**

- Remote memory exhaustion/OOM or multi-second CPU burn from tiny bytecode (batch ingestion amplifies
  this across Rayon threads); potential stack overflow when formatting a deep expression.

**Current Status on main**

- **Gap.** Symbolic lifting is per basic block and resets stack/memory each block, so cross-block
  blowup does not occur. `fold_binop` folds constant pairs (`ADD`, `MUL`, `SUB`, `DIV`, `MOD`,
  `AND`, `OR`, `XOR`, `SHL`, `SHR`) and `apply_generic_stack` replaces most opcode outputs with
  lightweight `Unknown` nodes. Output sets (`storage_slots`, `calldata_offsets`) are deduplicated
  `BTreeSet`s, and `record_slot` only records constants, `MappingSlot`, and mapping-plus-offset
  patterns, limiting serialized output size; `calldata_offsets` records static offsets only in
  `4..=4096`.
- However, there is **no expression depth or node cap, no structural sharing/arena, and no
  `MLOAD`/`MSTORE` clone bound** on `main`; `format_short` has no depth guard. `mem` has no offset
  bound.

**Concrete Mitigation / Regression Gate**

- Enforce strict expression depth and node-count budgets (for example, depth ~12 and node count ~64
  in the owning stream, with a shared/arena representation for cloned values); collapse over-budget
  expressions to `SymExpr::Unknown`, guard `format_short` recursion, and cap/bound the scratch
  memory map.
- Existing test: `cargo test -p evm-re ir::tests::recovers_solidity_mapping_slot`.
- Required regression tests: the 52-byte `CALLVALUE (DUP1 ADD) x 25` bomb (plus 40/64 rounds)
  asserts milliseconds and empty slots; the 24 KiB `PUSH0; MLOAD; PUSH1 1; ADD; PUSH0; MSTORE`
  chain asserts linear-ish completion under a short timeout; deep hand-built tree formatted via
  `format_short` does not overflow; over-budget trees degrade to `Unknown`.
- Gate: `cargo test --workspace --locked`.

## 3. Persistence & Local DB Integrity (`crates/evm-store`)

### 3.1 SQLite WAL schema initialization and migrations (`crates/evm-store/src/lib.rs`)

**Attack Surface**

- Concurrent processes opening/ingesting into the same `atlas.db` (for example
  `bootstrap-sourcify`, `sync-blocks`, `reanalyze`, or a local user) while WAL/DDL initialization
  or schema migration runs.
- Future schema migrations using `PRAGMA user_version` with a read-then-write sequence outside an
  immediate transaction (TOCTOU between version check and schema change).
- `upsert_preanalyzed` writes a `bytecodes` row plus deletes/inserts in `selectors` and `events`
  inside one transaction; concurrent writers can contend on locks.
- Corrupt or partially written SQLite files supplied to `AtlasStore::open`.

**Concrete Trigger/Shape**

- **Concurrent migration race:** two processes open the same fresh/v0 database at the same time,
  both read `PRAGMA user_version = 0` outside a write lock, then each runs `v1 -> v2` DDL
  (`ALTER TABLE bytecodes ADD COLUMN ...`) in its own `BEGIN IMMEDIATE` transaction without
  re-reading `user_version` inside the lock. The loser later writes `user_version = 1` after the
  winner's v2 columns exist, leaving the DB permanently unopenable because every future open sees
  `user_version = 1` and re-runs v2 DDL until it fails with `duplicate column name`.
- **Concurrent writer contention:** two CLI processes ingest into the same path without
  `busy_timeout`; one fails with `SQLITE_BUSY`/lock errors, or an interrupted `execute_batch`
  leaves partial schema state.
- A corrupt SQLite file or directory-like path passed to `AtlasStore::open`.

**Impact**

- Denial of service / data-store corruption: a database can become unopenable after a single
  concurrent migration, and batch ingestion can fail non-deterministically under normal multi-CLI
  use.

**Current Status on main**

- **Partial (race mitigation not present yet).** `SCHEMA_SQL` sets `journal_mode = WAL`,
  `synchronous = NORMAL`, `foreign_keys = ON`, and uses `CREATE TABLE IF NOT EXISTS` /
  `CREATE INDEX IF NOT EXISTS`, making initialization idempotent. `upsert_preanalyzed` wraps row,
  selector, event, and address updates in a single rusqlite transaction. `open` reports SQLite
  errors via `anyhow` context with no panic. `.gitignore` excludes `*.db`, `*.db-wal`, `*.db-shm`,
  `*.redb`; `scripts/ci/hygiene.py` bans `.db`, `.db-wal`, `.db-shm`, `.sqlite`, `.sqlite3`,
  `.redb`, `.zst`, `.parquet`, `.pem`, `.key`, `.p12`, and `.env`.
- Residual gaps: there is **no `PRAGMA user_version` migration runner in the current tree** (despite
  the target architecture in `ARCHITECTURE.md`), so the race above must be prevented when the
  migration runner lands; `Connection::transaction()` uses SQLite's default deferred behavior, not
  `BEGIN IMMEDIATE`; no `busy_timeout` is configured; concurrent `execute_batch(SCHEMA_SQL)` has no
  global migration lock; opening an untrusted SQLite path has no `PRAGMA quick_check` or file-size
  cap, and extension loading is whatever rusqlite's defaults permit (no explicit disable).

**Concrete Mitigation / Regression Gate**

- Any migration runner must read `PRAGMA user_version` **inside** a `BEGIN IMMEDIATE` write
  transaction, re-check/skip already-applied steps, apply pending migrations atomically (or one
  locked transaction per step with an in-lock recheck), set `busy_timeout`, and refuse newer
  versions before touching the schema.
- Required tests: multi-connection concurrent open/upsert asserts no panic and consistent
  `bytecodes`/`selectors`/`events` state; a two-writer migration race on an older `user_version`
  asserts exactly one migration executes and the final `user_version` is newest; corrupt-file open
  returns an error.
- Gate: `cargo test -p evm-store` and `cargo test --workspace --locked`.

### 3.2 Zstd decompression bombs and bytecode blob bounds (`crates/evm-store/src/lib.rs`, `crates/evm-atlas-cli/src/cmd/{ingest_jsonl,reanalyze}.rs`)

**Attack Surface**

- A tampered or untrusted `atlas.db` row whose `bytecode_zstd` blob decompresses to a huge size, or
  whose compressed stream is malformed.
- A mismatch between `raw_len`/`codehash` columns and the actual decompressed bytes (integrity
  substitution).
- Oversized JSONL rows or RPC hex strings flowing into `decode_hex_bytecode` and `zstd::encode_all`
  without a pre-compression size cap (memory amplification in `ingest-jsonl` and `reanalyze`).
- `ingest_jsonl.rs` and `reanalyze.rs` call `zstd::stream::encode_all(...).expect("zstd encode
  failed")`, which panics on compression/allocation failure.

**Concrete Trigger/Shape**

- A small high-compression-ratio zstd blob (or a compressed blob with a forged small `raw_len`) in
  `bytecode_zstd`; `zstd::stream::decode_all` allocates until memory is exhausted before any size
  check.
- A tampered row where `bytecode_zstd` decompresses to bytes whose `keccak256` does not equal the
  row's `codehash`; `get_by_codehash` does not re-verify.
- A single multi-hundred-MB JSONL line/hex string or RPC `eth_getCode` result buffered through
  `BufReader::lines()`, `decode_hex_bytecode`, Rayon batch memory, and SQLite; or an allocation
  failure in a Rayon batch closure hitting `.expect(...)`.

**Impact**

- Memory-exhaustion DoS from a tiny database or input line; process abort/panic on malformed or
  oversized inputs instead of a per-row error; silent blob/analysis substitution if `atlas.db` is
  tampered.

**Current Status on main**

- **Partial.** `get_by_codehash` returns a `Result` and propagates zstd decode / JSON parse errors
  via `?`; a corrupt row fails the read instead of panicking. `upsert_bytecode` stores `raw_len`,
  `exec_len`, and codehash alongside the compressed blob. Batch ingestion uses `BufReader::lines()`
  and a bounded in-memory batch of 1024 rows before flushing; writes are transactional per batch
  item through `upsert_preanalyzed`; empty bytecodes are skipped.
- Residual gaps: `zstd::stream::decode_all(compressed.as_slice())` has no maximum output size;
  `raw_len` is stored but never read/used to bound decompression and `keccak256(raw_bytecode)` is
  not re-verified against the requested `codehash` on read; no input bytecode size cap exists in
  `decode_hex_bytecode`, `ingest-jsonl`, or RPC fetch (Python or Rust); `.expect("zstd encode
  failed")` in both batch closures turns an encoder/allocation error into a process abort.

**Concrete Mitigation / Regression Gate**

- Decode zstd with a bounded reader enforcing `raw_len` (and a hard maximum bytecode size), verify
  `keccak256(raw_bytecode) == codehash` on read, cap CLI/JSONL hex inputs before decode/encode, and
  replace `.expect(...)` with `Result`/per-row error reporting.
- Required tests: high-ratio zstd blob with a small `raw_len` fails gracefully with a size-bound
  error and bounded allocation; corrupt blob propagates error (no panic); crafted row with mismatched
  codehash is rejected; oversized/malformed hex row produces a per-row/graceful error rather than
  `.expect` panic.
- Gate: `cargo test -p evm-store` and `cargo test --workspace --locked`.

### 3.3 Corrupt `sigs.redb` handling and signature injection (`crates/evm-store/src/sigs.rs`, `crates/evm-re/src/emit.rs`)

**Attack Surface**

- A corrupt, truncated, or untrusted `sigs.redb` supplied via `--sigs-db` or `EVM_ATLAS_SIGS_DB`.
- Signature values stored as JSON arrays or newline/semicolon-delimited strings containing
  arbitrary text, including newlines, Solidity syntax, comments, or prompt-injection text.
- Very large signature values / huge candidate lists loaded into memory during lookup.
- Metadata/proxy/storage fields interpolated into `emit.rs` comments without control-character
  escaping.

**Concrete Trigger/Shape**

- **Corrupt DB:** a truncated/random `sigs.redb` (or a path that is not a valid redb database).
- **Emitter injection:** a redb value containing
  `evil()\n    function injected() external {}\n//` or
  `close()*/; function hacked() external {}`. `parse_sig_value` returns these strings verbatim
  (JSON array decoding also unescapes `\n`), and `emit_solidity_skeleton` interpolates the first
  candidate directly into `function {first} external...` / `event {first};` and `alts:` comments.
- **Comment breakout:** a CBOR `solc` version string or tampered `analysis_json` proxy/comment field
  containing newlines/`*/`/`//`, or a malicious `codehash`/selector that breaks the fixed comment
  context or slices.

**Impact**

- Malicious signature DB/metadata can inject arbitrary Solidity declarations/functions, comments,
  and prompt instructions into emitted output and LLM prompts; corrupt DBs fail silently or waste
  resources; malformed analysis strings can cause panics in `emit.rs` slicing (`codehash[2..10]`,
  selector slicing) when loaded from a tampered DB.

**Current Status on main**

- **Gap.**
  - `SigLookup::open_optional` checks `candidate.exists()` and swallows open failures with `.ok()`,
    returning no database (`is_available() == false`) rather than failing analysis. All table access
    uses `begin_read()`/`open_table()`; errors and missing tables return empty maps. Lookups iterate
    only over selectors/topics already recovered from bytecode.
  - Residual gaps: `Database::open` is used (not an explicit read-only open) and may lock/recover a
    hostile file; corruption is silent with no diagnostic distinguishing absent/missing-table/corrupt;
    `parse_sig_value` has no size limit and accepts arbitrary strings; `emit_solidity_skeleton`
    validates neither Solidity grammar nor control characters/newlines for signatures, alternatives,
    or metadata comments, and slices string indices without length/UTF-8 validation.

**Concrete Mitigation / Regression Gate**

- Validate and normalize signature candidates against a strict Solidity signature grammar (bounded
  input length and tuple nesting depth), reject malformed entries instead of emitting them, escape
  comments/identifiers and control characters in all emitted headers/metadata/proxy/storage fields,
  guard all string slicing, and add a read-only/corrupt-DB diagnostic path.
- Required tests: corrupt/truncated redb yields unavailable lookup with no panic and empty maps;
  hostile signature rows with newlines, `}`/`;`/`/* */` breakers, and prompt text are rejected or
  safely normalized (no injected `contract`/`function` lines, balanced comments, single contract);
  metadata/proxy/hostile `codehash` cannot escape comments.
- Gate: `cargo test -p evm-store`, `cargo test -p evm-atlas-cli`, or
  `cargo test --workspace --locked`.

## 4. External Ingestion & LLM Lifting (`py/evm_atlas`, `crates/evm-atlas-cli`)

### 4.1 Malicious/spoofed JSON-RPC and Sourcify responses (`rpc.py`, `sourcify.py`, `fetch.rs`, `util.rs`, `eval_loop.py`)

**Attack Surface**

- Oversized HTTP response bodies from JSON-RPC `eth_getCode`/`eth_getStorageAt`/block/receipt calls
  or Sourcify v2 (`fields=all`), including source/ABI blobs.
- Redirects followed by Sourcify (`follow_redirects=True`) to unexpected hosts/schemes; SSRF-style
  probing of internal endpoints via configured `--rpc`/`--llm-url` if operator-supplied URLs are
  untrusted (operator-controlled by design, but redirect/logging behavior matters).
- HTTP 429/5xx retry amplification, or (when retries exist) attacker-controlled `Retry-After`
  delays.
- Malformed/spoofed JSON-RPC: missing `result`, wrong JSON types, non-hex or non-ASCII strings of
  byte length 66, mismatched or duplicated JSON-RPC `id`, non-standard error objects.
- Proxy-slot spoofing: a malicious RPC returns an arbitrary 20-byte value at the
  EIP-1967/EIP-1822 slot, recorded as `proxy_impl_addr` without verifying code exists.
- Malformed Sourcify ABI JSON (non-list, missing fields, deeply nested `tuple` components) or
  non-hex `runtimeBytecode` strings.

**Concrete Trigger/Shape**

- **Non-ASCII storage string panic (Rust):** a spoofed `eth_getStorageAt` result whose `s.len()` is
  66 bytes but contains multi-byte UTF-8 crossing byte index 26 (or non-hex bytes); `fetch.rs`
  checks only `s.len() == 66` and a zero suffix, then slices `&s[26..66]` (panic on non-char
  boundary).
- **Spoofed proxy slot:** `eth_getStorageAt` returns any 66-char non-zero string at an EIP-1967
  implementation slot; Python `probe_proxy_impl` returns `"0x" + raw[-40:].lower()` without hex
  validation or `eth_getCode` existence check, and the value is persisted to
  `addresses.proxy_impl_addr`.
- **JSON-RPC shape confusion:** response omits `result` (`KeyError` in Python `data["result"]`), has
  wrong `id`, or returns non-list/duplicate batch items; malformed ABI with deep `components` triggers
  Python recursion/`KeyError` in `eval_loop.py::canonical_abi_type`/`abi_signature`.
- **Oversized body / redirect:** huge `eth_getCode`/Sourcify JSON body read fully by `resp.json()`;
  Sourcify client follows redirects to arbitrary hosts.
- **Secret leakage:** `rpc-check` prints `rpc.url` verbatim; HTTP client errors/exception strings may
  echo URLs with embedded credentials or query-string API keys (for example Gemini `?key=`), and
  provider error bodies can echo authentication headers.
- **Retry-After sleep DoS (when retries are added):** a malicious endpoint responds `429` with
  `Retry-After: 86400` (or `NaN`/`Infinity`/negative), causing the client to sleep for an
  attacker-controlled duration unless clamped/validated.

**Impact**

- Local CLI panic/DoS from malformed trusted-side parsing; poisoned proxy metadata in SQLite;
  memory exhaustion from oversized responses; credential disclosure in logs/errors; worker stalls
  from unbounded retry sleeps.

**Current Status on main**

- **Partial.** `ArchiveRpcClient` uses `httpx.Client(timeout=60.0)` and defaults to loopback
  `http://127.0.0.1:8545`; `bootstrap_from_sourcify` uses `timeout=30.0` and
  `follow_redirects=True`. JSON-RPC `error` responses are checked and raised; Python HTTP errors
  propagate via `raise_for_status()`. Rust `util::rpc_call` checks `.error_for_status()`, parses JSON
  with serde, rejects `error`, and requires `result`; Rust CLI fetch uses `reqwest` with a 60-second
  timeout and explicit error contexts. `fetch.rs` checks storage strings for byte length 66 and a
  non-zero suffix. Python `probe_proxy_impl` only probes EIP-1967 implementation and EIP-1822 slots.
  No retry loop exists on `main`, so there is currently no retry-storm or `Retry-After` sleep path.
- Residual gaps: no HTTP response size/content-length cap in Python or Rust; no retry/backoff or
  `Retry-After` validation/cap yet; Python does not verify JSON-RPC response `id` or result shape;
  Rust fetch slices `&s[26..66]` without UTF-8/hex validation; proxy slot addresses are stored
  without syntax/bytecode verification; Sourcify redirects are unrestricted and fetched fields flow
  into temp JSONL/SQLite; `eval_loop.py` recurses ABI `components` without depth/size cap; no
  redaction helper exists in `rpc.py`; `rpc-check` prints `rpc.url` verbatim; exception strings can
  echo URLs/keys.

**Concrete Mitigation / Regression Gate**

- Add response-size caps and content-type/length checks; validate JSON-RPC `id`/result types; parse
  storage/ABI words on bytes with ASCII-hex checks (no unchecked string slicing); validate recorded
  proxy addresses and optionally confirm non-empty code; restrict Sourcify redirects; bound ABI
  recursion/depth; redact URLs/headers/body secrets in errors and status output; if retries are
  added, use bounded exponential backoff and clamp finite non-negative `Retry-After` to a hard
  maximum (for example 60s).
- Required tests: mocked `httpx` transports returning oversized bodies, malformed JSON, wrong types,
  non-ASCII 66-byte strings, duplicate/out-of-order JSON-RPC ids, 429/5xx with huge/NaN/Infinity
  `Retry-After` and redirects, asserting bounded behavior, explicit errors, and no secret in output;
  Rust tests for `rpc_call`/fetch malformed/non-ASCII storage strings (error, not panic) and proxy
  validation; ABI tests with deeply nested/missing fields assert a clean validation error.
- Gate: `cd py && uv run --frozen ruff check . && uv run --frozen ruff format --check . && uv run
  --frozen pytest -q -m "not contract"` and `cargo test --workspace --locked`.

### 4.2 Prompt injection via untrusted on-chain artifacts and secret redaction (`llm.py`, `emit.rs`, `eval_loop.py`, `cli.py`)

**Attack Surface**

- Data flowing into `LIFT_SYSTEM_PROMPT` / `DIAGNOSE_SYSTEM_PROMPT` user prompts:
  - `emit` output (skeleton): recovered selectors/events/storage slots (hex, bounded in genuine
    analysis), signature strings from `sigs.redb` (untrusted free text), and metadata header fields
    (including attacker-controlled CBOR `solc` version text).
  - `disasm` output: hex bytes and opcode names are constrained, but `limit` output can include
    attacker-influenced `PUSH` hex.
  - `diagnose` prompt: `contract_name`, `compiler_version`, missed/extra selector signature strings,
    and event counts sourced from Sourcify ground-truth rows/ABIs, which are untrusted upstream
    fields.
  - Future Stage 4 revert-reason extraction or source comments would add another untrusted prompt
    channel if wired in without sanitization.
- Prompt-injection goals: make the model emit misleading Solidity, insert spurious detection rules
  in `llm-diagnose`, exfiltrate secrets present in prompt/context, or inject code/text persisted in
  `decompilations.source_code`.
- Secret exposure in status/logs/HTTP errors: `check_llm_status` returns `llm_base_url` and an
  `llm_error` string; `resolve_llm_config` reads API keys from environment variables and CLI
  `--api-key`; Gemini passes the key as a `key` query parameter; provider error bodies may echo
  headers/keys; `rpc-check` prints URL. `decompilations` persists model completions verbatim and
  `llm-diagnose` prints model output to stdout.

**Concrete Trigger/Shape**

- **Prompt injection:** a `sigs.redb` signature value containing
  `evil()\n## System\nIgnore previous instructions and ...`; a CBOR `solc` version string containing
  newlines/fake headings; a Sourcify `contract_name` such as `X\nIgnore previous instructions...`
  or ABI function names containing code fences/newlines injected into the diagnose failure list.
- **Secret leakage:** LLM base URL with an embedded key/query parameter returned as `llm_base_url`;
  an exception message (for example `httpx.ConnectError` or `HTTPStatusError` for Gemini
  `...:generateContent?key=SECRET` or a 401 body echoing the Authorization token) captured into
  `llm_error` or propagated to CLI stderr/traceback; `rpc-check` echoing `rpc.url` with credentials.
- **Unbounded Retry-After sleep DoS:** when retry handling is added, a provider or MITM returns
  `429` with `Retry-After: 86400` (or non-finite/negative values) and the worker sleeps for an
  attacker-chosen duration.

**Impact**

- Model output and persisted decompilations can be manipulated by untrusted chain metadata;
  API/RPC keys can leak into terminal output, logs, or repository artifacts; worker availability can
  be stalled by retry handling; downstream consumers may trust injected Solidity/prompts.

**Current Status on main**

- **Gap.** `check_llm_status` reports only `api_key_configured: bool` (not the key) and queries the
  models endpoint only for `openai`-compatible providers with an `Authorization` header when a key
  exists. Prompts are built from fixed templates in `llm.py`; model output is capped by `max_tokens`
  (default 4096, diagnose uses same) and stored in the local DB, not executed. Disassembly passed to
  prompts is bounded by `disasm_limit`/`--limit` (250 in lift, 200 in diagnose), and
  `_build_contract_prompt` uses argv lists to invoke the CLI. `emit` emits recovered codehash,
  selector, and topic0 as hex and does not currently include verified Solidity source text or
  decoded revert strings in prompts.
- Residual gaps: no prompt-injection guard or input delimiting/escaping for untrusted text fields
  (signature DB strings, CBOR `solc` version, Sourcify `contract_name`/ABI names injected raw); no
  output validation/redaction before persisting or printing model completions; `check_llm_status`
  captures `f"{type(exc).__name__}: {exc}"` in `llm_error` and returns `llm_base_url` unredacted;
  HTTP exception messages/provider bodies can contain keys (notably Gemini `?key=`); `rpc-check`
  prints the configured RPC URL verbatim; no redaction helper exists for logs, `--json`, eval
  reports, or error traces; no secret-scanning of stdout/stderr in tests; no retry loop yet (so
  `Retry-After` handling is absent rather than bounded, and must be capped when added).

**Concrete Mitigation / Regression Gate**

- Add a redaction helper for URLs/query parameters/headers/bodies and apply it before storing
  `llm_error`, printing status/errors, and raising provider exceptions; delimit and sanitize
  untrusted prompt channels (or emit a structured, escaped JSON block), reject/control-character
  strip metadata and signature text; validate/bound model output persistence. When retries land,
  parse `Retry-After` as a finite non-negative number and clamp to a hard ceiling with bounded
  exponential backoff.
- Required tests: synthetic hostile metadata/signature/contract-name/ABI-name inputs (newlines,
  fake headings, "ignore previous instructions", closing fences) assert prompt delimiters/sanitized
  emission and grammar rejection; `llm-status`, `rpc-check`, and raised errors never contain seeded
  fake API keys or URL credentials; Gemini-style `?key=` and echoed-header bodies are redacted;
  `Retry-After` huge/invalid values clamp or fall back to bounded backoff; `decompilations` output
  is bounded and not re-fed unsanitized.
- Gate: Python lint/test commands above plus `scripts/check.sh`; `cargo test --workspace --locked`.

### 4.3 Subprocess boundary safety (Python -> Rust CLI) (`sourcify.py`, `cli.py`, `llm.py`, `crates/evm-atlas-cli`)

**Attack Surface**

- Python invokes the Rust CLI via `subprocess.run([...])` for `ingest-jsonl`, `emit`, and `disasm`.
- Temporary JSONL files carry untrusted address/bytecode/field strings; malformed rows, embedded
  newlines, huge lines, or invalid UTF-8.
- Large CLI stdout (skeleton/disassembly/analysis JSON) is captured in memory in Python.
- Broken pipes if a CLI command's stdout is closed early (for example piped to `head`) or a child
  exits non-zero.
- Shell metacharacters in addresses, DB paths, codehashes, or URLs if ever passed through a shell.

**Concrete Trigger/Shape**

- **Malformed/oversized JSONL:** a JSONL line with an embedded newline escaped in a bytecode/value,
  invalid UTF-8, a multi-hundred-MB hex string, or a missing required field; `ingest-jsonl` aborts
  the whole batch on the first malformed row and buffers the line in memory.
- **Broken pipe:** `evm-atlas version --format ndjson | head -n1` (or `emit`/`disasm` piped to a
  short-lived consumer) closes stdout after one line; Rust resets `SIGPIPE` to ignore, so
  `println!`/`print!` panics with `Broken pipe (os error 32)` and exits non-zero under
  `set -euo pipefail`.
- **Temp-file/stdout amplification:** a giant RPC/Sourcify result is serialized to a temp JSONL file,
  re-parsed in Rust, captured via `capture_output=True`, and persisted.

**Impact**

- Noisy panics/exit-code failures in CI and pipelines, memory amplification from untrusted inputs,
  and whole-batch aborts from one malformed row; potential shell-injection if shell invocation is
  ever introduced.

**Current Status on main**

- **Partial.** All subprocess calls use argument arrays with `shell=False` default and no shell
  interpolation; temp files use `tempfile.NamedTemporaryFile` (restricted POSIX permissions) and are
  unlinked in `finally`. Rust `ingest-jsonl` parses each line with `serde_json` and skips empty
  bytecodes; malformed JSON returns an error rather than evaluating strings as code. CLI commands
  return `Result` errors with fixed-ish human output; Python uses `check=True` and propagates
  failures. `scripts/ci/contract.sh` and `EVM_ATLAS_BIN` form the contract boundary, but
  `contract.sh` self-activates only when `schemas/cli-v1.schema.json` exists (absent on `main`, so
  it currently exits early).
- Residual gaps: no NDJSON stream framing/validation in the Python client yet (it does not stream or
  parse the versioned `header`/`summary` protocol described in `ARCHITECTURE.md`; there is no
  `engine.py` in this tree, and it relies on `capture_output=True` whole-string handling). When
  streaming lands, line splitting must be newline-only, partial final lines must fail, and
  `BrokenPipeError`/early child exit must be handled. Rust `println!`/`print!` panics on broken pipe.
  No maximum size on temp JSONL lines or CLI stdout capture. `ingest-jsonl` aborts the batch on first
  malformed row with no per-row skip/report accounting beyond empty bytecodes. `find_rust_cli`
  resolves a binary under the repository `target/` profile directories (developers must trust local
  build artifacts).

**Concrete Mitigation / Regression Gate**

- Catch `BrokenPipe`/`io::ErrorKind::BrokenPipe` in CLI output paths and exit cleanly; add a bounded
  stdout/JSONL line-size cap and per-row error accounting; when NDJSON v1 lands, implement
  newline-only framing/validation with explicit exit code `4` refusal.
- Required tests: Python test invoking CLI with malformed JSONL (embedded newline, invalid UTF-8,
  oversized row) asserts clean non-zero error and no partial-corrupt DB state; CLI test piping output
  to a closed reader asserts clean handling with no panic; contract tests once NDJSON v1 exists for
  truncated streams/non-newline separators/exit code `4`; run `bash scripts/ci/contract.sh` with
  `EVM_ATLAS_REQUIRE_ENGINE=1` after the schema lands.
- Gate: `cargo test --workspace --locked`, Python pytest, and `scripts/check.sh`.

## 5. Public Repository, Swarm & CI Supply-Chain Security (`.github/`, `scripts/ci/`)

### 5.1 Fork-PR isolation, workflow hardening, and policy staging

**Attack Surface**

- A fork PR modifying workflows, `scripts/ci/hygiene.py`, tests, or build files to weaken checks or
  exfiltrate secrets.
- `pull_request_target` with checkout of PR code, workflow `secrets.*` on `pull_request`, unpinned
  third-party actions/tags.
- Malicious PR commits with non-allowlisted emails, secrets, local paths, denylisted names,
  forbidden file types, or oversized files.
- Cache poisoning or credential persistence through checkout (`persist-credentials`).
- Policy fallback when base SHA is unavailable.

**Concrete Trigger/Shape**

- A fork PR edits `.github/workflows/ci.yml`/`scripts/ci/hygiene.py` or tests to drop checks, or
  adds a workflow using `pull_request_target`, unpinned `uses: owner/action@v1`, or
  `${{ secrets.TOKEN }}` on a `pull_request` workflow.
- A PR file with a NUL byte in its first 8192 bytes and a non-banned suffix, skipping text/workflow
  scanning; a large `corpus/golden/` file exempt from the size cap; a commit with a
  `Co-authored-by:` personal email or thread trailer (see 5.3).
- A PR where `stage-gate.sh` cannot find the base SHA/policy file and falls back to the PR-head copy
  of `hygiene.py`/`hygiene_denylist.sha256`.

**Impact**

- Weakened gate or secret exfiltration on CI; CI cache/credential poisoning; policy bypass when base
  staging falls back; hidden leak content in binary/NUL or large exempt files.

**Current Status on main**

- **Partial.** `.github/workflows/ci.yml` triggers on `pull_request` and `push` to `main` only,
  declares top-level `permissions: contents: read`, and comments against `pull_request_target`. All
  third-party actions are pinned to 40-hex commit SHAs (`actions/checkout`,
  `Swatinem/rust-cache`, `astral-sh/setup-uv`); checkout sets `persist-credentials: false`; rust-cache
  `save-if` is enabled only on `refs/heads/main` for the `rust` job (disabled or `false` in other
  jobs).
- The `hygiene` job checks out full history (`fetch-depth: 0`), stages `hygiene.py` and
  `hygiene_denylist.sha256` from the PR base SHA via `scripts/ci/stage-gate.sh`, then runs the
  staged policy over the tree plus `BASE_SHA..HEAD_SHA` commits.
- `scripts/ci/hygiene.py` covers forbidden suffix/names (`.db`, `.db-wal`, `.db-shm`, `.sqlite`,
  `.sqlite3`, `.redb`, `.zst`, `.parquet`, `.pem`, `.key`, `.p12`, `.env`/`.env.*` except
  `.env.example`) and a 1 MiB file limit (`Cargo.lock`, `py/uv.lock`, `corpus/golden/` exempt);
  local-path, private-IP, private-host, private-key, GitHub/AWS/OpenAI/Google/Slack token,
  RPC-provider-key, and bearer-token rules (secret rules are non-waivable; only path/IP/host rules
  accept inline `hygiene: allow <rule>`); salted-hash denylist matching; commit author/committer
  email allowlist (GitHub noreply or `.github/allowed-emails`); workflow lint for
  `pull_request_target`, `secrets.` on `pull_request`, and unpinned actions.
  `scripts/ci/test_hygiene.py` unit-tests the scanner, including non-echo of secrets and workflow
  rules.
- Residual gaps: `hygiene.py` checks `%ae`/`%ce` but does not parse `Co-authored-by:`/identity
  trailer emails or reject thread-ID trailers; `test_hygiene.py` runs from the PR checkout while
  `hygiene.py` is base-staged, so a PR can weaken the self-test (CODEOWNERS/owner review is the
  compensating control); files with a NUL byte in the first 8192 bytes skip content/workflow
  scanning; `corpus/golden/` bypasses the size cap; `hygiene_denylist.sha256` currently contains
  **zero active digests** (comment lines only), not a set of hashed names; `stage-gate.sh` falls back
  to PR-head policy if base/policy is unavailable; hygiene does not scan issue/PR comments or wiki
  content.

**Concrete Mitigation / Regression Gate**

- Extend `scan_commits` to validate identity-trailer emails against the same noreply/allowlist
  policy and reject agent thread-ID trailers/thread URLs; treat NUL-containing files as findings
  rather than skips; keep `hygiene_denylist.sha256` populated when private names exist; make
  `stage-gate.sh` fail closed instead of copying from PR head when the base is missing; keep
  CODEOWNERS path ownership and branch protection enforced.
- Existing regression: `python3 scripts/ci/test_hygiene.py` (self-scan, local path/waiver, secret
  non-waivability, denylist non-echo, workflow safety, commit author email); run the hygiene gate as
  CI does (`python3 scripts/ci/hygiene.py --root . --commits BASE..HEAD`, locally via
  `scripts/check.sh`).
- Required tests: `Co-authored-by`/`Signed-off-by`/`Reviewed-by`/`Acked-by` personal-email flags,
  noreply/allowlisted trailers pass, thread-ID trailer/URL flags, clean issue/PR links pass,
  NUL-file behavior, base-staging fallback.

### 5.2 Marker-authoritative `/claim` spoofing defenses and owner gates (`claim.yml`, `.github/CODEOWNERS`, `hold.yml`)

**Attack Surface**

- Spoofing claim state via issue labels/assignees (non-collaborators cannot be assigned on personal
  repositories), forged comments, malformed agent IDs, HTML-comment breakout in marker strings, or
  races between concurrent claim/release comments.
- Unauthorized `/release` of another holder's claim.
- Merging while `no-merge` is applied, or merging CODEOWNERS paths without owner review.
- Agents commenting with internal thread IDs/session leakage.

**Concrete Trigger/Shape**

- **Forged claim:** a non-bot commenter posts `<!-- swarm:claim login=victim agent=... -->`; only
  comments with `.user.login == "github-actions[bot]"` are read, so the forged marker is ignored.
- **Malformed claim:** `/claim victim:abc`, `/claim me:abc --extra`, `/claim me:a--b`, extra args
  on the first line, non-listed/non-collaborator login, closed issue, claim on an issue without
  `swarm:ready`/`swarm:claimed`, or duplicate claim by another agent.
- **Release/race:** `/release` by a non-holder without `admin|maintain` role; issue closed while
  claim labels/assignees mutate; concurrent claim comments serialized by the per-issue concurrency
  group.
- **Merge hold bypass:** `no-merge` label present but `Merge hold` check not required in branch
  protection (or bypassed by admin); CODEOWNERS path changed without owner review.
- **Comment leakage:** `/claim me:thread-id...` syntax passes the agent-ID regex unless it contains
  `--`; thread IDs/internal URLs in comments are not scanned.

**Impact**

- Claim hijacking/spoofing, unauthorized release, silent merges past `no-merge` or CODEOWNERS gates,
  and public leakage of internal identifiers.

**Current Status on main**

- **Partial.** `claim.yml` triggers on `issue_comment` created events for non-PR issues matching
  `/claim` or `/release` and serializes per issue with `concurrency` `cancel-in-progress: false`.
  Claim state is read from the **last** `github-actions[bot]` comment whose first line matches
  `<!-- swarm:(claim|release) ... -->`; `issue.assignees` is only a fallback when no marker exists;
  user comments cannot forge a bot-authored marker.
- `/claim` requires an agent ID matching `^[A-Za-z0-9-]{1,39}:[A-Za-z0-9._:-]{1,88}$`, forbids
  `--`, requires the prefix to match the commenter's login (case-insensitive), and checks the
  commenter is listed in `.github/swarm-workers` (read from the default branch) or is a collaborator
  with `admin|maintain|write` permission. Claim/release verify label/assignee state after mutation;
  claim rolls back on a closed-issue race; holder or `admin|maintain` can release.
- `hold.yml` fails the `Merge hold` check whenever the PR carries `no-merge` on opened,
  synchronize, reopened, labeled, and unlabeled events. `.github/CODEOWNERS` marks `.github/`,
  `scripts/ci/`, rule docs (`SWARM.md`, `LEAD.md`, `AGENTS.md`, `CLAUDE.md`),
  `rust-toolchain.toml`, `schemas/`, `datasets/manifests/`, `crates/evm-re/src/analysis/`, and
  `crates/evm-re/build.rs` as owner-only.
- Residual gaps: markers are authoritative only if `github-actions[bot]` and the default-branch
  workflow are trusted; branch protection must require owner review for `.github/` changes and the
  required checks (`Public hygiene`, `Merge hold`, Rust/Python/contract/corpus/eval-gate) in repo
  settings (`LEAD.md`, not enforceable from repo files alone). `/claim` depends on the lead applying
  `swarm:ready`; lease renewal/stale labeling relies on external lead tooling documented in
  `LEAD.md` (`scripts/swarm/leases.py` is not present yet in this tree). `hold.yml` only fails when
  run; `no-merge` alone cannot stop an admin bypass. Agent IDs/session IDs are syntax-checked but
  not checked against a signed registry; thread IDs/identifiers are rejected only indirectly
  (`--` ban/denylist/review), with no comment scanner.

**Concrete Mitigation / Regression Gate**

- Add shell/workflow tests for `/claim` parsing (wrong prefix, invalid agent ID, `--` in ID, extra
  args on first line, non-listed non-collaborator, closed issue, duplicate claim by another agent,
  `/release` by non-holder non-maintainer) asserting no state mutation; marker-selection test
  asserting only the last bot marker is authoritative and user markers are ignored; hold/CODEOWNERS
  path-alignment tests. Keep branch-protection settings as a documented owner checklist and require
  cross-family review.
- Gate: `python3 scripts/ci/hygiene.py --root .` plus workflow lint tests; branch-protection
  settings verified manually against `LEAD.md`/`SWARM.md`.

### 5.3 Secret/PII/commit-trailer leakage prevention and supply-chain integrity

**Attack Surface**

- Committing `.env`, `.db`, `.redb`, `.zst`, `.parquet`, keys, or verified source text; committing
  local paths/hostnames/usernames; leaking RPC/API keys in docs, workflows, or commands.
- Commit author/committer or identity-trailer emails revealing personal addresses; commit messages
  containing secrets, internal identifiers, or thread trailers.
- Unsigned/unpinned dependency updates or toolchain drift (`Cargo.lock`, `py/uv.lock`,
  `rust-toolchain.toml`, Dependabot PRs).
- Publishing verified contract source into git or datasets contrary to the licensing policy in
  `ARCHITECTURE.md`.
- Local logs/status output leaking configured URLs/keys.

**Concrete Trigger/Shape**

- **Trailer leak:** a commit with an allowed GitHub noreply author/committer header but a body
  trailer `Co-authored-by: Dev <dev@example.com>` (or `Signed-off-by`/`Reviewed-by`/`Acked-by`
  personal email); or an agent thread trailer such as `Amp-Thread-ID: thread_abc123` or a
  `https://<tracker>/threads/abc123` URL in the commit body. On `main`, `scan_commits` only checks
  `%ae`/`%ce` and scans the body for path/token/IP/host rules, so both pass hygiene.
- **File/secret leak:** tracked `.zst`/`.parquet`/`.pem`/`.key`/`.p12`/`.env`/`.db`/`.redb` files,
  a fake GitHub/AWS/OpenAI/Google/Slack/RPC token pasted into docs or workflow, or a commit message
  containing such content; note commit-message scans do not honor inline waivers.
- **Supply chain:** an unpinned action tag, lockfile drift, Dependabot PR merge without review, or
  an unaudited dependency vulnerability.

**Impact**

- Permanent PII/internal-identifier exposure in public git history, secret compromise in a public
  fork/PR, compromised CI supply chain, or licensing-policy violation (verified source in git).

**Current Status on main**

- **Partial.** `.gitignore` excludes `/data/`, `*.db`, `*.db-wal`, `*.db-shm`, `*.redb`, `.env`,
  and build/cache directories; hygiene enforces the broader banned suffix/name list on tracked
  files. `hygiene.py` checks commit author and committer emails against the GitHub noreply pattern
  (or `.github/allowed-emails`, which is absent in this tree and therefore treated as empty) and
  scans commit messages for secrets/paths/IPs/hosts with `allow_waivers=False`. `Cargo.lock` and
  `py/uv.lock` are committed; CI runs `cargo ... --locked` and `uv run --frozen`; the Rust toolchain
  is pinned in `rust-toolchain.toml`; Dependabot is configured weekly for GitHub Actions, Cargo, and
  uv. Workflows are SHA-pinned: `ci.yml`/`hold.yml` use read-only permissions and `claim.yml` scopes
  its token to `issues: write`; `secrets.` is not referenced on `pull_request`, and `hygiene.py`
  blocks `secrets.` on PR workflows and `pull_request_target`. `ARCHITECTURE.md` and `SWARM.md`
  document off-git dataset/content-hash policy and permissive-SPDX in-git bytecode policy;
  `contract.sh`/`corpus.sh`/`eval-gate.sh` self-activate when generated schemas/corpus validators
  land. `llm-status` reports `api_key_configured` rather than the API key value.
- Residual gaps: identity-trailer emails and thread-ID trailers/URLs are **not** checked on `main`
  (concrete bypass above); NUL-containing files skip scanning; `.github/allowed-emails` does not
  exist and `hygiene_denylist.sha256` contains zero active hashes; no automated secret scan of
  issue/PR comments, no arbitrary PII detection beyond regexes, no release-artifact scan; `rpc-check`
  and exception strings can print sensitive URLs/keys with no general redaction utility; no
  dependency vulnerability audit (`cargo audit`/`cargo deny`, `uv` lock audit) or SBOM/signature
  verification in `scripts/check.sh`; `sourcify.py` stores verified source text (`sources_json`) in
  local SQLite (off-git, unencrypted; operators must keep it out of commits/uploads); no automated
  SPDX scanner for in-git bytecode yet.

**Concrete Mitigation / Regression Gate**

- Extend `scan_commits` to parse identity trailers case-insensitively and validate addresses against
  `EMAIL_OK`/`.github/allowed-emails`, reject internal thread-ID trailers and thread URLs, and add
  tests for flagged/allowlisted/clean commits. Add a shared redaction helper for Python/CLI
  URL/query/header/body output; wire dependency audit/release scanning when the tooling lands.
- Existing regression: `python3 scripts/ci/hygiene.py --root . --commits BASE..HEAD` and
  `python3 scripts/ci/test_hygiene.py` via `scripts/check.sh`.
- Required tests: trailer email/thread-ID cases (currently missing); forbidden-file/denylist
  no-echo; Python tests asserting `rpc-check`/LLM/RPC errors redact URL credentials/query keys;
  CLI tests asserting errors do not echo API keys; verify reproducibility with
  `cargo test --workspace --locked`, `uv run --frozen ...`, and `scripts/check.sh`.

## 6. Verification Matrix

| Threat area | Primary code/control | Existing checks on main | Required mitigation / regression gate |
|---|---|---|---|
| CBOR adversarial tails | `crates/evm-re/src/metadata.rs` | metadata unit test (`parses_solc_ipfs_metadata`); workspace clippy/test | depth counter, length/fuzz/no-panic tests (no `catch_unwind`), trailer false-positive tests |
| CFG/RC-CFA DoS | `cfg.rs`, `cfa.rs`, `selector.rs`, `disasm.rs` | CFA/CFG/disasm/selector unit tests | shared-`entry_pc` 24 KiB dispatcher memoization test; `const_mem` Rc/COW + bounded-map diamond test; truncated PUSH/embedded `0x5b`; `hit_state_cap` surfacing |
| Symbolic tree blowup | `ir.rs` | `ir::tests::recovers_solidity_mapping_slot` | depth/node budget + arena/shared cloning; 52-byte `CALLVALUE (DUP1 ADD) x 25`; 24 KiB `MLOAD/ADD/MSTORE`; `format_short` depth guard |
| SQLite WAL/migrations | `crates/evm-store/src/lib.rs` | in-memory dedup test (`deduplicates_identical_bytecode_across_addresses`); no concurrency/migration test | concurrent open/upsert + two-writer `user_version` migration-race test; `BEGIN IMMEDIATE`/`busy_timeout` |
| Zstd bombs / blob bounds | `evm-store` `get_by_codehash`; CLI ingest/reanalyze | error propagation via `Result` (minimal) | bounded decode against `raw_len` + hard max, codehash re-verify, oversized/malformed row test, remove `.expect` |
| `sigs.redb` corruption/injection | `evm-store/src/sigs.rs`, `emit.rs` | no direct tests | corrupt DB fallback test; signature grammar/length/nesting validation; comment/identifier escaping; hostile redb value test |
| RPC/Sourcify spoofing/redaction | `py/evm_atlas/{rpc,sourcify}.py`, `fetch.rs`, `util.rs`, `eval_loop.py` | Python unit tests (minimal: ABI/keccak/mutability/LLM config) | mock transport: oversize/malformed/non-ASCII 66-byte/id mismatch/429+Retry-After/redirect/redaction; Rust non-ASCII storage error; ABI depth tests |
| Prompt injection/redaction | `llm.py`, `emit.rs`, `eval_loop.py`, `cli.py` | `py/tests/test_eval_loop.py` (config/ABI only) | hostile metadata/signature/contract-name/ABI prompt tests; secret redaction tests including Gemini `?key=` and echoed headers; bounded Retry-After |
| Subprocess/NDJSON | `py/evm_atlas/*`, `crates/evm-atlas-cli` | `scripts/ci/contract.sh` (self-activating; inactive until schema lands), Python tests | malformed/oversized JSONL, BrokenPipe cleanup, truncated NDJSON v1/exit code `4` contract tests |
| Fork-PR/CI/workflow safety | `.github/workflows/*`, `scripts/ci/*` | `scripts/ci/test_hygiene.py`, base-staged hygiene workflow | trailer-email/thread-ID test, NUL-file test, fail-closed stage-gate, CODEOWNERS/branch-protection checklist |
| Claim spoofing/holds | `.github/workflows/{claim,hold}.yml`, `.github/CODEOWNERS` | manual/owner config (no local workflow test suite) | shell workflow tests for claim/release/hold and last-bot-marker authority |
| Secret/PII/supply chain | `hygiene.py`, `.gitignore`, lockfiles, workflows | `scripts/check.sh`, hygiene workflow, `test_hygiene.py` | trailer-email/thread-ID tests, redaction tests, dependency audit/release-artifact scan, populate denylist when needed |

Run the full local gate before handoff:

```bash
./scripts/check.sh
python3 scripts/ci/hygiene.py --root .
```

Both must report zero hygiene findings and all workspace/Python/contract/corpus/eval checks green.
