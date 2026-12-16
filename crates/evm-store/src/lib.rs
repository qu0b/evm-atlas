pub mod dataset;
pub mod progress;
pub mod sigs;
pub mod verify;

use anyhow::{Context, Result, bail};
use evm_re::ContractAnalysis;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params, params_from_iter};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::Path;

/// Newest schema version (`PRAGMA user_version`) this crate reads and writes.
pub const LATEST_SCHEMA_VERSION: u32 = 2;

/// Per-connection settings, applied on every open. Bulk-friendly but laptop-sized:
/// a 64 MiB page cache and a 5 s wait on a locked database.
const CONNECTION_PRAGMAS: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;
PRAGMA cache_size = -65536;
PRAGMA busy_timeout = 5000;
"#;

/// Schema migrations; `MIGRATIONS[i]` moves a database from `user_version` i to i + 1.
/// v1 is the original schema (idempotent, so pre-versioning databases at `user_version` 0 adopt
/// it unchanged).
const MIGRATIONS: [&str; LATEST_SCHEMA_VERSION as usize] = [SCHEMA_V1_SQL, SCHEMA_V2_SQL];

const SCHEMA_V2_SQL: &str = r#"
ALTER TABLE bytecodes ADD COLUMN analysis_version INTEGER NOT NULL DEFAULT 1;
ALTER TABLE bytecodes ADD COLUMN engine_fingerprint TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS dataset_imports (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    dataset           TEXT NOT NULL,
    source            TEXT NOT NULL,
    content_sha256    TEXT,
    row_count         INTEGER NOT NULL DEFAULT 0,
    new_bytecodes     INTEGER NOT NULL DEFAULT 0,
    engine_fingerprint TEXT NOT NULL DEFAULT '',
    started_at        TEXT NOT NULL DEFAULT (datetime('now')),
    finished_at       TEXT
);
"#;

const SCHEMA_V1_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS bytecodes (
    codehash          TEXT PRIMARY KEY,
    raw_len           INTEGER NOT NULL,
    exec_len          INTEGER NOT NULL,
    bytecode_zstd     BLOB NOT NULL,
    compiler          TEXT,
    compiler_version  TEXT,
    proxy_kind        TEXT NOT NULL,
    proxy_static_addr TEXT,
    instruction_count INTEGER NOT NULL,
    block_count       INTEGER NOT NULL,
    selector_count    INTEGER NOT NULL,
    event_count       INTEGER NOT NULL,
    analysis_json     TEXT NOT NULL,
    analyzed_at       TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS addresses (
    address           TEXT PRIMARY KEY,
    chain_id          INTEGER NOT NULL DEFAULT 1,
    codehash          TEXT NOT NULL REFERENCES bytecodes(codehash),
    block_number      INTEGER,
    source            TEXT NOT NULL DEFAULT 'rpc',
    proxy_impl_addr   TEXT,
    updated_at        TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_addresses_codehash ON addresses(codehash);

CREATE TABLE IF NOT EXISTS selectors (
    codehash          TEXT NOT NULL REFERENCES bytecodes(codehash) ON DELETE CASCADE,
    selector          TEXT NOT NULL,
    entry_pc          INTEGER NOT NULL,
    mutability        TEXT NOT NULL,
    has_nonpayable    INTEGER NOT NULL,
    PRIMARY KEY (codehash, selector)
);
CREATE INDEX IF NOT EXISTS idx_selectors_sel ON selectors(selector);

CREATE TABLE IF NOT EXISTS events (
    codehash          TEXT NOT NULL REFERENCES bytecodes(codehash) ON DELETE CASCADE,
    topic0            TEXT NOT NULL,
    log_arity         INTEGER NOT NULL,
    PRIMARY KEY (codehash, topic0)
);
CREATE INDEX IF NOT EXISTS idx_events_topic0 ON events(topic0);

CREATE TABLE IF NOT EXISTS verified_ground_truth (
    codehash          TEXT PRIMARY KEY REFERENCES bytecodes(codehash) ON DELETE CASCADE,
    source_provider   TEXT NOT NULL,
    contract_name     TEXT,
    compiler          TEXT,
    compiler_version  TEXT,
    abi_json          TEXT NOT NULL,
    sources_json      TEXT,
    match_type        TEXT,
    fetched_at        TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS decompilations (
    codehash          TEXT NOT NULL REFERENCES bytecodes(codehash) ON DELETE CASCADE,
    pass_name         TEXT NOT NULL,
    model             TEXT NOT NULL,
    reasoning_effort  TEXT,
    source_code       TEXT NOT NULL,
    summary_json      TEXT,
    prompt_tokens     INTEGER,
    completion_tokens INTEGER,
    elapsed_ms        INTEGER,
    created_at        TEXT NOT NULL DEFAULT (datetime('now')),
    PRIMARY KEY (codehash, pass_name, model)
);
"#;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreStats {
    pub unique_bytecodes: u64,
    pub total_addresses: u64,
    pub total_selector_rows: u64,
    pub unique_selectors: u64,
    pub total_event_rows: u64,
    pub verified_ground_truth_count: u64,
    pub raw_bytecode_bytes: u64,
    pub compressed_bytecode_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredContract {
    pub codehash: String,
    pub raw_bytecode: Vec<u8>,
    pub analysis: ContractAnalysis,
}

/// One analyzed bytecode to upsert, with its analysis already serialized. Building rows is
/// CPU-bound and thread-safe, so bulk callers build them in parallel before the single-threaded
/// write. On conflict the stored `bytecode_zstd` is kept, so re-analysis can pass the blob it
/// read without re-compressing it.
pub struct BytecodeRow<'a> {
    analysis: &'a ContractAnalysis,
    bytecode_zstd: &'a [u8],
    analysis_json: String,
    analysis_version: i64,
    engine_fingerprint: String,
}

impl<'a> BytecodeRow<'a> {
    pub fn new(analysis: &'a ContractAnalysis, bytecode_zstd: &'a [u8]) -> Result<Self> {
        let analysis_json = serde_json::to_string(analysis)?;
        let stamp: AnalysisStamp = serde_json::from_str(&analysis_json)?;
        Ok(Self {
            analysis,
            bytecode_zstd,
            analysis_json,
            analysis_version: stamp.analysis_version,
            engine_fingerprint: stamp.fingerprint(),
        })
    }
}

/// Links an address to a codehash that is already stored or written earlier in the same batch.
pub struct AddressRow<'a> {
    pub address: &'a str,
    pub codehash: &'a str,
    pub block_number: Option<u64>,
    pub source: &'a str,
    pub proxy_impl_addr: Option<&'a str>,
}

/// Verified ground truth for a stored codehash.
pub struct GroundTruthRow<'a> {
    pub codehash: &'a str,
    pub source_provider: &'a str,
    pub contract_name: Option<&'a str>,
    pub compiler: Option<&'a str>,
    pub compiler_version: Option<&'a str>,
    pub abi_json: &'a str,
    pub sources_json: Option<&'a str>,
    pub match_type: Option<&'a str>,
}

/// Rows written by [`AtlasStore::upsert_batch`] in one transaction, in this order: bytecodes
/// (with their selector and event rows), ground truth, then addresses.
#[derive(Default)]
pub struct UpsertBatch<'a> {
    pub bytecodes: Vec<BytecodeRow<'a>>,
    pub ground_truth: Vec<GroundTruthRow<'a>>,
    pub addresses: Vec<AddressRow<'a>>,
}

/// A stored codehash and its compressed runtime bytecode, as read by [`AtlasStore::bytecode_page`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BytecodeBlob {
    pub codehash: String,
    pub bytecode_zstd: Vec<u8>,
}

/// Keys used by `known_codehashes` per `IN (...)` query, below SQLite's historic 999-parameter limit.
const KNOWN_CHUNK: usize = 900;

pub struct AtlasStore {
    conn: Connection,
}

impl AtlasStore {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create dir {}", parent.display()))?;
        }
        let conn = Connection::open(path)
            .with_context(|| format!("failed to open sqlite db {}", path.display()))?;
        Self::init(conn).with_context(|| format!("failed to open {}", path.display()))
    }

    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    /// Refuses databases newer than [`LATEST_SCHEMA_VERSION`] before touching them, then applies
    /// connection settings and pending migrations.
    fn init(mut conn: Connection) -> Result<Self> {
        let version = schema_version(&conn)?;
        if version > LATEST_SCHEMA_VERSION {
            bail!(
                "database schema version {version} is newer than the newest version this build supports ({LATEST_SCHEMA_VERSION}); upgrade evm-atlas"
            );
        }
        conn.execute_batch(CONNECTION_PRAGMAS)
            .context("failed to configure sqlite connection")?;
        for (from, sql) in MIGRATIONS.iter().enumerate().skip(version as usize) {
            let to = from + 1;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute_batch(sql)
                .with_context(|| format!("schema migration {from} -> {to} failed"))?;
            tx.pragma_update(None, "user_version", to as i64)?;
            tx.commit()?;
        }
        Ok(Self { conn })
    }

    /// The database's `PRAGMA user_version`.
    pub fn schema_version(&self) -> Result<u32> {
        schema_version(&self.conn)
    }

    /// Analyze and upsert a runtime bytecode (deduplicated by `codehash`), optionally linking an address.
    pub fn upsert_bytecode(
        &mut self,
        raw_bytecode: &[u8],
        address: Option<&str>,
        block_number: Option<u64>,
        source: &str,
        proxy_impl_addr: Option<&str>,
    ) -> Result<ContractAnalysis> {
        let (analysis, _, _) = evm_re::analyze_bytecode(raw_bytecode);
        let compressed = zstd::stream::encode_all(raw_bytecode, 3)
            .context("zstd compression of runtime bytecode failed")?;
        self.upsert_preanalyzed(
            &analysis,
            &compressed,
            address,
            block_number,
            source,
            proxy_impl_addr,
        )?;
        Ok(analysis)
    }

    /// Persist one pre-analyzed bytecode & zstd blob, optionally linking an address.
    pub fn upsert_preanalyzed(
        &mut self,
        analysis: &ContractAnalysis,
        compressed: &[u8],
        address: Option<&str>,
        block_number: Option<u64>,
        source: &str,
        proxy_impl_addr: Option<&str>,
    ) -> Result<()> {
        self.upsert_batch(&UpsertBatch {
            bytecodes: vec![BytecodeRow::new(analysis, compressed)?],
            ground_truth: Vec::new(),
            addresses: address
                .map(|address| AddressRow {
                    address,
                    codehash: &analysis.codehash,
                    block_number,
                    source,
                    proxy_impl_addr,
                })
                .into_iter()
                .collect(),
        })
    }

    /// Writes a batch in one `BEGIN IMMEDIATE` transaction: either every row lands or none does.
    pub fn upsert_batch(&mut self, batch: &UpsertBatch) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        for row in &batch.bytecodes {
            write_bytecode(&tx, row)?;
        }
        for gt in &batch.ground_truth {
            tx.prepare_cached(
                r#"
                INSERT INTO verified_ground_truth (
                    codehash, source_provider, contract_name, compiler, compiler_version,
                    abi_json, sources_json, match_type
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                ON CONFLICT(codehash) DO UPDATE SET
                    source_provider = excluded.source_provider,
                    contract_name = excluded.contract_name,
                    compiler = excluded.compiler,
                    compiler_version = excluded.compiler_version,
                    abi_json = excluded.abi_json,
                    sources_json = excluded.sources_json,
                    match_type = excluded.match_type,
                    fetched_at = datetime('now')
                "#,
            )?
            .execute(params![
                normalize_hex_lower(gt.codehash),
                gt.source_provider,
                gt.contract_name,
                gt.compiler,
                gt.compiler_version,
                gt.abi_json,
                gt.sources_json,
                gt.match_type,
            ])
            .with_context(|| format!("failed to write ground truth for {}", gt.codehash))?;
        }
        for addr in &batch.addresses {
            tx.prepare_cached(
                r#"
                INSERT INTO addresses (address, chain_id, codehash, block_number, source, proxy_impl_addr)
                VALUES (?1, 1, ?2, ?3, ?4, ?5)
                ON CONFLICT(address) DO UPDATE SET
                    codehash = excluded.codehash,
                    block_number = COALESCE(excluded.block_number, addresses.block_number),
                    proxy_impl_addr = COALESCE(excluded.proxy_impl_addr, addresses.proxy_impl_addr),
                    updated_at = datetime('now')
                "#,
            )?
            .execute(params![
                normalize_address(addr.address),
                normalize_hex_lower(addr.codehash),
                addr.block_number.map(|b| b as i64),
                addr.source,
                addr.proxy_impl_addr.map(normalize_address),
            ])
            .with_context(|| format!("failed to link address {}", addr.address))?;
        }
        tx.commit()?;
        Ok(())
    }

    /// The subset of `codehashes` already stored, queried in chunks of at most 900 keys.
    pub fn known_codehashes(&self, codehashes: &[String]) -> Result<HashSet<String>> {
        let mut known = HashSet::new();
        for chunk in codehashes.chunks(KNOWN_CHUNK) {
            let placeholders = vec!["?"; chunk.len()].join(",");
            let mut stmt = self.conn.prepare_cached(&format!(
                "SELECT codehash FROM bytecodes WHERE codehash IN ({placeholders})"
            ))?;
            let keys = chunk.iter().map(|c| normalize_hex_lower(c));
            let rows = stmt.query_map(params_from_iter(keys), |r| r.get::<_, String>(0))?;
            for row in rows {
                known.insert(row?);
            }
        }
        Ok(known)
    }

    /// Up to `limit` stored blobs ordered by codehash, starting after `after` (keyset pagination).
    /// Reads only codehashes and compressed bytecode, never `analysis_json`.
    pub fn bytecode_page(&self, after: Option<&str>, limit: usize) -> Result<Vec<BytecodeBlob>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT codehash, bytecode_zstd FROM bytecodes WHERE codehash > ?1 ORDER BY codehash LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![after.unwrap_or(""), limit as i64], |r| {
            Ok(BytecodeBlob {
                codehash: r.get(0)?,
                bytecode_zstd: r.get(1)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn get_by_address(&self, address: &str) -> Result<Option<StoredContract>> {
        let norm = normalize_address(address);
        let codehash: Option<String> = self
            .conn
            .query_row(
                "SELECT codehash FROM addresses WHERE address = ?1",
                [norm],
                |row| row.get(0),
            )
            .optional()?;
        match codehash {
            Some(ch) => self.get_by_codehash(&ch),
            None => Ok(None),
        }
    }

    pub fn get_by_codehash(&self, codehash: &str) -> Result<Option<StoredContract>> {
        let norm = normalize_hex_lower(codehash);
        let row: Option<(Vec<u8>, String)> = self
            .conn
            .query_row(
                "SELECT bytecode_zstd, analysis_json FROM bytecodes WHERE codehash = ?1",
                [&norm],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;

        let Some((compressed, json_str)) = row else {
            return Ok(None);
        };
        let raw_bytecode = zstd::stream::decode_all(compressed.as_slice())?;
        let analysis: ContractAnalysis = serde_json::from_str(&json_str)?;
        Ok(Some(StoredContract {
            codehash: norm,
            raw_bytecode,
            analysis,
        }))
    }

    /// Find all codehashes implementing a given 4-byte selector (e.g. `0xa9059cbb`).
    pub fn find_by_selector(&self, selector: &str, limit: usize) -> Result<Vec<(String, String)>> {
        let norm = normalize_hex_lower(selector);
        let mut stmt = self.conn.prepare(
            r#"
            SELECT s.codehash, COALESCE(a.address, '')
            FROM selectors s
            LEFT JOIN addresses a ON a.codehash = s.codehash
            WHERE s.selector = ?1
            GROUP BY s.codehash
            LIMIT ?2
            "#,
        )?;
        let rows = stmt.query_map(params![norm, limit as i64], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// List all stored unique codehashes.
    pub fn list_codehashes(&self) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare("SELECT codehash FROM bytecodes")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn stats(&self) -> Result<StoreStats> {
        let unique_bytecodes: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM bytecodes", [], |r| r.get(0))?;
        let total_addresses: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM addresses", [], |r| r.get(0))?;
        let total_selector_rows: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM selectors", [], |r| r.get(0))?;
        let unique_selectors: i64 =
            self.conn
                .query_row("SELECT COUNT(DISTINCT selector) FROM selectors", [], |r| {
                    r.get(0)
                })?;
        let total_event_rows: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))?;
        let verified_ground_truth_count: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM verified_ground_truth", [], |r| {
                    r.get(0)
                })?;
        let raw_bytecode_bytes: i64 =
            self.conn
                .query_row("SELECT COALESCE(SUM(raw_len), 0) FROM bytecodes", [], |r| {
                    r.get(0)
                })?;
        let compressed_bytecode_bytes: i64 = self.conn.query_row(
            "SELECT COALESCE(SUM(LENGTH(bytecode_zstd)), 0) FROM bytecodes",
            [],
            |r| r.get(0),
        )?;

        Ok(StoreStats {
            unique_bytecodes: unique_bytecodes as u64,
            total_addresses: total_addresses as u64,
            total_selector_rows: total_selector_rows as u64,
            unique_selectors: unique_selectors as u64,
            total_event_rows: total_event_rows as u64,
            verified_ground_truth_count: verified_ground_truth_count as u64,
            raw_bytecode_bytes: raw_bytecode_bytes as u64,
            compressed_bytecode_bytes: compressed_bytecode_bytes as u64,
        })
    }
}

fn schema_version(conn: &Connection) -> Result<u32> {
    Ok(conn.pragma_query_value(None, "user_version", |r| r.get(0))?)
}

/// Version stamp of a serialized analysis. Analyses written before the versioned envelope carry
/// neither field and count as version 1 with an empty fingerprint; analyses migrated forward
/// from v1 carry `"engine": null`, which also means an empty fingerprint.
#[derive(Deserialize)]
struct AnalysisStamp {
    #[serde(default = "legacy_analysis_version")]
    analysis_version: i64,
    #[serde(default)]
    engine: Option<EngineStamp>,
}

#[derive(Deserialize)]
struct EngineStamp {
    #[serde(default)]
    fingerprint: String,
}

impl AnalysisStamp {
    fn fingerprint(self) -> String {
        self.engine.map(|e| e.fingerprint).unwrap_or_default()
    }
}

fn legacy_analysis_version() -> i64 {
    1
}

fn mutability_str(m: evm_re::selector::Mutability) -> &'static str {
    use evm_re::selector::Mutability;
    match m {
        Mutability::Pure => "pure",
        Mutability::View => "view",
        Mutability::Nonpayable => "nonpayable",
        Mutability::Payable => "payable",
    }
}

fn write_bytecode(tx: &rusqlite::Transaction, row: &BytecodeRow) -> Result<()> {
    let analysis = row.analysis;
    let proxy_kind = serde_json::to_value(&analysis.proxy.kind)?;
    tx.prepare_cached(
        r#"
        INSERT INTO bytecodes (
            codehash, raw_len, exec_len, bytecode_zstd, compiler, compiler_version,
            proxy_kind, proxy_static_addr, instruction_count, block_count,
            selector_count, event_count, analysis_json, analysis_version, engine_fingerprint
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
        ON CONFLICT(codehash) DO UPDATE SET
            exec_len = excluded.exec_len,
            compiler = excluded.compiler,
            compiler_version = excluded.compiler_version,
            proxy_kind = excluded.proxy_kind,
            proxy_static_addr = excluded.proxy_static_addr,
            instruction_count = excluded.instruction_count,
            block_count = excluded.block_count,
            selector_count = excluded.selector_count,
            event_count = excluded.event_count,
            analysis_json = excluded.analysis_json,
            analysis_version = excluded.analysis_version,
            engine_fingerprint = excluded.engine_fingerprint,
            analyzed_at = datetime('now')
        "#,
    )?
    .execute(params![
        analysis.codehash,
        analysis.raw_len as i64,
        analysis.exec_len as i64,
        row.bytecode_zstd,
        analysis
            .metadata
            .as_ref()
            .and_then(|m| m.compiler.as_deref()),
        analysis
            .metadata
            .as_ref()
            .and_then(|m| m.compiler_version.as_deref()),
        proxy_kind.as_str().unwrap_or_default(),
        analysis.proxy.static_target.as_deref(),
        analysis.instruction_count as i64,
        analysis.block_count as i64,
        analysis.dispatch.functions.len() as i64,
        analysis.dispatch.events.len() as i64,
        row.analysis_json,
        row.analysis_version,
        row.engine_fingerprint,
    ])
    .with_context(|| format!("failed to write bytecode {}", analysis.codehash))?;

    // Refresh the selector & event index rows for this codehash.
    tx.prepare_cached("DELETE FROM selectors WHERE codehash = ?1")?
        .execute([&analysis.codehash])?;
    let mut insert_selector = tx.prepare_cached(
        "INSERT INTO selectors (codehash, selector, entry_pc, mutability, has_nonpayable) VALUES (?1, ?2, ?3, ?4, ?5)",
    )?;
    for f in &analysis.dispatch.functions {
        insert_selector.execute(params![
            analysis.codehash,
            f.selector,
            f.entry_pc as i64,
            mutability_str(f.mutability),
            f.has_nonpayable_guard as i64,
        ])?;
    }
    tx.prepare_cached("DELETE FROM events WHERE codehash = ?1")?
        .execute([&analysis.codehash])?;
    let mut insert_event =
        tx.prepare_cached("INSERT INTO events (codehash, topic0, log_arity) VALUES (?1, ?2, ?3)")?;
    for ev in &analysis.dispatch.events {
        insert_event.execute(params![analysis.codehash, ev.topic0, ev.log_arity as i64])?;
    }
    Ok(())
}

pub fn normalize_address(addr: &str) -> String {
    normalize_hex_lower(addr)
}

pub fn normalize_hex_lower(s: &str) -> String {
    let trimmed = s.trim();
    let body = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    format!("0x{}", body.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deduplicates_identical_bytecode_across_addresses() {
        let mut store = AtlasStore::open_in_memory().unwrap();
        let code = [0x60, 0x80, 0x60, 0x40, 0x52, 0x00];
        store
            .upsert_bytecode(
                &code,
                Some("0x1111111111111111111111111111111111111111"),
                Some(100),
                "test",
                None,
            )
            .unwrap();
        store
            .upsert_bytecode(
                &code,
                Some("0x2222222222222222222222222222222222222222"),
                Some(101),
                "test",
                None,
            )
            .unwrap();
        let st = store.stats().unwrap();
        assert_eq!(st.unique_bytecodes, 1);
        assert_eq!(st.total_addresses, 2);
    }

    /// `PUSH2 i STOP`: a distinct tiny bytecode per `i`.
    fn code(i: u16) -> Vec<u8> {
        let [hi, lo] = i.to_be_bytes();
        vec![0x61, hi, lo, 0x00]
    }

    /// Dispatches `totalSupply()` (0x18160ddd), so it has a selector row.
    const TOTAL_SUPPLY: &str =
        "366004106026575f3560e01c806318160ddd146019576026565b34156022575f5ffd5b5f54005b5f5ffd";

    fn analyzed(bytes: &[u8]) -> (ContractAnalysis, Vec<u8>) {
        let compressed = zstd::stream::encode_all(bytes, 3).unwrap();
        (evm_re::analyze_bytecode(bytes).0, compressed)
    }

    #[test]
    fn analysis_stamp_reads_legacy_migrated_and_stamped_json() {
        let stamp = |json: &str| {
            let s: AnalysisStamp = serde_json::from_str(json).unwrap();
            (s.analysis_version, s.fingerprint())
        };
        // Pre-envelope JSON has neither field.
        assert_eq!(stamp(r#"{"codehash":"0x00"}"#), (1, String::new()));
        // Analyses migrated forward from v1 carry `"engine": null`.
        assert_eq!(
            stamp(r#"{"analysis_version":2,"engine":null}"#),
            (2, String::new())
        );
        assert_eq!(
            stamp(
                r#"{"analysis_version":2,"engine":{"crate_version":"0.1.0","fingerprint":"f669fe9e6e6d35f1"}}"#
            ),
            (2, "f669fe9e6e6d35f1".to_string())
        );
    }

    #[test]
    fn batch_rolls_back_entirely_on_foreign_key_violation() {
        let mut store = AtlasStore::open_in_memory().unwrap();
        let (analysis, blob) = analyzed(&hex::decode(TOTAL_SUPPLY).unwrap());
        let missing = format!("0x{}", "ab".repeat(32));
        let batch = UpsertBatch {
            bytecodes: vec![BytecodeRow::new(&analysis, &blob).unwrap()],
            ground_truth: Vec::new(),
            addresses: vec![
                AddressRow {
                    address: "0x1111111111111111111111111111111111111111",
                    codehash: &analysis.codehash,
                    block_number: Some(1),
                    source: "test",
                    proxy_impl_addr: None,
                },
                AddressRow {
                    address: "0x2222222222222222222222222222222222222222",
                    codehash: &missing,
                    block_number: Some(2),
                    source: "test",
                    proxy_impl_addr: None,
                },
            ],
        };
        let err = store.upsert_batch(&batch).unwrap_err();
        assert!(format!("{err:#}").contains("FOREIGN KEY"), "{err:#}");
        let st = store.stats().unwrap();
        assert_eq!(
            (
                st.unique_bytecodes,
                st.total_addresses,
                st.total_selector_rows
            ),
            (0, 0, 0)
        );

        // Ground truth for an unknown codehash fails the same way.
        let gt = UpsertBatch {
            ground_truth: vec![GroundTruthRow {
                codehash: &missing,
                source_provider: "test",
                contract_name: None,
                compiler: None,
                compiler_version: None,
                abi_json: "[]",
                sources_json: None,
                match_type: None,
            }],
            ..Default::default()
        };
        assert!(store.upsert_batch(&gt).is_err());
        assert_eq!(store.stats().unwrap().verified_ground_truth_count, 0);
    }

    #[test]
    fn link_only_address_rows_reuse_stored_bytecode() {
        let mut store = AtlasStore::open_in_memory().unwrap();
        let (analysis, blob) = analyzed(&hex::decode(TOTAL_SUPPLY).unwrap());
        store
            .upsert_preanalyzed(&analysis, &blob, None, None, "test", None)
            .unwrap();
        let upper = analysis.codehash.to_uppercase().replace("0X", "0x");
        let batch = UpsertBatch {
            addresses: [
                "0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            ]
            .into_iter()
            .map(|address| AddressRow {
                address,
                codehash: &upper,
                block_number: None,
                source: "link",
                proxy_impl_addr: None,
            })
            .collect(),
            ..Default::default()
        };
        store.upsert_batch(&batch).unwrap();
        let st = store.stats().unwrap();
        assert_eq!((st.unique_bytecodes, st.total_addresses), (1, 2));
        let stored = store
            .get_by_address("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            .unwrap()
            .unwrap();
        assert_eq!(stored.codehash, analysis.codehash);
        assert_eq!(stored.analysis.dispatch.functions[0].selector, "0x18160ddd");
    }

    #[test]
    fn known_codehashes_spans_query_chunks() {
        let mut store = AtlasStore::open_in_memory().unwrap();
        let rows: Vec<_> = (0..1000).map(|i| analyzed(&code(i))).collect();
        store
            .upsert_batch(&UpsertBatch {
                bytecodes: rows
                    .iter()
                    .map(|(analysis, blob)| BytecodeRow::new(analysis, blob).unwrap())
                    .collect(),
                ..Default::default()
            })
            .unwrap();
        let stored: HashSet<String> = rows.iter().map(|(a, _)| a.codehash.clone()).collect();
        // 1000 stored + 1000 unknown keys, interleaved so every chunk has both kinds.
        let query: Vec<String> = (1000..2000)
            .flat_map(|i| {
                let unknown = evm_re::keccak256_hex(&code(i));
                let known = rows[(i - 1000) as usize]
                    .0
                    .codehash
                    .to_uppercase()
                    .replace("0X", "0x");
                [unknown, known]
            })
            .collect();
        assert_eq!(query.len(), 2000);
        assert_eq!(store.known_codehashes(&query).unwrap(), stored);
        assert!(store.known_codehashes(&[]).unwrap().is_empty());
    }

    #[test]
    fn bytecode_page_walks_codehash_order_without_gaps() {
        let mut store = AtlasStore::open_in_memory().unwrap();
        for i in 0..25 {
            let (analysis, blob) = analyzed(&code(i));
            store
                .upsert_preanalyzed(&analysis, &blob, None, None, "test", None)
                .unwrap();
        }
        let mut expected = store.list_codehashes().unwrap();
        expected.sort();
        let mut seen = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let page = store.bytecode_page(cursor.as_deref(), 7).unwrap();
            assert!(page.len() <= 7);
            let Some(last) = page.last() else { break };
            cursor = Some(last.codehash.clone());
            for blob in page {
                let bytes = zstd::stream::decode_all(blob.bytecode_zstd.as_slice()).unwrap();
                assert_eq!(evm_re::keccak256_hex(&bytes), blob.codehash);
                seen.push(blob.codehash);
            }
        }
        assert_eq!(seen, expected);
    }

    #[test]
    fn reanalysis_from_blobs_ignores_corrupt_json_and_keeps_blob() {
        let mut store = AtlasStore::open_in_memory().unwrap();
        let bytes = hex::decode(TOTAL_SUPPLY).unwrap();
        store
            .upsert_bytecode(&bytes, None, None, "test", None)
            .unwrap();
        store
            .conn
            .execute_batch(
                "UPDATE bytecodes SET analysis_json = '{not json'; DELETE FROM selectors;",
            )
            .unwrap();
        assert!(
            store
                .get_by_codehash(&evm_re::keccak256_hex(&bytes))
                .is_err()
        );

        // The `reanalyze` flow: read blobs by page, analyze, write back with the same blob.
        let page = store.bytecode_page(None, 100).unwrap();
        let before = page[0].bytecode_zstd.clone();
        let analyses: Vec<_> = page
            .iter()
            .map(|b| {
                evm_re::analyze_bytecode(
                    &zstd::stream::decode_all(b.bytecode_zstd.as_slice()).unwrap(),
                )
                .0
            })
            .collect();
        store
            .upsert_batch(&UpsertBatch {
                bytecodes: page
                    .iter()
                    .zip(&analyses)
                    .map(|(blob, analysis)| {
                        BytecodeRow::new(analysis, &blob.bytecode_zstd).unwrap()
                    })
                    .collect(),
                ..Default::default()
            })
            .unwrap();

        let stored = store.get_by_codehash(&page[0].codehash).unwrap().unwrap();
        assert_eq!(stored.raw_bytecode, bytes);
        assert_eq!(stored.analysis.dispatch.functions[0].selector, "0x18160ddd");
        assert_eq!(
            store.bytecode_page(None, 100).unwrap()[0].bytecode_zstd,
            before
        );
        assert_eq!(store.stats().unwrap().total_selector_rows, 1);
    }

    #[test]
    fn migrates_unversioned_v1_database_to_v2() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(SCHEMA_V1_SQL).unwrap();
        let (analysis, blob) = analyzed(&code(7));
        conn.execute(
            "INSERT INTO bytecodes (codehash, raw_len, exec_len, bytecode_zstd, proxy_kind,
                instruction_count, block_count, selector_count, event_count, analysis_json)
             VALUES (?1, 4, 4, ?2, 'none', 2, 1, 0, 0, ?3)",
            params![
                analysis.codehash,
                blob,
                serde_json::to_string(&analysis).unwrap()
            ],
        )
        .unwrap();
        assert_eq!(schema_version(&conn).unwrap(), 0);

        let store = AtlasStore::init(conn).unwrap();
        assert_eq!(store.schema_version().unwrap(), LATEST_SCHEMA_VERSION);
        let (version, fingerprint): (i64, String) = store
            .conn
            .query_row(
                "SELECT analysis_version, engine_fingerprint FROM bytecodes",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((version, fingerprint.as_str()), (1, ""));
        store
            .conn
            .execute(
                "INSERT INTO dataset_imports (dataset, source) VALUES ('d', 's')",
                [],
            )
            .unwrap();
        assert_eq!(
            store
                .get_by_codehash(&analysis.codehash)
                .unwrap()
                .unwrap()
                .raw_bytecode,
            code(7)
        );

        // Reopening a current database is a no-op.
        let store = AtlasStore::init(store.conn).unwrap();
        assert_eq!(store.schema_version().unwrap(), LATEST_SCHEMA_VERSION);
    }

    #[test]
    fn refuses_newer_schema_without_touching_it() {
        let conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "user_version", 99).unwrap();
        let conn_check = |conn: &Connection| -> (u32, i64) {
            (
                schema_version(conn).unwrap(),
                conn.query_row("SELECT COUNT(*) FROM sqlite_master", [], |r| r.get(0))
                    .unwrap(),
            )
        };
        assert_eq!(conn_check(&conn), (99, 0));
        let err = match AtlasStore::init(conn) {
            Err(err) => err,
            Ok(_) => panic!("a user_version 99 database must be refused"),
        };
        assert!(err.to_string().contains("version 99 is newer"), "{err}");

        let dir = std::env::temp_dir().join(format!("evm-store-too-new-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("atlas.db");
        Connection::open(&path)
            .unwrap()
            .pragma_update(None, "user_version", 99)
            .unwrap();
        let opened = AtlasStore::open(&path);
        let after = conn_check(&Connection::open(&path).unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(opened.is_err());
        assert_eq!(after, (99, 0));
    }
}
