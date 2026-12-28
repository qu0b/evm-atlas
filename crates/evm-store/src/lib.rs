pub mod contracts;
pub mod dataset;
pub mod progress;
mod read_only;
mod segment;
mod sha256;
pub mod sigs;
pub mod verify;

use anyhow::{Context, Result, ensure};
use evm_re::ContractAnalysis;
use rusqlite::{Connection, ErrorCode, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant};

const SETTINGS_SQL: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;
"#;

/// How long to wait for another process that creates the same catalog, as long as `rusqlite` waits
/// for other locks.
const PATIENCE: Duration = Duration::from_secs(5);

const SCHEMA_SQL: &str = r#"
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

/// An address can get other code (`CREATE2` after `SELFDESTRUCT`, EIP-7702), and dumps arrive in
/// any order. So a row from an older block than the stored one changes nothing, as in a rollup.
/// `source`, and with a known block the implementation, describe the stored code, not the address.
const LINK_ADDRESS_SQL: &str = r#"
INSERT INTO addresses (address, chain_id, codehash, block_number, source, proxy_impl_addr)
VALUES (?1, ?6, ?2, ?3, ?4, ?5)
ON CONFLICT(address) DO UPDATE SET
    codehash = excluded.codehash,
    block_number = COALESCE(excluded.block_number, addresses.block_number),
    source = CASE
        WHEN excluded.codehash <> addresses.codehash THEN excluded.source
        ELSE addresses.source
    END,
    proxy_impl_addr = CASE
        WHEN excluded.codehash <> addresses.codehash AND excluded.block_number IS NOT NULL
        THEN excluded.proxy_impl_addr
        ELSE COALESCE(excluded.proxy_impl_addr, addresses.proxy_impl_addr)
    END,
    updated_at = datetime('now')
WHERE excluded.block_number IS NULL
    OR addresses.block_number IS NULL
    OR excluded.block_number >= addresses.block_number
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

/// Largest bytecode that a catalog takes, about 700 times the largest contract on mainnet (EIP-170).
/// What was stored can so be decompressed without trusting the catalog: zstd makes 1 GB of 33 kB.
pub const MAX_BYTECODE_LEN: usize = 16 << 20;

/// The chain of a catalog without addresses, and of addresses that nobody named a chain for.
const MAINNET: u64 = 1;

pub struct AtlasStore {
    conn: Connection,
    /// The chain of the addresses that this connection adds.
    chain_id: u64,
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
        set_up(&conn).context("failed to initialize evm-atlas schema")?;
        Ok(Self {
            conn,
            chain_id: MAINNET,
        })
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        set_up(&conn)?;
        Ok(Self {
            conn,
            chain_id: MAINNET,
        })
    }

    /// Add addresses of the chain `chain_id` from now on, instead of mainnet. Fails if the catalog
    /// has addresses of another chain: the same address can be another contract there, and block
    /// numbers of two chains do not tell which code is newer.
    pub fn on_chain(mut self, chain_id: u64) -> Result<Self> {
        ensure!(
            chain_id > 0 && i64::try_from(chain_id).is_ok(),
            "{chain_id} is not a valid chain ID"
        );
        ensure_chain(&self.conn, chain_id)?;
        self.chain_id = chain_id;
        Ok(self)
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

    /// Persist a pre-analyzed bytecode & zstd blob (used by Rayon parallel batch ingestion across CPU cores).
    pub fn upsert_preanalyzed(
        &mut self,
        analysis: &ContractAnalysis,
        compressed: &[u8],
        address: Option<&str>,
        block_number: Option<u64>,
        source: &str,
        proxy_impl_addr: Option<&str>,
    ) -> Result<()> {
        ensure!(
            analysis.raw_len <= MAX_BYTECODE_LEN,
            "the bytecode has {} bytes, a catalog takes at most {MAX_BYTECODE_LEN}",
            analysis.raw_len
        );
        let analysis_json = serde_json::to_string(analysis)?;
        let proxy_kind = serde_json::to_string(&analysis.proxy.kind)?
            .trim_matches('"')
            .to_string();

        let tx = self.conn.transaction()?;
        tx.execute(
            r#"
            INSERT INTO bytecodes (
                codehash, raw_len, exec_len, bytecode_zstd, compiler, compiler_version,
                proxy_kind, proxy_static_addr, instruction_count, block_count,
                selector_count, event_count, analysis_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
            ON CONFLICT(codehash) DO UPDATE SET
                raw_len = excluded.raw_len,
                exec_len = excluded.exec_len,
                bytecode_zstd = excluded.bytecode_zstd,
                compiler = excluded.compiler,
                compiler_version = excluded.compiler_version,
                proxy_kind = excluded.proxy_kind,
                proxy_static_addr = excluded.proxy_static_addr,
                instruction_count = excluded.instruction_count,
                block_count = excluded.block_count,
                selector_count = excluded.selector_count,
                event_count = excluded.event_count,
                analysis_json = excluded.analysis_json,
                analyzed_at = datetime('now')
            "#,
            params![
                analysis.codehash,
                analysis.raw_len as i64,
                analysis.exec_len as i64,
                compressed,
                analysis
                    .metadata
                    .as_ref()
                    .and_then(|m| m.compiler.as_deref()),
                analysis
                    .metadata
                    .as_ref()
                    .and_then(|m| m.compiler_version.as_deref()),
                proxy_kind,
                analysis.proxy.static_target.as_deref(),
                analysis.instruction_count as i64,
                analysis.block_count as i64,
                analysis.dispatch.functions.len() as i64,
                analysis.dispatch.events.len() as i64,
                analysis_json,
            ],
        )?;

        // Refresh selector & event index rows for this codehash
        tx.execute(
            "DELETE FROM selectors WHERE codehash = ?1",
            [&analysis.codehash],
        )?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO selectors (codehash, selector, entry_pc, mutability, has_nonpayable) VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            for f in &analysis.dispatch.functions {
                let mut_str = serde_json::to_string(&f.mutability)?
                    .trim_matches('"')
                    .to_string();
                stmt.execute(params![
                    analysis.codehash,
                    f.selector,
                    f.entry_pc as i64,
                    mut_str,
                    if f.has_nonpayable_guard { 1i64 } else { 0i64 },
                ])?;
            }
        }

        tx.execute(
            "DELETE FROM events WHERE codehash = ?1",
            [&analysis.codehash],
        )?;
        {
            // One contract can log an event with different numbers of topics: ERC-404 tokens have the
            // `Transfer` of ERC-20 and of ERC-721. The table finds contracts by topic, so the first
            // row is enough. The analysis has all of them.
            let mut stmt = tx.prepare(
                "INSERT INTO events (codehash, topic0, log_arity) VALUES (?1, ?2, ?3) \
                 ON CONFLICT (codehash, topic0) DO NOTHING",
            )?;
            for ev in &analysis.dispatch.events {
                stmt.execute(params![analysis.codehash, ev.topic0, ev.log_arity as i64])?;
            }
        }

        if let Some(addr) = address {
            // Again, because another process may have added the first address since.
            ensure_chain(&tx, self.chain_id)?;
            let block = block_number
                .map(i64::try_from)
                .transpose()
                .with_context(|| format!("block number of {addr:?} is out of range"))?;
            tx.execute(
                LINK_ADDRESS_SQL,
                params![
                    checked_address(addr)?,
                    analysis.codehash,
                    block,
                    source,
                    proxy_impl_addr.map(checked_address).transpose()?,
                    self.chain_id as i64,
                ],
            )?;
        }

        tx.commit()?;
        Ok(())
    }

    /// The codehash stored for an address, and the block it was seen at.
    pub fn code_at(&self, address: &str) -> Result<Option<(String, Option<u64>)>> {
        Ok(self
            .conn
            .query_row(
                "SELECT codehash, block_number FROM addresses WHERE address = ?1",
                [normalize_address(address)],
                |r| Ok((r.get(0)?, r.get::<_, Option<i64>>(1)?)),
            )
            .optional()?
            .map(|(codehash, block)| (codehash, block.and_then(|b| u64::try_from(b).ok()))))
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
        let raw_bytecode = checked_bytecode(&norm, &compressed)?;
        let analysis = ContractAnalysis::from_json(&json_str)?;
        Ok(Some(StoredContract {
            codehash: norm,
            raw_bytecode,
            analysis,
        }))
    }

    /// The bytecode alone. Unlike the stored analysis it does not depend on the engine that wrote
    /// the row, and it can be read if this engine cannot parse that analysis.
    pub fn bytecode_by_codehash(&self, codehash: &str) -> Result<Option<Vec<u8>>> {
        self.read_bytecode(
            "SELECT codehash, bytecode_zstd FROM bytecodes WHERE codehash = ?1",
            codehash,
        )
    }

    /// As [`Self::bytecode_by_codehash`], for the code stored for an address.
    pub fn bytecode_by_address(&self, address: &str) -> Result<Option<Vec<u8>>> {
        self.read_bytecode(
            "SELECT b.codehash, b.bytecode_zstd FROM addresses a JOIN bytecodes b ON b.codehash = a.codehash \
             WHERE a.address = ?1",
            address,
        )
    }

    fn read_bytecode(&self, sql: &str, key: &str) -> Result<Option<Vec<u8>>> {
        let row: Option<(String, Vec<u8>)> = self
            .conn
            .query_row(sql, [normalize_hex_lower(key)], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .optional()?;
        row.map(|(codehash, compressed)| checked_bytecode(&codehash, &compressed))
            .transpose()
    }

    /// Pass every stored bytecode of `len` bytes to `visit`, in the order of the codehashes.
    pub(crate) fn each_bytecode_of_len(
        &self,
        len: usize,
        mut visit: impl FnMut(String, &[u8]) -> Result<()>,
    ) -> Result<()> {
        let mut stmt = self.conn.prepare(
            "SELECT codehash, bytecode_zstd FROM bytecodes WHERE raw_len = ?1 ORDER BY codehash",
        )?;
        let mut rows = stmt.query([i64::try_from(len)?])?;
        while let Some(row) = rows.next()? {
            let codehash: String = row.get(0)?;
            let code = checked_bytecode(&codehash, &row.get::<_, Vec<u8>>(1)?)?;
            visit(codehash, &code)?;
        }
        Ok(())
    }

    /// The first `limit` codehashes with a function of this selector (e.g. `0xa9059cbb`), in order,
    /// each with the address that was added first, or an empty text if it has none.
    pub fn find_by_selector(&self, selector: &str, limit: usize) -> Result<Vec<(String, String)>> {
        let norm = normalize_hex_lower(selector);
        let mut stmt = self.conn.prepare(
            r#"
            SELECT codehash, COALESCE(
                (SELECT address FROM addresses a WHERE a.codehash = s.codehash ORDER BY rowid LIMIT 1),
                ''
            )
            FROM (SELECT codehash FROM selectors WHERE selector = ?1 ORDER BY codehash LIMIT ?2) s
            ORDER BY codehash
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

    /// The codehashes whose report is not from the engine with this fingerprint, also those with a
    /// report that is no JSON.
    pub fn outdated_codehashes(&self, fingerprint: &str) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare(
            "SELECT codehash FROM bytecodes WHERE CASE WHEN json_valid(analysis_json) \
             THEN json_extract(analysis_json, '$.engine.fingerprint') END IS NOT ?1",
        )?;
        let rows = stmt.query_map([fingerprint], |r| r.get(0))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn stats(&self) -> Result<StoreStats> {
        // One snapshot for all numbers, because another process may be adding contracts.
        let _snapshot = self.conn.unchecked_transaction()?;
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

/// Make a database a catalog, if it is not one yet. SQLite does not wait for a lock that it needs
/// in the middle of a statement, as for the switch to WAL mode, so this has to try again.
fn set_up(conn: &Connection) -> rusqlite::Result<()> {
    let start = Instant::now();
    loop {
        match try_set_up(conn) {
            Err(err)
                if err.sqlite_error_code() == Some(ErrorCode::DatabaseBusy)
                    && start.elapsed() < PATIENCE =>
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            result => return result,
        }
    }
}

/// All tables or none, so that nobody finds half a catalog, even if this process is killed.
fn try_set_up(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(SETTINGS_SQL)?;
    let tx = conn.unchecked_transaction()?;
    tx.execute_batch(SCHEMA_SQL)?;
    tx.commit()
}

fn decompress(compressed: &[u8]) -> Result<Vec<u8>> {
    let mut code = Vec::new();
    zstd::stream::Decoder::new(compressed)?
        .take(MAX_BYTECODE_LEN as u64 + 1)
        .read_to_end(&mut code)?;
    ensure!(
        code.len() <= MAX_BYTECODE_LEN,
        "it has more than {MAX_BYTECODE_LEN} bytes"
    );
    Ok(code)
}

/// Decompress a stored bytecode. Neither SQLite nor these zstd frames have a checksum, and most
/// damage decompresses to other code without an error, but the key of the row is the hash.
fn checked_bytecode(codehash: &str, compressed: &[u8]) -> Result<Vec<u8>> {
    decompress(compressed)
        .and_then(|code| {
            let actual = evm_re::keccak256_hex(&code);
            ensure!(actual == codehash, "it hashes to {actual}");
            Ok(code)
        })
        .with_context(|| {
            format!(
                "the stored bytecode of {codehash} is damaged; add the contract again to replace it"
            )
        })
}

/// The chain that the addresses in a catalog are on, `None` if it has no addresses. All of them are
/// on the same one, so any row tells.
fn chain_of_addresses(conn: &Connection) -> Result<Option<u64>> {
    let chain = conn
        .prepare_cached("SELECT chain_id FROM addresses LIMIT 1")?
        .query_row([], |r| r.get::<_, i64>(0))
        .optional()?;
    chain
        .map(|id| u64::try_from(id).with_context(|| format!("{id} is not a valid chain ID")))
        .transpose()
}

fn ensure_chain(conn: &Connection, chain_id: u64) -> Result<()> {
    let known = chain_of_addresses(conn)?.unwrap_or(chain_id);
    ensure!(
        known == chain_id,
        "the catalog has contracts of chain {known}, not of chain {chain_id}; \
         use another database for that chain"
    );
    Ok(())
}

pub fn normalize_address(addr: &str) -> String {
    normalize_hex_lower(addr)
}

/// An address as segments accept it, because one invalid row would stop every later export.
fn checked_address(addr: &str) -> Result<String> {
    segment::parse_address(addr)?;
    Ok(normalize_address(addr))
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
    fn code_of_the_largest_size_is_read() {
        let zeros = |len: usize| {
            let zeros = std::io::repeat(0).take(len as u64);
            decompress(&zstd::stream::encode_all(zeros, 3).unwrap())
        };
        assert_eq!(zeros(MAX_BYTECODE_LEN).unwrap().len(), MAX_BYTECODE_LEN);
        assert!(zeros(MAX_BYTECODE_LEN + 1).is_err());
    }

    /// Other programs write to a catalog as well, so the schema has to refuse what makes no sense.
    #[test]
    fn the_schema_keeps_the_tables_consistent() {
        let mut store = AtlasStore::open_in_memory().unwrap();
        let mut add = |code| {
            let code = [0x60, code, 0x00];
            store
                .upsert_bytecode(&code, None, None, "", None)
                .unwrap()
                .codehash
        };
        let (one, two) = (add(1), add(2));
        let conn = &store.conn;
        // A row for each table, its key, and the same with another last part of the key.
        let inserts = [
            "INSERT INTO selectors VALUES (?1, ?2, 0, 'view', 0)",
            "INSERT INTO events VALUES (?1, ?2, 1)",
            "INSERT INTO decompilations (codehash, pass_name, model, source_code) VALUES (?1, 'p', ?2, '')",
        ];
        for sql in inserts {
            conn.execute(sql, [&one, "a"]).unwrap();
            conn.execute(sql, [&one, "b"]).unwrap();
            conn.execute(sql, [&two, "a"]).unwrap();
            conn.execute(sql, [&one, "a"]).expect_err(sql);
            conn.execute(sql, ["0x00", "a"]).expect_err(sql);
        }
        let truth = "INSERT INTO verified_ground_truth (codehash, source_provider, abi_json) VALUES (?1, 'sourcify', '[]')";
        conn.execute(truth, [&one]).unwrap();
        conn.execute(truth, [&one]).unwrap_err();
        conn.execute(truth, ["0x00"]).unwrap_err();
        let address = "INSERT INTO addresses (address, codehash) VALUES (?1, ?2)";
        conn.execute(address, ["0x01", &two]).unwrap();
        conn.execute(address, ["0x01", &two]).unwrap_err();
        conn.execute(address, ["0x02", "0x00"]).unwrap_err();
        let defaults: (i64, String) = conn
            .query_row("SELECT chain_id, source FROM addresses", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!(defaults, (1, "rpc".to_string()));

        // A contract goes with everything that is known about it, unless an address has its code.
        let delete = "DELETE FROM bytecodes WHERE codehash = ?1";
        conn.execute(delete, [&two]).unwrap_err();
        conn.execute(delete, [&one]).unwrap();
        for (table, left) in [
            ("bytecodes", 1),
            ("selectors", 1),
            ("events", 1),
            ("decompilations", 1),
            ("verified_ground_truth", 0),
        ] {
            let sql = format!("SELECT COUNT(*) FROM {table}");
            let rows: i64 = conn.query_row(&sql, [], |r| r.get(0)).unwrap();
            assert_eq!(rows, left, "{table}");
        }
    }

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
}
