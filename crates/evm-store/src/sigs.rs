use anyhow::{Context, Result, bail};
use redb::{Database, ReadableTable, ReadableTableMetadata, TableDefinition};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, Weak};

const FN_TABLE: TableDefinition<&str, &str> = TableDefinition::new("fn_sigs_v1");
const EV_TABLE: TableDefinition<&str, &str> = TableDefinition::new("ev_sigs_v1");
const FN_KEY_HEX_LEN: usize = 8;
const EV_KEY_HEX_LEN: usize = 64;

/// Read-only wrapper around an optional local 4-byte / event topic0 signature database (`sigs.redb`).
///
/// Multiple `SigLookup` instances opened for the same path within one process share a single
/// underlying `redb` database handle, because `redb` takes an exclusive file lock per handle.
pub struct SigLookup {
    db: Option<Arc<Database>>,
}

fn database_cache() -> &'static Mutex<HashMap<PathBuf, Weak<Database>>> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, Weak<Database>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

impl SigLookup {
    /// Open `path` (or `EVM_ATLAS_SIGS_DB` env var) if present; opens read-only transactions only.
    pub fn open_optional(path: Option<&Path>) -> Self {
        let candidate = path
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("EVM_ATLAS_SIGS_DB").map(PathBuf::from));
        let Some(candidate) = candidate else {
            return Self { db: None };
        };
        let Ok(metadata) = std::fs::metadata(&candidate) else {
            return Self { db: None };
        };
        if !metadata.is_file() || metadata.len() == 0 {
            return Self { db: None };
        }
        let cache_key = std::fs::canonicalize(&candidate).unwrap_or_else(|_| candidate.clone());
        let mut cache = database_cache()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        cache.retain(|_, weak| weak.strong_count() > 0);
        if let Some(db) = cache.get(&cache_key).and_then(|weak| weak.upgrade()) {
            return Self { db: Some(db) };
        }
        let db =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| Database::open(&candidate)))
                .ok()
                .and_then(|result| result.ok())
                .map(Arc::new);
        if let Some(db) = &db {
            cache.insert(cache_key, Arc::downgrade(db));
        }
        Self { db }
    }

    pub fn is_available(&self) -> bool {
        self.db.is_some()
    }

    /// Number of entries in the function and event signature tables.
    pub fn counts(&self) -> (usize, usize) {
        let Some(db) = &self.db else {
            return (0, 0);
        };
        let Ok(rtxn) = db.begin_read() else {
            return (0, 0);
        };
        let fn_count = rtxn
            .open_table(FN_TABLE)
            .ok()
            .and_then(|table| table.len().ok())
            .unwrap_or(0) as usize;
        let ev_count = rtxn
            .open_table(EV_TABLE)
            .ok()
            .and_then(|table| table.len().ok())
            .unwrap_or(0) as usize;
        (fn_count, ev_count)
    }

    /// Look up 4-byte selectors (`0x12345678`) -> candidate signatures.
    ///
    /// Returned map keys are the trimmed, ASCII-lowercased inputs (prefix preserved). Empty,
    /// wrong-length, or non-hex selectors are ignored.
    pub fn lookup_functions(&self, selectors: &[String]) -> BTreeMap<String, Vec<String>> {
        lookup_signatures(&self.db, FN_TABLE, FN_KEY_HEX_LEN, selectors, None)
    }

    /// Look up 32-byte event topics (`0x<64 hex>`) -> candidate event signatures.
    ///
    /// Returned map keys are the trimmed, ASCII-lowercased inputs (prefix preserved). Empty,
    /// wrong-length, or non-hex topics are ignored.
    pub fn lookup_events(&self, topics: &[String]) -> BTreeMap<String, Vec<String>> {
        lookup_signatures(&self.db, EV_TABLE, EV_KEY_HEX_LEN, topics, None)
    }

    /// Like [`Self::lookup_functions`], with canonical builtin signatures as fallback.
    pub fn lookup_functions_with_builtins(
        &self,
        selectors: &[String],
    ) -> BTreeMap<String, Vec<String>> {
        lookup_signatures(
            &self.db,
            FN_TABLE,
            FN_KEY_HEX_LEN,
            selectors,
            Some(builtin_function_sig),
        )
    }

    /// Like [`Self::lookup_events`], with canonical builtin event signatures as fallback.
    pub fn lookup_events_with_builtins(&self, topics: &[String]) -> BTreeMap<String, Vec<String>> {
        lookup_signatures(
            &self.db,
            EV_TABLE,
            EV_KEY_HEX_LEN,
            topics,
            Some(builtin_event_sig),
        )
    }
}

/// Create or update a local `sigs.redb` database in a single atomic write transaction.
///
/// Keys are normalized to lowercase, unprefixed hex. Values are stored as JSON arrays,
/// merging and deduplicating with any existing entries under either key convention.
/// Malformed keys (empty, non-hex, or wrong length) are rejected before the database is opened.
/// Returns the resulting `(function_entries, event_entries)` counts.
pub fn write_signatures(
    path: &Path,
    functions: &[(&str, &[&str])],
    events: &[(&str, &[&str])],
) -> Result<(usize, usize)> {
    validate_entries(functions, FN_KEY_HEX_LEN, "function selector")?;
    validate_entries(events, EV_KEY_HEX_LEN, "event topic0")?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).with_context(|| {
            format!(
                "failed to create parent directory for signature db {}",
                path.display()
            )
        })?;
    }
    let db = Database::create(path)
        .with_context(|| format!("failed to open signature db {}", path.display()))?;
    let write_txn = db
        .begin_write()
        .context("failed to start signature db write transaction")?;
    {
        let mut fn_table = write_txn
            .open_table(FN_TABLE)
            .context("failed to open fn_sigs_v1 table")?;
        upsert_entries(&mut fn_table, functions)?;
        let mut ev_table = write_txn
            .open_table(EV_TABLE)
            .context("failed to open ev_sigs_v1 table")?;
        upsert_entries(&mut ev_table, events)?;
    }
    write_txn
        .commit()
        .context("failed to commit signature db write transaction")?;
    let lookup = SigLookup {
        db: Some(Arc::new(db)),
    };
    Ok(lookup.counts())
}

/// Canonical 4-byte selector -> signature lookup for standard Ethereum interfaces.
pub fn builtin_function_sig(selector: &str) -> Option<&'static str> {
    let key = normalize_key(selector);
    match key.as_str() {
        "06fdde03" => Some("name()"),
        "95d89b41" => Some("symbol()"),
        "313ce567" => Some("decimals()"),
        "18160ddd" => Some("totalSupply()"),
        "70a08231" => Some("balanceOf(address)"),
        "a9059cbb" => Some("transfer(address,uint256)"),
        "dd62ed3e" => Some("allowance(address,address)"),
        "095ea7b3" => Some("approve(address,uint256)"),
        "23b872dd" => Some("transferFrom(address,address,uint256)"),
        "d505accf" => Some("permit(address,address,uint256,uint256,uint8,bytes32,bytes32)"),
        "7ecebe00" => Some("nonces(address)"),
        "3644e515" => Some("DOMAIN_SEPARATOR()"),
        "01ffc9a7" => Some("supportsInterface(bytes4)"),
        "6352211e" => Some("ownerOf(uint256)"),
        "42842e0e" => Some("safeTransferFrom(address,address,uint256)"),
        "b88d4fde" => Some("safeTransferFrom(address,address,uint256,bytes)"),
        "a22cb465" => Some("setApprovalForAll(address,bool)"),
        "081812fc" => Some("getApproved(uint256)"),
        "e985e9c5" => Some("isApprovedForAll(address,address)"),
        "c87b56dd" => Some("tokenURI(uint256)"),
        "00fdd58e" => Some("balanceOf(address,uint256)"),
        "4e1273f4" => Some("balanceOfBatch(address[],uint256[])"),
        "f242432a" => Some("safeTransferFrom(address,address,uint256,uint256,bytes)"),
        "0e89341c" => Some("uri(uint256)"),
        "38d52e0f" => Some("asset()"),
        "01e1d114" => Some("totalAssets()"),
        "6e553f65" => Some("deposit(uint256,address)"),
        "b460af94" => Some("withdraw(uint256,address,address)"),
        "ba087652" => Some("redeem(uint256,address,address)"),
        "8da5cb5b" => Some("owner()"),
        "f2fde38b" => Some("transferOwnership(address)"),
        "715018a6" => Some("renounceOwnership()"),
        "5c60da1b" => Some("implementation()"),
        "f851a440" => Some("admin()"),
        "3659cfe6" => Some("upgradeTo(address)"),
        "4f1ef286" => Some("upgradeToAndCall(address,bytes)"),
        _ => None,
    }
}

/// Canonical 32-byte event topic0 -> signature lookup for standard Ethereum interfaces.
pub fn builtin_event_sig(topic0: &str) -> Option<&'static str> {
    let key = normalize_key(topic0);
    match key.as_str() {
        "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef" => {
            Some("Transfer(address,address,uint256)")
        }
        "8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925" => {
            Some("Approval(address,address,uint256)")
        }
        "17307eab39ab6107e8899845ad3d59bd9653f200f220920489ca2b5937696c31" => {
            Some("ApprovalForAll(address,address,bool)")
        }
        "c3d58168c5ae7397731d063d5bbf3d657854427343f4c083240f7aacaa2d0f62" => {
            Some("TransferSingle(address,address,address,uint256,uint256)")
        }
        "4a39dc06d4c0dbc64b70af90fd698a233a518aa5d07e595d983b8c0526c8f7fb" => {
            Some("TransferBatch(address,address,address,uint256[],uint256[])")
        }
        "dcbc1c05240f31ff3ad067ef1ee35ce4997762752e3a095284754544f4c709d7" => {
            Some("Deposit(address,address,uint256,uint256)")
        }
        "fbde797d201c681b91056529119e0b02407c7bb96a4a2c75c01fc9667232c8db" => {
            Some("Withdraw(address,address,address,uint256,uint256)")
        }
        "8be0079c531659141344cd1fd0a4f28419497f9722a3daafe3b4186f6b6457e0" => {
            Some("OwnershipTransferred(address,address)")
        }
        "bc7cd75a20ee27fd9adebab32041f755214dbc6bffa90cc0225b39da2e5c2d3b" => {
            Some("Upgraded(address)")
        }
        "7e644d79422f17c01e4894b5f4f588d331ebfa28653d42ae832dc59e38c9798f" => {
            Some("AdminChanged(address,address)")
        }
        _ => None,
    }
}

fn normalize_key(raw: &str) -> String {
    let trimmed = raw.trim();
    let body = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    body.to_ascii_lowercase()
}

fn is_valid_hex_key(norm: &str, expected_hex_len: usize) -> bool {
    norm.len() == expected_hex_len && norm.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn validate_entries(
    entries: &[(&str, &[&str])],
    expected_hex_len: usize,
    kind: &str,
) -> Result<()> {
    for (raw_key, _) in entries {
        let norm = normalize_key(raw_key);
        if !is_valid_hex_key(&norm, expected_hex_len) {
            bail!(
                "invalid {kind} key {raw_key:?}: expected {expected_hex_len} hex digits, optionally 0x-prefixed"
            );
        }
    }
    Ok(())
}

fn table_key_candidates(norm: &str) -> Vec<String> {
    let upper = norm.to_ascii_uppercase();
    let mut candidates = Vec::with_capacity(6);
    for body in [norm, upper.as_str()] {
        for candidate in [body.to_string(), format!("0x{body}"), format!("0X{body}")] {
            if !candidates.contains(&candidate) {
                candidates.push(candidate);
            }
        }
    }
    candidates
}

fn lookup_signatures(
    db: &Option<Arc<Database>>,
    table_def: TableDefinition<'static, &'static str, &'static str>,
    expected_hex_len: usize,
    keys: &[String],
    builtin: Option<fn(&str) -> Option<&'static str>>,
) -> BTreeMap<String, Vec<String>> {
    let mut out = BTreeMap::new();
    let rtxn = db.as_ref().and_then(|db| db.begin_read().ok());
    let table = rtxn
        .as_ref()
        .and_then(|rtxn| rtxn.open_table(table_def).ok());
    for key in keys {
        let norm = normalize_key(key);
        if !is_valid_hex_key(&norm, expected_hex_len) {
            continue;
        }
        let mut sigs = table
            .as_ref()
            .map(|table| read_table_values(table, &norm))
            .unwrap_or_default();
        if let Some(builtin) = builtin
            && let Some(sig) = builtin(&norm)
            && !sigs.iter().any(|existing| existing == sig)
        {
            sigs.push(sig.to_string());
        }
        if !sigs.is_empty() {
            out.insert(key.trim().to_ascii_lowercase(), sigs);
        }
    }
    out
}

fn read_table_values<T: ReadableTable<&'static str, &'static str>>(
    table: &T,
    norm: &str,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for candidate in table_key_candidates(norm) {
        if let Ok(Some(guard)) = table.get(candidate.as_str()) {
            for sig in parse_sig_value(guard.value()) {
                if seen.insert(sig.clone()) {
                    out.push(sig);
                }
            }
        }
    }
    out
}

fn upsert_entries(
    table: &mut redb::Table<'_, &'static str, &'static str>,
    entries: &[(&str, &[&str])],
) -> Result<()> {
    for (raw_key, new_sigs) in entries {
        let norm = normalize_key(raw_key);
        let mut merged = read_table_values(table, &norm);
        let mut seen: HashSet<String> = merged.iter().cloned().collect();
        for sig in *new_sigs {
            let trimmed = sig.trim();
            if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
                merged.push(trimmed.to_string());
            }
        }
        for candidate in table_key_candidates(&norm) {
            let _ = table.remove(candidate.as_str())?;
        }
        if !merged.is_empty() {
            let json = serde_json::to_string(&merged)
                .context("failed to serialize signature candidates")?;
            table.insert(norm.as_str(), json.as_str())?;
        }
    }
    Ok(())
}

fn extend_dedup(out: &mut Vec<String>, seen: &mut HashSet<String>, raw: &str) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return;
    }
    if seen.insert(trimmed.to_string()) {
        out.push(trimmed.to_string());
    }
}

fn parse_sig_value(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    if trimmed.starts_with('[')
        && let Ok(list) = serde_json::from_str::<Vec<String>>(trimmed)
    {
        for sig in list {
            extend_dedup(&mut out, &mut seen, &sig);
        }
        return out;
    }
    for line in trimmed.split('\n') {
        for part in line.split(';') {
            extend_dedup(&mut out, &mut seen, part);
        }
    }
    out
}
