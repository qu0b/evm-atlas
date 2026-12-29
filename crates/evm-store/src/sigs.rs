use anyhow::{Context, Result, bail};
use redb::{
    Database, ReadOnlyTable, ReadTransaction, ReadableTable, ReadableTableMetadata,
    TableDefinition, TableError,
};
use std::collections::{BTreeMap, HashSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::time::Duration;

mod import;
mod made_up;
mod read_only;
mod replace;

pub use import::{
    IMPORT_LOCK_WAIT, ImportReport, MAX_SIGNATURE_LEN, import_signatures, is_canonical_signature,
};
pub use made_up::MadeUpNames;

type SigTable = TableDefinition<'static, &'static str, &'static str>;

const FN_TABLE: SigTable = TableDefinition::new("fn_sigs_v1");
const EV_TABLE: SigTable = TableDefinition::new("ev_sigs_v1");
const FN_KEY_HEX_LEN: usize = 8;
const EV_KEY_HEX_LEN: usize = 64;

/// How long [`SigLookup::open`] waits for another process that is writing to the database.
pub const DEFAULT_LOCK_WAIT: Duration = Duration::from_secs(5);

/// Why a signature database could not be used.
#[derive(Debug)]
pub enum SigsError {
    /// Another process kept the database open for writing. Trying again later can succeed.
    Locked { path: PathBuf, waited: Duration },
    /// The file is missing, empty, corrupt, or cannot be read.
    Unreadable { path: PathBuf, reason: String },
}

impl SigsError {
    fn unreadable(path: &Path, reason: String) -> Self {
        Self::Unreadable {
            path: path.to_path_buf(),
            reason,
        }
    }
}

impl std::fmt::Display for SigsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Locked { path, waited } => write!(
                f,
                "signature db {} is locked by a writer (waited {:.1}s)",
                path.display(),
                waited.as_secs_f64()
            ),
            Self::Unreadable { path, reason } => {
                write!(f, "cannot read signature db {}: {reason}", path.display())
            }
        }
    }
}

impl std::error::Error for SigsError {}

/// Run a `redb` operation, turning its errors and its panics on corrupt files into [`SigsError`].
fn guarded<T>(path: &Path, operation: impl FnOnce() -> Result<T>) -> Result<T, SigsError> {
    match catch_unwind(AssertUnwindSafe(operation)) {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(err)) => Err(SigsError::unreadable(path, format!("{err:#}"))),
        Err(_) => Err(SigsError::unreadable(path, "file is corrupt".to_string())),
    }
}

/// Unwrap `result`, reporting a failure on stderr so that names never go missing silently.
fn or_warn<T: Default>(result: Result<T, SigsError>) -> T {
    result.unwrap_or_else(|err| {
        eprintln!("warning: {err}");
        T::default()
    })
}

/// The database that the environment variable `EVM_ATLAS_SIGS_DB` names. An empty variable names none,
/// which is what `EVM_ATLAS_SIGS_DB=` in a shell and `${EVM_ATLAS_SIGS_DB:-}` in a script mean.
pub fn sigs_db_from_env() -> Option<PathBuf> {
    std::env::var_os("EVM_ATLAS_SIGS_DB")
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
}

/// Candidate signatures per looked-up key.
pub type SigMap = BTreeMap<String, Vec<String>>;

#[derive(Clone, Copy)]
enum KeyKind {
    Function,
    Event,
}

/// Read-only wrapper around an optional local 4-byte / event topic0 signature database (`sigs.redb`).
///
/// Any number of processes can read one database at the same time, and reading never modifies the
/// file. Readers and [`write_signatures`] exclude each other; [`import_signatures`] replaces the file
/// and does not affect readers.
#[derive(Default)]
pub struct SigLookup {
    db: Option<(PathBuf, Database)>,
}

impl SigLookup {
    /// Open the database at `path`, waiting up to [`DEFAULT_LOCK_WAIT`] for a writer to finish.
    pub fn open(path: &Path) -> Result<Self, SigsError> {
        Self::open_with_wait(path, DEFAULT_LOCK_WAIT)
    }

    /// Like [`Self::open`], waiting up to `lock_wait` for a writer to finish.
    pub fn open_with_wait(path: &Path, lock_wait: Duration) -> Result<Self, SigsError> {
        let db = read_only::open(path, lock_wait)?;
        Ok(Self {
            db: Some((path.to_path_buf(), db)),
        })
    }

    /// Open `path` (or [`sigs_db_from_env`]) if set. A database that cannot be opened is
    /// reported on stderr and treated as absent; use [`Self::open`] to handle the error instead.
    pub fn open_optional(path: Option<&Path>) -> Self {
        path.map(PathBuf::from)
            .or_else(sigs_db_from_env)
            .map(|path| or_warn(Self::open(&path)))
            .unwrap_or_default()
    }

    pub fn is_available(&self) -> bool {
        self.db.is_some()
    }

    /// Number of entries in the function and event signature tables.
    pub fn counts(&self) -> (usize, usize) {
        let Some((path, db)) = &self.db else {
            return (0, 0);
        };
        or_warn(guarded(path, || {
            let rtxn = db.begin_read()?;
            Ok((entry_count(&rtxn, FN_TABLE)?, entry_count(&rtxn, EV_TABLE)?))
        }))
    }

    /// Look up 4-byte selectors (`0x12345678`) -> candidate signatures. A selector is the same hash
    /// prefix for functions and custom errors, so this resolves both.
    ///
    /// Returned map keys are the trimmed, ASCII-lowercased inputs (prefix preserved). Empty,
    /// wrong-length, or non-hex selectors are ignored. Read failures are reported on stderr.
    pub fn lookup_functions(&self, selectors: &[String]) -> SigMap {
        or_warn(self.try_lookup_functions(selectors))
    }

    /// Look up 32-byte event topics (`0x<64 hex>`) -> candidate event signatures.
    ///
    /// Topics are also searched among the 4-byte signatures: the first 4 bytes of topic0 are the
    /// "selector" of the event's text. Such a candidate only counts if it hashes to the whole topic.
    ///
    /// Returned map keys are the trimmed, ASCII-lowercased inputs (prefix preserved). Empty,
    /// wrong-length, or non-hex topics are ignored. Read failures are reported on stderr.
    pub fn lookup_events(&self, topics: &[String]) -> SigMap {
        or_warn(self.try_lookup_events(topics))
    }

    /// Like [`Self::lookup_functions`], returning read failures.
    pub fn try_lookup_functions(&self, selectors: &[String]) -> Result<SigMap, SigsError> {
        self.lookup(KeyKind::Function, selectors)
    }

    /// Like [`Self::lookup_events`], returning read failures.
    pub fn try_lookup_events(&self, topics: &[String]) -> Result<SigMap, SigsError> {
        self.lookup(KeyKind::Event, topics)
    }

    /// Like [`Self::lookup_functions`], with canonical builtin signatures as fallback.
    pub fn lookup_functions_with_builtins(&self, selectors: &[String]) -> SigMap {
        let found = self.lookup_functions(selectors);
        with_builtins(found, selectors, builtin_function_sig)
    }

    /// Like [`Self::lookup_events`], with canonical builtin event signatures as fallback.
    pub fn lookup_events_with_builtins(&self, topics: &[String]) -> SigMap {
        let found = self.lookup_events(topics);
        with_builtins(found, topics, builtin_event_sig)
    }

    fn lookup(&self, kind: KeyKind, keys: &[String]) -> Result<SigMap, SigsError> {
        let Some((path, db)) = &self.db else {
            return Ok(SigMap::new());
        };
        guarded(path, || {
            let rtxn = db.begin_read()?;
            let functions = open_if_present(&rtxn, FN_TABLE)?;
            let events = open_if_present(&rtxn, EV_TABLE)?;
            let mut out = SigMap::new();
            for key in keys {
                let norm = normalize_key(key);
                let sigs = match kind {
                    KeyKind::Function if is_valid_hex_key(&norm, FN_KEY_HEX_LEN) => {
                        read_if_present(&functions, &norm)?
                    }
                    KeyKind::Event if is_valid_hex_key(&norm, EV_KEY_HEX_LEN) => {
                        let mut sigs = read_if_present(&events, &norm)?;
                        for sig in read_if_present(&functions, &norm[..FN_KEY_HEX_LEN])? {
                            if normalize_key(&evm_re::keccak256_hex(sig.as_bytes())) == norm
                                && !sigs.contains(&sig)
                            {
                                sigs.push(sig);
                            }
                        }
                        sigs
                    }
                    _ => continue,
                };
                if !sigs.is_empty() {
                    out.insert(output_key(key), sigs);
                }
            }
            Ok(out)
        })
    }
}

fn open_if_present(
    rtxn: &ReadTransaction,
    table: SigTable,
) -> Result<Option<ReadOnlyTable<&'static str, &'static str>>> {
    match rtxn.open_table(table) {
        Ok(table) => Ok(Some(table)),
        Err(TableError::TableDoesNotExist(_)) => Ok(None),
        Err(err) => Err(err.into()),
    }
}

fn read_if_present(
    table: &Option<ReadOnlyTable<&'static str, &'static str>>,
    norm: &str,
) -> Result<Vec<String>> {
    match table {
        Some(table) => read_table_values(table, &table_key_candidates(norm)),
        None => Ok(Vec::new()),
    }
}

fn entry_count(rtxn: &ReadTransaction, table: SigTable) -> Result<usize> {
    match open_if_present(rtxn, table)? {
        Some(table) => Ok(table.len()? as usize),
        None => Ok(0),
    }
}

fn with_builtins(
    mut found: SigMap,
    keys: &[String],
    builtin: fn(&str) -> Option<&'static str>,
) -> SigMap {
    for key in keys {
        if let Some(sig) = builtin(key) {
            let sigs = found.entry(output_key(key)).or_default();
            if !sigs.iter().any(|existing| existing == sig) {
                sigs.push(sig.to_string());
            }
        }
    }
    found
}

fn output_key(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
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
    let rtxn = db.begin_read().context("failed to read signature db")?;
    Ok((entry_count(&rtxn, FN_TABLE)?, entry_count(&rtxn, EV_TABLE)?))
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

/// Remove everything that is not the signature of its key and return it with that key.
///
/// [`import_signatures`] never stores such a text, but [`SigLookup`] returns what the file says, and
/// other tools can have written that: by mistake, or to give a function a harmless name.
///
/// The hash alone does not show it. Whoever writes a contract chooses its selectors, so
/// `transfer(address to,uint256 amount)` can be the text behind one of them. The emitter skips the
/// parameter names and would declare `transfer(address,uint256)`, which has another selector.
pub fn remove_false_names(names: &mut SigMap) -> Vec<(String, String)> {
    let mut removed = Vec::new();
    names.retain(|key, sigs| {
        let norm = normalize_key(key);
        for sig in std::mem::take(sigs) {
            if is_canonical_signature(&sig)
                && normalize_key(&evm_re::keccak256_hex(sig.as_bytes())).starts_with(&norm)
            {
                sigs.push(sig);
            } else {
                removed.push((key.clone(), sig));
            }
        }
        !sigs.is_empty()
    });
    removed
}

/// Put the name that `standard` knows for each of `keys` first, as [`builtin_function_sig`] and
/// [`builtin_event_sig`] do for common interfaces. Other names stay as alternatives.
///
/// First, because collisions with well-known selectors are made on purpose: public lists have
/// `many_msg_babbage(bytes1)` next to `transfer(address,uint256)`, and it sorts before it.
pub fn put_standard_names_first(
    names: &mut SigMap,
    keys: &[String],
    standard: fn(&str) -> Option<&'static str>,
) {
    for key in keys {
        if let Some(name) = standard(key) {
            let sigs = names.entry(output_key(key)).or_default();
            sigs.retain(|sig| sig != name);
            sigs.insert(0, name.to_string());
        }
    }
}

/// Every spelling of a key that databases use, the normalized one first.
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

fn read_table_values<T: ReadableTable<&'static str, &'static str>>(
    table: &T,
    keys: &[String],
) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for key in keys {
        if let Some(guard) = table.get(key.as_str())? {
            for sig in parse_sig_value(guard.value()) {
                if seen.insert(sig.clone()) {
                    out.push(sig);
                }
            }
        }
    }
    Ok(out)
}

/// Where new signatures go among the ones that a key already has. The first one is the preferred
/// name; the others are alternatives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placement {
    AfterExisting,
    BeforeExisting,
}

fn upsert_entries(
    table: &mut redb::Table<'_, &'static str, &'static str>,
    entries: &[(&str, &[&str])],
) -> Result<()> {
    for (raw_key, new_sigs) in entries {
        let keys = table_key_candidates(&normalize_key(raw_key));
        let new_sigs = new_sigs.iter().copied();
        merge_entry(table, &keys, new_sigs, Placement::AfterExisting)?;
    }
    Ok(())
}

/// Whether some key is not normalized, as in databases written by other tools.
fn has_other_spellings<T: ReadableTable<&'static str, &'static str>>(table: &T) -> Result<bool> {
    for entry in table.iter()? {
        let (key, _) = entry?;
        if normalize_key(key.value()) != key.value() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Merge `new_sigs` into the entry of `keys[0]`, the normalized key, moving the values of its other
/// spellings there. Returns how many signatures the entry did not have before.
fn merge_entry<'a>(
    table: &mut redb::Table<'_, &'static str, &'static str>,
    keys: &[String],
    new_sigs: impl Iterator<Item = &'a str>,
    placement: Placement,
) -> Result<usize> {
    let existing = read_table_values(table, keys)?;
    let mut merged = Vec::new();
    let mut seen = HashSet::new();
    if placement == Placement::AfterExisting {
        merged.clone_from(&existing);
        seen.extend(existing.iter().cloned());
    }
    for sig in new_sigs {
        extend_dedup(&mut merged, &mut seen, sig);
    }
    if placement == Placement::BeforeExisting {
        for sig in &existing {
            extend_dedup(&mut merged, &mut seen, sig);
        }
    }
    // With several keys, the values may still have to move to the normalized one.
    if keys.len() == 1 && merged == existing {
        return Ok(0);
    }
    for key in keys {
        let _ = table.remove(key.as_str())?;
    }
    if !merged.is_empty() {
        let json =
            serde_json::to_string(&merged).context("failed to serialize signature candidates")?;
        table.insert(keys[0].as_str(), json.as_str())?;
    }
    Ok(merged.len() - existing.len())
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
