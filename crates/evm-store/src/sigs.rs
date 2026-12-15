use redb::{Database, TableDefinition};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const FN_TABLE: TableDefinition<&str, &str> = TableDefinition::new("fn_sigs_v1");
const EV_TABLE: TableDefinition<&str, &str> = TableDefinition::new("ev_sigs_v1");

/// Read-only wrapper around an optional local 4-byte / event topic0 signature database (`sigs.redb`).
pub struct SigLookup {
    db: Option<Database>,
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
        if !candidate.exists() {
            return Self { db: None };
        }
        let db = Database::open(&candidate).ok();
        Self { db }
    }

    pub fn is_available(&self) -> bool {
        self.db.is_some()
    }

    /// Look up 4-byte selectors (`0x12345678`) -> candidate signatures.
    pub fn lookup_functions(&self, selectors: &[String]) -> BTreeMap<String, Vec<String>> {
        let mut out = BTreeMap::new();
        let Some(db) = &self.db else {
            return out;
        };
        let Ok(rtxn) = db.begin_read() else {
            return out;
        };
        let Ok(table) = rtxn.open_table(FN_TABLE) else {
            return out;
        };
        for sel in selectors {
            let key = sel.trim_start_matches("0x").to_ascii_lowercase();
            if let Ok(Some(guard)) = table.get(key.as_str()) {
                let sigs = parse_sig_value(guard.value());
                if !sigs.is_empty() {
                    out.insert(sel.to_ascii_lowercase(), sigs);
                }
            }
        }
        out
    }

    /// Look up 32-byte event topics (`0x<64 hex>`) -> candidate event signatures.
    pub fn lookup_events(&self, topics: &[String]) -> BTreeMap<String, Vec<String>> {
        let mut out = BTreeMap::new();
        let Some(db) = &self.db else {
            return out;
        };
        let Ok(rtxn) = db.begin_read() else {
            return out;
        };
        let Ok(table) = rtxn.open_table(EV_TABLE) else {
            return out;
        };
        for topic in topics {
            let key = topic.trim_start_matches("0x").to_ascii_lowercase();
            if let Ok(Some(guard)) = table.get(key.as_str()) {
                let sigs = parse_sig_value(guard.value());
                if !sigs.is_empty() {
                    out.insert(topic.to_ascii_lowercase(), sigs);
                }
            }
        }
        out
    }
}

fn parse_sig_value(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if trimmed.starts_with('[')
        && let Ok(list) = serde_json::from_str::<Vec<String>>(trimmed)
    {
        return list;
    }
    trimmed
        .split('\n')
        .flat_map(|line| line.split(';'))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}
