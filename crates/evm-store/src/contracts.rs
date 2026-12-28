//! The contracts of a catalog, one at a time, and what others know about them.

use crate::{AtlasStore, chain_of_addresses, checked_bytecode, normalize_hex_lower};
use anyhow::{Context, Result, ensure};
use rusqlite::{OptionalExtension, Row, params};
use serde::de::{Deserialize, IgnoredAny};
use std::ops::ControlFlow;

/// Which of the large columns to read.
#[derive(Debug, Clone, Copy, Default)]
pub struct Columns {
    pub bytecode: bool,
    pub abi: bool,
    pub sources: bool,
    pub decompilations: bool,
}

/// What is said about a catalog as a whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogInfo {
    /// The chain of its addresses, if it has some.
    pub chain_id: Option<u64>,
    /// `holdout` if nobody may look at its contracts one by one. The Python tools mark catalogs like this.
    pub split: Option<String>,
}

/// A contract as the catalog has it, without its analysis: an older engine may have written that one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogEntry {
    pub codehash: String,
    pub raw_len: u64,
    /// The address with this code that was added first, if there is one.
    pub address: Option<AddressEntry>,
    pub bytecode: Option<Vec<u8>>,
    pub verified: Option<VerifiedEntry>,
    pub decompilations: Option<Vec<DecompilationEntry>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressEntry {
    pub address: String,
    /// The block at which it had this code, if that is known.
    pub block_number: Option<u64>,
    /// Where the bytecode is from, such as `rpc`.
    pub source: String,
    /// The contract that it forwarded calls to, if it is a proxy and somebody has looked that up.
    pub proxy_impl_addr: Option<String>,
}

/// What a service such as Sourcify knows about the source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedEntry {
    pub provider: String,
    pub contract_name: Option<String>,
    pub compiler: Option<String>,
    pub compiler_version: Option<String>,
    pub match_type: Option<String>,
    pub abi_json: Option<String>,
    pub sources_json: Option<String>,
}

impl VerifiedEntry {
    /// Fails if a reader of the catalog could not use this.
    pub fn check(&self) -> Result<()> {
        ensure!(
            !self.provider.is_empty(),
            "the verified source has no provider"
        );
        let abi = self
            .abi_json
            .as_deref()
            .context("the verified source has no ABI")?;
        json::<Vec<IgnoredAny>>(abi).context("the ABI is not a JSON list")?;
        // What is in there is up to whoever stores it.
        let sources = self.sources_json.as_deref().map(json::<IgnoredAny>);
        sources.transpose().context("the sources are not JSON")?;
        Ok(())
    }
}

/// What a pass, a model for example, has made of a contract. There is one for each pass and model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecompilationEntry {
    pub pass_name: String,
    pub model: String,
    pub source_code: String,
    pub reasoning_effort: Option<String>,
    pub summary_json: Option<String>,
    pub prompt_tokens: Option<u64>,
    pub completion_tokens: Option<u64>,
    pub elapsed_ms: Option<u64>,
}

impl DecompilationEntry {
    /// Fails if a reader of the catalog could not use this.
    pub fn check(&self) -> Result<()> {
        ensure!(
            !self.pass_name.is_empty(),
            "the decompilation names no pass"
        );
        // A stored one counts as done, and nobody asks for it again.
        ensure!(
            !self.source_code.trim().is_empty(),
            "the decompilation has no source code"
        );
        let summary = self.summary_json.as_deref().map(json::<IgnoredAny>);
        summary
            .transpose()
            .context("the summary of the decompilation is not JSON")?;
        for number in [self.prompt_tokens, self.completion_tokens, self.elapsed_ms] {
            number
                .map(i64::try_from)
                .transpose()
                .context("a number of the decompilation is too large")?;
        }
        Ok(())
    }

    fn read(row: &Row) -> rusqlite::Result<Self> {
        let number = |column| -> rusqlite::Result<Option<u64>> {
            let number: Option<i64> = row.get(column)?;
            Ok(number.and_then(|n| u64::try_from(n).ok()))
        };
        Ok(Self {
            pass_name: row.get(0)?,
            model: row.get(1)?,
            source_code: row.get(2)?,
            reasoning_effort: row.get(3)?,
            summary_json: row.get(4)?,
            prompt_tokens: number(5)?,
            completion_tokens: number(6)?,
            elapsed_ms: number(7)?,
        })
    }
}

fn json<'a, T: Deserialize<'a>>(text: &'a str) -> serde_json::Result<T> {
    serde_json::from_str(text)
}

/// Of two records about the same bytecode, the better one stays, so the order in which they arrive decides
/// nothing. An exact match is better than any other, even if only the other one has sources: its names and
/// labels are the ones that the digest in the bytecode confirms. `full_match` is its former name. Among those
/// that are equal in this, one with sources is better. If they are equal in both, the last one stays.
const VERIFIED_SQL: &str = r#"
INSERT INTO verified_ground_truth
    (codehash, source_provider, contract_name, compiler, compiler_version, match_type, abi_json, sources_json)
VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
ON CONFLICT(codehash) DO UPDATE SET
    source_provider = excluded.source_provider,
    contract_name = excluded.contract_name,
    compiler = excluded.compiler,
    compiler_version = excluded.compiler_version,
    match_type = excluded.match_type,
    abi_json = excluded.abi_json,
    sources_json = excluded.sources_json,
    fetched_at = datetime('now')
WHERE (COALESCE(excluded.match_type, '') IN ('exact_match', 'full_match'),
        excluded.sources_json IS NOT NULL)
    >= (COALESCE(verified_ground_truth.match_type, '') IN ('exact_match', 'full_match'),
        verified_ground_truth.sources_json IS NOT NULL)
"#;

const DECOMPILATION_SQL: &str = r#"
INSERT INTO decompilations (codehash, pass_name, model, source_code, reasoning_effort, summary_json,
    prompt_tokens, completion_tokens, elapsed_ms)
VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
ON CONFLICT(codehash, pass_name, model) DO UPDATE SET
    source_code = excluded.source_code,
    reasoning_effort = excluded.reasoning_effort,
    summary_json = excluded.summary_json,
    prompt_tokens = excluded.prompt_tokens,
    completion_tokens = excluded.completion_tokens,
    elapsed_ms = excluded.elapsed_ms,
    created_at = datetime('now')
"#;

const DECOMPILATIONS_SQL: &str = r#"
SELECT pass_name, model, source_code, reasoning_effort, summary_json, prompt_tokens, completion_tokens,
    elapsed_ms
FROM decompilations WHERE codehash = ?1 ORDER BY pass_name, model
"#;

const CONTRACTS_SQL: &str = r#"
SELECT b.codehash, b.raw_len,
    a.address, a.block_number, a.source,
    CASE WHEN ?1 THEN b.bytecode_zstd END,
    gt.source_provider, gt.contract_name, gt.compiler, gt.compiler_version, gt.match_type,
    CASE WHEN ?2 THEN gt.abi_json END,
    CASE WHEN ?3 THEN gt.sources_json END,
    a.proxy_impl_addr
FROM bytecodes b
LEFT JOIN verified_ground_truth gt ON gt.codehash = b.codehash
LEFT JOIN addresses a ON a.rowid =
    (SELECT rowid FROM addresses WHERE codehash = b.codehash ORDER BY rowid LIMIT 1)
WHERE gt.codehash IS NOT NULL OR NOT ?4
ORDER BY b.codehash
"#;

impl AtlasStore {
    /// Everything that is read from here on is from one moment, that of the first reading, even if another
    /// process changes the catalog.
    pub fn frozen(self) -> Result<Self> {
        self.conn.execute_batch("BEGIN")?;
        Ok(self)
    }

    pub fn info(&self) -> Result<CatalogInfo> {
        let has_meta = self
            .conn
            .prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'catalog_meta'")?
            .exists([])?;
        let split = if has_meta {
            let sql = "SELECT value FROM catalog_meta WHERE key = 'split'";
            self.conn.query_row(sql, [], |row| row.get(0)).optional()?
        } else {
            None
        };
        Ok(CatalogInfo {
            chain_id: chain_of_addresses(&self.conn)?,
            split,
        })
    }

    /// Stores what a service knows about the source of a contract that the catalog has. Returns whether it is
    /// stored: a better one stays.
    pub fn put_verified(&self, codehash: &str, verified: &VerifiedEntry) -> Result<bool> {
        verified.check()?;
        let stored = self.conn.prepare_cached(VERIFIED_SQL)?.execute(params![
            self.known(codehash)?,
            verified.provider,
            verified.contract_name,
            verified.compiler,
            verified.compiler_version,
            verified.match_type,
            verified.abi_json,
            verified.sources_json,
        ])?;
        Ok(stored == 1)
    }

    /// Stores a decompilation of a contract that the catalog has. The last one of a pass and model stays.
    pub fn put_decompilation(&self, codehash: &str, entry: &DecompilationEntry) -> Result<()> {
        entry.check()?;
        let number = |n: Option<u64>| n.map(i64::try_from).transpose();
        self.conn
            .prepare_cached(DECOMPILATION_SQL)?
            .execute(params![
                self.known(codehash)?,
                entry.pass_name,
                entry.model,
                entry.source_code,
                entry.reasoning_effort,
                entry.summary_json,
                number(entry.prompt_tokens)?,
                number(entry.completion_tokens)?,
                number(entry.elapsed_ms)?,
            ])?;
        Ok(())
    }

    /// Whether the database could not do its work, because the disk is full or another process holds a lock.
    /// No other row would help then.
    pub fn is_fault_of_database(err: &anyhow::Error) -> bool {
        err.chain().any(|cause| cause.is::<rusqlite::Error>())
    }

    /// The codehash as the catalog writes it, if it has the contract.
    fn known(&self, codehash: &str) -> Result<String> {
        let codehash = normalize_hex_lower(codehash);
        let known = self
            .conn
            .prepare_cached("SELECT 1 FROM bytecodes WHERE codehash = ?1")?
            .exists([&codehash])?;
        ensure!(
            known,
            "the catalog has no contract with the codehash {codehash}"
        );
        Ok(codehash)
    }

    /// Calls `each` with every contract, or only the verified ones, in the order of their codehash, until it
    /// breaks. Keeps one at a time. A damaged bytecode is an error for that contract alone.
    pub fn for_each_contract(
        &self,
        columns: Columns,
        only_verified: bool,
        mut each: impl FnMut(Result<CatalogEntry>) -> Result<ControlFlow<()>>,
    ) -> Result<()> {
        let Columns {
            bytecode,
            abi,
            sources,
            decompilations,
        } = columns;
        let mut decompiled = self.conn.prepare(DECOMPILATIONS_SQL)?;
        let mut statement = self.conn.prepare(CONTRACTS_SQL)?;
        let mut rows = statement.query([bytecode, abi, sources, only_verified])?;
        while let Some(row) = rows.next()? {
            let address = match row.get(2)? {
                None => None,
                Some(address) => Some(AddressEntry {
                    address,
                    block_number: row
                        .get::<_, Option<i64>>(3)?
                        .and_then(|block| u64::try_from(block).ok()),
                    source: row.get(4)?,
                    proxy_impl_addr: row.get(13)?,
                }),
            };
            let compressed: Option<Vec<u8>> = row.get(5)?;
            let provider: Option<String> = row.get(6)?;
            let verified = match provider {
                None => None,
                Some(provider) => Some(VerifiedEntry {
                    provider,
                    contract_name: row.get(7)?,
                    compiler: row.get(8)?,
                    compiler_version: row.get(9)?,
                    match_type: row.get(10)?,
                    abi_json: row.get(11)?,
                    sources_json: row.get(12)?,
                }),
            };
            let codehash: String = row.get(0)?;
            let decompilations = match decompilations {
                false => None,
                true => {
                    let entries = decompiled.query_map([&codehash], DecompilationEntry::read)?;
                    Some(entries.collect::<rusqlite::Result<_>>()?)
                }
            };
            let entry = CatalogEntry {
                codehash,
                raw_len: row.get::<_, i64>(1)? as u64,
                address,
                bytecode: None,
                verified,
                decompilations,
            };
            let entry = match compressed {
                None => Ok(entry),
                Some(compressed) => {
                    checked_bytecode(&entry.codehash, &compressed).map(|code| CatalogEntry {
                        bytecode: Some(code),
                        ..entry
                    })
                }
            };
            if each(entry)?.is_break() {
                break;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: Columns = Columns {
        bytecode: true,
        abi: true,
        sources: true,
        decompilations: true,
    };

    /// `STOP` with one byte behind it.
    fn code(n: u8) -> Vec<u8> {
        vec![0x00, n]
    }

    /// A catalog with ten contracts. The first has two addresses, the second none, and the third is verified.
    fn catalog() -> AtlasStore {
        let mut store = AtlasStore::open_in_memory().unwrap();
        for n in 0..10 {
            let addresses = match n {
                0 => vec![Some(0xbb), Some(0xaa)],
                1 => vec![None],
                n => vec![Some(n)],
            };
            for address in addresses {
                let implementation = (address == Some(0xbb)).then(|| format!("0x{:040x}", 0xcc));
                let address = address.map(|n| format!("0x{n:040x}"));
                store
                    .upsert_bytecode(
                        &code(n),
                        address.as_deref(),
                        Some(1),
                        "test",
                        implementation.as_deref(),
                    )
                    .unwrap();
            }
        }
        let sql = "INSERT INTO verified_ground_truth
            (codehash, source_provider, contract_name, compiler, compiler_version, abi_json, sources_json, match_type)
            VALUES (?1, 'sourcify_v2', 'A', 'solc', '0.8.28', '[]', '{}', 'match')";
        let codehash = evm_re::keccak256_hex(&code(2));
        assert_eq!(store.conn.execute(sql, [codehash]).unwrap(), 1);
        store
    }

    fn entries(store: &AtlasStore, columns: Columns, only_verified: bool) -> Vec<CatalogEntry> {
        let mut entries = Vec::new();
        store
            .for_each_contract(columns, only_verified, |entry| {
                entries.push(entry?);
                Ok(ControlFlow::Continue(()))
            })
            .unwrap();
        entries
    }

    #[test]
    fn every_contract_comes_once_in_the_order_of_its_codehash() {
        let store = catalog();
        let entries = entries(&store, ALL, false);
        let mut expected: Vec<_> = (0..10)
            .map(|n| (evm_re::keccak256_hex(&code(n)), code(n)))
            .collect();
        expected.sort();
        let found = entries
            .iter()
            .map(|entry| (entry.codehash.clone(), entry.bytecode.clone().unwrap()));
        assert_eq!(found.collect::<Vec<_>>(), expected);

        let of = |n| {
            let of_code = |entry: &&CatalogEntry| entry.bytecode == Some(code(n));
            entries.iter().find(of_code).unwrap()
        };
        assert!(entries.iter().all(|entry| entry.raw_len == 2));
        let first = AddressEntry {
            address: format!("0x{:040x}", 0xbb),
            block_number: Some(1),
            source: "test".into(),
            proxy_impl_addr: Some(format!("0x{:040x}", 0xcc)),
        };
        assert_eq!(of(0).address, Some(first));
        assert_eq!(of(1).address, None);
        assert_eq!(of(2).address.as_ref().unwrap().proxy_impl_addr, None);
        let verified = VerifiedEntry {
            provider: "sourcify_v2".into(),
            contract_name: Some("A".into()),
            compiler: Some("solc".into()),
            compiler_version: Some("0.8.28".into()),
            match_type: Some("match".into()),
            abi_json: Some("[]".into()),
            sources_json: Some("{}".into()),
        };
        assert_eq!(of(2).verified, Some(verified));
        assert_eq!(
            entries.iter().filter_map(|e| e.verified.as_ref()).count(),
            1
        );
    }

    #[test]
    fn a_blind_catalog_says_so() {
        let empty = AtlasStore::open_in_memory().unwrap();
        let info = |chain_id, split: Option<&str>| CatalogInfo {
            chain_id,
            split: split.map(Into::into),
        };
        assert_eq!(empty.info().unwrap(), info(None, None));
        let store = catalog();
        assert_eq!(store.info().unwrap(), info(Some(1), None));
        // As the Python tools write it.
        let sql = "CREATE TABLE catalog_meta (key TEXT PRIMARY KEY, value TEXT)";
        store.conn.execute(sql, []).unwrap();
        assert_eq!(store.info().unwrap(), info(Some(1), None));
        let sql = "INSERT INTO catalog_meta (key, value) VALUES ('split', 'holdout')";
        store.conn.execute(sql, []).unwrap();
        assert_eq!(store.info().unwrap(), info(Some(1), Some("holdout")));
    }

    #[test]
    fn large_columns_are_only_read_on_demand() {
        let store = catalog();
        for n in 0..5 {
            let columns = Columns {
                bytecode: n == 1,
                abi: n == 2,
                sources: n == 3,
                decompilations: n == 4,
            };
            let [entry] = &entries(&store, columns, true)[..] else {
                panic!("one contract is verified");
            };
            let verified = entry.verified.as_ref().unwrap();
            assert_eq!(entry.bytecode.is_some(), n == 1);
            assert_eq!(verified.abi_json.is_some(), n == 2);
            assert_eq!(verified.sources_json.is_some(), n == 3);
            assert_eq!(entry.decompilations.is_some(), n == 4);
        }
    }

    #[test]
    fn a_damaged_bytecode_is_an_error_of_one_contract() {
        let store = catalog();
        let damaged = evm_re::keccak256_hex(&code(5));
        let other = zstd::stream::encode_all(&code(77)[..], 3).unwrap();
        let sql = "UPDATE bytecodes SET bytecode_zstd = ?1 WHERE codehash = ?2";
        store
            .conn
            .execute(sql, rusqlite::params![other, damaged])
            .unwrap();
        let count = |columns| {
            let (mut good, mut errors) = (0, Vec::new());
            store
                .for_each_contract(columns, false, |entry| {
                    match entry {
                        Ok(_) => good += 1,
                        Err(err) => errors.push(format!("{err:#}")),
                    }
                    Ok(ControlFlow::Continue(()))
                })
                .unwrap();
            (good, errors)
        };
        let (good, errors) = count(ALL);
        assert_eq!((good, errors.len()), (9, 1));
        assert!(errors[0].contains(&damaged), "{}", errors[0]);
        assert_eq!(count(Columns::default()), (10, Vec::new()));
    }

    #[test]
    fn a_row_that_does_not_fit_is_no_fault_of_the_database() {
        let store = catalog();
        let codehash = evm_re::keccak256_hex(&code(2));
        let verified = |abi: &str| VerifiedEntry {
            provider: "p".into(),
            contract_name: None,
            compiler: None,
            compiler_version: None,
            match_type: None,
            abi_json: Some(abi.into()),
            sources_json: Some("{}".into()),
        };
        let is_fault = |result: Result<bool>| {
            let err = result.context("some context").unwrap_err();
            AtlasStore::is_fault_of_database(&err)
        };
        assert!(!is_fault(store.put_verified(&codehash, &verified("{}"))));
        assert!(!is_fault(store.put_verified("0x00", &verified("[]"))));
        assert!(store.put_verified(&codehash, &verified("[]")).unwrap());
        store.conn.execute_batch("PRAGMA query_only = 1").unwrap();
        assert!(is_fault(store.put_verified(&codehash, &verified("[]"))));
    }

    #[test]
    fn it_ends_when_the_caller_has_enough() {
        let store = catalog();
        let mut seen = 0;
        store
            .for_each_contract(ALL, false, |_| {
                seen += 1;
                Ok(match seen {
                    3 => ControlFlow::Break(()),
                    _ => ControlFlow::Continue(()),
                })
            })
            .unwrap();
        assert_eq!(seen, 3);
        let error = store
            .for_each_contract(ALL, false, |_| anyhow::bail!("the disk is full"))
            .unwrap_err();
        assert_eq!(error.to_string(), "the disk is full");
    }
}
