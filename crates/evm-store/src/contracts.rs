//! The contracts of a catalog, one at a time.

use crate::{AtlasStore, chain_of_addresses, checked_bytecode};
use anyhow::Result;
use rusqlite::OptionalExtension;
use std::ops::ControlFlow;

/// Which of the large columns to read.
#[derive(Debug, Clone, Copy, Default)]
pub struct Columns {
    pub bytecode: bool,
    pub abi: bool,
    pub sources: bool,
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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressEntry {
    pub address: String,
    /// The block at which it had this code, if that is known.
    pub block_number: Option<u64>,
    /// Where the bytecode is from, such as `rpc`.
    pub source: String,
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

const CONTRACTS_SQL: &str = r#"
SELECT b.codehash, b.raw_len,
    a.address, a.block_number, a.source,
    CASE WHEN ?1 THEN b.bytecode_zstd END,
    gt.source_provider, gt.contract_name, gt.compiler, gt.compiler_version, gt.match_type,
    CASE WHEN ?2 THEN gt.abi_json END,
    CASE WHEN ?3 THEN gt.sources_json END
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
        } = columns;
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
            let entry = CatalogEntry {
                codehash: row.get(0)?,
                raw_len: row.get::<_, i64>(1)? as u64,
                address,
                bytecode: None,
                verified,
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
                let address = address.map(|n| format!("0x{n:040x}"));
                store
                    .upsert_bytecode(&code(n), address.as_deref(), Some(1), "test", None)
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
        };
        assert_eq!(of(0).address, Some(first));
        assert_eq!(of(1).address, None);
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
        for n in 0..4 {
            let columns = Columns {
                bytecode: n == 1,
                abi: n == 2,
                sources: n == 3,
            };
            let [entry] = &entries(&store, columns, true)[..] else {
                panic!("one contract is verified");
            };
            let verified = entry.verified.as_ref().unwrap();
            assert_eq!(entry.bytecode.is_some(), n == 1);
            assert_eq!(verified.abi_json.is_some(), n == 2);
            assert_eq!(verified.sources_json.is_some(), n == 3);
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
