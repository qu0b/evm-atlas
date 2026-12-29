//! Contracts that nobody has a source for, though another contract with the same code has one.
//!
//! A factory gives each contract other immutables, and every value gives the code another hash. Somebody
//! verified a few of these contracts, and the others look like open work, although the same source proves
//! them. Here the codes are compared without what the source does not decide: the metadata at the end, and
//! the operands that can be immutables.
//!
//! This is a hint. A constant of 32 bytes looks like an immutable, and only a compilation tells them apart:
//! see [`verify_submission_and_siblings`](crate::verify::verify_submission_and_siblings).

use crate::similar::KnownContract;
use crate::verify::has_immutables;
use crate::{AtlasStore, checked_bytecode};
use anyhow::Result;
use evm_re::opcode::decode_first;
use rusqlite::Row;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

/// solc writes an immutable as the operand of this instruction, and zeros until its value is known.
const PUSH32: u8 = 0x7f;

/// The digest of a code without its metadata and, if `has_immutables`, without the operands of `PUSH32`. None
/// if there is no code to run.
pub(crate) fn code_digest(runtime: &[u8], has_immutables: bool) -> Option<String> {
    let mut code = evm_re::split_executable(runtime).0.to_vec();
    let mut at = 0;
    while has_immutables && let Some(opcode) = code.get(at..).and_then(decode_first) {
        // The last operand can be cut off.
        let end = code.len().min(at + 1 + usize::from(opcode.immediate_len));
        if opcode.byte == PUSH32 {
            code[at + 1..end].fill(0);
        }
        at = end;
    }
    (!code.is_empty()).then(|| evm_re::keccak256_hex(&code))
}

/// The release of the compiler that the metadata of a code names, such as `0.8.28`.
pub(crate) fn compiler_version(runtime: &[u8]) -> Option<String> {
    evm_re::split_executable(runtime).1?.compiler_version
}

/// The contracts without a source that have the code of one that has a source.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SameCode {
    /// How many contracts of the catalog have no source.
    pub without_source: usize,
    /// How many of them have the code of one that has a source.
    pub have_one: usize,
    /// The one with the most contracts comes first, because its source proves the most.
    pub sources: Vec<SourceOfMany>,
    /// How many are not in `sources`, because of the limit.
    pub more_sources: usize,
}

/// A contract with a source, and those without one that have its code.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SourceOfMany {
    #[serde(flatten)]
    pub known: KnownContract,
    /// In the order of their codehashes.
    pub contracts: Vec<ContractWithoutSource>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ContractWithoutSource {
    pub codehash: String,
    /// The one that was added first.
    pub address: Option<String>,
    /// What its metadata names. If the source was verified with another release, this is the one to compile it
    /// with.
    pub compiler_version: Option<String>,
}

impl AtlasStore {
    /// Find the contracts without a source that have the code of one that has a source, for up to `limit`
    /// sources.
    pub fn same_code(&self, limit: usize) -> Result<SameCode> {
        // The first contract with each code, whether its compiler has immutables, and the others.
        let mut known: HashMap<(String, bool), (String, Vec<ContractWithoutSource>)> =
            HashMap::new();
        // Most of the others are not as long as any of these, which is the fastest thing to find out.
        let len = |code: &[u8]| evm_re::split_executable(code).0.len();
        let mut lens = HashSet::new();
        self.each_code(
            "SELECT v.codehash, b.bytecode_zstd, v.compiler, v.compiler_version \
             FROM verified_ground_truth v JOIN bytecodes b ON b.codehash = v.codehash ORDER BY v.codehash",
            |codehash, code, row| {
                let (compiler, version): (Option<String>, Option<String>) = (row.get(2)?, row.get(3)?);
                let has_immutables = has_immutables(compiler.as_deref(), version.as_deref());
                if let Some(digest) = code_digest(code, has_immutables) {
                    let first = known.entry((digest, has_immutables));
                    first.or_insert_with(|| (codehash, Vec::new()));
                    lens.insert(len(code));
                }
                Ok(())
            },
        )?;
        let mut without_source = 0;
        self.each_code(
            "SELECT b.codehash, b.bytecode_zstd, \
             (SELECT address FROM addresses a WHERE a.codehash = b.codehash ORDER BY rowid LIMIT 1) \
             FROM bytecodes b WHERE NOT EXISTS \
             (SELECT 1 FROM verified_ground_truth v WHERE v.codehash = b.codehash) ORDER BY b.codehash",
            |codehash, code, row| {
                without_source += 1;
                if !lens.contains(&len(code)) {
                    return Ok(());
                }
                // The same numbers are the better sign.
                for has_immutables in [false, true] {
                    let digest = code_digest(code, has_immutables);
                    let same = digest.and_then(|digest| known.get_mut(&(digest, has_immutables)));
                    if let Some((_, contracts)) = same {
                        contracts.push(ContractWithoutSource {
                            codehash,
                            address: row.get(2)?,
                            compiler_version: compiler_version(code),
                        });
                        break;
                    }
                }
                Ok(())
            },
        )?;
        let mut found: Vec<_> = known.into_values().collect();
        found.retain(|(_, contracts)| !contracts.is_empty());
        found.sort_by(|(a, of_a), (b, of_b)| of_b.len().cmp(&of_a.len()).then(a.cmp(b)));
        let have_one = found.iter().map(|(_, contracts)| contracts.len()).sum();
        let more_sources = found.len().saturating_sub(limit);
        found.truncate(limit);
        let sources = found.into_iter().map(|(codehash, contracts)| {
            let known = self.known_contract(&codehash)?.unwrap_or_default();
            Ok(SourceOfMany { known, contracts })
        });
        Ok(SameCode {
            without_source,
            have_one,
            sources: sources.collect::<Result<_>>()?,
            more_sources,
        })
    }

    /// Pass each code that a query returns to `visit`. Its first two columns are the codehash and the
    /// compressed code.
    fn each_code(
        &self,
        sql: &str,
        mut visit: impl FnMut(String, &[u8], &Row) -> Result<()>,
    ) -> Result<()> {
        let mut statement = self.conn.prepare(sql)?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let codehash: String = row.get(0)?;
            let code = checked_bytecode(&codehash, &row.get::<_, Vec<u8>>(1)?)?;
            visit(codehash, &code, row)?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "same_code_tests.rs"]
mod tests;
