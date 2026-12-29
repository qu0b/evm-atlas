//! What is left to do: the contracts that nobody has a source for yet.

use super::{Rollup, Sighting, TierCount, read_segments};
use crate::program::program_digest;
use crate::segment::{Address, Codehash, parse_address, parse_codehash};
use crate::verify::VerificationTier;
use crate::{AtlasStore, checked_bytecode};
use anyhow::Result;
use evm_re::proxy::ProxyKind;
use rusqlite::OptionalExtension;
use serde::Serialize;
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::path::PathBuf;

/// A contract that nobody has a source for, and all others that are the same program: their code only differs
/// in what the source does not decide, such as immutables and metadata, so one source proves them all.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnresolvedContract {
    /// The one whose code runs at the most addresses.
    pub codehash: String,
    /// How many contracts without a source are this program, with this one. Absent without a catalog.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contracts: Option<u64>,
    /// A contract that is this program and has a source already, which most likely proves these as well.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_of: Option<String>,
    /// How many addresses have the code of one of these contracts.
    pub addresses: u64,
    /// How many clones pass their calls on to one of these addresses.
    pub clones: u64,
    /// The first address with the code in `codehash`, and the block in which it got the code. Absent if all of
    /// them have other code by now.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_number: Option<u64>,
    /// Length of the code and number of its functions, if the catalog has it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub functions: Option<u64>,
}

/// See [`unresolved_in_segments`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Unresolved {
    pub chain_id: u64,
    /// All contracts without a source, except `clones`: together they are the last tier of a
    /// progress report.
    pub unresolved: TierCount,
    /// How many programs these are. Absent without a catalog: only the code tells which ones are the same.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub programs: Option<u64>,
    /// What the catalog knows to be a clone. Absent without a catalog: they are in `unresolved` then.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub clones: Option<Clones>,
    /// One for each program, the first of them.
    pub contracts: Vec<UnresolvedContract>,
}

/// What a catalog knows about the contracts in an index, by their position in `codehashes`.
#[derive(Default)]
struct KnownCodes {
    /// Each clone, and the address that it calls.
    clones: Vec<(u32, Address)>,
    /// Each other contract, and the digest of its program.
    programs: HashMap<u32, Codehash>,
}

/// Code that only passes each call on to one address: exact EIP-1167 clones, and accounts with an
/// EIP-7702 delegation. No compiler writes it and it has no functions, so no submission can be about it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Clones {
    pub unique_codehashes: u64,
    pub addresses: u64,
    /// How many of the addresses call a contract that is not in the index.
    pub of_unindexed: u64,
    /// The first of these contracts, those with the most clones first. Nothing else is known about them,
    /// not even if they have a source.
    pub unindexed: Vec<UnindexedContract>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnindexedContract {
    pub address: String,
    pub clones: u64,
}

impl Rollup {
    fn unresolved(
        mut self,
        chain_id: u64,
        catalog: Option<&KnownCodes>,
        limit: usize,
    ) -> Unresolved {
        self.compact();
        let mut first: Vec<Option<&Sighting>> = vec![None; self.codehashes.len()];
        for sighting in &self.sightings {
            let code = sighting.codehash as usize;
            self.codehashes[code].addresses += 1;
            // They are in the order of their addresses, which decides between equal ones.
            let age = |s: &Sighting| (Reverse(s.evidence), s.block);
            if first[code].is_none_or(|known| age(sighting) < age(known)) {
                first[code] = Some(sighting);
            }
        }

        let mut is_clone = vec![false; self.codehashes.len()];
        let mut called_by = vec![0; self.codehashes.len()];
        let mut unindexed: BTreeMap<Address, u64> = BTreeMap::new();
        for &(clone, target) in catalog.iter().flat_map(|known| &known.clones) {
            is_clone[clone as usize] = true;
            let state = &self.codehashes[clone as usize];
            match self.sightings.binary_search_by_key(&target, |s| s.address) {
                Ok(at) => called_by[self.sightings[at].codehash as usize] += state.addresses,
                Err(_) if state.tier == VerificationTier::Unresolved && state.addresses > 0 => {
                    *unindexed.entry(target).or_default() += state.addresses;
                }
                Err(_) => {}
            }
        }

        let count = |codes: &[usize]| TierCount {
            unique_codehashes: codes.len() as u64,
            addresses: codes.iter().map(|&c| self.codehashes[c].addresses).sum(),
        };
        let (left_out, open): (Vec<usize>, Vec<usize>) = (0..self.codehashes.len())
            .filter(|&code| self.codehashes[code].tier == VerificationTier::Unresolved)
            .partition(|&code| is_clone[code]);
        let (unresolved, left_out) = (count(&open), count(&left_out));

        // The code that runs at the most addresses first, of each program and of all.
        let uses = |code: usize| self.codehashes[code].addresses + called_by[code];
        let rank = |code: usize| (Reverse(uses(code)), self.codehashes[code].codehash);
        // A contract that the catalog does not know is a program of its own.
        let program = |code: usize| {
            let known = catalog.and_then(|known| known.programs.get(&(code as u32)));
            known.copied().unwrap_or(self.codehashes[code].codehash)
        };
        let mut programs: HashMap<Codehash, Vec<usize>> = HashMap::new();
        for code in open {
            programs.entry(program(code)).or_default().push(code);
        }
        let mut sources: HashMap<Codehash, Codehash> = HashMap::new();
        for (code, state) in self.codehashes.iter().enumerate() {
            // Less than that proves nothing about the code.
            let is_proven = state.tier.rank() >= VerificationTier::BytecodeExecMatch.rank();
            if is_proven && programs.contains_key(&program(code)) {
                let source = sources.entry(program(code)).or_insert(state.codehash);
                *source = state.codehash.min(*source);
            }
        }
        let program_count = programs.len() as u64;
        let mut programs: Vec<_> = programs.into_iter().collect();
        for (_, codes) in &mut programs {
            codes.sort_unstable_by_key(|&code| rank(code));
        }
        programs.sort_by_cached_key(|(_, codes)| {
            let uses: u64 = codes.iter().map(|&code| uses(code)).sum();
            (Reverse(uses), rank(codes[0]))
        });
        let contracts = programs.iter().take(limit).map(|(program, codes)| {
            let first = first[codes[0]];
            UnresolvedContract {
                codehash: format!("0x{}", hex::encode(self.codehashes[codes[0]].codehash)),
                contracts: catalog.map(|_| codes.len() as u64),
                source_of: (sources.get(program)).map(|c| format!("0x{}", hex::encode(c))),
                addresses: count(codes).addresses,
                clones: codes.iter().map(|&code| called_by[code]).sum(),
                address: first.map(|s| format!("0x{}", hex::encode(s.address))),
                block_number: first.and_then(Sighting::block_number),
                bytes: None,
                functions: None,
            }
        });
        let of_unindexed = unindexed.values().sum();
        let mut unindexed: Vec<(Address, u64)> = unindexed.into_iter().collect();
        unindexed.sort_by_key(|&(_, clones)| Reverse(clones));
        let unindexed = unindexed.into_iter().take(limit);
        Unresolved {
            chain_id,
            unresolved,
            programs: catalog.map(|_| program_count),
            clones: catalog.map(|_| Clones {
                unique_codehashes: left_out.unique_codehashes,
                addresses: left_out.addresses,
                of_unindexed,
                unindexed: unindexed
                    .map(|(address, clones)| UnindexedContract {
                        address: format!("0x{}", hex::encode(address)),
                        clones,
                    })
                    .collect(),
            }),
            contracts: contracts.collect(),
        }
    }
}

/// List the contracts that nobody has a source for, those whose code runs at the most addresses first,
/// at most `limit` in each list. The segments are read like those of [`super::rollup_segments`].
///
/// They do not say what the code is, but `catalog` does. The clones that it knows are left out, and
/// count for the contract that they call instead. Without a catalog they come first: on mainnet, most
/// addresses without a source have the code of a clone. And contracts that are the same program are one
/// entry, because a factory gives each of its contracts other immutables, and so another hash.
pub fn unresolved_in_segments(
    indexed_inputs: &[PathBuf],
    sourcify_inputs: &[PathBuf],
    submission_inputs: &[PathBuf],
    chain_id: u64,
    catalog: Option<&AtlasStore>,
    limit: usize,
) -> Result<Unresolved> {
    let (rollup, _) = read_segments(indexed_inputs, sourcify_inputs, submission_inputs, chain_id)?;
    let Some(catalog) = catalog else {
        return Ok(rollup.unresolved(chain_id, None, limit));
    };
    let mut known = KnownCodes::default();
    catalog.visit_clones(|codehash, target| {
        let id = rollup.codehash_ids.get(&codehash);
        known.clones.extend(id.map(|&id| (id, target)));
    })?;
    catalog.visit_programs(
        |codehash| rollup.codehash_ids.get(codehash).copied(),
        |id, program| {
            known.programs.insert(id, program);
        },
    )?;
    let mut unresolved = rollup.unresolved(chain_id, Some(&known), limit);
    for contract in &mut unresolved.contracts {
        if let Some((bytes, functions)) = catalog.size_of(&contract.codehash)? {
            (contract.bytes, contract.functions) = (Some(bytes), Some(functions));
        }
    }
    Ok(unresolved)
}

impl AtlasStore {
    /// Every contract that only passes its calls on to one address, with this address.
    fn visit_clones(&self, mut visit: impl FnMut(Codehash, Address)) -> Result<()> {
        let mut stmt = self.conn.prepare(
            "SELECT codehash, proxy_static_addr FROM bytecodes \
             WHERE proxy_kind = ?1 AND proxy_static_addr IS NOT NULL",
        )?;
        for kind in [ProxyKind::Eip1167MinimalProxy, ProxyKind::Eip7702Delegation] {
            let mut rows = stmt.query([serde_json::to_value(kind)?.as_str()])?;
            while let Some(row) = rows.next()? {
                visit(
                    parse_codehash(row.get_ref(0)?.as_str()?)?,
                    parse_address(row.get_ref(1)?.as_str()?)?,
                );
            }
        }
        Ok(())
    }

    /// The digest of the program of each contract that has a number in `ids`.
    fn visit_programs(
        &self,
        ids: impl Fn(&Codehash) -> Option<u32>,
        mut visit: impl FnMut(u32, Codehash),
    ) -> Result<()> {
        let mut stmt = (self.conn).prepare("SELECT codehash, bytecode_zstd FROM bytecodes")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let codehash = row.get_ref(0)?.as_str()?;
            let Some(id) = ids(&parse_codehash(codehash)?) else {
                continue;
            };
            let code = checked_bytecode(codehash, row.get_ref(1)?.as_blob()?)?;
            if let Some(program) = program_digest(&code) {
                visit(id, program);
            }
        }
        Ok(())
    }

    /// Length of the code and number of its functions.
    fn size_of(&self, codehash: &str) -> Result<Option<(u64, u64)>> {
        let sql = "SELECT raw_len, selector_count FROM bytecodes WHERE codehash = ?1";
        let row = self.conn.query_row(sql, [codehash], |row| {
            Ok((row.get::<_, u32>(0)?.into(), row.get::<_, u32>(1)?.into()))
        });
        Ok(row.optional()?)
    }
}

/// The list as a table for a terminal.
pub fn render_unresolved(list: &Unresolved) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} contracts without a source, at {} addresses (chain_id={})",
        list.unresolved.unique_codehashes, list.unresolved.addresses, list.chain_id
    );
    let _ = match &list.clones {
        None => writeln!(
            out,
            "Clones are among them, and no submission can be about those. --db tells them apart, and which \
             contracts are the same program"
        ),
        Some(clones) => writeln!(
            out,
            "Left out: {} clones that the catalog knows, at {} addresses. No submission can be about \
             them, so they count for what they call, which is not in the index for {}",
            clones.unique_codehashes, clones.addresses, clones.of_unindexed
        ),
    };
    if let Some(programs) = list.programs {
        let _ = writeln!(
            out,
            "The contracts are {programs} programs, and each line is one: where only immutables and metadata \
             differ, one source proves them all, and `verify-submission --siblings-out` finds them"
        );
    }
    let _ = writeln!(
        out,
        "\n{:>9} {:>10} {:>10} {:>7} {:>9}  {:<66}  {:<42} {:>10}",
        "contracts",
        "addresses",
        "clones",
        "bytes",
        "functions",
        "codehash",
        "first address",
        "in block"
    );
    let shown = |number: Option<u64>| number.map_or("-".into(), |n| n.to_string());
    for contract in &list.contracts {
        let _ = writeln!(
            out,
            "{:>9} {:>10} {:>10} {:>7} {:>9}  {}  {:<42} {:>10}",
            shown(contract.contracts),
            contract.addresses,
            contract.clones,
            shown(contract.bytes),
            shown(contract.functions),
            contract.codehash,
            contract.address.as_deref().unwrap_or("-"),
            shown(contract.block_number),
        );
        if let Some(source) = &contract.source_of {
            let _ = writeln!(
                out,
                "{:>9} most likely proven by the source of {source}",
                ""
            );
        }
    }
    let unindexed = list.clones.iter().flat_map(|clones| &clones.unindexed);
    for (i, contract) in unindexed.enumerate() {
        if i == 0 {
            let _ = writeln!(
                out,
                "\nCalled by clones, but not in the index, so it is not known if they have a source:\n\
                 {:>10}  address",
                "clones"
            );
        }
        let _ = writeln!(out, "{:>10}  {}", contract.clones, contract.address);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::Evidence;
    use super::*;
    use crate::verify::keccak256_hex;
    use std::collections::{BTreeMap, BTreeSet};

    /// From `(address, block, code)` rows. Contracts with a code in `covered` have a source.
    fn rollup_of(rows: &[(u8, Option<u64>, u8)], covered: &[u8]) -> Rollup {
        let mut rollup = Rollup::new();
        for &(address, block, code) in rows {
            let id = rollup.see_codehash([code; 32]);
            let evidence = Evidence::indexed(block);
            rollup.see_address([address; 20], evidence, block, id, "xatu");
            if covered.contains(&code) {
                rollup.codehashes[id as usize].tier = VerificationTier::SourcifyRef;
            }
        }
        rollup
    }

    /// `clones` are `(code, address that it calls)`, and `programs` are `(code, program)`.
    fn list(
        rollup: Rollup,
        clones: &[(u8, u8)],
        programs: &[(u8, u8)],
        limit: usize,
    ) -> Unresolved {
        let id = |code: u8| rollup.codehash_ids.get(&[code; 32]).copied();
        let clones = clones
            .iter()
            .filter_map(|&(code, to)| Some((id(code)?, [to; 20])));
        let programs = programs
            .iter()
            .filter_map(|&(code, program)| Some((id(code)?, [program; 32])));
        let known = KnownCodes {
            clones: clones.collect(),
            programs: programs.collect(),
        };
        rollup.unresolved(1, Some(&known), limit)
    }

    fn row(
        code: u8,
        [addresses, clones]: [u64; 2],
        first: Option<(u8, Option<u64>)>,
    ) -> UnresolvedContract {
        UnresolvedContract {
            codehash: format!("0x{}", hex::encode([code; 32])),
            contracts: Some(1),
            source_of: None,
            addresses,
            clones,
            address: first.map(|(address, _)| format!("0x{}", hex::encode([address; 20]))),
            block_number: first.and_then(|(_, block)| block),
            bytes: None,
            functions: None,
        }
    }

    fn unindexed(address: u8, clones: u64) -> UnindexedContract {
        UnindexedContract {
            address: format!("0x{}", hex::encode([address; 20])),
            clones,
        }
    }

    fn total(unique_codehashes: u64, addresses: u64) -> TierCount {
        TierCount {
            unique_codehashes,
            addresses,
        }
    }

    #[test]
    fn a_clone_counts_for_the_contract_that_it_calls() {
        // Codes 4, 5 and 6 are clones: of 1, of 3, which has a source, and of an unknown address. So are
        // 7 and 8, of 2 and of the unknown address, but somebody has a source for them.
        let rows = [
            (1, Some(5), 1),
            (2, Some(6), 2),
            (3, Some(4), 2),
            (4, Some(1), 3),
            (11, Some(7), 4),
            (12, Some(8), 4),
            (13, None, 4),
            (14, Some(9), 5),
            (15, Some(9), 6),
            (16, Some(9), 6),
            (17, Some(9), 7),
            (18, Some(9), 8),
        ];
        let clones = [(4, 1), (5, 4), (6, 99), (7, 2), (8, 99)];
        let known = list(rollup_of(&rows, &[3, 7, 8]), &clones, &[], 25);
        let expected = [
            row(1, [1, 3], Some((1, Some(5)))),
            row(2, [2, 1], Some((3, Some(4)))),
        ];
        assert_eq!(known.contracts, expected);
        assert_eq!((known.unresolved, known.programs), (total(2, 3), Some(2)));
        let clones = Clones {
            unique_codehashes: 3,
            addresses: 6,
            of_unindexed: 2,
            unindexed: vec![unindexed(99, 2)],
        };
        assert_eq!(known.clones, Some(clones));

        // Nobody says which ones are clones or the same program. That is something else than a catalog
        // without any.
        let unknown = rollup_of(&rows, &[3, 7, 8]).unresolved(1, None, 1);
        let expected = UnresolvedContract {
            contracts: None,
            ..row(4, [3, 0], Some((11, Some(7))))
        };
        assert_eq!(unknown.contracts, [expected]);
        assert_eq!((unknown.unresolved, unknown.clones), (total(5, 9), None));
        assert_eq!(unknown.programs, None);
    }

    /// A factory gives each contract other immutables. Alone, none of them would be worth a source.
    #[test]
    fn contracts_that_are_the_same_program_are_one_entry() {
        // Codes 1 to 4 are one program and 5 to 7 another one. Code 8 is alone, at the most addresses.
        let rows = [
            (1, Some(9), 1),
            (2, Some(8), 2),
            (3, Some(7), 2),
            (4, Some(6), 3),
            (5, Some(5), 4),
            (6, Some(4), 5),
            (7, Some(3), 6),
            (8, Some(2), 7),
            (9, Some(1), 8),
            (10, Some(1), 8),
            (11, Some(1), 8),
            (12, Some(1), 9),
            (13, Some(1), 9),
            (14, Some(9), 2),
        ];
        let programs = [
            (1, 50),
            (2, 50),
            (3, 50),
            (4, 50),
            (5, 60),
            (6, 60),
            (7, 60),
            (8, 70),
        ];
        // Code 9 is a clone of the contract at address 7, which is code 6.
        let list = |covered: &[u8]| list(rollup_of(&rows, covered), &[(9, 7)], &programs, 25);
        let program = |code, contracts, uses, first: (u8, u64)| UnresolvedContract {
            contracts: Some(contracts),
            ..row(code, uses, Some((first.0, Some(first.1))))
        };
        let all = list(&[]);
        let expected = [
            // Each entry is the contract of the program that is used the most.
            program(2, 4, [6, 0], (3, 7)),
            program(6, 3, [3, 2], (7, 3)),
            program(8, 1, [3, 0], (9, 1)),
        ];
        assert_eq!(all.contracts, expected);
        assert_eq!((all.unresolved, all.programs), (total(8, 12), Some(3)));

        // Somebody has a source for codes 3 and 4, and it most likely is the one of 1 and 2.
        let some = list(&[4, 3]);
        let expected = [
            program(6, 3, [3, 2], (7, 3)),
            UnresolvedContract {
                source_of: Some(row(3, [0, 0], None).codehash),
                ..program(2, 2, [4, 0], (3, 7))
            },
            program(8, 1, [3, 0], (9, 1)),
        ];
        assert_eq!(some.contracts, expected);
        let text = render_unresolved(&some);
        assert_eq!((some.unresolved, some.programs), (total(6, 10), Some(3)));
        let source = format!("most likely proven by the source of 0x{}", "03".repeat(32));
        assert_eq!(
            text.lines().filter(|line| line.trim() == source).count(),
            1,
            "{text}"
        );
        assert!(text.contains("The contracts are 3 programs"), "{text}");
    }

    /// A candidate has functions in common with the contract, which proves nothing about its source.
    #[test]
    fn only_a_proven_source_counts_for_the_other_contracts() {
        let tiers = [
            (VerificationTier::CandidateCompiled, false),
            (VerificationTier::RevmEquivalent, false),
            (VerificationTier::BytecodeExecMatch, true),
            (VerificationTier::BytecodeExact, true),
            (VerificationTier::SourcifyRef, true),
        ];
        for (tier, counts) in tiers {
            let mut rollup = rollup_of(&[(1, Some(5), 1), (2, Some(6), 2)], &[]);
            let id = rollup.codehash_ids[&[1; 32]];
            rollup.codehashes[id as usize].tier = tier;
            let list = list(rollup, &[], &[(1, 50), (2, 50)], 25);
            let source = counts.then(|| row(1, [0, 0], None).codehash);
            assert_eq!(list.contracts[0].source_of, source, "{tier:?}");
            assert_eq!(list.contracts[0].contracts, Some(1), "{tier:?}");
        }
    }

    #[test]
    fn code_that_no_address_has_any_more_comes_last() {
        let late = Some(6 << 32 | 7);
        let rows = [(1, Some(5), 1), (1, late, 2), (2, None, 3)];
        let expected = [
            row(2, [1, 0], Some((1, late))),
            row(3, [1, 0], Some((2, None))),
            row(1, [0, 0], None),
        ];
        assert_eq!(
            list(rollup_of(&rows, &[]), &[], &[], 25).contracts,
            expected
        );
    }

    /// Against the obvious way to do this, a table with the newest row of each address.
    #[test]
    fn random_indexes_give_what_a_table_gives() {
        let mut seed = 7u64;
        let mut random = move |below: u64| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) % below
        };
        for _ in 0..300 {
            let mut rows: Vec<(u8, Option<u64>, u8)> = (0..=random(150))
                .map(|_| {
                    let block = (random(4) > 0).then(|| random(6));
                    (random(40) as u8, block, random(12) as u8)
                })
                .collect();
            let covered: Vec<u8> = (0..12).filter(|_| random(4) == 0).collect();
            let mut clones = BTreeMap::new();
            // Some contracts are not in the catalog. Programs have other numbers than codes.
            let mut programs = BTreeMap::new();
            for code in 0..12 {
                if random(3) == 0 {
                    clones.insert(code, random(60) as u8);
                }
                if random(5) > 0 {
                    programs.insert(code, 100 + random(6) as u8);
                }
            }

            let mut table = BTreeMap::new();
            for &(address, block, code) in &rows {
                let newest = table.entry(address).or_insert((block, code));
                *newest = (*newest).max((block, code));
            }
            let addresses = |code: u8| table.values().filter(|(_, c)| *c == code).count() as u64;
            let called_by = |code: u8| -> u64 {
                let calls = |target: &u8| table.get(target).is_some_and(|(_, c)| *c == code);
                let callers = clones.iter().filter(|(_, target)| calls(target));
                callers.map(|(&clone, _)| addresses(clone)).sum()
            };
            let codes: BTreeSet<u8> = rows.iter().map(|(_, _, code)| *code).collect();
            let program = |code: u8| programs.get(&code).copied().unwrap_or(code);
            let is_open = |code: &&u8| !covered.contains(code) && !clones.contains_key(code);
            let open: Vec<u8> = codes.iter().filter(is_open).copied().collect();
            let mut expected: Vec<UnresolvedContract> = (0..=u8::MAX)
                .filter_map(|number| {
                    let same = |code: &u8| program(*code) == number;
                    let same_open: Vec<u8> = open.iter().copied().filter(same).collect();
                    // Of equal ones, `max_by_key` takes the last one.
                    let uses = |code: &u8| addresses(*code) + called_by(*code);
                    let code = same_open.iter().copied().rev().max_by_key(uses)?;
                    let first = table
                        .iter()
                        .filter(|(_, (_, c))| *c == code)
                        .min_by_key(|(address, (block, _))| (block.is_none(), *block, **address));
                    let first = first.map(|(&address, &(block, _))| (address, block));
                    let sum = |count: &dyn Fn(u8) -> u64| same_open.iter().map(|&c| count(c)).sum();
                    let known = codes
                        .iter()
                        .find(|&code| same(code) && covered.contains(code));
                    Some(UnresolvedContract {
                        contracts: Some(same_open.len() as u64),
                        source_of: known.map(|&code| row(code, [0, 0], None).codehash),
                        ..row(code, [sum(&addresses), sum(&called_by)], first)
                    })
                })
                .collect();
            let uses = |code: &str| {
                let code = hex::decode(&code[2..]).unwrap()[0];
                addresses(code) + called_by(code)
            };
            expected.sort_by_key(|c| {
                let all = c.addresses + c.clones;
                (Reverse(all), Reverse(uses(&c.codehash)), c.codehash.clone())
            });

            let pairs: Vec<(u8, u8)> = clones.iter().map(|(&a, &b)| (a, b)).collect();
            let programs: Vec<(u8, u8)> = programs.iter().map(|(&a, &b)| (a, b)).collect();
            let found = list(rollup_of(&rows, &covered), &pairs, &programs, usize::MAX);
            assert_eq!(found.contracts, expected);
            assert_eq!(found.programs, Some(expected.len() as u64));
            let listed: u64 = found.contracts.iter().filter_map(|c| c.contracts).sum();
            assert_eq!(listed, found.unresolved.unique_codehashes);
            // Together they are what a report calls unresolved.
            let report = rollup_of(&rows, &covered).finish(1).tiers.unresolved;
            let (open, left_out) = (&found.unresolved, found.clones.as_ref().unwrap());
            assert_eq!(
                (
                    open.unique_codehashes + left_out.unique_codehashes,
                    open.addresses + left_out.addresses
                ),
                (report.unique_codehashes, report.addresses)
            );
            let mut outside: BTreeMap<u8, u64> = BTreeMap::new();
            for &(clone, to) in &pairs {
                if addresses(clone) > 0 && !covered.contains(&clone) && !table.contains_key(&to) {
                    *outside.entry(to).or_default() += addresses(clone);
                }
            }
            assert_eq!(left_out.of_unindexed, outside.values().sum::<u64>());
            let mut outside: Vec<UnindexedContract> = outside
                .into_iter()
                .map(|(address, clones)| unindexed(address, clones))
                .collect();
            outside.sort_by_key(|c| Reverse(c.clones));
            assert_eq!(left_out.unindexed, outside);

            rows.reverse();
            let limit = random(12) as usize;
            let again = list(rollup_of(&rows, &covered), &pairs, &programs, limit);
            assert_eq!(again.contracts, expected[..limit.min(expected.len())]);
            let outside = &outside[..limit.min(outside.len())];
            assert_eq!(again.clones.unwrap().unindexed, outside);
            assert_eq!(again.unresolved, found.unresolved);
            assert_eq!(again.programs, found.programs);
        }
    }

    #[test]
    fn a_damaged_code_is_an_error_and_no_other_program() {
        let mut store = AtlasStore::open_in_memory().unwrap();
        let code = |number: u8| [0x60, number, 0x50, 0];
        store
            .upsert_bytecode(&code(1), None, None, "rpc", None)
            .unwrap();
        let other = zstd::encode_all(&code(2)[..], 1).unwrap();
        let sql = "UPDATE bytecodes SET bytecode_zstd = ?1";
        assert_eq!(store.conn.execute(sql, [other]).unwrap(), 1);
        let read = |id| store.visit_programs(|_| id, |_, _| {});
        let error = format!("{:#}", read(Some(0)).unwrap_err());
        assert!(error.contains(&keccak256_hex(&code(1))), "{error}");
        // Nobody asks for a contract outside of the index.
        read(None).unwrap();
    }

    #[test]
    fn a_catalog_tells_clones_from_code_that_looks_like_one() {
        let target = "be".repeat(20);
        let clone = format!("363d3d373d3d3d363d73{target}5af43d82803e903d91602b57fd5bf3");
        let codes = [
            clone.clone(),
            format!("ef0100{target}"),
            // One byte more, or another instruction in it, and somebody can have a source for it.
            format!("{clone}00"),
            clone.replace("5af4", "5af2"),
            "60003560e01c63a9059cbb14601057005b00".into(),
        ]
        .map(|code| hex::decode(code).unwrap());
        let mut store = AtlasStore::open_in_memory().unwrap();
        for code in &codes {
            store
                .upsert_bytecode(code, None, None, "rpc", None)
                .unwrap();
        }
        let mut clones = Vec::new();
        store
            .visit_clones(|codehash, target| clones.push((codehash, target)))
            .unwrap();
        let of = |code: &[u8]| parse_codehash(&keccak256_hex(code)).unwrap();
        assert_eq!(clones, [&codes[0], &codes[1]].map(|c| (of(c), [0xbe; 20])));

        assert_eq!(
            store.size_of(&keccak256_hex(&codes[4])).unwrap(),
            Some((18, 1))
        );
        assert_eq!(store.size_of(&keccak256_hex(b"unknown")).unwrap(), None);
    }
}
