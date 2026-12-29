//! What is left to do: the contracts that nobody has a source for yet.

use super::{Rollup, Sighting, TierCount, read_segments};
use crate::AtlasStore;
use crate::segment::{Address, Codehash, parse_address, parse_codehash};
use crate::verify::VerificationTier;
use anyhow::Result;
use evm_re::proxy::ProxyKind;
use rusqlite::OptionalExtension;
use serde::Serialize;
use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::PathBuf;

/// A contract that nobody has a source for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnresolvedContract {
    pub codehash: String,
    /// How many addresses have this code.
    pub addresses: u64,
    /// How many clones pass their calls on to one of these addresses.
    pub clones: u64,
    /// The first of the addresses, and the block in which it got the code. Absent if all of them have
    /// other code by now.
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
    /// progress report. `contracts` lists the first of them.
    pub unresolved: TierCount,
    /// What the catalog knows to be a clone. Absent without a catalog: they are in `unresolved` then.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub clones: Option<Clones>,
    pub contracts: Vec<UnresolvedContract>,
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
    /// `clones` has the position of each clone in `codehashes`, and the address that it calls.
    fn unresolved(
        mut self,
        chain_id: u64,
        clones: Option<&[(u32, Address)]>,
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
        for &(clone, target) in clones.unwrap_or_default() {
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
        let (left_out, mut open): (Vec<usize>, Vec<usize>) = (0..self.codehashes.len())
            .filter(|&code| self.codehashes[code].tier == VerificationTier::Unresolved)
            .partition(|&code| is_clone[code]);
        let (unresolved, left_out) = (count(&open), count(&left_out));
        open.sort_unstable_by_key(|&code| {
            let state = &self.codehashes[code];
            (Reverse(state.addresses + called_by[code]), state.codehash)
        });
        let contracts = open.into_iter().take(limit).map(|code| UnresolvedContract {
            codehash: format!("0x{}", hex::encode(self.codehashes[code].codehash)),
            addresses: self.codehashes[code].addresses,
            clones: called_by[code],
            address: first[code].map(|s| format!("0x{}", hex::encode(s.address))),
            block_number: first[code].and_then(Sighting::block_number),
            bytes: None,
            functions: None,
        });
        let of_unindexed = unindexed.values().sum();
        let mut unindexed: Vec<(Address, u64)> = unindexed.into_iter().collect();
        unindexed.sort_by_key(|&(_, clones)| Reverse(clones));
        let unindexed = unindexed.into_iter().take(limit);
        Unresolved {
            chain_id,
            unresolved,
            clones: clones.map(|_| Clones {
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
/// addresses without a source have the code of a clone.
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
    let mut clones = Vec::new();
    catalog.visit_clones(|codehash, target| {
        let known = rollup.codehash_ids.get(&codehash);
        clones.extend(known.map(|&id| (id, target)));
    })?;
    let mut unresolved = rollup.unresolved(chain_id, Some(&clones), limit);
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
            "Clones are among them, and no submission can be about those. --db tells them apart"
        ),
        Some(clones) => writeln!(
            out,
            "Left out: {} clones that the catalog knows, at {} addresses. No submission can be about \
             them, so they count for what they call, which is not in the index for {}",
            clones.unique_codehashes, clones.addresses, clones.of_unindexed
        ),
    };
    let _ = writeln!(
        out,
        "\n{:>10} {:>10} {:>7} {:>9}  {:<66}  {:<42} {:>10}",
        "addresses", "clones", "bytes", "functions", "codehash", "first address", "in block"
    );
    let shown = |number: Option<u64>| number.map_or("-".into(), |n| n.to_string());
    for contract in &list.contracts {
        let _ = writeln!(
            out,
            "{:>10} {:>10} {:>7} {:>9}  {}  {:<42} {:>10}",
            contract.addresses,
            contract.clones,
            shown(contract.bytes),
            shown(contract.functions),
            contract.codehash,
            contract.address.as_deref().unwrap_or("-"),
            shown(contract.block_number),
        );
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

    /// `(code, address that it calls)`.
    fn list(rollup: Rollup, clones: &[(u8, u8)], limit: usize) -> Unresolved {
        let clones: Vec<(u32, Address)> = clones
            .iter()
            .filter_map(|&(code, target)| {
                Some((*rollup.codehash_ids.get(&[code; 32])?, [target; 20]))
            })
            .collect();
        rollup.unresolved(1, Some(&clones), limit)
    }

    fn row(
        code: u8,
        [addresses, clones]: [u64; 2],
        first: Option<(u8, Option<u64>)>,
    ) -> UnresolvedContract {
        UnresolvedContract {
            codehash: format!("0x{}", hex::encode([code; 32])),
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
        let known = list(rollup_of(&rows, &[3, 7, 8]), &clones, 25);
        let expected = [
            row(1, [1, 3], Some((1, Some(5)))),
            row(2, [2, 1], Some((3, Some(4)))),
        ];
        assert_eq!(known.contracts, expected);
        assert_eq!(known.unresolved, total(2, 3));
        let clones = Clones {
            unique_codehashes: 3,
            addresses: 6,
            of_unindexed: 2,
            unindexed: vec![unindexed(99, 2)],
        };
        assert_eq!(known.clones, Some(clones));

        // Nobody says which ones are clones. That is something else than a catalog without any.
        let unknown = rollup_of(&rows, &[3, 7, 8]).unresolved(1, None, 1);
        assert_eq!(unknown.contracts, [row(4, [3, 0], Some((11, Some(7))))]);
        assert_eq!((unknown.unresolved, unknown.clones), (total(5, 9), None));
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
        assert_eq!(list(rollup_of(&rows, &[]), &[], 25).contracts, expected);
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
            for code in 0..12 {
                if random(3) == 0 {
                    clones.insert(code, random(60) as u8);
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
            let mut expected: Vec<UnresolvedContract> = codes
                .iter()
                .filter(|code| !covered.contains(code) && !clones.contains_key(code))
                .map(|&code| {
                    let first = table
                        .iter()
                        .filter(|(_, (_, c))| *c == code)
                        .min_by_key(|(address, (block, _))| (block.is_none(), *block, **address));
                    let first = first.map(|(&address, &(block, _))| (address, block));
                    row(code, [addresses(code), called_by(code)], first)
                })
                .collect();
            expected.sort_by_key(|c| Reverse(c.addresses + c.clones));

            let pairs: Vec<(u8, u8)> = clones.iter().map(|(&a, &b)| (a, b)).collect();
            let found = list(rollup_of(&rows, &covered), &pairs, usize::MAX);
            assert_eq!(found.contracts, expected);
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
            let again = list(rollup_of(&rows, &covered), &pairs, limit);
            assert_eq!(again.contracts, expected[..limit.min(expected.len())]);
            let outside = &outside[..limit.min(outside.len())];
            assert_eq!(again.clones.unwrap().unindexed, outside);
            assert_eq!(again.unresolved, found.unresolved);
        }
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
