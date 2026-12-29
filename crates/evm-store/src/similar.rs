//! Which contracts with a source have the functions of another contract.
//!
//! Much of the code that nobody has a source for is known all the same: it is a template with other
//! numbers, or it has functions of a library. Whoever writes a source for it can start with one that exists.
//! A function is what a walk from its entry gets to, with the place of each block replaced by the order in
//! which the walk finds it. So it does not matter what a function is called, where its code is, and which
//! others share it. Only digests are compared, so a search can read each contract of a catalog.
//!
//! This is a hint for whoever writes a source, and nothing is accepted because of it.

use crate::program::code_digest;
use crate::same_code::compiler_version;
use crate::segment::Codehash;
use crate::verify::comparison::{Code, ends};
use crate::verify::has_immutables;
use crate::{AtlasStore, checked_bytecode};
use anyhow::Result;
use rusqlite::{OptionalExtension, params};
use serde::Serialize;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::ops::Range;

/// Most instructions to read of one contract, for all its functions together. The largest of 8,453 real ones
/// needs 236,381. A made-up one can have thousands of functions that all lead to all of its code.
const MAX_STEPS: usize = 1_000_000;

/// How many bytes of data that code copies cost as much as one instruction.
const BYTES_PER_STEP: usize = 16;

/// The code of a contract with a source, and the offsets of its functions.
#[derive(Debug, Clone)]
pub struct KnownCode {
    pub codehash: String,
    pub runtime: Vec<u8>,
    pub entries: Vec<usize>,
    /// Whether operands of `PUSH32` in it can be immutables.
    pub has_immutables: bool,
}

/// Digests of the functions of a contract. They can be compared with any number of others.
pub struct KnownFunctions(Vec<(u64, u64)>);

impl KnownCode {
    /// Read the functions. If the code is too large, those that were read before the limit still count.
    pub fn functions(&self) -> KnownFunctions {
        let code = Code::new(&self.runtime, std::iter::empty());
        let entries = self.entries.iter().filter_map(|&pc| code.at_offset(pc));
        let mut steps = 0;
        let functions = entries.map_while(|entry| read_function(&code, entry, &mut steps));
        KnownFunctions(functions.map(|read| (read.exact, read.shape)).collect())
    }
}

/// What a catalog says about a contract with a source.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct KnownContract {
    pub codehash: String,
    /// The one that was added first.
    pub address: Option<String>,
    pub contract_name: Option<String>,
    pub compiler: Option<String>,
    pub compiler_version: Option<String>,
}

/// The contracts that have the most of another one's code.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SimilarContracts {
    pub functions: usize,
    /// Instructions that the functions lead to.
    pub instructions: usize,
    /// The first contract with all of the code, but for metadata and immutables. Its source most likely is the
    /// source of this one as well.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub same_code: Option<KnownContract>,
    /// The release of the compiler that the metadata of the contract names.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compiler_version: Option<String>,
    /// The first one has the most code. Each one after it adds functions that those in front of it do not
    /// have, so ten versions of the same contract are listed once.
    pub contracts: Vec<SimilarContract>,
    /// Functions that no contract with a source has.
    pub unknown_functions: Vec<String>,
    /// There was too much code to read, so some of the functions were not looked for.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub is_cut_off: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SimilarContract {
    #[serde(flatten)]
    pub contract: KnownContract,
    /// Functions with the same instructions, by their selectors in the contract that was searched for.
    /// Without those that a contract in front of this one has.
    pub same_functions: Vec<String>,
    /// Functions with the same instructions but for numbers: constants, slots, immutables, and data that they
    /// copy.
    pub same_but_for_numbers: Vec<String>,
    /// How many functions it has that the other contract does not have.
    pub other_functions: usize,
    /// How many instructions are in functions that this contract or one in front of it has.
    pub known_instructions: usize,
}

/// What a function consists of.
struct Function {
    /// Digest of the instructions with their numbers.
    exact: u64,
    /// Digest of the instructions alone. How many bytes a number has does not matter.
    shape: u64,
    /// The instructions, as positions in the list of all.
    pieces: Vec<Range<usize>>,
}

impl Function {
    fn len(&self) -> usize {
        self.pieces.iter().map(ExactSizeIterator::len).sum()
    }
}

/// One step of the walk through a function.
#[derive(Hash)]
enum Step<'a> {
    Instruction(u8),
    /// A push of a number, with the bytes only where they count.
    Number(Option<(u8, &'a [u8])>),
    /// A push of the place of data that the code copies. The data counts and not where it is, because it is at
    /// another place as soon as any function in front of it is longer.
    Data(&'a [u8]),
    /// A push of a place that something later jumps to, as the number of its block.
    Place(usize),
    /// A jump to a block, or running into it. Of two functions with the same end, one has it and the other one
    /// jumps there.
    GoOn(usize),
    /// The end of a block.
    End,
}

/// Read the function that starts at a position. None if there is too much to read.
fn read_function(code: &Code, entry: usize, steps: &mut usize) -> Option<Function> {
    let (mut exact, mut shape) = (DefaultHasher::new(), DefaultHasher::new());
    let mut add = |step: Step| {
        step.hash(&mut exact);
        let without_number = match step {
            Step::Number(_) | Step::Data(_) => Step::Number(None),
            other => other,
        };
        without_number.hash(&mut shape);
    };
    let mut pieces = Vec::new();
    // In the order in which the walk finds them, which is the same for the same function.
    let mut blocks = HashMap::from([(entry, 0)]);
    let mut open = VecDeque::from([entry]);
    while let Some(start) = open.pop_front() {
        let mut at = start;
        while let Some(insn) = code.insns.get(at) {
            let byte = insn.opcode.byte;
            let runs_into = byte == 0x5b && at != start;
            let place = if runs_into { Some(at) } else { code.place(at) };
            if let Some(place) = place {
                let next = blocks.len();
                let block = *blocks.entry(place).or_insert_with(|| {
                    open.push_back(place);
                    next
                });
                let jump = code.insns.get(at + 1);
                let jumps = !runs_into && jump.is_some_and(|insn| insn.opcode.byte == 0x56);
                if runs_into || jumps {
                    add(Step::GoOn(block));
                    at += if jumps { 2 } else { 0 };
                    break;
                }
                add(Step::Place(block));
            } else if let Some(data) = code.copied(at) {
                *steps += data.len() / BYTES_PER_STEP;
                add(Step::Data(data));
            } else if insn.opcode.is_push() {
                add(Step::Number(Some((byte, &insn.immediate[..]))));
            } else {
                add(Step::Instruction(byte));
            }
            at += 1;
            if ends(insn) {
                break;
            }
        }
        add(Step::End);
        pieces.push(start..at);
        *steps += 1 + at - start;
        if *steps > MAX_STEPS {
            return None;
        }
    }
    Some(Function {
        exact: exact.finish(),
        shape: shape.finish(),
        pieces,
    })
}

/// Which functions of a contract another one has: their numbers, and whether the numbers in them are the
/// same as well.
type Shared = Vec<(usize, bool)>;

/// Looks for the functions of one contract in others.
pub struct SimilarSearch {
    selectors: Vec<String>,
    functions: Vec<Function>,
    /// Numbers of the functions with a shape. A contract can have the same code twice.
    by_shape: HashMap<u64, Vec<usize>>,
    is_cut_off: bool,
    /// Of the whole code, without and with immutables.
    digests: [Option<Codehash>; 2],
    same_code: Option<String>,
    compiler_version: Option<String>,
    /// For each set of functions that a contract has, the contract with the fewest others. Most sets are
    /// those of many contracts.
    found: BTreeMap<Shared, (usize, String)>,
}

impl SimilarSearch {
    pub fn new(runtime: &[u8]) -> Self {
        let (analysis, _, _) = evm_re::analyze_bytecode(runtime);
        let code = Code::new(runtime, std::iter::empty());
        let mut search = Self {
            selectors: Vec::new(),
            functions: Vec::new(),
            by_shape: HashMap::new(),
            is_cut_off: false,
            digests: [false, true].map(|has_immutables| code_digest(runtime, has_immutables)),
            same_code: None,
            compiler_version: compiler_version(runtime),
            found: BTreeMap::new(),
        };
        let mut steps = 0;
        for function in analysis.dispatch.functions {
            let entry = code.at_offset(function.entry_pc);
            let read = entry.and_then(|entry| read_function(&code, entry, &mut steps));
            let Some(read) = read else {
                search.is_cut_off = true;
                continue;
            };
            let same_shape = search.by_shape.entry(read.shape).or_default();
            same_shape.push(search.functions.len());
            search.selectors.push(function.selector);
            search.functions.push(read);
        }
        search
    }

    /// Whether another contract has all of the code, but for metadata and immutables.
    pub fn is_same_code(&self, other: &KnownCode) -> bool {
        let digest = code_digest(&other.runtime, other.has_immutables);
        digest.is_some() && digest == self.digests[usize::from(other.has_immutables)]
    }

    /// Keep a contract for which [`Self::is_same_code`] is true. The first codehash counts.
    pub fn add_same_code(&mut self, codehash: String) {
        let first = self.same_code.take().into_iter().chain([codehash]).min();
        self.same_code = first;
    }

    /// Which functions another contract has, and how many others. None if it has none of them.
    pub fn compare(&self, other: &KnownFunctions) -> Option<(Shared, usize)> {
        // Thousands of functions of both can have the same shape, so they are not compared one by one.
        let (mut exact, mut shapes, mut others) = (HashSet::new(), HashSet::new(), 0);
        for (digest, shape) in &other.0 {
            if self.by_shape.contains_key(shape) {
                exact.insert(*digest);
                shapes.insert(shape);
            } else {
                others += 1;
            }
        }
        let shared = shapes.into_iter().flat_map(|shape| &self.by_shape[shape]);
        let shared = shared.map(|&number| (number, exact.contains(&self.functions[number].exact)));
        let mut shared: Shared = shared.collect();
        shared.sort_unstable();
        (!shared.is_empty()).then_some((shared, others))
    }

    /// Keep what [`Self::compare`] found.
    pub fn add(&mut self, codehash: String, (shared, others): (Shared, usize)) {
        let contract = (others, codehash);
        let best = self.found.entry(shared).or_insert_with(|| contract.clone());
        if contract < *best {
            *best = contract;
        }
    }

    /// Up to `limit` contracts that have the most of the code together, without what a catalog says about
    /// them.
    pub fn best(&self, limit: usize) -> SimilarContracts {
        let selectors = |numbers: &mut dyn Iterator<Item = usize>| -> Vec<String> {
            numbers.map(|n| self.selectors[n].clone()).collect()
        };
        let all: BTreeSet<usize> = (0..self.functions.len()).collect();
        let anywhere: BTreeSet<usize> = self.found.keys().flatten().map(|&(n, _)| n).collect();
        let mut result = SimilarContracts {
            functions: self.functions.len(),
            instructions: self.instructions(&all),
            same_code: self.same_code.clone().map(|codehash| KnownContract {
                codehash,
                ..KnownContract::default()
            }),
            compiler_version: self.compiler_version.clone(),
            contracts: Vec::new(),
            unknown_functions: selectors(&mut all.difference(&anywhere).copied()),
            is_cut_off: self.is_cut_off,
        };
        let mut known: BTreeSet<usize> = BTreeSet::new();
        while result.contracts.len() < limit {
            // The most code, then the most with the same numbers, the fewest other functions, and the first
            // codehash, so that the order of the catalog does not matter.
            let value = |shared: &Shared| {
                let new = shared.iter().filter(|(n, _)| !known.contains(n));
                new.fold((0, 0), |(all, exact), &(n, is_exact)| {
                    let len = self.functions[n].len();
                    (all + len, exact + if is_exact { len } else { 0 })
                })
            };
            let best = self.found.iter().map(|(shared, contract)| {
                let value = value(shared);
                ((value, Reverse(contract)), shared)
            });
            let Some(((value, Reverse((others, codehash))), shared)) = best.max() else {
                break;
            };
            if value.0 == 0 {
                break;
            }
            let new = |exact: bool| {
                let new = shared.iter().filter(|(n, _)| !known.contains(n));
                let new = new.filter(|(_, is_exact)| *is_exact == exact);
                selectors(&mut new.map(|&(n, _)| n))
            };
            let (same_functions, same_but_for_numbers) = (new(true), new(false));
            known.extend(shared.iter().map(|&(n, _)| n));
            result.contracts.push(SimilarContract {
                contract: KnownContract {
                    codehash: codehash.clone(),
                    ..KnownContract::default()
                },
                same_functions,
                same_but_for_numbers,
                other_functions: *others,
                known_instructions: self.instructions(&known),
            });
        }
        result
    }

    /// How many instructions these functions lead to. What several share counts once.
    fn instructions(&self, functions: &BTreeSet<usize>) -> usize {
        let pieces = functions.iter().flat_map(|&n| &self.functions[n].pieces);
        let instructions: BTreeSet<usize> = pieces.cloned().flatten().collect();
        instructions.len()
    }
}

impl AtlasStore {
    /// Contracts with a source in the order of their codehashes, from the one behind `after` on.
    pub fn known_codes(&self, after: &str, limit: usize) -> Result<Vec<KnownCode>> {
        let mut codes = self.conn.prepare_cached(
            "SELECT v.codehash, b.bytecode_zstd, v.compiler, v.compiler_version \
             FROM verified_ground_truth v \
             JOIN bytecodes b ON b.codehash = v.codehash \
             WHERE v.codehash > ?1 ORDER BY v.codehash LIMIT ?2",
        )?;
        let mut entries = self
            .conn
            .prepare_cached("SELECT DISTINCT entry_pc FROM selectors WHERE codehash = ?1")?;
        let mut rows = codes.query(params![after, i64::try_from(limit)?])?;
        let mut known = Vec::new();
        while let Some(row) = rows.next()? {
            let codehash: String = row.get(0)?;
            let runtime = checked_bytecode(&codehash, &row.get::<_, Vec<u8>>(1)?)?;
            let entries = entries.query_map([&codehash], |row| row.get::<_, usize>(0))?;
            let (compiler, version): (Option<String>, Option<String>) = (row.get(2)?, row.get(3)?);
            known.push(KnownCode {
                has_immutables: has_immutables(compiler.as_deref(), version.as_deref()),
                entries: entries.collect::<rusqlite::Result<_>>()?,
                codehash,
                runtime,
            });
        }
        Ok(known)
    }

    /// What this catalog says about a contract with a source. None if it has no source for it.
    pub fn known_contract(&self, codehash: &str) -> Result<Option<KnownContract>> {
        let mut statement = self.conn.prepare_cached(
            "SELECT codehash, \
             (SELECT address FROM addresses a WHERE a.codehash = v.codehash ORDER BY rowid LIMIT 1), \
             contract_name, compiler, compiler_version \
             FROM verified_ground_truth v WHERE codehash = ?1",
        )?;
        let contract = statement.query_row([codehash], |row| {
            Ok(KnownContract {
                codehash: row.get(0)?,
                address: row.get(1)?,
                contract_name: row.get(2)?,
                compiler: row.get(3)?,
                compiler_version: row.get(4)?,
            })
        });
        Ok(contract.optional()?)
    }
}

#[cfg(test)]
#[path = "similar_tests.rs"]
mod tests;
