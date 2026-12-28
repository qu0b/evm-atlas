//! Gate over generated contracts whose ground truth is exact.
//!
//! `corpus/generated/contracts/` holds random programs and what their compiler says about them:
//! ABI, storage, and where the code ends. Everything a report says about these contracts is
//! therefore right or wrong. The errors that the engine still makes are listed one by one in
//! `known-errors.json`, and any other error fails the gate. A score over all contracts would let a
//! new error hide behind a fixed one.

use crate::abi::{AbiItem, AbiParam, function_selector, words_of};
use crate::corpus::{ALLOWED_LICENSES, validate_abi};
use crate::score::evaluate_contract;
use anyhow::{Context, Result, bail};
use evm_re::ContractAnalysis;
use evm_re::ir::StorageAccessKind;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

/// What is wrong, by the item it is wrong about, such as `function 0xa9059cbb`.
pub type Errors = BTreeMap<String, String>;
/// The errors of each contract, by the name of its file.
pub type SuiteErrors = BTreeMap<String, Errors>;

/// Start of the description of an item that the engine did not find at all.
const MISSED: &str = "missed";
const EXTRA: &str = "extra";
/// Start of the name of an item that is about the type of a result.
const RESULT: &str = "result ";
/// What an engine says about the type of a word that it does not know.
const UNKNOWN_TYPE: &str = "?";
/// Hex digits of a slot that is no hash. An inexact layout says nothing about larger ones.
const SMALL_SLOT_DIGITS: usize = 16;

#[derive(Debug, Clone, Deserialize)]
pub struct Fixture {
    pub license: String,
    pub bytecode: String,
    pub abi: Vec<AbiItem>,
    pub truth: Truth,
}

/// Facts beyond the ABI. Those that the compiler does not provide are absent and not judged.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Truth {
    pub storage: Option<Storage>,
    /// Where the contract's own code ends and its data begins.
    pub code_length: Option<usize>,
    /// Which of the kinds of instructions in `operations_of` the contract's own code has.
    pub operations: Option<BTreeSet<String>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Storage {
    pub mappings: Vec<Variable>,
    pub values: Vec<Variable>,
    pub namespaces: Option<BTreeSet<String>>,
    /// Whether slots that inline assembly picks are listed too.
    pub exact: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Variable {
    /// Several for the elements of a fixed-size array. Finding one of them is enough.
    pub slots: Vec<String>,
    pub written: Option<bool>,
}

/// Lowercase hex without leading zeros, as the ground truth has it.
fn normal_slot(slot: &str) -> String {
    let digits = slot.trim_start_matches("0x").trim_start_matches('0');
    format!("0x{:0>1}", digits.to_ascii_lowercase())
}

fn compare_sets(errors: &mut Errors, kind: &str, truth: &BTreeSet<String>, got: &BTreeSet<String>) {
    for item in truth.difference(got) {
        errors.insert(format!("{kind} {item}"), MISSED.into());
    }
    for item in got.difference(truth) {
        errors.insert(format!("{kind} {item}"), EXTRA.into());
    }
}

fn compare_abi(errors: &mut Errors, abi: &[AbiItem], analysis: &ContractAnalysis) {
    let result = evaluate_contract(abi, analysis, "", "");
    for (kind, missed, extra) in [
        ("function", result.missed_selectors, result.extra_selectors),
        ("event", result.missed_events, result.extra_events),
        ("error", result.missed_errors, result.extra_errors),
    ] {
        for item in missed {
            let (hash, signature) = item.split_once(' ').unwrap_or((&item, ""));
            errors.insert(format!("{kind} {hash}"), format!("{MISSED} {signature}"));
        }
        for hash in extra {
            errors.insert(format!("{kind} {hash}"), EXTRA.into());
        }
    }
    for mismatch in result.mutability_mismatches {
        let (selector, problem) = mismatch.split_once(": ").unwrap_or((&mismatch, ""));
        errors.insert(format!("function {selector}"), problem.into());
    }
    let declared = abi
        .iter()
        .any(|item| matches!(item.item_type.as_str(), "fallback" | "receive"));
    if declared != analysis.dispatch.has_fallback_or_receive {
        let problem = if declared { MISSED } else { EXTRA };
        errors.insert("fallback".into(), problem.into());
    }
}

fn compare_storage(errors: &mut Errors, storage: &Storage, analysis: &ContractAnalysis) {
    for (kind, is_mapping, variables) in [
        ("mapping", true, &storage.mappings),
        ("value", false, &storage.values),
    ] {
        // Whether each slot is reported as written.
        let mut unclaimed: BTreeMap<String, bool> = BTreeMap::new();
        for found in &analysis.symbolic.storage_slots {
            if found.is_mapping == is_mapping {
                *unclaimed.entry(normal_slot(&found.slot)).or_default() |=
                    found.access != StorageAccessKind::Read;
            }
        }
        for variable in variables {
            let writes: Vec<bool> = variable
                .slots
                .iter()
                .filter_map(|slot| unclaimed.remove(slot))
                .collect();
            let reported = writes.contains(&true);
            let problem = match variable.written {
                _ if writes.is_empty() => MISSED,
                Some(true) if !reported => "written, but reported as only read",
                Some(false) if reported => "only read, but reported as written",
                _ => continue,
            };
            errors.insert(format!("{kind} {}", variable.slots[0]), problem.into());
        }
        for slot in unclaimed.into_keys() {
            if storage.exact || slot.len() - "0x".len() <= SMALL_SLOT_DIGITS {
                errors.insert(format!("{kind} {slot}"), EXTRA.into());
            }
        }
    }
    if let Some(namespaces) = &storage.namespaces {
        let found = analysis.symbolic.erc7201_slots.iter();
        let found = found.map(|slot| normal_slot(slot)).collect();
        compare_sets(errors, "namespace", namespaces, &found);
    }
}

fn operations_of(analysis: &ContractAnalysis) -> BTreeSet<String> {
    let counts = &analysis.symbolic;
    [
        ("call", counts.external_call_count),
        ("staticcall", counts.staticcall_count),
        ("delegatecall", counts.delegatecall_count),
        ("create", counts.create_count),
        ("selfdestruct", counts.selfdestruct_count),
    ]
    .into_iter()
    .filter(|(_, count)| *count > 0)
    .map(|(name, _)| name.to_string())
    .collect()
}

/// List everything in `analysis` that contradicts the ground truth of `fixture`.
pub fn find_errors(fixture: &Fixture, analysis: &ContractAnalysis) -> Errors {
    let mut errors = Errors::new();
    compare_abi(&mut errors, &fixture.abi, analysis);
    if let Some(storage) = &fixture.truth.storage {
        compare_storage(&mut errors, storage, analysis);
    }
    if let Some(operations) = &fixture.truth.operations {
        compare_sets(
            &mut errors,
            "operation",
            operations,
            &operations_of(analysis),
        );
    }
    if let Some(end) = fixture.truth.code_length {
        let functions = analysis.dispatch.functions.iter();
        let events = analysis.dispatch.events.iter();
        let places = functions
            .map(|f| ("function", &f.selector, f.entry_pc))
            .chain(events.map(|e| ("event", &e.topic0, e.pc)));
        for (kind, hash, _) in places.filter(|(_, _, pc)| *pc >= end) {
            errors.insert(format!("place of {kind} {hash}"), "in the data".into());
        }
    }
    errors
}

/// Whether nothing is known about a word, or about the elements of a list that it stands for.
fn is_open(found: &str, expected: &str) -> bool {
    match (found.strip_suffix("[]"), expected.strip_suffix("[]")) {
        (Some(element), Some(expected)) => is_open(element, expected),
        _ => found == UNKNOWN_TYPE,
    }
}

/// List each word of a result whose type is not known or wrong. `returned` has what the engine says
/// about each selector; the result of a function that is not in it is not known.
///
/// Types that no code tells apart are equal, see [`words_of`]. If a function returns nothing, only a
/// claim that it returns something is an error.
pub fn find_type_errors(abi: &[AbiItem], returned: &BTreeMap<String, Vec<String>>) -> Errors {
    let mut errors = Errors::new();
    for function in abi.iter().filter(|item| item.item_type == "function") {
        let selector = function_selector(function);
        let truth = words_of(&function.outputs);
        let found = returned.get(&selector).map(|types| {
            let params = types.iter().map(|name| AbiParam {
                abi_type: name.clone(),
                components: Vec::new(),
            });
            words_of(&params.collect::<Vec<_>>())
        });
        for (place, expected) in truth.iter().enumerate() {
            let problem = match &found {
                None => format!("{MISSED} {expected}"),
                Some(found) if found.len() != truth.len() => break,
                Some(found) if found[place] == *expected => continue,
                Some(found) if is_open(&found[place], expected) => format!("{MISSED} {expected}"),
                Some(found) => format!("predicted {}, expected {expected}", found[place]),
            };
            errors.insert(format!("{RESULT}{place} of {selector}"), problem);
        }
        if let Some(found) = found.filter(|found| found.len() != truth.len()) {
            let (found, truth) = (found.join(","), truth.join(","));
            let problem = format!("predicted ({found}), expected ({truth})");
            errors.insert(format!("{RESULT}of {selector}"), problem);
        }
    }
    errors
}

fn load_fixture(path: &Path) -> Result<(Fixture, Vec<u8>)> {
    let fixture: Fixture = serde_json::from_str(&fs::read_to_string(path)?)?;
    if !ALLOWED_LICENSES.contains(&fixture.license.as_str()) {
        bail!("non-permissive license `{}`", fixture.license);
    }
    validate_abi(&fixture.abi)?;
    if let Some(storage) = &fixture.truth.storage {
        for kind in [&storage.mappings, &storage.values] {
            let mut seen = BTreeSet::new();
            for variable in kind {
                if variable.slots.is_empty() || !variable.slots.iter().all(|s| seen.insert(s)) {
                    bail!(
                        "a variable without a slot, or two in one: {:?}",
                        variable.slots
                    );
                }
            }
        }
    }
    let code = evm_re::decode_hex_bytecode(&fixture.bytecode)?;
    if code.is_empty() {
        bail!("empty bytecode");
    }
    Ok((fixture, code))
}

/// Analyze every contract in `corpus_dir/contracts` and list what the engine gets wrong.
pub fn evaluate_suite(corpus_dir: &Path) -> Result<SuiteErrors> {
    let directory = corpus_dir.join("contracts");
    let mut suite = SuiteErrors::new();
    for entry in
        fs::read_dir(&directory).with_context(|| format!("read {}", directory.display()))?
    {
        let path = entry?.path();
        let name = path.file_stem().unwrap_or_default().to_string_lossy();
        let (fixture, code) =
            load_fixture(&path).with_context(|| format!("load {}", path.display()))?;
        let (analysis, _, _) = evm_re::analyze_bytecode(&code);
        let mut errors = find_errors(&fixture, &analysis);
        let returned = evm_re::emit::return_types(&code, &analysis);
        errors.extend(find_type_errors(&fixture.abi, &returned));
        suite.insert(name.into_owned(), errors);
    }
    if suite.is_empty() {
        bail!("no contracts in {}", directory.display());
    }
    Ok(suite)
}

/// How the errors of an engine differ from the known ones.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Comparison {
    pub new: SuiteErrors,
    pub fixed: SuiteErrors,
    /// Contracts whose errors were never recorded.
    pub unrecorded: Vec<String>,
    /// Recorded contracts that no longer exist.
    pub stale: Vec<String>,
}

impl Comparison {
    pub fn passed(&self) -> bool {
        self.new.is_empty() && self.unrecorded.is_empty() && self.stale.is_empty()
    }
}

/// Whether `problem` with `item` is no worse than what is known.
///
/// Any problem with an item is better than not finding it. Types are the exception: whoever reads a
/// wrong one believes it, so not knowing a type is better than any other error about it, also than a
/// wrong number of words, which is about all words of a result.
fn is_known(known: &Errors, item: &str, problem: &str) -> bool {
    let before = known.get(item);
    if let Some(word) = item.strip_prefix(RESULT)
        && problem.starts_with(MISSED)
    {
        let result = word.split_once(' ').map(|(_, result)| result);
        return before.is_some()
            || result.is_some_and(|result| known.contains_key(&format!("{RESULT}{result}")));
    }
    before.is_some_and(|before| {
        before == problem || !item.starts_with(RESULT) && before.starts_with(MISSED)
    })
}

pub fn compare(known: &SuiteErrors, current: &SuiteErrors) -> Comparison {
    let mut comparison = Comparison {
        stale: known
            .keys()
            .filter(|name| !current.contains_key(*name))
            .cloned()
            .collect(),
        ..Comparison::default()
    };
    for (name, errors) in current {
        let Some(known) = known.get(name) else {
            comparison.unrecorded.push(name.clone());
            continue;
        };
        let mut new = errors.clone();
        new.retain(|item, problem| !is_known(known, item, problem));
        let mut fixed = known.clone();
        fixed.retain(|item, problem| errors.get(item) != Some(problem));
        for (list, found) in [(&mut comparison.new, new), (&mut comparison.fixed, fixed)] {
            if !found.is_empty() {
                list.insert(name.clone(), found);
            }
        }
    }
    comparison
}

/// Compare the engine with `corpus_dir/known-errors.json`.
///
/// With `record`, bring that file up to date first, unless a recorded contract has a new error: the
/// list of a contract can only get shorter.
pub fn check_suite(corpus_dir: &Path, record: bool) -> Result<Comparison> {
    let path = corpus_dir.join("known-errors.json");
    let text = fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
    let known: SuiteErrors =
        serde_json::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
    let current = evaluate_suite(corpus_dir)?;
    let comparison = compare(&known, &current);
    if !record || !comparison.new.is_empty() {
        return Ok(comparison);
    }
    fs::write(&path, serde_json::to_string_pretty(&current)? + "\n")
        .with_context(|| format!("write {}", path.display()))?;
    Ok(compare(&current, &current))
}
