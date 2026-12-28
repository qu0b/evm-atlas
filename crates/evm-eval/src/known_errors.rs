//! Gate over generated contracts whose ground truth is exact.
//!
//! `corpus/generated/contracts/` holds random programs and what their compiler says about them:
//! ABI, storage, and where the code ends. Everything a report says about these contracts is
//! therefore right or wrong. The errors that the engine still makes are listed one by one in
//! `known-errors.json`, and any other error fails the gate. A score over all contracts would let a
//! new error hide behind a fixed one.

use crate::abi::{AbiItem, AbiParam, function_selector, members, words_of};
use crate::corpus::{ALLOWED_LICENSES, validate_abi};
use crate::parallel::on_threads;
use crate::score::evaluate_contract;
use crate::skeleton::{Places, declared_types};
use anyhow::{Context, Result, bail};
use evm_re::ContractAnalysis;
use evm_re::emit::{emit_solidity_skeleton_with_code, return_types};
use evm_re::ir::{StorageAccessKind, parameter_types};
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
/// What an engine says about the type of a word that it does not know.
const UNKNOWN_TYPE: &str = "?";
/// Start of the name of an item that is about the type of a variable.
const VARIABLE_TYPE: &str = "type of ";
/// How a skeleton declares a value of which it does not know the type.
const ANY_WORD: &str = "uint256";
/// Contracts analyzed at the same time. Whoever runs all tests runs other ones next to this.
const MAX_JOBS: usize = 4;
/// Hex digits of a slot that is no hash. An inexact layout says nothing about larger ones.
const SMALL_SLOT_DIGITS: usize = 16;

/// Words of a function whose types an engine infers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Words {
    Parameters,
    Results,
}

impl Words {
    const ALL: [Self; 2] = [Self::Parameters, Self::Results];

    /// Start of the name of an item that is about the type of one of them.
    fn item(self) -> &'static str {
        match self {
            Self::Parameters => "parameter ",
            Self::Results => "result ",
        }
    }

    fn declared(self, function: &AbiItem) -> &[AbiParam] {
        match self {
            Self::Parameters => &function.inputs,
            Self::Results => &function.outputs,
        }
    }
}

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
    /// What is in each of these slots. Absent if that is too much to list.
    pub types: Option<Places>,
}

impl Storage {
    /// What each list of variables is called, and whether it has mappings.
    fn kinds(&self) -> [(&'static str, bool, &[Variable]); 2] {
        [
            ("mapping", true, &self.mappings),
            ("value", false, &self.values),
        ]
    }
}

/// Lowercase hex without leading zeros, as the ground truth has it.
fn normal_slot(slot: &str) -> String {
    let digits = slot.trim_start_matches("0x").trim_start_matches('0');
    format!("0x{:0>1}", digits.to_ascii_lowercase())
}

fn is_small(slot: &str) -> bool {
    slot.len() - "0x".len() <= SMALL_SLOT_DIGITS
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
    for (kind, is_mapping, variables) in storage.kinds() {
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
            if storage.exact || is_small(&slot) {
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

/// The members of a struct as [`words_of`] writes it, and how often each is repeated.
fn runs_of(word: &str) -> Option<Vec<(&str, usize)>> {
    let list = word.strip_prefix('(')?.strip_suffix(')')?;
    let run = |member| {
        let repeated = str::rsplit_once(member, '*');
        let counted = repeated.and_then(|(one, count)| Some((one, count.parse().ok()?)));
        counted.unwrap_or((member, 1))
    };
    Some(members(list).map(run).collect())
}

/// Whether a word is `expected` except for the parts of it that are not known.
fn is_open(found: &str, expected: &str) -> bool {
    if found == UNKNOWN_TYPE || found == expected {
        return true;
    }
    if let (Some(found), Some(expected)) = (found.strip_suffix("[]"), expected.strip_suffix("[]")) {
        return is_open(found, expected);
    }
    let (Some(mut found), Some(mut expected)) = (runs_of(found), runs_of(expected)) else {
        return false;
    };
    loop {
        match (found.pop(), expected.pop()) {
            (None, None) => return true,
            (Some((one, times)), Some((other, others))) if is_open(one, other) => {
                let both = times.min(others);
                found.extend((times > both).then_some((one, times - both)));
                expected.extend((others > both).then_some((other, others - both)));
            }
            _ => return false,
        }
    }
}

/// List each of these `words` whose type is not known or wrong. `inferred` has what the engine says
/// about each selector; nothing is known about a function that is not in it.
///
/// Types that no code tells apart are equal, see [`words_of`]. If a function has no such words, only a
/// claim that it has some is an error.
pub fn find_type_errors(
    abi: &[AbiItem],
    words: Words,
    inferred: &BTreeMap<String, Vec<String>>,
) -> Errors {
    let start = words.item();
    let mut errors = Errors::new();
    for function in abi.iter().filter(|item| item.item_type == "function") {
        let selector = function_selector(function);
        let truth = words_of(words.declared(function));
        let found = inferred.get(&selector).map(|types| {
            let params = types.iter().map(|name| AbiParam::from_name(name));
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
            errors.insert(format!("{start}{place} of {selector}"), problem);
        }
        if let Some(found) = found.filter(|found| found.len() != truth.len()) {
            let (found, truth) = (found.join(","), truth.join(","));
            let problem = format!("predicted ({found}), expected ({truth})");
            errors.insert(format!("{start}of {selector}"), problem);
        }
    }
    errors
}

/// List each value in storage whose type is not known or wrong in the declarations of `skeleton`.
///
/// Only variables that `analysis` has are judged, so that a missed one does not count twice. Where
/// another type is right, `uint256` means that the type is not known.
pub fn find_storage_type_errors(
    storage: &Storage,
    analysis: &ContractAnalysis,
    skeleton: &str,
) -> Result<Errors> {
    let declared = declared_types(skeleton)?;
    let mut errors = Errors::new();
    for (kind, is_mapping, variables) in storage.kinds() {
        let slots = analysis.symbolic.storage_slots.iter();
        let reported: BTreeSet<String> = slots
            .filter(|slot| slot.is_mapping == is_mapping)
            .map(|slot| normal_slot(&slot.slot))
            .filter(|slot| is_small(slot)) // no skeleton can declare the others
            .collect();
        for variable in variables {
            let Some(types) = &variable.types else {
                continue;
            };
            let slots: Vec<_> = variable
                .slots
                .iter()
                .filter(|slot| reported.contains(*slot))
                .collect();
            if slots.is_empty() {
                continue;
            }
            let found: Vec<_> = slots
                .iter()
                .filter_map(|slot| declared.get(*slot))
                .collect();
            let item = |place: &str| format!("{VARIABLE_TYPE}{kind} {}{place}", variable.slots[0]);
            for (place, expected) in types {
                let mut claims = found.iter().filter_map(|places| places.get(place));
                let wrong = claims.clone().find(|c| *c != expected && *c != ANY_WORD);
                let problem = match wrong {
                    Some(claim) => format!("predicted {claim}, expected {expected}"),
                    None if claims.any(|claim| claim == expected) => continue,
                    None => format!("{MISSED} {expected}"),
                };
                errors.insert(item(place), problem);
            }
            for (place, claim) in found.into_iter().flatten() {
                let is_inside = |other: &String| {
                    let rest = other.strip_prefix(place.as_str());
                    rest.is_some_and(|rest| rest.starts_with(['/', '.']))
                };
                let is_open = claim == ANY_WORD && types.keys().any(is_inside);
                if !types.contains_key(place) && !is_open {
                    errors.insert(item(place), format!("{EXTRA} {claim}"));
                }
            }
        }
    }
    Ok(errors)
}

fn load_fixture(path: &Path) -> Result<(Fixture, Vec<u8>)> {
    let fixture: Fixture = serde_json::from_str(&fs::read_to_string(path)?)?;
    if !ALLOWED_LICENSES.contains(&fixture.license.as_str()) {
        bail!("non-permissive license `{}`", fixture.license);
    }
    validate_abi(&fixture.abi)?;
    if let Some(storage) = &fixture.truth.storage {
        for (_, _, variables) in storage.kinds() {
            let mut seen = BTreeSet::new();
            for variable in variables {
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

fn evaluate_contract_at(path: &Path) -> Result<(String, Errors)> {
    let name = path.file_stem().unwrap_or_default().to_string_lossy();
    let (fixture, code) = load_fixture(path).with_context(|| format!("load {}", path.display()))?;
    let (analysis, _, _) = evm_re::analyze_bytecode(&code);
    let mut errors = find_errors(&fixture, &analysis);
    for (words, inferred) in [
        (Words::Parameters, parameter_types(&code, &analysis)),
        (Words::Results, return_types(&code, &analysis)),
    ] {
        errors.extend(find_type_errors(&fixture.abi, words, &inferred));
    }
    if let Some(storage) = &fixture.truth.storage {
        let names = BTreeMap::new();
        let skeleton = emit_solidity_skeleton_with_code(&code, &analysis, &names, &names);
        let wrong = find_storage_type_errors(storage, &analysis, &skeleton);
        errors.extend(wrong.with_context(|| format!("skeleton of {name}"))?);
    }
    Ok((name.into_owned(), errors))
}

/// Analyze every contract in `corpus_dir/contracts` and list what the engine gets wrong.
pub fn evaluate_suite(corpus_dir: &Path) -> Result<SuiteErrors> {
    let directory = corpus_dir.join("contracts");
    let entries =
        fs::read_dir(&directory).with_context(|| format!("read {}", directory.display()))?;
    let paths: Vec<_> = entries
        .map(|entry| Ok(entry?.path()))
        .collect::<Result<_>>()?;
    let jobs = std::thread::available_parallelism().map_or(1, |cores| cores.get().min(MAX_JOBS));
    let found = on_threads(&paths, jobs, |path| evaluate_contract_at(path));
    let suite: SuiteErrors = found.into_iter().collect::<Result<_>>()?;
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
/// wrong one believes it, so not knowing a type is better than any other error about it. It is also
/// better than a wrong number of words, which is about all words of a function, and than not finding the
/// variable at all.
fn is_known(known: &Errors, item: &str, problem: &str) -> bool {
    let before = known.get(item);
    let is_same = before.is_some_and(|before| before == problem);
    let was_missed = |item: &str| known.get(item).is_some_and(|p| p.starts_with(MISSED));
    for start in Words::ALL.map(Words::item) {
        if let Some(word) = item.strip_prefix(start) {
            let function = word.split_once(' ').map_or("", |(_, function)| function);
            let had_other_words = known.contains_key(&format!("{start}{function}"));
            return is_same || problem.starts_with(MISSED) && (before.is_some() || had_other_words);
        }
    }
    if let Some(value) = item.strip_prefix(VARIABLE_TYPE) {
        let variable = value.split(['/', '.']).next().unwrap_or(value);
        let is_open = problem.starts_with(MISSED) && (before.is_some() || was_missed(variable));
        return is_same || is_open;
    }
    is_same || was_missed(item)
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
