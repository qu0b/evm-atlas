//! Finds out how a contract was compiled, and which one in the sources it is, for an author who does not know.
//!
//! The code of a contract does not say if the optimizer was on, for how many runs, or for which EVM version
//! it was made, and two of five contracts do not even name the release of the compiler. As long as one of
//! these is wrong, every function is another one, and what is wrong in the source does not show. But all of
//! them can be tried: the right ones make the code most like that of the contract, also if the source still
//! has mistakes.
//!
//! This only chooses what to verify. It accepts nothing.

use super::comparison::Code;
use super::compiler::{NoSuchContract, installed, numbers, release};
use super::solc::compile_all_with_solc;
use super::solc_before_json::is_before;
use super::vyper::contract_files;
use super::{
    CompiledRuntime, Compilers, Metadata, SubmissionBundle, VerificationTier, is_solidity,
    recompile_until, validate_envelope, verify_recompiled,
};
use anyhow::{Error, Result, bail, ensure};
use serde::Serialize;
use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

/// Runs of the optimizer in most verified contracts on mainnet: 200 in three of four, and one of these in
/// most of the others. The code only changes where a rule of the compiler starts to pay, so each of them
/// stands for the numbers around it.
const RUNS: [u32; 12] = [
    200, 1, 20, 100, 500, 800, 1_000, 2_000, 10_000, 50_000, 1_000_000, 10_000_000,
];

/// How many numbers of runs are tried between two of them, around the best one.
const RUNS_BETWEEN: u64 = 4;

/// Runs and `viaIR`.
const MODES: [(Option<u32>, bool); 4] = [
    (Some(RUNS[0]), false),
    (None, false),
    (Some(RUNS[0]), true),
    (None, true),
];

/// What `evmVersion` can be, the newest first. A compiler refuses those that it does not know.
const EVM_VERSIONS: [&str; 14] = [
    "osaka",
    "prague",
    "cancun",
    "shanghai",
    "paris",
    "london",
    "berlin",
    "istanbul",
    "petersburg",
    "constantinople",
    "byzantium",
    "spuriousDragon",
    "tangerineWhistle",
    "homestead",
];

/// How many instructions are compared together, see [`alike`].
const RUN: usize = 4;

/// Most compilers that run at once. A large contract needs some 600 MB for each.
const MAX_THREADS: usize = 8;

/// What [`find_settings`] has to find out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unknown {
    /// The `compiler_version` of the submission.
    pub release: bool,
    /// Its `optimizer_runs`, `via_ir`, and `evm_version`.
    pub settings: bool,
}

/// How the code gets most like that of the contract. What was not searched is as it was given, and nothing
/// says here what is in `compiler_settings`, except `via_ir`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FoundSettings {
    /// Which of the contracts in the sources it is, if the `contract_name` of the submission fits several.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contract_name: Option<String>,
    pub compiler_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub optimizer_runs: Option<u32>,
    pub via_ir: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evm_version: Option<String>,
    /// How many ways to compile the sources gave code, and how many the compiler refused.
    pub compiled: usize,
    pub refused: usize,
    /// How much the code is like that of the contract, in percent. Even one wrong number costs several
    /// instructions around it.
    pub alike_percent: usize,
    /// Other releases whose code is just as much like it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub equal_releases: Vec<String>,
}

/// One way to compile the sources.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Way {
    /// The contract, for Vyper if there are several: each file is one, and is compiled alone. solc gives all
    /// contracts at once.
    file: Option<String>,
    release: String,
    runs: Option<u32>,
    via_ir: bool,
    evm_version: Option<&'static str>,
}

/// How good a way to compile is. More is better.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Rating {
    /// If the submission would be proven with it.
    proven: Option<VerificationTier>,
    /// How much both codes are alike, in millionths.
    alike: usize,
}

impl Rating {
    fn of(target: &[u8], compiled: &CompiledRuntime) -> Self {
        // Code of another length proves nothing, and to look for its functions takes time.
        let is_as_long = compiled.runtime.len() == target.len();
        let tier = is_as_long.then(|| verify_recompiled(target, compiled).tier);
        let proven = tier
            .flatten()
            .filter(|&t| t >= VerificationTier::BytecodeExecMatch);
        // Immutables are only known in the target, so proven code does not have to look the same.
        let alike = match proven {
            Some(_) => 1_000_000,
            None => alike(target, compiled),
        };
        Self { proven, alike }
    }
}

/// What one way to compile the sources gives.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Rated {
    way: Way,
    /// The best contract, if there were several.
    contract: Option<String>,
    rating: Rating,
}

/// How many of all runs of [`RUN`] instructions are in both codes, in millionths. It does not matter where:
/// as soon as one function gets longer, everything behind it is at another place. A mistake in the source
/// changes a few of them, and always the same ones, but another release or setting changes all functions.
fn alike(target: &[u8], compiled: &CompiledRuntime) -> usize {
    let open = compiled.open_ranges.iter().map(|range| range.offset);
    let target = Code::new(target, std::iter::empty());
    let compiled = Code::new(&compiled.runtime, open);
    let (target, compiled) = (words(&target), words(&compiled));
    let mut left: HashMap<&[u64], usize> = HashMap::new();
    for run in target.windows(RUN) {
        *left.entry(run).or_default() += 1;
    }
    let mut same = 0;
    for run in compiled.windows(RUN) {
        if let Some(left) = left.get_mut(run).filter(|left| **left > 0) {
            *left -= 1;
            same += 1;
        }
    }
    let all = target.windows(RUN).len() + compiled.windows(RUN).len();
    (2 * same * 1_000_000_usize).checked_div(all).unwrap_or(0)
}

/// A number for each instruction, the same one for the same instruction. What pushes the place of a block or
/// of data is the same as all others that do, because these places change with everything in front of them.
fn words(code: &Code) -> Vec<u64> {
    let word = |at: usize| {
        let mut word = DefaultHasher::new();
        let insn = &code.insns[at];
        insn.opcode.byte.hash(&mut word);
        match code.copied(at) {
            Some(data) => data.hash(&mut word),
            None if code.place(at).is_some() => {}
            None => insn.immediate.hash(&mut word),
        }
        word.finish()
    };
    (0..code.insns.len()).map(word).collect()
}

struct Search<'a> {
    submission: &'a SubmissionBundle,
    target: &'a [u8],
    compilers: &'a Compilers,
    unknown: Unknown,
    tried: HashSet<Way>,
    /// Those that gave code, in the order in which they were tried.
    rated: Vec<Rated>,
    /// Why others gave none.
    refused: Vec<(Way, Error)>,
}

impl Search<'_> {
    /// The submission, compiled in this way, and for this contract if there are several.
    fn compiled_as(&self, way: &Way, contract: Option<&str>) -> SubmissionBundle {
        let mut submission = self.submission.clone();
        submission.compiler_version.clone_from(&way.release);
        if self.unknown.settings {
            submission.optimizer_runs = way.runs;
            submission.via_ir = way.via_ir;
            submission.evm_version = way.evm_version.map(str::to_string);
        }
        if let Some(contract) = contract {
            submission.contract_name = Some(contract.into());
        }
        submission
    }

    fn rate(&self, way: &Way) -> Result<Rated> {
        let (contract, rating) = if is_solidity(self.submission) {
            self.rate_contracts(way)?
        } else {
            let rating = self.rate_contract(way, way.file.as_deref())?;
            (way.file.clone(), rating)
        };
        Ok(Rated {
            way: way.clone(),
            contract,
            rating,
        })
    }

    fn rate_contract(&self, way: &Way, contract: Option<&str>) -> Result<Rating> {
        let submission = self
            .compiled_as(way, contract)
            .with_metadata_like(self.target);
        // Some releases of Vyper order the functions by chance. Only a proof needs the order of the target, and it
        // takes up to 16 compilations to find, so that is left to the verifier.
        let compiled = recompile_until(&submission, self.target, self.compilers, |_| true)?;
        Ok(Rating::of(self.target, &compiled))
    }

    /// The best contract that solc finds in the sources, with its name if there are several that the submission
    /// can mean.
    fn rate_contracts(&self, way: &Way) -> Result<(Option<String>, Rating)> {
        let submission = self.compiled_as(way, None).with_metadata_like(self.target);
        validate_envelope(&submission, self.target)?;
        let solc = self.compilers.select(&submission)?;
        let all = compile_all_with_solc(&submission, solc, self.target, |name, code, digests| {
            (name, Rating::of(self.target, &code), digests)
        })?;
        let is_only_one = all.len() == 1;
        let best = all.into_iter().rev().max_by_key(|(_, rating, _)| *rating);
        let missing = || NoSuchContract(submission.contract_name.clone());
        let (name, mut rating, needs_digests) = best.ok_or_else(missing)?;
        if needs_digests {
            rating = self.rate_contract(way, Some(&name))?;
        }
        Ok(((!is_only_one).then_some(name), rating))
    }

    /// Whether this release has said that it does not take the sources, whatever the settings are.
    fn is_refused_for_good(&self, way: &Way) -> bool {
        let is_same = |other: &Way| is_source_of(other, way);
        let mut refused = self.refused.iter().filter(|(other, _)| is_same(other));
        refused.any(|(_, err)| !may_need_settings(self.submission, err))
            && !self.rated.iter().any(|rated| is_same(&rated.way))
    }

    /// Compile in each of these ways that is new, several at once.
    fn try_all(&mut self, ways: impl IntoIterator<Item = Way>) {
        let mut ways: Vec<Way> = ways.into_iter().collect();
        ways.retain(|way| !self.is_refused_for_good(way) && self.tried.insert(way.clone()));
        let cores = thread::available_parallelism().map_or(1, usize::from);
        let next = AtomicUsize::new(0);
        let results = Mutex::new(Vec::new());
        thread::scope(|scope| {
            for _ in 0..cores.min(MAX_THREADS).min(ways.len()) {
                scope.spawn(|| {
                    while let Some(way) = ways.get(next.fetch_add(1, Ordering::Relaxed)) {
                        let result = (way, self.rate(way));
                        let mut results = results.lock().unwrap_or_else(|err| err.into_inner());
                        results.push(result);
                    }
                });
            }
        });
        let mut results = results.into_inner().unwrap_or_else(|err| err.into_inner());
        // Which one is ready first changes, and the first one wins among equals.
        results.sort_by_key(|(way, _)| ways.iter().position(|other| other == *way));
        for (way, result) in results {
            match result {
                Ok(rated) => self.rated.push(rated),
                Err(err) => self.refused.push((way.clone(), err)),
            }
        }
    }

    /// The best one so far, the first one if there are several.
    fn best(&self) -> Option<&Rated> {
        self.rated.iter().rev().max_by_key(|rated| rated.rating)
    }

    fn is_proven(&self) -> bool {
        self.best().is_some_and(|best| best.rating.proven.is_some())
    }

    /// Try `ways` to change the best one, unless there is nothing left to improve.
    fn improve<T>(&mut self, values: impl IntoIterator<Item = T>, change: impl Fn(&mut Way, T)) {
        let Some(best) = self.best().filter(|_| !self.is_proven()) else {
            return;
        };
        let best = best.way.clone();
        self.try_all(values.into_iter().map(|value| {
            let mut way = best.clone();
            change(&mut way, value);
            way
        }));
    }

    /// Repeat `step` as long as that finds a better one.
    fn repeat(&mut self, step: impl Fn(&mut Self)) {
        loop {
            let before = self.best().cloned();
            step(self);
            if self.best().cloned() == before {
                break;
            }
        }
    }

    /// Numbers of runs between the best one and the next ones on both sides, with the same settings.
    fn runs_around_best(&self) -> Vec<u32> {
        let Some(Rated { way: best, .. }) = self.best() else {
            return Vec::new();
        };
        let Some(runs) = best.runs.map(u64::from) else {
            return Vec::new();
        };
        let has_same_settings = |way: &&Way| {
            let runs = best.runs;
            Way {
                runs,
                ..(*way).clone()
            } == *best
        };
        let others = self.tried.iter().filter(has_same_settings);
        let others: Vec<u64> = others.filter_map(|way| way.runs.map(u64::from)).collect();
        let below = others.iter().filter(|&&other| other < runs).max();
        let above = others.iter().filter(|&&other| other > runs).min();
        let between = |from: u64, to: u64| {
            (1..=RUNS_BETWEEN).map(move |n| from + (to - from) * n / (RUNS_BETWEEN + 1))
        };
        let below = between(*below.unwrap_or(&runs), runs);
        let around = below.chain(between(runs, *above.unwrap_or(&runs)));
        around.filter_map(|n| u32::try_from(n).ok()).collect()
    }

    /// Why nothing gave code.
    fn why_not(self) -> Error {
        let count = self.refused.len();
        let mut refused = self.refused;
        let telling = refused.iter().position(|(_, err)| !is_other_release(err));
        let (way, err) = refused.swap_remove(telling.unwrap_or(0));
        if count == 1 {
            return err;
        }
        let release = release(&way.release);
        err.context(format!(
            "none of {count} ways to compile the sources works, this is what {release} says"
        ))
    }
}

/// Whether both give the same files to the same release, maybe with other settings.
fn is_source_of(way: &Way, other: &Way) -> bool {
    way.release == other.release && way.file == other.file
}

/// Whether the compiler only says that the sources are for another release.
fn is_other_release(err: &Error) -> bool {
    format!("{err:#}").contains("compiler version")
}

/// Whether the compiler may take the sources with other settings. solc has no common words for that, and refuses in
/// milliseconds. Vyper names the EVM version that it misses, and needs a second for each one that does not help.
fn may_need_settings(submission: &SubmissionBundle, err: &Error) -> bool {
    let message = format!("{err:#}");
    let names_evm_version = || EVM_VERSIONS.iter().any(|evm| message.contains(evm));
    let is_about_sources = is_other_release(err) || err.is::<NoSuchContract>();
    !is_about_sources && (is_solidity(submission) || names_evm_version())
}

/// The releases to try, the most likely ones first.
fn releases(
    submission: &SubmissionBundle,
    target: &[u8],
    compilers: &Compilers,
) -> Result<Vec<String>> {
    let (name, path) = (submission.compiler_name(), compilers.select(submission)?);
    let mut releases = installed(path, name)?;
    let mut which = "";
    if is_solidity(submission) {
        let metadata = Metadata::of(target);
        // Seen in the output of 0.4.6, 0.4.7, 0.5.8, and 0.5.9.
        if metadata.compiler_version.is_none() && metadata.keys.iter().any(|key| key == "bzzr0") {
            which = " from 0.4.7 to 0.5.8, one of which made the contract,";
            releases.retain(|r| !is_before(r, [0, 4, 7]) && is_before(r, [0, 5, 9]));
        } else if metadata.keys.is_empty() {
            // The others always write some, so their code is never the same.
            releases.sort_by_key(|r| !is_before(r, [0, 4, 7]) && is_before(r, [0, 8, 18]));
        }
    }
    ensure!(
        !releases.is_empty(),
        "there is no {name}{which} in {}",
        path.display()
    );
    Ok(releases)
}

/// The contracts in the sources that have code, each as `contract_name` can name it.
pub fn contract_names(submission: &SubmissionBundle, compilers: &Compilers) -> Result<Vec<String>> {
    let mut submission = submission.clone();
    submission.contract_name = None;
    if is_solidity(&submission) {
        let solc = compilers.select(&submission)?;
        return compile_all_with_solc(&submission, solc, &[], |name, _, _| name);
    }
    let files = contract_files(&submission).into_iter();
    Ok(files.map(|(_, name)| name).collect())
}

/// Compile `submission` in all ways that are usual, set in it what is `unknown` to those that make its code
/// most like the target, and say which these are. If its `contract_name` fits several contracts, that is set
/// to the one which is most like the target, also if nothing else is unknown.
///
/// One thing is changed at a time, and again as long as that helps. So only a few ways out of thousands are
/// tried, and the best one could be another one.
pub fn find_settings(
    submission: &mut SubmissionBundle,
    target_runtime: &[u8],
    compilers: &Compilers,
    unknown: Unknown,
) -> Result<FoundSettings> {
    if unknown.settings && submission.compiler_settings.is_some() {
        bail!("the submission has its compiler_settings, so there is nothing to find");
    }
    let releases = if unknown.release {
        releases(submission, target_runtime, compilers)?
    } else {
        vec![submission.compiler_version.clone()]
    };
    let mut checked = submission.clone();
    checked.compiler_version.clone_from(&releases[0]);
    validate_envelope(&checked, target_runtime)?;
    let has_optimizer = is_solidity(submission) && unknown.settings;
    let mut search = Search {
        submission: &checked,
        target: target_runtime,
        compilers,
        unknown,
        tried: HashSet::new(),
        rated: Vec::new(),
        refused: Vec::new(),
    };
    let mut files = vec![None];
    if !is_solidity(submission) {
        let all = contract_files(submission).into_iter();
        let all: Vec<_> = all.map(|(_, name)| Some(name)).collect();
        if all.len() > 1 {
            files = all;
        }
    }
    let in_release = |release: &String| {
        let way = Way {
            file: None,
            release: release.clone(),
            runs: has_optimizer.then_some(RUNS[0]),
            via_ir: false,
            evm_version: None,
        };
        files.clone().into_iter().map(move |file| Way {
            file,
            ..way.clone()
        })
    };
    // Most sources of Vyper name the only release that compiles them. With solc, another one can give the same
    // instructions, and only the digest behind them shows which one it was.
    let is_named = |release: &&String| {
        let mut texts = submission.sources.values();
        texts.any(|text| text.contains(*release))
    };
    search.try_all(releases.iter().filter(is_named).flat_map(in_release));
    let is_enough = |tier| tier == VerificationTier::BytecodeExact || !is_solidity(submission);
    let proven = search.best().and_then(|best| best.rating.proven);
    if !proven.is_some_and(is_enough) {
        search.try_all(releases.iter().flat_map(in_release));
    }
    if unknown.settings && search.rated.is_empty() {
        // Some sources need a setting: `viaIR` if the stack is too deep without it, or an EVM version that has
        // an instruction which they name.
        let refused = search.refused.iter();
        let refused = refused.filter(|(_, err)| may_need_settings(submission, err));
        let refused: Vec<(String, Way)> = refused
            .map(|(way, err)| (format!("{err:#}"), way.clone()))
            .collect();
        let modes = if has_optimizer { &MODES[..] } else { &[] };
        let with_settings = |ways: &[&(String, Way)]| {
            let other_modes = ways.iter().flat_map(|(_, way)| {
                modes.iter().map(|&(runs, via_ir)| Way {
                    runs,
                    via_ir,
                    ..way.clone()
                })
            });
            let other_evms = ways.iter().flat_map(|(_, way)| {
                EVM_VERSIONS.map(|evm| Way {
                    evm_version: Some(evm),
                    ..way.clone()
                })
            });
            other_modes.chain(other_evms).collect::<Vec<Way>>()
        };
        // The newest of the releases that say the same knows the most settings. If none helps there, the others
        // are left out: with 99 releases, a typo would cost 1,782 compilations.
        let is_newest = |(text, way): &&(String, Way)| {
            let mut same = refused.iter().filter(|(other, _)| other == text);
            same.all(|(_, other)| numbers(&other.release) <= numbers(&way.release))
        };
        let newest: Vec<_> = refused.iter().filter(is_newest).collect();
        search.try_all(with_settings(&newest));
        // `viaIR` can also leave the stack too deep in one release and not in an older one.
        let helps = |text: &str| {
            let mut asked = newest.iter().filter(|(other, _)| other == text);
            let compiles = |way: &Way| {
                search
                    .rated
                    .iter()
                    .any(|rated| is_source_of(&rated.way, way))
            };
            text.contains("too deep") || asked.any(|(_, way)| compiles(way))
        };
        let others: Vec<_> = refused.iter().filter(|(text, _)| helps(text)).collect();
        search.try_all(with_settings(&others));
    }
    if unknown.settings {
        search.repeat(|search| {
            if has_optimizer {
                search.improve(MODES, |way, mode| (way.runs, way.via_ir) = mode);
            }
            // The runs come before the EVM version: one without shifts writes constants like many runs do.
            if search.best().is_some_and(|best| best.way.runs.is_some()) {
                search.improve(RUNS, |way, runs| way.runs = Some(runs));
                search.repeat(|search| {
                    let runs = search.runs_around_best();
                    search.improve(runs, |way, runs| way.runs = Some(runs));
                });
            }
            search.improve(EVM_VERSIONS, |way, evm| way.evm_version = Some(evm));
            search.improve(&releases, |way, release| way.release.clone_from(release));
        });
    }
    let Some(best) = search.best().cloned() else {
        return Err(search.why_not());
    };
    // Everything that was tried after the best one differs from it in one thing, so these have its settings.
    let is_equal = |other: &&Rated| {
        let is_same = other.contract == best.contract && other.rating == best.rating;
        is_same && other.way.release != best.way.release
    };
    let equal = search.rated.iter().filter(is_equal);
    let equal = equal.map(|other| release(&other.way.release).to_string());
    let equal_releases = equal.collect();
    let used = search.compiled_as(&best.way, best.contract.as_deref());
    let found = FoundSettings {
        contract_name: best.contract,
        compiler_version: used.compiler_version.clone(),
        optimizer_runs: used.optimizer_runs,
        via_ir: used.is_via_ir(),
        evm_version: used.evm_version.clone(),
        compiled: search.rated.len(),
        refused: search.refused.len(),
        alike_percent: best.rating.alike / 10_000,
        equal_releases,
    };
    *submission = used;
    Ok(found)
}

#[cfg(all(test, unix))]
#[path = "settings_tests.rs"]
mod tests;
