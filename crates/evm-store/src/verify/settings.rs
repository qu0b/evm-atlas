//! Finds out how a contract was compiled, for the author of a source who does not know.
//!
//! The code of a contract does not say if the optimizer was on, for how many runs, or for which EVM version
//! it was made, and two of five contracts do not even name the release of the compiler. As long as one of
//! these is wrong, every function is another one, and what is wrong in the source does not show. But all of
//! them can be tried: the right ones make the code most like that of the contract, also if the source still
//! has mistakes.
//!
//! This only chooses what to verify. It accepts nothing.

use super::comparison::Code;
use super::compiler::{installed, release};
use super::solc_before_json::is_before;
use super::{
    CompiledRuntime, Compilers, Metadata, SubmissionBundle, VerificationTier, is_solidity,
    recompile_any_license, validate_envelope, verify_recompiled,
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
        Self {
            proven: tier
                .flatten()
                .filter(|&t| t >= VerificationTier::BytecodeExecMatch),
            alike: alike(target, compiled),
        }
    }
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
    rated: Vec<(Way, Rating)>,
    /// Why others gave none.
    refused: Vec<(Way, Error)>,
}

impl Search<'_> {
    /// The submission, compiled in this way.
    fn compiled_as(&self, way: &Way) -> SubmissionBundle {
        let mut submission = self.submission.clone();
        submission.compiler_version.clone_from(&way.release);
        if self.unknown.settings {
            submission.optimizer_runs = way.runs;
            submission.via_ir = way.via_ir;
            submission.evm_version = way.evm_version.map(str::to_string);
        }
        submission
    }

    fn rate(&self, way: &Way) -> Result<Rating> {
        let submission = self.compiled_as(way);
        let compiled = recompile_any_license(&submission, self.target, self.compilers)?;
        Ok(Rating::of(self.target, &compiled))
    }

    /// Compile in each of these ways that is new, several at once.
    fn try_all(&mut self, ways: impl IntoIterator<Item = Way>) {
        let ways = ways.into_iter();
        let ways: Vec<Way> = ways.filter(|way| self.tried.insert(way.clone())).collect();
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
                Ok(rating) => self.rated.push((way.clone(), rating)),
                Err(err) => self.refused.push((way.clone(), err)),
            }
        }
    }

    /// The best one so far, the first one if there are several.
    fn best(&self) -> Option<&(Way, Rating)> {
        self.rated.iter().rev().max_by_key(|(_, rating)| *rating)
    }

    fn is_proven(&self) -> bool {
        self.best()
            .is_some_and(|(_, rating)| rating.proven.is_some())
    }

    /// Try `ways` to change the best one, unless there is nothing left to improve.
    fn improve<T>(&mut self, values: impl IntoIterator<Item = T>, change: impl Fn(&mut Way, T)) {
        let Some((best, _)) = self.best().filter(|_| !self.is_proven()) else {
            return;
        };
        let best = best.clone();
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
        let Some((best, _)) = self.best() else {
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
        let (_, err) = refused.swap_remove(telling.unwrap_or(0));
        err.context(format!("none of {count} ways to compile the sources works"))
    }
}

/// Whether the compiler only says that the sources are for another release.
fn is_other_release(err: &Error) -> bool {
    format!("{err:#}").contains("compiler version")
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

/// Compile `submission` in all ways that are usual, set in it what is `unknown` to those that make its code
/// most like the target, and say which these are.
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
    search.try_all(releases.iter().map(|release| Way {
        release: release.clone(),
        runs: has_optimizer.then_some(RUNS[0]),
        via_ir: false,
        evm_version: None,
    }));
    if unknown.settings && search.rated.is_empty() {
        // Some sources need a setting: `viaIR` if the stack is too deep without it, or an EVM version that has
        // an instruction which they name.
        let refused = search.refused.iter();
        let refused = refused.filter(|(_, err)| !is_other_release(err));
        let refused: Vec<Way> = refused.map(|(way, _)| way.clone()).collect();
        let other_modes = refused.iter().flat_map(|way| {
            MODES.map(|(runs, via_ir)| Way {
                runs,
                via_ir,
                ..way.clone()
            })
        });
        let other_evms = refused.iter().flat_map(|way| {
            EVM_VERSIONS.map(|evm| Way {
                evm_version: Some(evm),
                ..way.clone()
            })
        });
        search.try_all(other_modes.chain(other_evms));
    }
    if unknown.settings {
        search.repeat(|search| {
            if has_optimizer {
                search.improve(MODES, |way, mode| (way.runs, way.via_ir) = mode);
            }
            // The runs come before the EVM version: one without shifts writes constants like many runs do.
            if search.best().is_some_and(|(way, _)| way.runs.is_some()) {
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
    let Some((best, rating)) = search.best().cloned() else {
        return Err(search.why_not());
    };
    // Everything that was tried after the best one differs from it in one thing, so these have its settings.
    let is_equal = |(way, other): &&(Way, Rating)| way.release != best.release && *other == rating;
    let equal = search.rated.iter().filter(is_equal);
    let equal = equal.map(|(way, _)| release(&way.release).to_string());
    let used = search.compiled_as(&best);
    let found = FoundSettings {
        compiler_version: used.compiler_version.clone(),
        optimizer_runs: used.optimizer_runs,
        via_ir: used.is_via_ir(),
        evm_version: used.evm_version.clone(),
        compiled: search.rated.len(),
        refused: search.refused.len(),
        alike_percent: rating.alike / 10_000,
        equal_releases: equal.collect(),
    };
    *submission = used;
    Ok(found)
}

#[cfg(all(test, unix))]
#[path = "settings_tests.rs"]
mod tests;
