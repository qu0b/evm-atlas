//! Compiles staged bundles, several at once.
//!
//! Every thread takes the next file, but results count in the order of the files. So the outcome is
//! the same for any number of threads, and one slow bundle only occupies one of them.

use super::{
    MAX_BUNDLE_BYTES, RejectedBundle, is_proven, load_existing_submissions, rejected, save_records,
    write_atomic,
};
use crate::progress::VerifiedSubmissionRecord;
use crate::segment::{mark_host_fault, open_staged};
use crate::verify::{
    Compilers, HostFault, MAX_JSON_VALUES, SubmissionBundle, VerificationReport, VerificationTier,
    charge_json_values, sha256_hex, shorten,
};
use crate::{AtlasStore, normalize_hex_lower};
use anyhow::{Context, Result, anyhow, bail};
use std::any::Any;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::num::NonZeroUsize;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

pub(super) fn read_bundle(staging: &Path, path: &Path) -> Result<Vec<u8>> {
    read_bundle_json(open_staged(staging, path)?)
}

/// The JSON of a bundle, unless it is larger or has more values than
/// [`promote_staging`](super::promote_staging) takes.
pub fn read_bundle_json(bundle: impl Read) -> Result<Vec<u8>> {
    let mut raw = Vec::new();
    bundle.take(MAX_BUNDLE_BYTES + 1).read_to_end(&mut raw)?;
    if raw.len() as u64 > MAX_BUNDLE_BYTES {
        bail!("bundle is larger than {MAX_BUNDLE_BYTES} bytes");
    }
    charge_json_values(&raw, &mut { MAX_JSON_VALUES })?;
    Ok(raw)
}

/// What the promoted segments already contain. A record whose bundle is not there does not count: it
/// comes from a version that checked less and kept no bundles, so its bundle is checked like a new
/// one if somebody stages it again.
pub(super) struct Promoted {
    /// The best tier of each codehash.
    pub tiers: BTreeMap<String, VerificationTier>,
    /// The best tier that a record without its bundle gives each codehash.
    pub without_bundle: BTreeMap<String, VerificationTier>,
    /// Digests of the bundles that proved one.
    pub proven_artifacts: BTreeSet<String>,
}

impl Promoted {
    /// The contracts that would have a lower tier if only records with a bundle counted.
    fn unpublished(self) -> Vec<String> {
        let Self {
            tiers,
            mut without_bundle,
            ..
        } = self;
        without_bundle
            .retain(|codehash, tier| tiers.get(codehash).is_none_or(|t| t.rank() < tier.rank()));
        without_bundle.into_keys().collect()
    }

    /// Whether a bundle can be skipped. Once this is true it stays true.
    fn covers(&self, artifact_sha256: Option<&str>, codehash: Option<&str>) -> bool {
        // The same sources and settings give the same result again.
        artifact_sha256.is_some_and(|a| self.proven_artifacts.contains(a))
            // Nothing a bundle can achieve beats these, so do not spend a compilation on it.
            || codehash
                .and_then(|c| self.tiers.get(c))
                .is_some_and(|t| t.rank() >= VerificationTier::BytecodeExact.rank())
    }
}

#[derive(Default)]
pub(super) struct Outcome {
    pub accepted: u64,
    pub skipped_duplicate: u64,
    pub rejected: Vec<RejectedBundle>,
    pub not_checked: Vec<RejectedBundle>,
    pub segments: u64,
    pub without_bundle: Vec<String>,
}

/// Why a bundle was not accepted. The reasons are cut before they wait for an earlier file: they can
/// quote a bundle, and while one bundle compiles, another thread can refuse thousands.
enum Refusal {
    Rejected(String),
    /// The submission may be good. The rest of the run goes on, because a bundle can bring this about
    /// itself, for example by needing more memory than the machine has.
    NotChecked(String),
}

impl From<String> for Refusal {
    fn from(reason: String) -> Self {
        Self::Rejected(shorten(&reason))
    }
}

impl From<&str> for Refusal {
    fn from(reason: &str) -> Self {
        Self::Rejected(reason.to_string())
    }
}

impl From<anyhow::Error> for Refusal {
    fn from(err: anyhow::Error) -> Self {
        let reason = shorten(&format!("{err:#}"));
        if err.is::<HostFault>() {
            Self::NotChecked(reason)
        } else {
            Self::Rejected(reason)
        }
    }
}

/// This run was started without something that it needs to check the bundle.
fn not_configured(missing: &str) -> Refusal {
    anyhow!("{missing}").context(HostFault).into()
}

/// `0x` and 64 digits.
const CODEHASH_LEN: usize = 66;

/// The result for one file, before it is compared with those of the files before it.
struct Checked {
    artifact_sha256: Option<String>,
    /// Absent if it is too long to be one.
    codehash: Option<String>,
    /// Files that are not published.
    unused_files: Vec<String>,
    record: Result<VerifiedSubmissionRecord, Refusal>,
}

struct State {
    promoted: Promoted,
    outcome: Outcome,
    /// Accepted records that are in no segment yet.
    records: Vec<VerifiedSubmissionRecord>,
    last_save: Instant,
    /// Files that a thread has taken, and files whose result has counted.
    taken: usize,
    counted: usize,
    /// Results that wait for an earlier file.
    waiting: BTreeMap<usize, Checked>,
    /// Why no more files are taken.
    failed: Option<anyhow::Error>,
}

impl State {
    fn new(promoted: Promoted) -> Self {
        Self {
            promoted,
            outcome: Outcome::default(),
            records: Vec::new(),
            last_save: Instant::now(),
            taken: 0,
            counted: 0,
            waiting: BTreeMap::new(),
            failed: None,
        }
    }
}

/// How a bundle is compared with its target, see [`crate::verify::verify_submission_with_compiler`].
pub(super) type Verify =
    fn(&SubmissionBundle, target_runtime: &[u8], &Compilers) -> Result<VerificationReport>;

pub(super) struct BundleQueue<'a> {
    /// The directory that the files were found in.
    pub staging: &'a Path,
    pub files: &'a [PathBuf],
    pub store: Option<AtlasStore>,
    pub compilers: &'a Compilers,
    pub verify: Verify,
    pub sourcify_dir: &'a Path,
    pub submissions_dir: &'a Path,
    /// Where accepted bundles are kept, each named after its digest.
    pub bundles_dir: &'a Path,
    pub chain_id: u64,
    pub save_interval: Duration,
}

impl BundleQueue<'_> {
    /// Compile all bundles with `jobs` threads, and write the accepted ones to `submissions_dir`.
    pub(super) fn run(self, jobs: NonZeroUsize) -> Result<Outcome> {
        let worker = Worker {
            staging: self.staging,
            files: self.files,
            store: self.store.map(Mutex::new),
            compilers: self.compilers,
            verify: self.verify,
            submissions_dir: self.submissions_dir,
            bundles_dir: self.bundles_dir,
            save_interval: self.save_interval,
            state: Mutex::new(State::new(load_existing_submissions(
                self.sourcify_dir,
                self.submissions_dir,
                self.bundles_dir,
                self.chain_id,
            )?)),
        };
        thread::scope(|scope| {
            for _ in 0..jobs.get().min(self.files.len()) {
                scope.spawn(|| worker.run());
            }
        });
        let mut state = worker.state.into_inner().unwrap();
        if let Some(err) = state.failed {
            return Err(err);
        }
        state.outcome.segments += save_records(&mut state.records, self.submissions_dir)?;
        state.outcome.without_bundle = state.promoted.unpublished();
        Ok(state.outcome)
    }
}

/// Where the bundle with this digest is published.
pub(super) fn kept_path(bundles_dir: &Path, artifact_sha256: &str) -> PathBuf {
    bundles_dir.join(format!("{artifact_sha256}.json"))
}

/// What the threads share.
struct Worker<'a> {
    staging: &'a Path,
    files: &'a [PathBuf],
    /// SQLite connections cannot be used by two threads at once.
    store: Option<Mutex<AtlasStore>>,
    compilers: &'a Compilers,
    verify: Verify,
    submissions_dir: &'a Path,
    bundles_dir: &'a Path,
    save_interval: Duration,
    state: Mutex<State>,
}

impl Worker<'_> {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    fn run(&self) {
        while let Some(index) = self.take() {
            let checked = self.check(&self.files[index]);
            self.count(index, checked);
        }
    }

    fn take(&self) -> Option<usize> {
        let state = &mut *self.state();
        if state.failed.is_some() || state.taken == self.files.len() {
            return None;
        }
        state.taken += 1;
        Some(state.taken - 1)
    }

    /// Add the result of a file, and those that waited for it. Save them if it is time: not when a
    /// file is taken, because the last ones may all be taken long before they are done.
    fn count(&self, index: usize, checked: Checked) {
        let state = &mut *self.state();
        state.waiting.insert(index, checked);
        while let Some(checked) = state.waiting.remove(&state.counted) {
            let path = &self.files[state.counted];
            state.counted += 1;
            if state.promoted.covers(
                checked.artifact_sha256.as_deref(),
                checked.codehash.as_deref(),
            ) {
                state.outcome.skipped_duplicate += 1;
                continue;
            }
            let record = match checked.record {
                Ok(record) => record,
                Err(Refusal::Rejected(reason)) => {
                    state.outcome.rejected.push(rejected(path, reason));
                    continue;
                }
                Err(Refusal::NotChecked(reason)) => {
                    state.outcome.not_checked.push(rejected(path, reason));
                    continue;
                }
            };
            let best = state
                .promoted
                .tiers
                .entry(record.codehash.clone())
                .or_insert(VerificationTier::Unresolved);
            if record.tier.rank() <= best.rank() {
                state.outcome.skipped_duplicate += 1;
                continue;
            }
            // Before the record, so that no record names a bundle that nobody has.
            let artifact = record.artifact_sha256.clone().unwrap_or_default();
            match self.keep(path, &checked.unused_files, &artifact) {
                Ok(true) => {}
                Ok(false) => {
                    let reason = "the file was changed or removed while it was checked, or \
                                  cannot be read any more";
                    state.outcome.not_checked.push(rejected(path, reason));
                    continue;
                }
                Err(err) => {
                    state.failed = Some(err);
                    return;
                }
            }
            *best = record.tier;
            if is_proven(record.tier) {
                state.promoted.proven_artifacts.insert(artifact);
            }
            state.outcome.accepted += 1;
            state.records.push(record);
        }
        if state.last_save.elapsed() >= self.save_interval {
            match save_records(&mut state.records, self.submissions_dir) {
                Ok(segments) => state.outcome.segments += segments,
                Err(err) => {
                    state.failed = Some(err);
                    return;
                }
            }
            state.last_save = Instant::now();
        }
    }

    /// Publish a staged bundle, or return `false` if it is no longer the one with this digest. It is
    /// read again because all bundles that wait for an earlier one could together be larger than the
    /// memory.
    fn keep(&self, staged: &Path, unused_files: &[String], artifact_sha256: &str) -> Result<bool> {
        let published = read_bundle(self.staging, staged)
            .and_then(|raw| Ok(serde_json::from_slice::<SubmissionBundle>(&raw)?))
            .and_then(|bundle| bundle.without(unused_files).published());
        match published {
            Ok(json) if sha256_hex(&json) == artifact_sha256 => {
                write_atomic(&kept_path(self.bundles_dir, artifact_sha256), &json).map(|()| true)
            }
            _ => Ok(false),
        }
    }

    fn check(&self, path: &Path) -> Checked {
        let mut checked = Checked {
            artifact_sha256: None,
            codehash: None,
            unused_files: Vec::new(),
            record: Err("".into()),
        };
        checked.record = match read_bundle(self.staging, path) {
            Ok(raw) => self.verify(&raw, &mut checked),
            Err(err) => Err(mark_host_fault(err.context("read error")).into()),
        };
        checked
    }

    fn verify(
        &self,
        raw: &[u8],
        checked: &mut Checked,
    ) -> Result<VerifiedSubmissionRecord, Refusal> {
        let covered = |checked: &Checked| {
            let (artifact, codehash) = (&checked.artifact_sha256, &checked.codehash);
            if self
                .state()
                .promoted
                .covers(artifact.as_deref(), codehash.as_deref())
            {
                // `count` comes to the same conclusion, and does not reject the bundle.
                return Err("already promoted".to_string());
            }
            Ok(())
        };
        let bundle: SubmissionBundle = serde_json::from_slice(raw)
            .map_err(|err| format!("invalid SubmissionBundle JSON: {err}"))?;
        checked.artifact_sha256 = Some(sha256_hex(&bundle.published()?));
        checked.codehash =
            Some(normalize_hex_lower(&bundle.codehash)).filter(|c| c.len() <= CODEHASH_LEN);
        covered(checked)?;
        let store = self.store.as_ref().ok_or_else(|| {
            not_configured("no --db store configured to resolve target runtime bytecode")
        })?;
        self.compilers.select(&bundle)?;
        let target = store
            .lock()
            .unwrap()
            .bytecode_by_codehash(&bundle.codehash)
            .context(HostFault)?
            .ok_or_else(|| format!("target codehash {} not found in store", bundle.codehash))?;
        // Without this, a bug that one bundle triggers would end the promotion of all, on every run.
        // Nothing that the threads share is locked or changed in here.
        let report = catch_unwind(AssertUnwindSafe(|| {
            (self.verify)(&bundle, &target, self.compilers)
        }))
        .map_err(|panic| format!("bug in the verifier: {}", panic_message(panic.as_ref())))??;
        if !report.accepted {
            return Err(report.reason.into());
        }
        let published = bundle.without(&report.unused_files).published()?;
        checked.unused_files = report.unused_files;
        let compiler = bundle.compiler_name().to_string();
        Ok(VerifiedSubmissionRecord {
            codehash: report.target_codehash,
            tier: report.tier.ok_or("verification produced no tier")?,
            submitter: bundle.submitter,
            license: bundle.license,
            compiler: Some(compiler),
            compiler_version: report.recompiled_with,
            pass_name: bundle.pass_name,
            model: bundle.model,
            selector_f1: Some(report.selector_f1),
            artifact_sha256: Some(sha256_hex(&published)),
            not_checked: Some(report.not_checked),
        })
    }
}

/// The message of a panic. It may quote the input, so it is cut like those of compilers.
fn panic_message(panic: &(dyn Any + Send)) -> String {
    let text = panic.downcast_ref::<&str>().copied();
    let text = text.or_else(|| panic.downcast_ref::<String>().map(String::as_str));
    shorten(text.unwrap_or("panic without a message"))
}

#[cfg(all(test, unix))]
#[path = "bundles_tests.rs"]
mod tests;
