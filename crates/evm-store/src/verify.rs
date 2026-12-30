//! Deterministic verification for source/decompilation submissions against target EVM bytecode.
//!
//! Assigns an objective [`VerificationTier`] without trusting submitters:
//! - [`VerificationTier::BytecodeExact`] (`T0`): bit-for-bit `keccak256` match including metadata.
//! - [`VerificationTier::BytecodeExecMatch`] (`T1`): bit-for-bit executable bytecode match after
//!   stripping trailing Solidity/Vyper CBOR auxdata and masking bounded immutable/library ranges.
//!   After a recompilation the auxdata is not stripped: only the digests of the source are free.
//!   Inline assembly could read them or jump into them, so only T0 says something about these 32
//!   bytes.
//! - [`VerificationTier::RevmEquivalent`] (`T2`): reserved for differential `revm` execution proofs.
//! - [`VerificationTier::CandidateCompiled`] (`T3`): compiles to valid runtime bytecode matching
//!   recovered `evm-re` ABI selectors/proxy structure. What the functions do is not compared: a
//!   source that lists the selectors and does nothing gets this tier.
//!
//! Only a recompilation proves that the submitted *sources* belong to the bytecode. Without a
//! compiler, `compiled_runtime_hex` is the submitter's claim (copying the on-chain code gives an
//! exact match), so such a report has no [`VerificationReport::recompiled_with`] and
//! `dataset promote` does not accept it.
//!
//! No tier says anything about the constructor. The target is the code that it returned, and one
//! `codehash` can be the result of many: two tokens that share it can have given everything to two
//! different owners. Whoever has the code that created a contract can check it with
//! [`verify_submission_with_creation`]. And a tier is about the code: names and comments change nothing
//! in it, so only a digest of the source in the code can confirm them, if there is one.
//! [`VerificationReport::not_checked`] says so in each report.

pub use crate::sha256::{sha256_bytes, sha256_hex};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tiny_keccak::{Hasher, Keccak};

pub(crate) mod comparison;
mod compiler;
mod creation;
mod json_values;
mod settings;
mod siblings;
mod solc;
mod solc_before_json;
mod source_lines;
mod vyper;

pub use comparison::{
    CodeComparison, Difference, Metadata, OtherMetadata, OtherName, compare_code,
    compare_submission,
};
pub use compiler::{CompiledRuntime, NoSuchContract, SeveralContracts, is_source_path};
pub(crate) use compiler::{HostFault, shorten};
pub use creation::{CreationReport, verify_submission_with_creation};
pub(crate) use json_values::{MAX_JSON_VALUES, charge_json_values};
pub use settings::{FoundSettings, Unknown, contract_names, find_settings};
pub use siblings::{Siblings, verify_submission_and_siblings};
pub(crate) use solc::has_immutables;
pub use solc::{build_solc_standard_json, compile_submission_with_solc};
pub use source_lines::SourceLine;
pub use vyper::{build_vyper_standard_json, compile_submission_with_vyper};

/// The compilers that rebuild submissions. Each is a binary, or a directory with one per version.
#[derive(Debug, Clone, Default)]
pub struct Compilers {
    pub solc: Option<PathBuf>,
    pub vyper: Option<PathBuf>,
}

impl Compilers {
    /// Fail if one of them cannot be started, so that it does not count against the submissions.
    pub fn check(&self) -> Result<()> {
        for (name, path) in [("solc", &self.solc), ("vyper", &self.vyper)] {
            if let Some(path) = path {
                compiler::check_compiler(name, path)?;
            }
        }
        Ok(())
    }

    /// The compiler for the language of `submission`. That one is not given is not the fault of the
    /// submission, but no option provides one for a language other than these two.
    pub(crate) fn select(&self, submission: &SubmissionBundle) -> Result<&Path> {
        let language = &submission.language;
        let (path, option) = if is_vyper(submission) {
            (&self.vyper, "--vyper")
        } else if is_solidity(submission) {
            (&self.solc, "--solc")
        } else {
            bail!(
                "submission language {:?} is not supported, only \"solidity\" and \"vyper\"",
                shorten(language)
            );
        };
        path.as_deref()
            .with_context(|| format!("no {option} configured, but language {language:?} needs {option} to recompile the sources"))
            .context(HostFault)
    }
}

fn is_vyper(submission: &SubmissionBundle) -> bool {
    submission.language.eq_ignore_ascii_case("vyper")
}

fn is_solidity(submission: &SubmissionBundle) -> bool {
    submission.language.eq_ignore_ascii_case("solidity")
}

/// Settings that are in copies of a compiler input or metadata file and have no effect on the code.
/// They are neither given to the compiler nor published. Vyper has no libraries to link.
fn unused_settings(submission: &SubmissionBundle) -> &'static [&'static str] {
    if is_vyper(submission) {
        &["outputSelection", "compilationTarget", "libraries"]
    } else {
        &["outputSelection", "compilationTarget"]
    }
}

/// The `compiler_settings` without [`unused_settings`].
fn used_settings(
    submission: &SubmissionBundle,
) -> Option<serde_json::Map<String, serde_json::Value>> {
    let mut settings = submission.compiler_settings.clone()?;
    for key in unused_settings(submission) {
        settings.remove(*key);
    }
    Some(settings)
}

/// Maximum length in bytes of a single immutable or linked-library mask range (one EVM word).
pub const MAX_SINGLE_IMMUTABLE_RANGE_LEN: usize = 32;

/// Maximum fraction of executable bytecode bytes that may be masked as immutables/libraries (25%).
pub const MAX_IMMUTABLE_MASK_PCT: usize = 25;

/// Most bytes that the names of unused files can have together. A result waits in memory for those of
/// earlier bundles, and a bundle has room for 16 MiB of names. All files of the largest dev contract
/// have 20 KB.
const MAX_UNUSED_NAMES_LEN: usize = 64 << 10;

/// Most files that are left out, or changed, one at a time to see whether the contract needs them, or
/// whether a digest covers them. Each one takes a compilation. Vyper contracts of the dev set have up to 22.
const MAX_FILES_TRIED: usize = 32;

/// When to stop that, for submissions that take long to compile.
const TIME_FOR_FILES: Duration = Duration::from_secs(600);

/// Longest text in a published row, in bytes.
pub(crate) const MAX_RECORD_TEXT_LEN: usize = 256;

/// Whether a text can be published. A segment takes no row above a certain size, and a terminal
/// would obey control characters.
pub(crate) fn is_record_text(text: &str) -> bool {
    text.len() <= MAX_RECORD_TEXT_LEN && !text.contains(char::is_control)
}

/// Largest code whose ABI is recovered to compare it with a target of ordinary size, in bytes.
/// Contracts on chain have at most 24,576 (EIP-170), but compilers do not enforce that, and the
/// analysis takes about 550 times the size of the code in memory. This leaves room for candidates
/// that were compiled without the optimizer.
const MAX_ANALYZED_LEN: usize = 128 << 10;

/// Permissive SPDX license expressions accepted for decompiled source submissions.
pub const ALLOWED_SUBMISSION_LICENSES: &[&str] = &[
    "CC0-1.0",
    "MIT",
    "Apache-2.0",
    "MIT OR Apache-2.0",
    "Apache-2.0 OR MIT",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "Unlicense",
];

/// Objective verification tier for a `codehash` in the global progress index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationTier {
    Unresolved,
    CandidateCompiled,
    RevmEquivalent,
    BytecodeExecMatch,
    BytecodeExact,
    SourcifyRef,
}

impl VerificationTier {
    /// Strict precedence rank (`SourcifyRef > BytecodeExact > BytecodeExecMatch > RevmEquivalent > CandidateCompiled > Unresolved`).
    pub fn rank(self) -> u8 {
        match self {
            Self::Unresolved => 0,
            Self::CandidateCompiled => 1,
            Self::RevmEquivalent => 2,
            Self::BytecodeExecMatch => 3,
            Self::BytecodeExact => 4,
            Self::SourcifyRef => 5,
        }
    }

    pub fn is_covered(self) -> bool {
        !matches!(self, Self::Unresolved)
    }

    pub fn short_tag(self) -> &'static str {
        match self {
            Self::SourcifyRef => "S ",
            Self::BytecodeExact => "T0",
            Self::BytecodeExecMatch => "T1",
            Self::RevmEquivalent => "T2",
            Self::CandidateCompiled => "T3",
            Self::Unresolved => "  ",
        }
    }
}

/// Byte range inside executable runtime bytecode representing a constructor immutable or linked library.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImmutableRange {
    pub offset: usize,
    pub len: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Self-contained contributor submission bundle for a single target `codehash`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmissionBundle {
    pub schema_version: u32,
    pub codehash: String,
    pub submitter: String,
    pub license: String,
    pub language: String,
    pub compiler: String,
    pub compiler_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evm_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub optimizer_runs: Option<u32>,
    #[serde(default)]
    pub via_ir: bool,
    #[serde(default)]
    pub sources: BTreeMap<String, String>,
    /// Optional target contract when `sources` declares several: `Name` or `path/File.sol:Name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contract_name: Option<String>,
    /// Complete Standard JSON `settings` for solc or Vyper, for what the fields above cannot express
    /// (remappings, libraries, optimizer details, search paths). Replaces `evm_version`,
    /// `optimizer_runs` and `via_ir`, which must then be left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compiler_settings: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(default)]
    pub immutable_ranges: Vec<ImmutableRange>,
    /// Hex-encoded compiled runtime bytecode (`0x...` or bare hex; optional when verifying with a compiler).
    #[serde(default)]
    pub compiled_runtime_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pass_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
}

impl SubmissionBundle {
    /// Whether solc makes the code from its intermediate language. One of two fields says so.
    pub fn is_via_ir(&self) -> bool {
        let settings = self.compiler_settings.as_ref();
        let setting = settings.and_then(|settings| settings.get("viaIR"));
        self.via_ir || setting == Some(&serde_json::Value::Bool(true))
    }

    /// The same submission without some of its files.
    pub fn without(&self, files: &[String]) -> Self {
        let mut smaller = self.clone();
        for file in files {
            smaller.sources.remove(file);
        }
        smaller
    }

    /// The name of the compiler that builds it. `compiler` is only what the submitter calls it, and next
    /// to the version of the one that ran, any other name would look checked.
    pub fn compiler_name(&self) -> &str {
        if is_vyper(self) {
            "vyper"
        } else if !is_solidity(self) {
            &self.compiler
        } else if compiler::solar_version(&self.compiler_version).is_some() {
            "solar"
        } else {
            "solc"
        }
    }

    /// The JSON that is published if the bundle is accepted: only what a recompilation uses.
    ///
    /// The staged file can hold more, which no check has seen: unknown fields, a source that a second
    /// one with the same name replaces, an `outputSelection`, a `compiled_runtime_hex` that is not even
    /// hex, another name for the compiler. The same submission also gets the same digest, however its
    /// JSON was written.
    ///
    /// What remains can still have text without effect: comments, and nested settings that a compiler
    /// ignores. solc refuses unknown ones, but 0.5.0 and older versions do not.
    pub fn published(&self) -> Result<Vec<u8>> {
        let used = Self {
            compiler: self.compiler_name().to_string(),
            immutable_ranges: Vec::new(),
            compiled_runtime_hex: String::new(),
            compiler_settings: used_settings(self),
            ..self.clone()
        };
        Ok(serde_json::to_vec(&used)?)
    }

    /// The same sources and settings as a submission for another contract, whose bytecode is not the
    /// one that this submission may have.
    pub fn for_codehash(&self, codehash: &str) -> Self {
        Self {
            codehash: codehash.to_string(),
            compiled_runtime_hex: String::new(),
            ..self.clone()
        }
    }
}

/// A part of a submission that its tier says nothing about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotChecked {
    /// No compiler ran, so nothing connects the sources with the bytecode.
    Sources,
    /// What it stored when the contract was created: who owns it, or who has the first balance.
    Constructor,
    /// What the functions do. Only their selectors were compared.
    Functions,
    /// What has no effect on the code: names, comments, and imported files that nothing uses. They are
    /// those of the original if the digest that its compiler wrote into the code is the same and covers
    /// every file. Vyper and solc up to 0.4.6 write none, and solc can be told not to.
    NamesAndComments,
    /// Whether all files belong to the contract. The compiler says that it does not use some, but the
    /// code is another one without them. Or there are too many to try each one.
    Files,
    /// What the files are called, if a digest confirms what is in them and nothing else. Vyper names a
    /// contract after its file, so that name can be a false one. Part of [`Self::NamesAndComments`].
    FileNames,
}

impl NotChecked {
    pub fn explain(self) -> &'static str {
        match self {
            Self::Sources => "the sources, because no compiler ran",
            Self::Constructor => {
                "the constructor, because the runtime code does not show what it did"
            }
            Self::Functions => "what the functions do, because only their selectors were compared",
            Self::NamesAndComments => {
                "names, comments, and imports without effect on the code, because no digest in the code \
                 confirms them"
            }
            Self::Files => {
                "whether all files belong to the contract, because the code is another one without some"
            }
            Self::FileNames => {
                "the names of the files, one of which is that of the contract, because the digest only \
                 covers what is in them"
            }
        }
    }

    /// For an accepted submission. If the sources are not checked, neither is anything in them.
    fn by(tier: VerificationTier, was_recompiled: bool, has_same_digest: bool) -> Vec<Self> {
        let mut parts = vec![if was_recompiled {
            Self::Constructor
        } else {
            Self::Sources
        }];
        if tier.rank() < VerificationTier::RevmEquivalent.rank() {
            parts.push(Self::Functions);
        }
        if was_recompiled && !has_same_digest {
            parts.push(Self::NamesAndComments);
        }
        parts
    }
}

/// Detailed deterministic verification report for a submission.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerificationReport {
    pub accepted: bool,
    pub tier: Option<VerificationTier>,
    pub target_codehash: String,
    pub compiled_codehash: String,
    pub target_raw_len: usize,
    pub target_exec_len: usize,
    pub compiled_raw_len: usize,
    pub compiled_exec_len: usize,
    pub masked_bytes: usize,
    pub first_mismatch_offset: Option<usize>,
    pub selector_precision: f64,
    pub selector_recall: f64,
    pub selector_f1: f64,
    pub reason: String,
    /// Exact version of the compiler that rebuilt the bytecode from `sources`. Absent when the
    /// bytecode was supplied by the submitter, in which case the report says nothing about them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recompiled_with: Option<String>,
    /// Values found in the target at the positions the compiler left open, by immutable or library.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub immutable_values: BTreeMap<String, String>,
    /// Digests of the source in the target that differ from those of the submission, by offset. They
    /// need not match, but the code could read them, for example as an address.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub source_digests: BTreeMap<usize, String>,
    /// Files that have nothing to do with the contract: the code is the same without them. They can
    /// say anything about it, so a submission is published without them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unused_files: Vec<String>,
    /// What the tier says nothing about. Empty if the submission is rejected.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_checked: Vec<NotChecked>,
    /// About the constructor, if the code that created the contract was given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creation: Option<CreationReport>,
}

impl VerificationReport {
    /// What nobody checked for all contracts with this `codehash`, which is what a record is about.
    /// Creation code only says something about the contract that it created.
    pub fn not_checked_for_codehash(&self) -> Vec<NotChecked> {
        let confirmed = self.creation.iter().flat_map(|creation| &creation.confirms);
        let mut parts: Vec<_> = confirmed.chain(&self.not_checked).copied().collect();
        // Without the creation code, the names and comments are not checked, and these are among them.
        parts.retain(|part| *part != NotChecked::FileNames);
        parts.sort();
        parts
    }
}

impl VerificationReport {
    /// How much the sources are worth, to compare results for the same target.
    fn proves(&self) -> (Option<VerificationTier>, bool) {
        let text = !self.not_checked.contains(&NotChecked::NamesAndComments);
        (self.tier, text)
    }
}

/// Compute lowercase `0x`-prefixed Keccak-256 hex digest.
pub fn keccak256_hex(bytes: &[u8]) -> String {
    let mut k = Keccak::v256();
    k.update(bytes);
    let mut out = [0u8; 32];
    k.finalize(&mut out);
    format!("0x{}", hex::encode(out))
}

/// Check whether `license` is in the explicit permissive SPDX allowlist for submissions.
pub fn is_allowed_submission_license(license: &str) -> bool {
    let trimmed = license.trim();
    ALLOWED_SUBMISSION_LICENSES.contains(&trimmed)
}

/// Whether an SPDX expression allows using the text under one of [`ALLOWED_SUBMISSION_LICENSES`]:
/// all parts of an `AND`, or one side of an `OR`, which binds less.
fn is_permissive_expression(expression: &str) -> bool {
    let mut text = expression.trim();
    if let Some(inner) = text.strip_prefix('(').and_then(|t| t.strip_suffix(')'))
        && !inner.contains(['(', ')'])
    {
        text = inner;
    }
    text.split(" OR ").any(|alternative| {
        alternative.split(" AND ").all(|id| {
            let id = id.trim();
            ALLOWED_SUBMISSION_LICENSES
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(id))
        })
    })
}

const SPDX_LINE: &str = "SPDX-License-Identifier:";
/// Vyper's documentation tag. Most Vyper contracts state their license here and have no SPDX line.
const LICENSE_TAG: &str = "@license";
/// Licenses that files without either usually name in a notice of several lines.
const NOTICES: &[&str] = &[
    "GNU General Public License",
    "GNU Affero General Public License",
    "GNU Lesser General Public License",
    "Business Source License",
];

/// The words of `text` in lower case with one space between them, without comment signs.
fn plain_words(text: &str) -> String {
    let words = text.split(|c: char| !c.is_alphanumeric());
    let words: Vec<&str> = words.filter(|word| !word.is_empty()).collect();
    words.join(" ").to_lowercase()
}

/// Whether the text after an [`SPDX_LINE`] or a [`LICENSE_TAG`] names a permissive license: as an SPDX
/// expression, or as people write it, such as `Apache 2.0` or `The MIT License`. solc does not check
/// what follows its mark either.
fn is_permissive_name(text: &str) -> bool {
    let name = |text: &str| -> String {
        let words = plain_words(text);
        let words = words.split(' ');
        words
            .filter(|word| !matches!(*word, "the" | "license" | "version"))
            .collect()
    };
    is_permissive_expression(text)
        || ALLOWED_SUBMISSION_LICENSES
            .iter()
            .any(|allowed| name(allowed) == name(text))
}

/// What a source file states about its license: the mark that introduces it, and the text behind that.
fn stated_licenses(source: &str) -> impl Iterator<Item = (&'static str, &str)> {
    let after = |mark: &'static str| {
        source.split(mark).skip(1).map(move |rest| {
            // Not `lines()`: for the compilers, a line can also end with `\r` alone.
            let line = rest.split(['\n', '\r']).next().unwrap_or_default();
            (mark, line.split("*/").next().unwrap_or_default())
        })
    };
    let spdx = after(SPDX_LINE).map(|(mark, rest)| (mark, rest.trim()));
    let tags = after(LICENSE_TAG)
        .filter(|(_, rest)| rest.is_empty() || rest.starts_with([' ', '\t', ':']))
        .map(|(mark, rest)| (mark, rest.trim_start_matches([' ', '\t', ':']).trim_end()));
    spdx.chain(tags)
}

/// Whether a source file says under which license it is published. If not, only whoever submits it can know
/// that they may.
pub fn names_license(source: &str) -> bool {
    stated_licenses(source).next().is_some()
}

/// The license that a source file states about itself, if it is not a permissive one, after the mark
/// that introduces it.
///
/// This finds mistakes, such as a verified contract of somebody else among the sources. Whoever wants
/// to hide a license can delete it.
fn contradicting_license(source: &str) -> Option<(&'static str, &str)> {
    if names_license(source) {
        return stated_licenses(source).find(|(_, text)| !is_permissive_name(text));
    }
    let words = plain_words(source);
    let mut notices = NOTICES.iter();
    notices
        .find(|notice| words.contains(&notice.to_lowercase()))
        .map(|notice| ("", *notice))
}

/// Decode `0x`-prefixed or bare hex bytecode string.
pub fn decode_hex_bytecode(raw: &str) -> Result<Vec<u8>> {
    let cleaned: String = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .unwrap_or(raw.trim())
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if !cleaned.len().is_multiple_of(2) {
        bail!("hex bytecode has odd length ({})", cleaned.len());
    }
    hex::decode(&cleaned).context("invalid hex bytecode")
}

/// Validate immutable/library byte mask ranges against `exec_len` to prevent wildcard masking abuse.
pub fn validate_immutable_ranges(ranges: &[ImmutableRange], exec_len: usize) -> Result<Vec<bool>> {
    let mut mask = vec![false; exec_len];
    if ranges.is_empty() {
        return Ok(mask);
    }
    if exec_len == 0 {
        bail!("immutable_ranges cannot be specified for empty executable bytecode");
    }

    let mut total_masked = 0usize;
    for r in ranges {
        if r.len == 0 || r.len > MAX_SINGLE_IMMUTABLE_RANGE_LEN {
            bail!(
                "immutable range at offset {} has invalid length {} (allowed: 1..={})",
                r.offset,
                r.len,
                MAX_SINGLE_IMMUTABLE_RANGE_LEN
            );
        }
        let end = r
            .offset
            .checked_add(r.len)
            .ok_or_else(|| anyhow::anyhow!("immutable range overflow at offset {}", r.offset))?;
        if end > exec_len {
            bail!(
                "immutable range [{}..{}) exceeds executable bytecode length {}",
                r.offset,
                end,
                exec_len
            );
        }
        for slot in &mut mask[r.offset..end] {
            if *slot {
                bail!("overlapping immutable ranges around offset {}", r.offset);
            }
            *slot = true;
            total_masked += 1;
        }
    }

    // Cap total masked bytes: <= 25% of exec_len, with a 20-byte exception for minimal clones
    // (e.g., 45-byte EIP-1167 proxy carrying a 20-byte target address), strictly < exec_len.
    let pct_cap = (exec_len * MAX_IMMUTABLE_MASK_PCT) / 100;
    let max_allowed = pct_cap.max(20).min(exec_len.saturating_sub(1));
    if total_masked > max_allowed {
        bail!(
            "total masked immutable bytes ({total_masked}) exceeds maximum allowed ({max_allowed}) for exec_len={exec_len}"
        );
    }

    Ok(mask)
}

fn executable_slice(bytecode: &[u8]) -> &[u8] {
    match evm_re::metadata::parse_metadata(bytecode) {
        Some(meta) if meta.offset <= bytecode.len() => &bytecode[..meta.offset],
        _ => bytecode,
    }
}

/// Precision, recall, and F1. The last one is not computed from the other two: their rounding errors
/// would put it below a limit that it reaches exactly.
fn prf(tp: usize, pred: usize, gt: usize) -> (f64, f64, f64) {
    if pred + gt == 0 {
        return (1.0, 1.0, 1.0);
    }
    let share = |part: usize, whole: usize| part as f64 / whole.max(1) as f64;
    (share(tp, pred), share(tp, gt), share(2 * tp, pred + gt))
}

/// Mask the bytes the compiler itself left open. Unlike [`validate_immutable_ranges`] there is no
/// size limit: the positions come from the compiler, and every other byte still has to match.
fn compiler_mask(ranges: &[ImmutableRange], exec_len: usize) -> Result<Vec<bool>> {
    let mut mask = vec![false; exec_len];
    for r in ranges {
        let slots = r
            .offset
            .checked_add(r.len)
            .and_then(|end| mask.get_mut(r.offset..end))
            .ok_or_else(|| {
                anyhow::anyhow!("compiler reference at {} is out of bounds", r.offset)
            })?;
        slots.fill(true);
    }
    Ok(mask)
}

/// Read the value of each immutable or library from the target. One name has one value, so two
/// references that disagree mean the target was not built from this source.
fn read_open_values(
    target_exec: &[u8],
    ranges: &[ImmutableRange],
) -> std::result::Result<BTreeMap<String, String>, String> {
    let mut values = BTreeMap::new();
    for r in ranges {
        let label = r.label.clone().unwrap_or_default();
        let value = format!(
            "0x{}",
            hex::encode(&target_exec[r.offset..r.offset + r.len])
        );
        if let Some(prev) = values.insert(label.clone(), value.clone())
            && prev != value
        {
            return Err(format!(
                "{label} has conflicting values {prev} and {value} in the target"
            ));
        }
    }
    Ok(values)
}

/// Read those of the `digests` in the target that are not the ones of `compiled`.
fn read_other_digests(
    target: &[u8],
    compiled: &[u8],
    digests: impl Iterator<Item = Range<usize>>,
) -> BTreeMap<usize, String> {
    digests
        .filter(|digest| target[digest.clone()] != compiled[digest.clone()])
        .map(|digest| {
            let value = format!("0x{}", hex::encode(&target[digest.clone()]));
            (digest.start, value)
        })
        .collect()
}

/// Verify `compiled_runtime` against `target_runtime`, trusting neither the bytecode nor the
/// `immutable_ranges`, which are both the submitter's: ranges are limited in size.
pub fn verify_compiled_bytecode(
    target_runtime: &[u8],
    compiled_runtime: &[u8],
    immutable_ranges: &[ImmutableRange],
) -> VerificationReport {
    let mask = validate_immutable_ranges(immutable_ranges, executable_slice(target_runtime).len());
    compare_runtime(target_runtime, compiled_runtime, mask, None)
}

/// Verify bytecode that was just recompiled from source against `target_runtime`.
pub fn verify_recompiled(target_runtime: &[u8], compiled: &CompiledRuntime) -> VerificationReport {
    let mask = compiler_mask(&compiled.open_ranges, compiled.runtime.len());
    compare_runtime(target_runtime, &compiled.runtime, mask, Some(compiled))
}

fn is_bytecode_match(report: &VerificationReport) -> bool {
    report
        .tier
        .is_some_and(|tier| tier.rank() >= VerificationTier::BytecodeExecMatch.rank())
}

/// Whether every byte the compiler fixes is the same in the target.
fn matches_bytecode(target_runtime: &[u8], compiled: &CompiledRuntime) -> bool {
    is_bytecode_match(&verify_recompiled(target_runtime, compiled))
}

/// The compiler in the metadata of the target, if it is not the one that made `compiled`. Anything
/// can be in a target, so only a plain version number is repeated.
fn other_compiler(target_runtime: &[u8], compiled: &CompiledRuntime) -> Option<String> {
    let metadata = evm_re::metadata::parse_metadata(target_runtime)?;
    let (name, version) = (metadata.compiler?, metadata.compiler_version?);
    let is_number = |b: u8| b == b'.' || b.is_ascii_digit();
    let mut used = compiler::release(&compiled.compiler_version);
    // A prerelease of Vyper only writes the numbers of its version.
    if name == "vyper"
        && let Some(end) = used.bytes().position(|b| !is_number(b))
    {
        used = &used[..end];
    }
    (version.len() <= 11 && version.bytes().all(is_number) && version != used)
        .then(|| format!("{name} {version}"))
}

fn compare_runtime(
    target_runtime: &[u8],
    compiled_runtime: &[u8],
    mask: Result<Vec<bool>>,
    recompiled: Option<&CompiledRuntime>,
) -> VerificationReport {
    let target_exec = executable_slice(target_runtime);
    let compiled_exec = executable_slice(compiled_runtime);
    // What has to match. Code that was just recompiled has no byte at its end that is free, except
    // the digest of the source: solc writes the rest of the metadata from the version and settings.
    let (target_part, compiled_part) = match recompiled {
        Some(_) => (target_runtime, compiled_runtime),
        None => (target_exec, compiled_exec),
    };
    let rejected = VerificationReport {
        accepted: false,
        tier: None,
        target_codehash: keccak256_hex(target_runtime),
        compiled_codehash: keccak256_hex(compiled_runtime),
        target_raw_len: target_runtime.len(),
        target_exec_len: target_exec.len(),
        compiled_raw_len: compiled_runtime.len(),
        compiled_exec_len: compiled_exec.len(),
        masked_bytes: 0,
        first_mismatch_offset: None,
        selector_precision: 0.0,
        selector_recall: 0.0,
        selector_f1: 0.0,
        reason: String::new(),
        recompiled_with: recompiled.map(|c| c.compiler_version.clone()),
        immutable_values: BTreeMap::new(),
        source_digests: BTreeMap::new(),
        unused_files: Vec::new(),
        not_checked: Vec::new(),
        creation: None,
    };
    let not_checked = |tier, same_digest| NotChecked::by(tier, recompiled.is_some(), same_digest);
    let digest_at_end = recompiled.and_then(solc::digest_at_end);

    // Tier 0: Exact bit-for-bit bytecode match (including metadata).
    if target_runtime == compiled_runtime && !target_runtime.is_empty() {
        return VerificationReport {
            accepted: true,
            tier: Some(VerificationTier::BytecodeExact),
            selector_precision: 1.0,
            selector_recall: 1.0,
            selector_f1: 1.0,
            reason: "exact runtime bytecode match (T0)".to_string(),
            not_checked: not_checked(VerificationTier::BytecodeExact, digest_at_end.is_some()),
            ..rejected
        };
    }
    if compiled_runtime.is_empty() {
        return VerificationReport {
            first_mismatch_offset: Some(0),
            reason: "compiled runtime bytecode is empty".to_string(),
            ..rejected
        };
    }
    let mut mask = match mask {
        Ok(mask) => mask,
        Err(err) => {
            return VerificationReport {
                reason: format!("invalid immutable_ranges: {err}"),
                ..rejected
            };
        }
    };
    let masked_bytes = mask.iter().filter(|&&b| b).count();
    if let Some(digest) = digest_at_end.clone() {
        mask[digest].fill(true);
    }
    let free_bytes = mask.iter().filter(|&&b| b).count();

    // Tier 1: Executable bytecode match after CBOR stripping and bounded immutable masks.
    let mismatch = |mask: &[bool]| {
        let differs =
            |i: usize| !mask.get(i).copied().unwrap_or(false) && target_part[i] != compiled_part[i];
        let common = target_part.len().min(compiled_part.len());
        (0..common)
            .find(|&i| differs(i))
            .or((target_part.len() != compiled_part.len()).then_some(common))
    };
    let mut first_mismatch = mismatch(&mask);
    let mut digest_bytes = 0;
    if let Some(compiled) = recompiled
        && first_mismatch.is_some()
    {
        for slot in compiled.embedded_digests.iter().cloned().flatten() {
            if let Some(slot) = mask.get_mut(slot) {
                *slot = true;
            }
        }
        digest_bytes = mask.iter().filter(|&&b| b).count() - free_bytes;
        first_mismatch = mismatch(&mask);
    }
    let mut conflict = String::new();
    if first_mismatch.is_some()
        && recompiled.is_some_and(|c| solc::has_same_metadata(target_runtime, c))
    {
        conflict = "; the metadata is the same, digest of the source included, so a file that no \
                    other one imports may be missing: the code can depend on those whose name sorts \
                    before the others, even if they only declare a constant"
            .to_string();
    } else if let (Some(at), Some(compiled)) = (first_mismatch, recompiled) {
        // The target can also have more code in front of its metadata, if that can be read.
        let ends = [compiled_exec.len(), target_runtime.len()];
        let same_code = at >= compiled_exec.len() && ends.contains(&target_exec.len());
        if same_code && !compiled.without_digest {
            conflict += "; the code matches up to its metadata, which depends on the exact compiler \
                         version and settings";
        }
        if let Some(named) = other_compiler(target_runtime, compiled) {
            conflict += &format!("; the target names {named}");
        }
    }
    if first_mismatch.is_none() && !target_part.is_empty() {
        let ranges = recompiled.map_or(&[][..], |c| &c.open_ranges);
        match read_open_values(target_part, ranges) {
            Ok(immutable_values) => {
                let same = |digest: &Range<usize>| {
                    target_part[digest.clone()] == compiled_part[digest.clone()]
                };
                let same_digest = digest_at_end.as_ref().map(same);
                let mut reason = match (recompiled, same_digest) {
                    (None, _) => "executable bytecode match after CBOR metadata strip",
                    (_, Some(false)) => {
                        "bytecode match except for the source digest in the metadata"
                    }
                    (_, None | Some(true)) => "bytecode match",
                }
                .to_string();
                if masked_bytes > 0 {
                    reason += &format!(", {masked_bytes} masked immutable bytes");
                }
                if digest_bytes > 0 {
                    reason += &format!(", {digest_bytes} embedded metadata digest bytes");
                }
                let embedded = recompiled.map_or(&[][..], |c| &c.embedded_digests);
                let digests = embedded.iter().cloned().chain(digest_at_end);
                return VerificationReport {
                    accepted: true,
                    tier: Some(VerificationTier::BytecodeExecMatch),
                    masked_bytes: masked_bytes + digest_bytes,
                    selector_precision: 1.0,
                    selector_recall: 1.0,
                    selector_f1: 1.0,
                    reason: reason + " (T1)",
                    immutable_values,
                    source_digests: read_other_digests(target_part, compiled_part, digests),
                    not_checked: not_checked(
                        VerificationTier::BytecodeExecMatch,
                        same_digest == Some(true),
                    ),
                    ..rejected
                };
            }
            Err(err) => conflict = format!("; {err}"),
        }
    }

    // Tier 3: Compiled candidate with verified ABI selector / proxy structural alignment.
    if compiled_runtime.len() > MAX_ANALYZED_LEN.max(target_runtime.len()) {
        return VerificationReport {
            masked_bytes: masked_bytes + digest_bytes,
            first_mismatch_offset: first_mismatch,
            reason: format!(
                "bytecode mismatch, and {} bytes of compiled code are too many to compare its ABI",
                compiled_runtime.len()
            ),
            ..rejected
        };
    }
    let (target_analysis, _, _) = evm_re::analyze_bytecode(target_runtime);
    let (compiled_analysis, _, _) = evm_re::analyze_bytecode(compiled_runtime);
    let selectors = |functions: &[evm_re::selector::FunctionEntry]| -> BTreeSet<String> {
        functions.iter().map(|f| f.selector.clone()).collect()
    };
    let gt_sels = selectors(&target_analysis.dispatch.functions);
    let pred_sels = selectors(&compiled_analysis.dispatch.functions);
    let tp = gt_sels.intersection(&pred_sels).count();
    let (selector_precision, selector_recall, selector_f1) =
        prf(tp, pred_sels.len(), gt_sels.len());

    // Two contracts without recovered selectors agree on nothing: without a shared, recognized
    // proxy structure there is no evidence that they are related.
    let (target_proxy, compiled_proxy) = (&target_analysis.proxy, &compiled_analysis.proxy);
    // This is all the evidence that there is, so the whole report about them has to be the same, for
    // example every slot.
    let same_proxy =
        target_proxy.kind != evm_re::proxy::ProxyKind::None && target_proxy == compiled_proxy;
    let abi_aligned = if gt_sels.is_empty() {
        pred_sels.is_empty() && same_proxy
    } else {
        selector_f1 >= 0.80
    };

    VerificationReport {
        accepted: abi_aligned,
        tier: abi_aligned.then_some(VerificationTier::CandidateCompiled),
        not_checked: if abi_aligned {
            // The digest can be the same, but anybody can copy one into other code.
            not_checked(VerificationTier::CandidateCompiled, false)
        } else {
            Vec::new()
        },
        masked_bytes: masked_bytes + digest_bytes,
        first_mismatch_offset: first_mismatch,
        selector_precision,
        selector_recall,
        selector_f1,
        reason: if abi_aligned {
            format!(
                "compiled candidate matches recovered ABI (selector_f1={selector_f1:.4}, T3){conflict}"
            )
        } else if gt_sels.is_empty() && pred_sels.is_empty() {
            format!(
                "bytecode mismatch, and no selectors or common proxy structure to compare{conflict}"
            )
        } else {
            format!(
                "bytecode mismatch and insufficient ABI alignment (selector_f1={selector_f1:.4}){conflict}"
            )
        },
        ..rejected
    }
}

/// Check that every file may be published. The license of the bundle has to allow it for each of them.
fn validate_source_licenses(submission: &SubmissionBundle) -> Result<()> {
    for (name, source) in &submission.sources {
        if let Some((mark, license)) = contradicting_license(source) {
            bail!(
                "source {name:?} says \"{}\", but the submission says {:?}; \
                 if you may license it that way, correct the line in the source",
                compiler::shorten(&format!("{mark} {license}")),
                submission.license
            );
        }
    }
    Ok(())
}

/// Check everything else about a [`SubmissionBundle`] that does not depend on compiled bytecode.
fn validate_envelope(submission: &SubmissionBundle, target_runtime: &[u8]) -> Result<()> {
    if submission.schema_version != 1 {
        bail!(
            "unsupported submission schema_version {} (expected 1)",
            submission.schema_version
        );
    }
    if submission.submitter.trim().is_empty() {
        bail!("submission submitter must not be empty");
    }
    for (name, text) in [
        ("submitter", Some(&submission.submitter)),
        ("license", Some(&submission.license)),
        ("compiler", Some(&submission.compiler)),
        ("compiler_version", Some(&submission.compiler_version)),
        ("pass_name", submission.pass_name.as_ref()),
        ("model", submission.model.as_ref()),
    ] {
        if text.is_some_and(|text| !is_record_text(text)) {
            bail!(
                "submission {name} has control characters or more than {MAX_RECORD_TEXT_LEN} bytes"
            );
        }
    }
    if !is_allowed_submission_license(&submission.license) {
        bail!(
            "submission license {:?} is not in permissive allowlist {:?}",
            submission.license,
            ALLOWED_SUBMISSION_LICENSES
        );
    }
    let expected_codehash = keccak256_hex(target_runtime);
    let claimed_codehash = crate::normalize_hex_lower(&submission.codehash);
    if claimed_codehash != expected_codehash {
        bail!(
            "submission codehash {claimed_codehash:?} does not match target bytecode codehash {expected_codehash}"
        );
    }
    Ok(())
}

/// Validate a [`SubmissionBundle`] envelope and verify its compiled runtime against `target_runtime`.
pub fn verify_submission_bundle(
    submission: &SubmissionBundle,
    target_runtime: &[u8],
) -> Result<VerificationReport> {
    validate_envelope(submission, target_runtime)?;
    validate_source_licenses(submission)?;
    let compiled = decode_hex_bytecode(&submission.compiled_runtime_hex)
        .context("failed to decode compiled_runtime_hex")?;
    Ok(verify_compiled_bytecode(
        target_runtime,
        &compiled,
        &submission.immutable_ranges,
    ))
}

/// The compiler knows where its immutables are. Declared ranges are only documentation, and must not
/// claim freedom for bytes that the source fixes.
///
/// A bundle has room for 700,000 of them, and a contract for thousands of references, so looking up
/// each range must not depend on the number of references.
fn check_declared_ranges(declared: &[ImmutableRange], compiled: &CompiledRuntime) -> Result<()> {
    let free = compiler_mask(&compiled.open_ranges, compiled.runtime.len())?;
    for r in declared {
        let end = r.offset.checked_add(r.len);
        let bytes = end.and_then(|end| free.get(r.offset..end));
        if !(1..=MAX_SINGLE_IMMUTABLE_RANGE_LEN).contains(&r.len)
            || !bytes.is_some_and(|bytes| bytes.iter().all(|&free| free))
        {
            bail!(
                "immutable range at offset {} (length {}) is not an immutable or library reference of the compiled contract",
                r.offset,
                r.len
            );
        }
    }
    Ok(())
}

/// Validate a [`SubmissionBundle`] and verify it by recompiling its sources, or, if no compiler is
/// given at all, via its embedded `compiled_runtime_hex`.
pub fn verify_submission_with_compiler(
    submission: &SubmissionBundle,
    target_runtime: &[u8],
    compilers: &Compilers,
) -> Result<VerificationReport> {
    if compilers.solc.is_none() && compilers.vyper.is_none() {
        return verify_submission_bundle(submission, target_runtime);
    }
    let (_, report) = compile_and_compare(submission, target_runtime, compilers)?;
    Ok(report)
}

/// Recompile all files of a project, which can have others than the contract uses, and return the
/// submission without those. Nobody publishes them, so their licenses do not matter.
pub fn verify_project(
    submission: &SubmissionBundle,
    target_runtime: &[u8],
    compilers: &Compilers,
) -> Result<(SubmissionBundle, VerificationReport)> {
    let search = |keep_digest| {
        let recompile = |files: &_| recompile_any_license(files, target_runtime, compilers);
        compare_used_files(submission, target_runtime, keep_digest, recompile)
    };
    let (mut compiled, mut report) = search(true)?;
    let mut used = submission.without(&report.unused_files);
    // Until solc 0.4.13, the digest also covers files that the contract does not use. If one of them cannot
    // be published, the code is still proven without it.
    if report.accepted && report.proves().1 && validate_source_licenses(&used).is_err() {
        (compiled, report) = search(false)?;
        used = submission.without(&report.unused_files);
    }
    if report.accepted {
        validate_source_licenses(&used)?;
    } else {
        // The code is what is wrong, so nobody has looked which of the others the contract needs.
        validate_source_licenses(&submission.without(&compiled.maybe_unused))?;
    }
    Ok((used, report))
}

fn compile_and_compare(
    submission: &SubmissionBundle,
    target_runtime: &[u8],
    compilers: &Compilers,
) -> Result<(CompiledRuntime, VerificationReport)> {
    let recompile = |files: &_| recompile(files, target_runtime, compilers);
    compare_used_files(submission, target_runtime, true, recompile)
}

/// Compile the sources, compare the code with the target, and find files that have nothing to do with
/// it. The digest in the metadata only covers what the contract uses, so an exact match says nothing
/// about the others, and whoever reads the published bundle could take one for the source. If there are
/// some, the result is that of the submission without them, because that one is published.
///
/// With `keep_digest`, a file stays if the text would lose its proof without it.
fn compare_used_files(
    submission: &SubmissionBundle,
    target_runtime: &[u8],
    keep_digest: bool,
    recompile: impl Fn(&SubmissionBundle) -> Result<CompiledRuntime>,
) -> Result<(CompiledRuntime, VerificationReport)> {
    let compiled = recompile(submission)?;
    let report = verify_recompiled(target_runtime, &compiled);
    let is_match = Some(VerificationTier::BytecodeExecMatch) <= report.tier;
    if !is_match || compiled.maybe_unused.is_empty() {
        return Ok((compiled, report));
    }
    let all = (compiled, report);
    let time = TIME_FOR_FILES;
    leave_out_unused_files(
        submission,
        target_runtime,
        all,
        keep_digest,
        recompile,
        time,
    )
}

/// Those of `files` that no import can lead to from the others. An import has the name of its file, at
/// least without the directory and the extension, so a file is only needed if all words of that name are
/// in files that are needed. They can also be there by chance, and in different files.
fn never_named(submission: &SubmissionBundle, files: &[String]) -> Vec<String> {
    fn words(text: &str) -> impl Iterator<Item = &str> {
        text.split(|c: char| !c.is_alphanumeric() && c != '_')
            .filter(|word| !word.is_empty())
    }
    let mut unnamed: BTreeSet<&String> = files.iter().collect();
    // The words of the names that are still missing, and the files that wait for each of them.
    let mut missing: BTreeMap<&String, usize> = BTreeMap::new();
    let mut waiting: BTreeMap<&str, Vec<&String>> = BTreeMap::new();
    let mut texts: Vec<&str> = Vec::new();
    for (file, text) in &submission.sources {
        if !unnamed.contains(file) {
            texts.push(text);
            continue;
        }
        let name = file.rsplit('/').next().unwrap_or(file);
        let name = name.rsplit_once('.').map_or(name, |(name, _)| name);
        let name: BTreeSet<&str> = words(name).collect();
        missing.insert(file, name.len());
        for word in name {
            waiting.entry(word).or_default().push(file);
        }
    }
    while let Some(text) = texts.pop() {
        for word in words(text) {
            for file in waiting.remove(word).unwrap_or_default() {
                let words = missing.entry(file).or_default();
                *words = words.saturating_sub(1);
                if *words == 0 {
                    unnamed.remove(file);
                    texts.push(&submission.sources[file]);
                }
            }
        }
    }
    unnamed.into_iter().cloned().collect()
}

/// `all` is the result with all files, and `time` ends the search for those that are not needed.
fn leave_out_unused_files(
    submission: &SubmissionBundle,
    target_runtime: &[u8],
    all: (CompiledRuntime, VerificationReport),
    keep_digest: bool,
    recompile: impl Fn(&SubmissionBundle) -> Result<CompiledRuntime>,
    time: Duration,
) -> Result<(CompiledRuntime, VerificationReport)> {
    let started = Instant::now();
    let files = all.0.maybe_unused.clone();
    let names_used_files = all.0.names_used_files;
    // Nothing if the contract imports one of them.
    let without = |files: &[String]| match recompile(&submission.without(files)) {
        Ok(compiled) => {
            let report = verify_recompiled(target_runtime, &compiled);
            Ok(Some((compiled, report)))
        }
        Err(err) if err.is::<HostFault>() => Err(err),
        Err(_) => Ok(None),
    };
    // As good as the best result so far. It can be better: until solc 0.4.13, the digest covers all
    // files. So the text can also lose its proof without one that nothing uses.
    let is_as_good = |smaller: &(_, VerificationReport), best: &(_, VerificationReport)| {
        let at_least = if keep_digest {
            best.1.proves()
        } else {
            (Some(VerificationTier::BytecodeExecMatch), false)
        };
        smaller.1.proves() >= at_least
    };

    // A compiler that does not name the files it used needs a compilation for each one that could be. So
    // first leave out all that no import can lead to.
    let mut unused = if names_used_files {
        files.clone()
    } else {
        never_named(submission, &files)
    };
    let (mut result, mut is_known) = (all, true);
    let smaller = if unused.is_empty() {
        None
    } else {
        without(&unused)?.filter(|smaller| is_as_good(smaller, &result))
    };
    match smaller {
        Some(smaller) => result = smaller,
        None => unused.clear(),
    }
    let left_out: BTreeSet<&String> = unused.iter().collect();
    let rest = files.iter().filter(|file| !left_out.contains(file));
    let rest: Vec<String> = rest.cloned().collect();
    if !rest.is_empty() {
        // A compiler that names the files it used has named all others, so one of these has another
        // effect: `viaIR` calls functions after numbers that count all declarations. Another file with as
        // many would do as well, so it does not help to know that one is needed.
        is_known = !names_used_files && rest.len() <= MAX_FILES_TRIED;
        // One at a time, and again if that found some: they can have been all that needed another one.
        let mut found = is_known;
        while std::mem::take(&mut found) {
            is_known = true;
            for file in &rest {
                if unused.contains(file) {
                    continue;
                }
                if started.elapsed() >= time {
                    is_known = false;
                    break;
                }
                let more = [&unused[..], std::slice::from_ref(file)].concat();
                match without(&more)? {
                    None => {}
                    Some(smaller) if is_as_good(&smaller, &result) => {
                        (result, unused, found) = (smaller, more, true);
                    }
                    // It is not imported, and still the code is another one: some releases of Vyper do
                    // not always give the same. But a digest that covers it proves that it belongs.
                    Some(_) => is_known &= result.1.proves().1,
                }
            }
        }
    }
    if unused.iter().map(String::len).sum::<usize>() > MAX_UNUSED_NAMES_LEN {
        bail!(
            "the contract does not use {} files of the submission; leave them out",
            unused.len()
        );
    }
    unused.sort();
    result.1.unused_files = unused;
    if !is_known {
        result.1.not_checked.push(NotChecked::Files);
    }
    Ok(result)
}

/// The runtime code of the sources, if nothing else is wrong with the submission.
fn recompile(
    submission: &SubmissionBundle,
    target_runtime: &[u8],
    compilers: &Compilers,
) -> Result<CompiledRuntime> {
    validate_source_licenses(submission)?;
    recompile_any_license(submission, target_runtime, compilers)
}

fn recompile_any_license(
    submission: &SubmissionBundle,
    target_runtime: &[u8],
    compilers: &Compilers,
) -> Result<CompiledRuntime> {
    recompile_until(submission, target_runtime, compilers, |compiled| {
        target_runtime.len() == compiled.runtime.len() && matches_bytecode(target_runtime, compiled)
    })
}

/// The same, but `is_enough` decides if a compiler that is not deterministic has to try again.
fn recompile_until(
    submission: &SubmissionBundle,
    target_runtime: &[u8],
    compilers: &Compilers,
    is_enough: impl Fn(&CompiledRuntime) -> bool,
) -> Result<CompiledRuntime> {
    validate_envelope(submission, target_runtime)?;
    let compiler = compilers.select(submission)?;
    let compiled = if is_vyper(submission) {
        compile_submission_with_vyper(submission, compiler, is_enough)?
    } else {
        compile_submission_with_solc(submission, compiler, target_runtime)?
    };

    check_declared_ranges(&submission.immutable_ranges, &compiled)?;
    Ok(compiled)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_fips_180_4_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn verifies_t0_exact_and_t1_cbor_and_immutable_matches() {
        // Minimal runtime + two different Solidity CBOR tails
        let mut exec = vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x73];
        exec.extend_from_slice(&[0x11; 20]); // immutable address at offset 6..26
        exec.extend_from_slice(&[0x50, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);
        // Add padding to exceed 80 bytes so 20-byte mask is <= 25%
        exec.extend_from_slice(&[0x00; 60]);

        let cbor_a = [
            0xa2, 0x64, b'i', b'p', b'f', b's', 0x58, 0x22, 0x12, 0x20, 0xaa, 0xaa, 0xaa, 0xaa,
            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
            0x64, b's', b'o', b'l', b'c', 0x43, 0x00, 0x08, 0x1a, 0x00, 0x33,
        ];
        let mut cbor_b = cbor_a;
        cbor_b[10] = 0xbb;

        let mut target = exec.clone();
        target.extend_from_slice(&cbor_a);

        // T0 exact
        let r0 = verify_compiled_bytecode(&target, &target, &[]);
        assert!(r0.accepted);
        assert_eq!(r0.tier, Some(VerificationTier::BytecodeExact));

        // T1 different CBOR metadata only
        let mut compiled_diff_cbor = exec.clone();
        compiled_diff_cbor.extend_from_slice(&cbor_b);
        let r1 = verify_compiled_bytecode(&target, &compiled_diff_cbor, &[]);
        assert!(r1.accepted);
        assert_eq!(r1.tier, Some(VerificationTier::BytecodeExecMatch));
        assert_eq!(r1.masked_bytes, 0);
        assert_eq!(
            r1.reason,
            "executable bytecode match after CBOR metadata strip (T1)"
        );

        // T1 different immutable address with bounded mask
        let mut compiled_diff_imm = exec.clone();
        for b in &mut compiled_diff_imm[6..26] {
            *b = 0x22;
        }
        compiled_diff_imm.extend_from_slice(&cbor_b);
        let r1_imm = verify_compiled_bytecode(
            &target,
            &compiled_diff_imm,
            &[ImmutableRange {
                offset: 6,
                len: 20,
                label: Some("WETH".into()),
            }],
        );
        assert!(r1_imm.accepted);
        assert_eq!(r1_imm.tier, Some(VerificationTier::BytecodeExecMatch));
        assert_eq!(r1_imm.masked_bytes, 20);
    }

    /// Settings that the compiler does not get could hold anything, and nobody would have seen it.
    #[test]
    fn a_published_bundle_has_the_settings_that_the_compiler_gets() {
        let check = |language: &str, file: &str, settings: serde_json::Value, kept: &[&str]| {
            let bundle: SubmissionBundle = serde_json::from_value(serde_json::json!({
                "schema_version": 1, "codehash": "0x00", "submitter": "a", "license": "MIT",
                "language": language, "compiler": language, "compiler_version": "0.4.0",
                "sources": {file: ""}, "compiler_settings": settings,
            }))
            .unwrap();
            let published: SubmissionBundle =
                serde_json::from_slice(&bundle.published().unwrap()).unwrap();
            let left = published.compiler_settings.clone().unwrap();
            assert_eq!(left.keys().collect::<Vec<_>>(), kept, "{language}");
            let input = |bundle: &SubmissionBundle| {
                if is_vyper(bundle) {
                    build_vyper_standard_json(bundle).unwrap()
                } else {
                    build_solc_standard_json(bundle).unwrap()
                }
            };
            assert_eq!(input(&published), input(&bundle), "{language}");
            assert_eq!(published.published().unwrap(), bundle.published().unwrap());
        };
        let copied = |more: serde_json::Value| {
            let mut settings = serde_json::json!({
                "outputSelection": {"*": {"*": ["*"]}}, "compilationTarget": {"A": "A"},
                "libraries": {"A.sol": {"L": "0x1111111111111111111111111111111111111111"}},
            });
            let more = more.as_object().unwrap().clone();
            settings.as_object_mut().unwrap().extend(more);
            settings
        };
        // Libraries change the code of a Solidity contract.
        let solc = copied(serde_json::json!({"viaIR": true}));
        check("Solidity", "A.sol", solc, &["libraries", "viaIR"]);
        let vyper = copied(serde_json::json!({"optimize": "gas"}));
        check("Vyper", "A.vy", vyper, &["optimize"]);
        check("solidity", "A.sol", serde_json::json!({}), &[]);
    }

    #[test]
    fn rejects_excessive_or_overlapping_immutable_masks() {
        let target = vec![0x60, 0x01, 0x60, 0x02, 0x01, 0x00];
        let compiled = vec![0x60, 0xff, 0x60, 0xff, 0x01, 0x00];
        let report = verify_compiled_bytecode(
            &target,
            &compiled,
            &[ImmutableRange {
                offset: 0,
                len: 6,
                label: None,
            }],
        );
        assert!(!report.accepted);
        assert!(report.reason.contains("invalid immutable_ranges"));

        let overlap = validate_immutable_ranges(
            &[
                ImmutableRange {
                    offset: 10,
                    len: 20,
                    label: None,
                },
                ImmutableRange {
                    offset: 25,
                    len: 10,
                    label: None,
                },
            ],
            200,
        );
        assert!(overlap.is_err());
    }

    #[test]
    fn ranges_of_a_submitter_are_limited() {
        let check = |ranges: &[(usize, usize)], exec_len| {
            let ranges = ranges.iter().map(|&(offset, len)| ImmutableRange {
                offset,
                len,
                label: None,
            });
            validate_immutable_ranges(&Vec::from_iter(ranges), exec_len)
                .map(|mask| mask.iter().filter(|&&masked| masked).count())
                .map_err(|err| err.to_string())
        };
        for (ranges, exec_len, masked) in [
            (&[][..], 0, 0),
            // One word, up to the last byte, and a quarter of the code.
            (&[(96, 32)], 128, 32),
            (&[(0, 32), (32, 32)], 256, 64),
            // The address in a minimal proxy is more than a quarter.
            (&[(10, 20)], 45, 20),
            (&[(0, 9)], 10, 9),
        ] {
            assert_eq!(check(ranges, exec_len), Ok(masked), "{ranges:?}");
        }
        for (ranges, exec_len, reason) in [
            (&[(0, 1)][..], 0, "empty"),
            (&[(0, 0)], 128, "invalid length 0"),
            (&[(0, 33)], 1024, "invalid length 33"),
            (&[(97, 32)], 128, "exceeds executable"),
            (&[(usize::MAX, 1)], 128, "overflow"),
            (&[(0, 32), (31, 1)], 256, "overlapping"),
            (&[(0, 32), (32, 1)], 128, "maximum allowed (32)"),
            (&[(10, 21)], 45, "maximum allowed (20)"),
            (&[(0, 10)], 10, "maximum allowed (9)"),
        ] {
            let err = check(ranges, exec_len).unwrap_err();
            assert!(err.contains(reason), "{ranges:?}: {err}");
        }
    }

    #[test]
    fn a_submission_needs_a_known_version_and_a_submitter() {
        let target = [0x60, 0x01, 0x00];
        let check = |version: u32, submitter: &str| {
            let bundle = serde_json::from_value(serde_json::json!({
                "schema_version": version, "codehash": keccak256_hex(&target), "license": "MIT",
                "submitter": submitter, "language": "solidity", "compiler": "solc",
                "compiler_version": "0.8.28", "compiled_runtime_hex": hex::encode(target),
            }));
            verify_submission_bundle(&bundle.unwrap(), &target)
                .map(|report| report.tier)
                .map_err(|err| err.to_string())
        };
        assert_eq!(check(1, "alice"), Ok(Some(VerificationTier::BytecodeExact)));
        for version in [0, 2] {
            let err = check(version, "alice").unwrap_err();
            assert!(err.contains("schema_version"), "{err}");
        }
        for submitter in ["", " "] {
            let err = check(1, submitter).unwrap_err();
            assert!(err.contains("submitter must not be empty"), "{err}");
        }
    }

    /// A contract with functions `selectors`, and a constant that the source fixes.
    fn functions(selectors: std::ops::Range<u8>, value: u8) -> Vec<u8> {
        let mut code = hex::decode("5f3560e01c").unwrap();
        let body = code.len() + 10 * selectors.len() + 1;
        for selector in selectors {
            code.extend([0x80, 0x63, 0xaa, 0xbb, 0xcc, selector, 0x14, 0x60]);
            code.extend([body as u8, 0x57]);
        }
        code.extend([0x00, 0x5b, 0x60, value, 0x00]);
        code
    }

    #[test]
    fn a_candidate_needs_an_f1_of_exactly_four_fifths() {
        // As many common functions as possible without exceeding it, which reaches it or does not.
        for (pred, gt) in (1..=100).flat_map(|pred| (1..=100).map(move |gt| (pred, gt))) {
            let tp = 2 * (pred + gt) / 5;
            let f1 = prf(tp, pred, gt).2;
            assert_eq!(
                f1 >= 0.80,
                2 * (pred + gt) % 5 == 0,
                "{tp} {pred} {gt}: {f1}"
            );
        }
        assert_eq!(prf(3, 4, 6), (0.75, 0.5, 0.6));
        assert_eq!(prf(0, 0, 5), (0.0, 0.0, 0.0));
        assert_eq!(prf(0, 0, 0), (1.0, 1.0, 1.0));

        let compare = |compiled, target| {
            verify_compiled_bytecode(&functions(target, 1), &functions(compiled, 2), &[])
        };
        // 6 common functions of 7 and 8, then 5 of 7 and 8.
        let report = compare(1..8, 2..10);
        assert_eq!(report.tier, Some(VerificationTier::CandidateCompiled));
        assert_eq!(report.selector_precision, 6.0 / 7.0);
        assert_eq!(report.selector_recall, 6.0 / 8.0);
        // Nobody compiled anything here, and the functions differ in what they do.
        let not_checked = [NotChecked::Sources, NotChecked::Functions];
        assert_eq!(report.not_checked, not_checked);
        assert!(
            report.reason.contains("(selector_f1=0.8000, T3)"),
            "{}",
            report.reason
        );
        let report = compare(0..7, 2..10);
        assert_eq!((report.accepted, report.tier), (false, None));
        assert_eq!(report.not_checked, []);
        assert!(report.reason.contains("insufficient"), "{}", report.reason);
        // Functions on one side alone.
        for report in [compare(0..0, 1..2), compare(1..2, 0..0)] {
            assert!(!report.accepted);
            assert!(report.reason.contains("insufficient"), "{}", report.reason);
        }
    }

    #[test]
    fn a_report_counts_the_bytes_that_were_not_compared() {
        let word = |value: u8| [&[0x7f][..], &[value; 32], &[0x00; 95]].concat();
        let range = ImmutableRange {
            offset: 1,
            len: 32,
            label: None,
        };
        let report = verify_compiled_bytecode(&word(1), &word(2), &[range]);
        assert_eq!(report.tier, Some(VerificationTier::BytecodeExecMatch));
        assert_eq!(report.masked_bytes, 32);
        assert!(
            report.reason.contains(", 32 masked immutable bytes (T1)"),
            "{}",
            report.reason
        );
        // Without code there is nothing to match, on either side.
        for (target, compiled) in [(&[][..], &[][..]), (&[0x00], &[]), (&[], &[0x00])] {
            assert_eq!(verify_compiled_bytecode(target, compiled, &[]).tier, None);
        }
    }

    #[test]
    fn only_code_of_a_plausible_size_is_analyzed() {
        // One function, followed by data that is not reached.
        let dispatcher = |value: u8, len: usize| {
            let mut code = hex::decode("5f3560e01c63aabbccdd14600f57005b600000").unwrap();
            code[17] = value;
            code.resize(len, 0x5b);
            code
        };
        let tier = |target: &[u8], compiled: &[u8]| {
            let report = verify_compiled_bytecode(target, compiled, &[]);
            assert_eq!(report.accepted, report.tier.is_some());
            assert_eq!(report.accepted, !report.reason.contains("too many"));
            report.tier
        };
        let small = dispatcher(1, 19);
        let candidate = Some(VerificationTier::CandidateCompiled);
        assert_eq!(tier(&small, &dispatcher(2, MAX_ANALYZED_LEN)), candidate);
        assert_eq!(tier(&small, &dispatcher(2, MAX_ANALYZED_LEN + 1)), None);

        // A target of that size was analyzed before, and equal code needs no analysis.
        let large = dispatcher(1, MAX_ANALYZED_LEN + 1);
        let same_size = dispatcher(2, MAX_ANALYZED_LEN + 1);
        assert_eq!(tier(&large, &same_size), candidate);
        assert_eq!(tier(&large, &dispatcher(2, MAX_ANALYZED_LEN + 2)), None);
        let exact = Some(VerificationTier::BytecodeExact);
        assert_eq!(tier(&large, &large), exact);
    }

    #[test]
    fn contracts_without_selectors_need_a_common_proxy_structure() {
        // `CALLDATASIZE; ISZERO; ...` against an unrelated contract: no selectors on either side.
        let target = [0x36, 0x15, 0x60, 0x05, 0x57, 0x5b, 0x00];
        let unrelated = [0x60, 0x00, 0x60, 0x00, 0xfd];
        let report = verify_compiled_bytecode(&target, &unrelated, &[]);
        assert_eq!(report.tier, None);
        assert!(report.reason.contains("no selectors"), "{}", report.reason);

        // EIP-1167 clones: same structure, but the implementation address is what they are.
        let clone = |target: u8| {
            let mut code = hex::decode("363d3d373d3d3d363d73").unwrap();
            code.extend_from_slice(&[target; 20]);
            code.extend_from_slice(&hex::decode("5af43d82803e903d91602b57fd5bf3").unwrap());
            code
        };
        let report = verify_compiled_bytecode(&clone(0x11), &clone(0x22), &[]);
        assert_eq!(report.tier, None);

        // Two EIP-1967 proxies that differ only after the forwarding code. `start` is where it begins.
        let eip1967 = "360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";
        let eip1822 = "c5f16f0fcc639fa48a6947836d9850f504798523bf8c9a3a87d5876cf622bcf7";
        let proxy = |start: u8, slot: &str, tail: &[u8]| {
            let mut code = hex::decode("363d3d373d3d363d7f").unwrap();
            code.extend_from_slice(&hex::decode(slot).unwrap());
            code.extend_from_slice(&hex::decode("545af43d6000803e60").unwrap());
            code.push(start + 0x38);
            code.extend_from_slice(&hex::decode("573d6000fd5b3d6000f3").unwrap());
            code.extend_from_slice(tail);
            code
        };
        let target = proxy(0, eip1967, &[]);
        let report = verify_compiled_bytecode(&target, &proxy(0, eip1967, &[0x00]), &[]);
        assert_eq!(report.tier, Some(VerificationTier::CandidateCompiled));

        // The same code for the slot of another standard is another kind of proxy.
        let other_kind = proxy(0, eip1822, &[]);
        let kind = |code: &[u8]| evm_re::analyze_bytecode(code).0.proxy.kind;
        assert_eq!(kind(&other_kind), evm_re::proxy::ProxyKind::Eip1822Uups);
        let report = verify_compiled_bytecode(&target, &other_kind, &[]);
        assert_eq!((report.accepted, report.tier), (false, None));

        // The same kind, but this one reads the slot of an admin as well.
        let mut with_admin =
            hex::decode("7fb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d61035450")
                .unwrap();
        with_admin.extend(proxy(with_admin.len() as u8, eip1967, &[]));
        assert_eq!(kind(&with_admin), kind(&target));
        let report = verify_compiled_bytecode(&target, &with_admin, &[]);
        assert_eq!((report.accepted, report.tier), (false, None));

        // A proxy with a function of its own, against one without any.
        let mut with_function = hex::decode("5f3560e01c63aabbccdd14600057").unwrap();
        let start = with_function.len() as u8;
        with_function.extend(proxy(start, eip1967, &[0x5b, 0x00]));
        with_function[12] = with_function.len() as u8 - 2;
        assert_eq!(kind(&with_function), kind(&target));
        let report = verify_compiled_bytecode(&target, &with_function, &[]);
        assert_eq!((report.accepted, report.tier), (false, None));
        assert!(report.reason.contains("insufficient"), "{}", report.reason);
    }

    #[test]
    fn contracts_that_are_only_metadata_have_no_code_in_common() {
        // `{"solc": <version>}` and its length.
        let metadata = |patch: u8| {
            let mut code = hex::decode("a164736f6c6343000800000a").unwrap();
            code[9] = patch;
            code
        };
        let (target, compiled) = (metadata(28), metadata(30));
        assert!(executable_slice(&target).is_empty());
        let report = verify_compiled_bytecode(&target, &compiled, &[]);
        assert_eq!((report.accepted, report.tier), (false, None));
        let report = verify_compiled_bytecode(&target, &target, &[]);
        assert_eq!(report.tier, Some(VerificationTier::BytecodeExact));
    }

    #[test]
    fn a_source_must_not_contradict_the_license_of_the_submission() {
        let refused = |source: &str| contradicting_license(source).map(|(_, l)| l.to_string());
        for good in [
            "contract A {}",
            "// SPDX-License-Identifier: MIT\ncontract A {}",
            "// SPDX-License-Identifier: MIT\r\ncontract A {}",
            // For solc and Vyper, a line can also end with this character alone.
            "// SPDX-License-Identifier: MIT\r\r/* pragma */\rcontract A {}",
            "/* SPDX-License-Identifier: Apache-2.0 */ contract A {}",
            "/*SPDX-License-Identifier:mit*/",
            "# SPDX-License-Identifier: Unlicense",
            "// SPDX-License-Identifier: (MIT OR Apache-2.0)",
            "// SPDX-License-Identifier: GPL-2.0-or-later OR MIT",
            "// SPDX-License-Identifier: BUSL-1.1 AND MIT OR CC0-1.0",
            "// SPDX-License-Identifier: MIT AND BSD-3-Clause",
            "// SPDX-License-Identifier: MIT\n// SPDX-License-Identifier: CC0-1.0",
            "// SPDX-License-Identifier: Apache License, Version 2.0",
            "// SPDX-License-Identifier: Apache 2.0",
            "/* SPDX-License-Identifier: MIT LICENSE */",
        ] {
            assert_eq!(refused(good), None, "{good}");
        }
        for (bad, license) in [
            ("// SPDX-License-Identifier: UNLICENSED\n", "UNLICENSED"),
            ("// SPDX-License-Identifier: BUSL-1.1", "BUSL-1.1"),
            ("/* SPDX-License-Identifier: GPL-3.0 */ x", "GPL-3.0"),
            (
                "// SPDX-License-Identifier: MIT AND GPL-3.0",
                "MIT AND GPL-3.0",
            ),
            ("// SPDX-License-Identifier: MITX", "MITX"),
            ("// SPDX-License-Identifier:", ""),
            ("// SPDX-License-Identifier: No License", "No License"),
            ("// SPDX-License-Identifier: LICENSE", "LICENSE"),
            ("// SPDX-License-Identifier: Unlicensed", "Unlicensed"),
            ("// SPDX-License-Identifier: BSD-4-Clause", "BSD-4-Clause"),
            ("// SPDX-License-Identifier: BSL 1.1", "BSL 1.1"),
            (
                "// SPDX-License-Identifier: BSD-3-Clause-Clear",
                "BSD-3-Clause-Clear",
            ),
            (
                "// SPDX-License-Identifier: MIT License AND GPL-3.0",
                "MIT License AND GPL-3.0",
            ),
            // Nested groups are not taken apart, so they do not count as permissive.
            (
                "// SPDX-License-Identifier: (MIT OR X) AND (Y)",
                "(MIT OR X) AND (Y)",
            ),
            (
                "// SPDX-License-Identifier: MIT\n// SPDX-License-Identifier: NONE",
                "NONE",
            ),
            (
                "// SPDX-License-Identifier: MIT\r// SPDX-License-Identifier: GPL-3.0\rcontract A {}",
                "GPL-3.0",
            ),
            // No compiler ends a line here.
            (
                "// SPDX-License-Identifier: MIT\u{2028}with an exception",
                "MIT\u{2028}with an exception",
            ),
        ] {
            assert_eq!(refused(bad).as_deref(), Some(license), "{bad}");
        }
    }

    /// The forms are those of real contracts on mainnet.
    #[test]
    fn a_license_without_an_spdx_line_counts_as_well() {
        for good in [
            "\"\"\"\n@title A\n@license MIT\n\"\"\"",
            "# @license: MIT",
            "\"\"\"@license MIT\"\"\"\nx: uint256",
            "@license Apache 2.0\r\n@author B",
            "@license Apache License, Version 2.0",
            "@license The MIT License",
            "@license BSD 3-Clause",
            "@license GPL-3.0 OR MIT",
            "/* @license Unlicense */",
            // No tag.
            "# write to legal@license.example or @licensee",
            // The line for machines decides, not the text that explains it.
            "// SPDX-License-Identifier: GPL-3.0 OR MIT\n// GNU General Public License",
            "# @license MIT\n# not the GNU General Public License",
            "// a public license of the GNU project in general",
            "contract BusinessSource { string license; }",
        ] {
            assert_eq!(contradicting_license(good), None, "{good}");
        }
        for (bad, mark, license) in [
            ("@license GNU AGPLv3\n", "@license", "GNU AGPLv3"),
            (
                "\"\"\"\n@license Copyright (c) A, 2020-2023 - all rights reserved\n\"\"\"",
                "@license",
                "Copyright (c) A, 2020-2023 - all rights reserved",
            ),
            ("# @license:\tUNLICENSED", "@license", "UNLICENSED"),
            ("# @license", "@license", ""),
            ("# @license not MIT", "@license", "not MIT"),
            ("# @license MIT-0", "@license", "MIT-0"),
            ("# @license MIT\n# @license GPL", "@license", "GPL"),
            (
                "# SPDX-License-Identifier: MIT\n# @license GPL",
                "@license",
                "GPL",
            ),
            (
                "# @license MIT\n# SPDX-License-Identifier: GPL-3.0",
                "SPDX-License-Identifier:",
                "GPL-3.0",
            ),
            (
                "/*\n * under the terms of the GNU General\n * Public License as published",
                "",
                "GNU General Public License",
            ),
            (
                "// the GNU Affero General Public License,\n",
                "",
                "GNU Affero General Public License",
            ),
            (
                "// gnu lesser general public license",
                "",
                "GNU Lesser General Public License",
            ),
            (
                "// Business Source License 1.1",
                "",
                "Business Source License",
            ),
        ] {
            assert_eq!(contradicting_license(bad), Some((mark, license)), "{bad}");
        }
    }

    /// Cutting a source anywhere, also inside of the marks, must not panic.
    #[test]
    fn a_file_names_its_license_or_not() {
        for named in [
            "// SPDX-License-Identifier: MIT\ncontract A {}",
            "/* SPDX-License-Identifier: GPL-3.0 */",
            "# @license MIT",
            "/// @license: MIT",
        ] {
            assert!(names_license(named), "{named}");
        }
        // Words about a license say nothing about this file.
        for silent in [
            "",
            "contract A {}",
            "// You need a license from Alice.",
            "// @licensee Alice",
            "// SPDX: MIT",
        ] {
            assert!(!names_license(silent), "{silent}");
        }
    }

    #[test]
    fn a_license_statement_can_be_cut_off_anywhere() {
        let source =
            "/* \u{e9} @license: \u{e9} */ // SPDX-License-Identifier: \u{e9}\n\"\"\"@license";
        for (at, _) in source.char_indices() {
            contradicting_license(&source[..at]);
            contradicting_license(&source[at..]);
        }
    }
}
