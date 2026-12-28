//! Checks the constructor of a submission against the code that created the contract.
//!
//! Runtime code does not show what the constructor did, and one runtime code can come from many: a
//! source with `owner = msg.sender` and one with a fixed owner have the same `codehash`. The code that
//! created a contract has the constructor in it, so it belongs to an address and not to a `codehash`.
//! It is the `input` of the transaction that created the contract, or what a factory gave to `CREATE`
//! or `CREATE2`. Nothing runs here, so other arguments than the real ones match as well: the report has
//! them next to the immutables.

use super::compiler::CompiledRuntime;
use super::solc::compile_creation_with_solc;
use super::vyper::{compile_creation_with_vyper, digest_covers_all_files};
use super::{
    Compilers, NotChecked, SubmissionBundle, VerificationReport, VerificationTier,
    compile_and_compare, compiler_mask, is_vyper, read_open_values, read_other_digests,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// How the code that created a contract compares with the creation code of the sources.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreationReport {
    pub matches: bool,
    /// What it confirms and the runtime code does not, for the contract that it created. Others with
    /// the same `codehash` can have another constructor.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub confirms: Vec<NotChecked>,
    /// Absent if they match, and if the compiled creation code does not contain the runtime code.
    pub first_mismatch_offset: Option<usize>,
    /// What follows the compiled code: the ABI-encoded arguments of the constructor. Nobody checks
    /// that it takes them, but only code in the sources could read them.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub constructor_arguments: String,
    /// Addresses of the libraries that the constructor or the runtime code uses, if they are not in
    /// the submission.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub library_values: BTreeMap<String, String>,
    /// Digests of the source that differ, by offset, of contracts that only the constructor has.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub source_digests: BTreeMap<usize, String>,
}

/// The runtime code that the constructor has to return.
struct Returned<'a> {
    compiled: &'a [u8],
    target: &'a [u8],
    /// Immutables and libraries.
    open: Vec<bool>,
}

impl<'a> Returned<'a> {
    /// `target` matches `compiled`, so it has the same length.
    fn new(
        submission: &SubmissionBundle,
        compiled: &'a CompiledRuntime,
        target: &'a [u8],
    ) -> Result<Self> {
        let mut open = compiler_mask(&compiled.open_ranges, compiled.runtime.len())?;
        if is_vyper(submission) {
            // The constructor appends the immutables. They are not a part of the creation code.
            open.truncate(
                compiled
                    .open_ranges
                    .first()
                    .map_or(open.len(), |r| r.offset),
            );
        }
        let code = |code: &'a [u8]| code.get(..open.len()).context("runtime code is too short");
        Ok(Self {
            compiled: code(&compiled.runtime)?,
            target: code(target)?,
            open,
        })
    }
}

/// Compare the code that created a contract with the creation code of the sources.
fn compare(
    creation_code: &[u8],
    compiled: &CompiledRuntime,
    returned: &Returned,
) -> CreationReport {
    let code = &compiled.runtime;
    let mut report = CreationReport::default();
    let Ok(libraries) = compiler_mask(&compiled.open_ranges, code.len()) else {
        return report;
    };
    let mut free = libraries.clone();
    for i in compiled.embedded_digests.iter().cloned().flatten() {
        free[i] = true;
    }
    // A compiler puts the runtime code into the creation code as it is.
    let len = returned.compiled.len();
    let start = (len > 0)
        .then(|| code.windows(len).position(|part| part == returned.compiled))
        .flatten();
    let Some(start) = start else {
        return report;
    };
    // This part has to be the target, digests included. Else the creation code belongs to another
    // contract with the same source.
    let mut expected = code.clone();
    for (i, &byte) in returned.target.iter().enumerate() {
        // The compiler leaves zeros where the constructor writes an immutable.
        if !returned.open[i] || libraries[start + i] {
            expected[start + i] = byte;
        }
        free[start + i] = false;
    }
    report.first_mismatch_offset = (0..code.len()).find(|&i| {
        let byte = creation_code.get(i);
        byte.is_none_or(|&byte| !free[i] && byte != expected[i])
    });
    if report.first_mismatch_offset.is_some() {
        return report;
    }
    let Ok(library_values) = read_open_values(creation_code, &compiled.open_ranges) else {
        return report;
    };
    let digests = compiled.embedded_digests.iter().cloned();
    let digests = digests.filter(|digest| free[digest.start]);
    CreationReport {
        matches: true,
        library_values,
        source_digests: read_other_digests(creation_code, code, digests),
        constructor_arguments: match &creation_code[code.len()..] {
            [] => String::new(),
            arguments => format!("0x{}", hex::encode(arguments)),
        },
        ..report
    }
}

/// Like [`super::verify_submission_with_compiler`], and also compare the constructor. A submission is
/// only accepted if both match, so its tier is at least [`VerificationTier::BytecodeExecMatch`].
///
/// `creation_code` is everything that ran: the arguments of the constructor follow the code.
pub fn verify_submission_with_creation(
    submission: &SubmissionBundle,
    target_runtime: &[u8],
    creation_code: &[u8],
    compilers: &Compilers,
) -> Result<VerificationReport> {
    ensure!(!creation_code.is_empty(), "the creation code is empty");
    let (compiled, report) = compile_and_compare(submission, target_runtime, compilers)?;
    let refused = |report: VerificationReport, why: &str| VerificationReport {
        accepted: false,
        tier: None,
        immutable_values: BTreeMap::new(),
        source_digests: BTreeMap::new(),
        unused_files: Vec::new(),
        not_checked: Vec::new(),
        reason: format!("{}; {why}", report.reason),
        ..report
    };
    if report.tier.map(VerificationTier::rank) < Some(VerificationTier::BytecodeExecMatch.rank()) {
        let why = "the constructor cannot be compared if the runtime code differs";
        return Ok(refused(report, why));
    }

    // Without files that the contract does not use, as it is published.
    let submission = &submission.without(&report.unused_files);
    let returned = Returned::new(submission, &compiled, target_runtime)?;
    let compiler = compilers.select(submission)?;
    let matches = |compiled: &CompiledRuntime| compare(creation_code, compiled, &returned).matches;
    let compiled = if is_vyper(submission) {
        compile_creation_with_vyper(submission, compiler, matches)
    } else {
        compile_creation_with_solc(submission, compiler, creation_code.len(), matches)
    }
    .context("failed to compile the creation code")?;
    let mut creation = compare(creation_code, &compiled, &returned);
    // Vyper has no digest of the source in the runtime code, and since 0.4.1 one behind the constructor.
    // Those of solc are of other contracts.
    let has_same_digest = creation.matches
        && is_vyper(submission)
        && creation.source_digests.is_empty()
        && digest_covers_all_files(submission, compiler, &compiled)?;
    let mut report = if creation.matches {
        let (confirms, mut not_checked): (_, Vec<_>) =
            report.not_checked.iter().partition(|part| match part {
                NotChecked::Constructor => true,
                NotChecked::NamesAndComments => has_same_digest,
                _ => false,
            });
        creation.confirms = confirms;
        if has_same_digest {
            not_checked.push(NotChecked::FileNames);
        }
        VerificationReport {
            reason: format!(
                "{}; the constructor matches the creation code",
                report.reason
            ),
            not_checked,
            ..report
        }
    } else {
        let why = creation.first_mismatch_offset.map_or_else(
            || "the creation code of the sources does not contain that runtime code".to_string(),
            |at| format!("the code that created the contract is another one, from offset {at} on"),
        );
        refused(report, &why)
    };
    report.creation = Some(creation);
    Ok(report)
}

#[cfg(test)]
#[path = "creation_tests.rs"]
mod tests;
