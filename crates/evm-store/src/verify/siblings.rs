//! Other contracts that the sources of a submission prove as well.
//!
//! The contracts that a factory creates often differ in their immutables only, and every value gives
//! the code another hash. The same source with other comments gives another one too. A submission is
//! for one codehash, so its sources say nothing about the others until somebody submits them again.
//! This finds those others in a catalog, with one compilation. The promoter still checks each of the
//! new submissions like any other.

use super::{
    CompiledRuntime, Compilers, SubmissionBundle, VerificationReport, compile_and_compare,
    compiler_mask, is_bytecode_match, is_vyper, matches_bytecode, recompile, solc, vyper,
};
use crate::AtlasStore;
use anyhow::{Result, ensure};
use std::collections::BTreeSet;

/// What [`verify_submission_and_siblings`] found besides the target.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Siblings {
    /// In rising order.
    pub codehashes: Vec<String>,
    /// How many the caller has already.
    pub known: u64,
    /// How many more there are.
    pub omitted: u64,
}

/// As [`verify_submission_with_compiler`](super::verify_submission_with_compiler), and find all
/// contracts in `store` that the same sources and settings prove, at T0 or T1. Lists at most `limit`
/// of them, without those that `is_known` names, and none if the submission does not prove its own
/// target.
pub fn verify_submission_and_siblings(
    submission: &SubmissionBundle,
    target_runtime: &[u8],
    compilers: &Compilers,
    store: &AtlasStore,
    limit: usize,
    is_known: impl Fn(&str) -> bool,
) -> Result<(VerificationReport, Siblings)> {
    ensure!(
        compilers.solc.is_some() || compilers.vyper.is_some(),
        "siblings can only be found by compiling the sources (--solc or --vyper)"
    );
    let (mut compiled, report) = compile_and_compare(submission, target_runtime, compilers)?;
    let submission = submission.without(&report.unused_files);
    let mut siblings = Siblings::default();
    if is_bytecode_match(&report) {
        if let Some((codehash, code)) = needs_digests(store, &compiled)? {
            compiled = recompile(&submission.for_codehash(&codehash), &code, compilers)?;
        }
        let compiled = match &compilers.vyper {
            Some(path) if is_vyper(&submission) => vyper::all_orders(&submission, path, compiled)?,
            _ => vec![compiled],
        };
        siblings = find(store, &compiled, &report.target_codehash, limit, is_known)?;
    }
    Ok((report, siblings))
}

/// A contract that `compiled` only proves if something in it is the digest of an embedded contract. If
/// the target did not need to know that, nobody has compiled a second time to find out.
fn needs_digests(
    store: &AtlasStore,
    compiled: &CompiledRuntime,
) -> Result<Option<(String, Vec<u8>)>> {
    let with_candidates = CompiledRuntime {
        embedded_digests: solc::digest_candidates(compiled, compiled.runtime.len()),
        ..compiled.clone()
    };
    if with_candidates.embedded_digests.is_empty() || !compiled.embedded_digests.is_empty() {
        return Ok(None);
    }
    let is_proven = proven_by(compiled)?;
    let may_be_proven = proven_by(&with_candidates)?;
    let mut found = None;
    store.each_bytecode_of_len(compiled.runtime.len(), |codehash, code| {
        if found.is_none() && may_be_proven(code) && !is_proven(code) {
            found = Some((codehash, code.to_vec()));
        }
        Ok(())
    })?;
    Ok(found)
}

/// The contracts that one of `compiled` proves.
fn find(
    store: &AtlasStore,
    compiled: &[CompiledRuntime],
    target_codehash: &str,
    limit: usize,
    is_known: impl Fn(&str) -> bool,
) -> Result<Siblings> {
    let proven_by: Vec<_> = compiled.iter().map(proven_by).collect::<Result<_>>()?;
    let lens: BTreeSet<usize> = compiled.iter().map(|code| code.runtime.len()).collect();
    let mut found = Siblings::default();
    for len in lens {
        store.each_bytecode_of_len(len, |codehash, code| {
            if codehash == target_codehash || !proven_by.iter().any(|is_proven| is_proven(code)) {
                return Ok(());
            }
            if is_known(&codehash) {
                found.known += 1;
            } else if found.codehashes.len() < limit {
                found.codehashes.push(codehash);
            } else {
                found.omitted += 1;
            }
            Ok(())
        })?;
    }
    found.codehashes.sort();
    Ok(found)
}

/// Whether `compiled` proves a code of the same length.
fn proven_by(compiled: &CompiledRuntime) -> Result<impl Fn(&[u8]) -> bool + '_> {
    let free = free_bytes(compiled)?;
    Ok(move |code: &[u8]| {
        // The full comparison recovers the ABI of code that differs, which would be wasted here.
        let same_fixed_bytes = (code.iter().zip(&compiled.runtime))
            .zip(&free)
            .all(|((a, b), free)| *free || a == b);
        same_fixed_bytes && matches_bytecode(code, compiled)
    })
}

/// The bytes that can differ in a contract that `compiled` proves.
fn free_bytes(compiled: &CompiledRuntime) -> Result<Vec<bool>> {
    let mut free = compiler_mask(&compiled.open_ranges, compiled.runtime.len())?;
    let digests = compiled.embedded_digests.iter().cloned();
    for digest in digests.chain(solc::digest_at_end(compiled)) {
        if let Some(bytes) = free.get_mut(digest) {
            bytes.fill(true);
        }
    }
    Ok(free)
}

#[cfg(test)]
#[path = "siblings_tests.rs"]
mod tests;
