//! Other contracts that the sources of a submission prove as well.
//!
//! The contracts that a factory creates often differ in their immutables only, and every value gives
//! the code another hash. The same source with other comments gives another one too. A submission is
//! for one codehash, so its sources say nothing about the others until somebody submits them again.
//! This finds those others in a catalog, with one compilation. The promoter still checks each of the
//! new submissions like any other.

use super::{
    CompiledRuntime, Compilers, SubmissionBundle, VerificationReport, compiler_mask,
    is_bytecode_match, matches_bytecode, recompile, solc, verify_recompiled,
};
use crate::AtlasStore;
use anyhow::{Result, ensure};

/// What [`verify_submission_and_siblings`] found besides the target.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Siblings {
    /// In rising order.
    pub codehashes: Vec<String>,
    /// How many more there are.
    pub omitted: u64,
}

/// As [`verify_submission_with_compiler`](super::verify_submission_with_compiler), and find all
/// contracts in `store` that the same sources and settings prove, at T0 or T1. Lists at most `limit`
/// of them, and none if the submission does not prove its own target.
pub fn verify_submission_and_siblings(
    submission: &SubmissionBundle,
    target_runtime: &[u8],
    compilers: &Compilers,
    store: &AtlasStore,
    limit: usize,
) -> Result<(VerificationReport, Siblings)> {
    ensure!(
        compilers.solc.is_some() || compilers.vyper.is_some(),
        "siblings can only be found by compiling the sources (--solc or --vyper)"
    );
    let compiled = recompile(submission, target_runtime, compilers)?;
    let report = verify_recompiled(target_runtime, &compiled);
    let mut siblings = Siblings::default();
    if is_bytecode_match(&report) {
        siblings = find(store, &compiled, &report.target_codehash, limit)?;
    }
    Ok((report, siblings))
}

fn find(
    store: &AtlasStore,
    compiled: &CompiledRuntime,
    target_codehash: &str,
    limit: usize,
) -> Result<Siblings> {
    let free = free_bytes(compiled)?;
    let mut found = Siblings::default();
    store.each_bytecode_of_len(compiled.runtime.len(), |codehash, code| {
        // The full comparison recovers the ABI of code that differs, which would be wasted here.
        let same_fixed_bytes = (code.iter().zip(&compiled.runtime))
            .zip(&free)
            .all(|((a, b), free)| *free || a == b);
        if !same_fixed_bytes || codehash == target_codehash || !matches_bytecode(code, compiled) {
            return Ok(());
        }
        if found.codehashes.len() < limit {
            found.codehashes.push(codehash);
        } else {
            found.omitted += 1;
        }
        Ok(())
    })?;
    Ok(found)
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
