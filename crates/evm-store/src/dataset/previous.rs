//! Compares a new index with the one that it replaces.
//!
//! Segments are append-only, so one that the previous manifest lists and that is gone was most likely
//! not copied. An index without it looks like any other, only with less progress in it.

use crate::progress::{SegmentManifest, SegmentManifestEntry};
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

/// How many missing segments an error names.
const SHOWN: usize = 10;

/// Refuse to replace the manifest at `path` by `new` if a segment got lost. `withdrawn` has the
/// `sha256` of those that were removed on purpose.
pub fn check_replaces(path: &Path, new: &SegmentManifest, withdrawn: &[String]) -> Result<()> {
    let there: BTreeSet<&str> = new.segments.iter().map(|s| s.sha256.as_str()).collect();
    check_previous(path, withdrawn, |segment| {
        there.contains(segment.sha256.as_str())
    })
}

/// Refuse to replace the report at `path` by one of another chain. The commands assume mainnet, so
/// this is what happens if somebody forgets the option. A file that is no report is not one of
/// another chain, and can be written again from the segments. One that cannot be read may be.
pub fn check_chain(path: &Path, chain_id: u64) -> Result<()> {
    #[derive(Deserialize)]
    struct Report {
        chain_id: u64,
    }
    let previous = match fs::read(path) {
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        json => {
            json.with_context(|| format!("cannot tell which chain {} is about", path.display()))?
        }
    };
    let previous = serde_json::from_slice::<Report>(&previous);
    let known = previous.map_or(chain_id, |report| report.chain_id);
    ensure!(
        known == chain_id,
        "{} is the report of chain {known}, not of chain {chain_id}; \
         give --chain-id {known}, or write to another place",
        path.display()
    );
    Ok(())
}

/// The same as [`check_replaces`] before the hours that a promotion can take. This only looks for the files, and leaves
/// out those that are not listed by their path in the bucket, as `progress rollup` may do.
pub(super) fn check_files(path: &Path, segments_dir: &Path, withdrawn: &[String]) -> Result<()> {
    check_previous(path, withdrawn, |segment| {
        match segment.path.strip_prefix("segments/") {
            Some(name) => segments_dir.join(name).is_file(),
            None => !withdrawn.contains(&segment.sha256),
        }
    })
}

fn check_previous(
    path: &Path,
    withdrawn: &[String],
    is_there: impl Fn(&SegmentManifestEntry) -> bool,
) -> Result<()> {
    let previous: SegmentManifest = match fs::read(path) {
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        json => json
            .map_err(anyhow::Error::from)
            .and_then(|json| Ok(serde_json::from_slice(&json)?))
            .with_context(|| {
                format!(
                    "failed to read the previous manifest {}; restore it, or delete it if no segment is missing",
                    path.display()
                )
            })?,
    };
    let mut missing = Vec::new();
    for segment in &previous.segments {
        match (is_there(segment), withdrawn.contains(&segment.sha256)) {
            (true, true) => bail!("{} was withdrawn, but is still there", segment.path),
            (false, false) => missing.push(segment.path.as_str()),
            _ => {}
        }
    }
    if missing.is_empty() {
        return Ok(());
    }
    let more = match missing.len().saturating_sub(SHOWN) {
        0 => String::new(),
        more => format!(", and {more} more"),
    };
    bail!(
        "{} of {} segments in the previous manifest {} are missing: {}{more}. Restore them, or give --withdrawn <SHA256> for each one that was removed on purpose",
        missing.len(),
        previous.segments.len(),
        path.display(),
        missing[..missing.len().min(SHOWN)].join(", "),
    )
}

#[cfg(test)]
#[path = "previous_tests.rs"]
mod tests;
