//! Which staged files there are, and what each of them is.

use crate::progress::SegmentKind;
use crate::segment::{collect_staged_files, is_segment_name, open_staged};
use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Default)]
pub(super) struct Staged {
    pub segments: Vec<(SegmentKind, PathBuf)>,
    pub bundles: Vec<PathBuf>,
    /// Files that no run will ever promote, and why.
    pub unrecognized: Vec<(PathBuf, String)>,
}

enum Kind {
    Segment(SegmentKind),
    Bundle,
}

/// The first part of the path with one of these names tells what a file is. Those above it are up to
/// whoever stages: a contributor may only be able to write to `staging/<contributor>/`.
fn kind_of(path_in_staging: &Path) -> Option<Kind> {
    path_in_staging.iter().find_map(|dir| match dir.to_str()? {
        "indexed" => Some(Kind::Segment(SegmentKind::Indexed)),
        "sourcify-refs" => Some(Kind::Segment(SegmentKind::SourcifyRefs)),
        "submissions" => Some(Kind::Segment(SegmentKind::Submissions)),
        "bundles" | "candidates" => Some(Kind::Bundle),
        _ => None,
    })
}

/// Everything below `staging`, except hidden files. A file that is not recognized is listed as such,
/// because its contributor would otherwise wait for a result until it expires.
pub(super) fn collect(staging: &Path) -> Result<Staged> {
    let mut staged = Staged::default();
    let context = || format!("failed to read directory {}", staging.display());
    let mut entries = match fs::read_dir(staging) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(staged),
        entries => entries
            .with_context(context)?
            .map(|entry| Ok(entry?.path()))
            .collect::<Result<Vec<_>>>()
            .with_context(context)?,
    };
    entries.sort();
    for entry in entries {
        for path in collect_staged_files(&entry, |_| true)? {
            let hidden = |name: &std::ffi::OsStr| name.as_encoded_bytes().starts_with(b".");
            if path.file_name().is_some_and(hidden) {
                continue;
            }
            // Links, special files, and directories that cannot be read are refused where files of
            // their kind are read, whatever their name is.
            let unusable = open_staged(staging, &path).err();
            let is_json = path.extension().is_some_and(|ext| ext == "json");
            match kind_of(path.strip_prefix(staging)?) {
                Some(Kind::Segment(kind)) if unusable.is_some() || is_segment_name(&path) => {
                    staged.segments.push((kind, path));
                }
                Some(Kind::Bundle) if unusable.is_some() || is_json => staged.bundles.push(path),
                _ => {
                    let reason = unusable.map_or_else(
                        || {
                            "not recognized: segments (.ndjson, .ndjson.zst) belong into a \
                             directory indexed/ or sourcify-refs/, and bundles (.json) into bundles/"
                                .to_string()
                        },
                        |err| format!("{err:#}"),
                    );
                    staged.unrecognized.push((path, reason));
                }
            }
        }
    }
    Ok(staged)
}
