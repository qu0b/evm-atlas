//! Which staged files there are, and what each of them is.

use crate::progress::SegmentKind;
use crate::segment::{collect_staged_files, is_segment_name, mark_host_fault, open_staged};
use crate::verify::HostFault;
use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Default)]
pub(super) struct Staged {
    pub segments: Vec<(SegmentKind, PathBuf)>,
    pub bundles: Vec<PathBuf>,
    /// Files that no run will ever promote, and why.
    pub unrecognized: Vec<(PathBuf, String)>,
    /// Directories and files of an unknown kind that could not be read, and why.
    pub not_checked: Vec<(PathBuf, String)>,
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
///
/// `lost+found` is no contributor's either: file systems create it at the top of a volume, and only
/// root can read it.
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
    entries.retain(|entry| !entry.ends_with("lost+found"));
    for entry in entries {
        for path in collect_staged_files(&entry, |_| true)? {
            let hidden = |name: &std::ffi::OsStr| name.as_encoded_bytes().starts_with(b".");
            if path.file_name().is_some_and(hidden) {
                continue;
            }
            // Links, special files, and directories that cannot be read are listed where files of
            // their kind are read, whatever their name is.
            let unusable = open_staged(staging, &path).map_err(mark_host_fault).err();
            let is_json = path.extension().is_some_and(|ext| ext == "json");
            match kind_of(path.strip_prefix(staging)?) {
                Some(Kind::Segment(kind)) if unusable.is_some() || is_segment_name(&path) => {
                    staged.segments.push((kind, path));
                }
                Some(Kind::Bundle) if unusable.is_some() || is_json => staged.bundles.push(path),
                _ => match unusable {
                    None => {
                        let reason = "not recognized: segments (.ndjson, .ndjson.zst) belong into a \
                             directory indexed/ or sourcify-refs/, and bundles (.json) into bundles/";
                        staged.unrecognized.push((path, reason.to_string()));
                    }
                    Some(err) => {
                        let list = if err.is::<HostFault>() {
                            &mut staged.not_checked
                        } else {
                            &mut staged.unrecognized
                        };
                        list.push((path, format!("{err:#}")));
                    }
                },
            }
        }
    }
    Ok(staged)
}
