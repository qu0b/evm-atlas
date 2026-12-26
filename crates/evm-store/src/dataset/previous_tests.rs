use super::super::{PromoteOptions, PromotionSummary, promote_staging, write_json_atomic};
use super::{SHOWN, check_replaces};
use crate::progress::{SegmentKind, SegmentManifest, SegmentManifestEntry};
use crate::verify::Compilers;
use anyhow::Result;
use std::fs;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};

/// An index over two promoted segments, `indexed` and `sourcify-refs`, with one contract each.
struct Setup(PathBuf);

impl Setup {
    fn new(label: &str) -> Self {
        let name = format!("evm_atlas_previous_test_{label}_{}", std::process::id());
        let setup = Self(std::env::temp_dir().join(name));
        let _ = fs::remove_dir_all(&setup.0);
        setup.stage("indexed", 1);
        setup.stage("sourcify-refs", 2);
        setup.promote(&[]).unwrap();
        fs::remove_dir_all(setup.0.join("staging")).unwrap();
        setup
    }

    fn stage(&self, kind: &str, n: u8) {
        let hash = format!("0x{}", hex::encode([n; 32]));
        let address = format!("0x{}", hex::encode([n; 20]));
        let rest = match kind {
            "indexed" => r#""bytecode_ref":{"kind":"rpc"}"#,
            _ => r#""match_type":"match""#,
        };
        let dir = self.0.join("staging").join(kind);
        fs::create_dir_all(&dir).unwrap();
        let row = format!("{{\"address\":\"{address}\",\"codehash\":\"{hash}\",{rest}}}\n");
        fs::write(dir.join(format!("{n}.ndjson")), row).unwrap();
    }

    fn promote(&self, withdrawn: &[&str]) -> Result<PromotionSummary> {
        promote_staging(&PromoteOptions {
            staging_dir: self.0.join("staging"),
            segments_dir: self.0.join("segments"),
            index_dir: self.0.join("index"),
            db_path: None,
            compilers: Compilers::default(),
            jobs: NonZeroUsize::MIN,
            confirm_refs: false,
            withdrawn: withdrawn.iter().map(ToString::to_string).collect(),
            chain_id: 1,
        })
    }

    fn refusal(&self, withdrawn: &[&str]) -> String {
        format!("{:#}", self.promote(withdrawn).unwrap_err())
    }

    fn manifest_path(&self) -> PathBuf {
        self.0.join("index/manifest.json")
    }

    fn manifest(&self) -> SegmentManifest {
        serde_json::from_slice(&fs::read(self.manifest_path()).unwrap()).unwrap()
    }

    /// Both files of the index.
    fn index(&self) -> [Vec<u8>; 2] {
        ["manifest.json", "progress.json"].map(|f| fs::read(self.0.join("index").join(f)).unwrap())
    }

    fn promoted(&self, kind: &str) -> usize {
        fs::read_dir(self.0.join("segments").join(kind))
            .unwrap()
            .count()
    }
}

impl Drop for Setup {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_lost_segment_is_an_error_until_it_is_restored_or_withdrawn() {
    for lost in 0..2 {
        let setup = Setup::new(&format!("lost{lost}"));
        let index = setup.index();
        let segments = setup.manifest().segments;
        let (gone, other) = (&segments[lost], &segments[1 - lost]);
        let file = setup.0.join(&gone.path);
        let content = fs::read(&file).unwrap();
        fs::remove_file(&file).unwrap();
        setup.stage("indexed", 3);
        let promoted = setup.promoted("indexed");

        // Withdrawing another segment, or a part of the name, does not help.
        for withdrawn in [vec![], vec!["no-digest"], vec![&gone.sha256[..63]]] {
            let refusal = setup.refusal(&withdrawn);
            assert!(refusal.contains("1 of 2 segments"), "{refusal}");
            assert!(refusal.contains(&gone.path), "{refusal}");
            assert!(!refusal.contains(&other.path), "{refusal}");
        }
        // It is noticed before anything is done.
        assert_eq!(setup.index(), index);
        assert_eq!(setup.promoted("indexed"), promoted);

        fs::write(&file, &content).unwrap();
        assert_eq!(setup.promote(&[]).unwrap().segments_promoted, 1);
        assert_eq!(setup.manifest().segments.len(), 3);

        // The option is needed once: the new manifest does not list the segment.
        fs::remove_file(&file).unwrap();
        setup.promote(&[&gone.sha256]).unwrap();
        assert_eq!(setup.manifest().segments.len(), 2);
        setup.promote(&[]).unwrap();
        setup.promote(&[&gone.sha256]).unwrap();
    }
}

#[test]
fn a_withdrawn_segment_that_is_still_there_would_still_count() {
    let setup = Setup::new("still");
    let index = setup.index();
    let segment = &setup.manifest().segments[0];
    let refusal = setup.refusal(&[&segment.sha256]);
    assert!(refusal.contains(&segment.path), "{refusal}");
    assert!(refusal.contains("still there"), "{refusal}");
    assert_eq!(setup.index(), index);
}

/// `progress rollup` lists the paths as they were given, so only the comparison at the end can tell.
/// It is also what notices a segment that disappears while bundles are compiled.
#[test]
fn a_segment_that_only_the_new_manifest_can_miss_is_noticed_before_it_is_written() {
    let setup = Setup::new("late");
    let mut manifest = setup.manifest();
    for segment in &mut manifest.segments {
        segment.path = segment.path.replace("segments/", "/another/place/");
    }
    let rewrite = || write_json_atomic(&setup.manifest_path(), &manifest).unwrap();

    rewrite();
    setup.promote(&[]).unwrap();
    assert!(setup.manifest().segments[0].path.starts_with("segments/"));

    let gone = &setup.manifest().segments[1];
    rewrite();
    let index = setup.index();
    let refusal = setup.refusal(&[&gone.sha256]);
    assert!(refusal.contains("still there"), "{refusal}");
    fs::remove_file(setup.0.join(&gone.path)).unwrap();
    let refusal = setup.refusal(&[]);
    assert!(refusal.contains("/another/place/"), "{refusal}");
    assert_eq!(setup.index(), index);
    setup.promote(&[&gone.sha256]).unwrap();
}

#[test]
fn a_damaged_manifest_is_not_taken_for_a_first_run() {
    let setup = Setup::new("damaged");
    let path = setup.manifest_path();
    let whole = fs::read(&path).unwrap();
    for damaged in [&whole[..0], &whole[..whole.len() / 2], b"{}"] {
        fs::write(&path, damaged).unwrap();
        let refusal = setup.refusal(&[]);
        assert!(refusal.contains("manifest.json; restore it"), "{refusal}");
        assert_eq!(fs::read(&path).unwrap(), damaged);
    }
    fs::remove_file(&path).unwrap();
    setup.promote(&[]).unwrap();
    assert_eq!(fs::read(&path).unwrap(), whole);
}

#[test]
fn an_error_names_a_few_of_many_missing_segments() {
    let setup = Setup::new("many");
    let manifest = |segments: usize| SegmentManifest {
        schema_version: 1,
        segments: (0..segments)
            .map(|n| SegmentManifestEntry {
                kind: SegmentKind::Indexed,
                path: format!("segments/indexed/<{n}>"),
                sha256: n.to_string(),
                content_sha256: String::new(),
                compressed_bytes: 0,
                uncompressed_bytes: 0,
                row_count: 0,
                unique_codehashes: 0,
                min_block: None,
                max_block: None,
                cid: None,
            })
            .collect(),
    };
    let path = setup.0.join("many.json");
    let check = |previous: usize, now: usize| {
        write_json_atomic(&path, &manifest(previous)).unwrap();
        check_replaces(&path, &manifest(now), &[]).map_err(|err| err.to_string())
    };
    // More segments than before are what every promotion brings.
    assert_eq!(check(SHOWN, SHOWN), Ok(()));
    assert_eq!(check(SHOWN, SHOWN + 1), Ok(()));
    assert_eq!(check(0, 0), Ok(()));
    for (missing, more) in [(SHOWN, None), (SHOWN + 1, Some("and 1 more"))] {
        let refusal = check(missing, 0).unwrap_err();
        assert_eq!(refusal.matches('<').count(), SHOWN + 1, "{refusal}");
        assert_eq!(refusal.contains(" more. "), more.is_some(), "{refusal}");
        assert!(refusal.contains(more.unwrap_or_default()), "{refusal}");
    }
    assert_eq!(
        check_replaces(Path::new("not/there.json"), &manifest(0), &[]).map_err(|e| e.to_string()),
        Ok(())
    );
}
