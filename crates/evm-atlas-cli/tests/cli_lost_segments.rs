//! `progress rollup` and `dataset promote` write the same index, and neither may replace it by one
//! that lost a segment.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Bucket(PathBuf);

impl Bucket {
    fn new(label: &str) -> Self {
        let name = format!("evm_atlas_lost_segments_{label}_{}", std::process::id());
        let root = std::env::temp_dir().join(name);
        let _ = fs::remove_dir_all(&root);
        let contract = format!(
            r#""address":"0x{}","codehash":"0x{}""#,
            "11".repeat(20),
            "22".repeat(32)
        );
        for (kind, rest) in [
            ("indexed", r#""bytecode_ref":{"kind":"rpc"}"#),
            ("sourcify-refs", r#""match_type":"match""#),
        ] {
            let dir = root.join("staging").join(kind);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("a.ndjson"), format!("{{{contract},{rest}}}\n")).unwrap();
        }
        Self(root)
    }

    /// Paths are relative to the bucket, as in the documentation.
    fn run(&self, args: &str) -> Output {
        Command::new(Path::new(env!("CARGO_BIN_EXE_evm-atlas")))
            .args(args.split_whitespace())
            .current_dir(&self.0)
            .output()
            .unwrap()
    }

    fn succeeds(&self, args: &str) {
        let output = self.run(args);
        assert!(output.status.success(), "{args}: {output:?}");
    }

    fn fails(&self, args: &str, message: &str) {
        let index = self.index();
        let output = self.run(args);
        assert_eq!(output.status.code(), Some(1), "{args}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(message), "{args}: {stderr}");
        assert_eq!(self.index(), index);
    }

    fn index(&self) -> [String; 2] {
        ["manifest.json", "progress.json"]
            .map(|name| fs::read_to_string(self.0.join("index").join(name)).unwrap())
    }

    fn sourcify_segment(&self) -> PathBuf {
        let mut entries = fs::read_dir(self.0.join("segments/sourcify-refs")).unwrap();
        entries.next().unwrap().unwrap().path()
    }
}

impl Drop for Bucket {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const PROMOTE: &str = "dataset promote --staging staging --segments segments --index index";
const ROLLUP: &str = "progress rollup --indexed segments/indexed/ --out index/progress.json \
                      --manifest-out index/manifest.json";

#[test]
fn a_rollup_that_forgets_a_kind_does_not_replace_the_index() {
    let bucket = Bucket::new("forgotten");
    bucket.succeeds(PROMOTE);
    let index = bucket.index();
    bucket.fails(ROLLUP, "1 of 2 segments in the previous manifest");

    // All of them in another order of commands: the same index, however often it is written.
    bucket.succeeds(&format!("{ROLLUP} --sourcify segments/sourcify-refs/"));
    assert_eq!(bucket.index(), index);
    bucket.succeeds(PROMOTE);
    assert_eq!(bucket.index(), index);

    // Without a manifest there is nothing to compare, and nothing is replaced.
    bucket.succeeds("progress rollup --indexed segments/indexed/ --out other.json");
}

#[test]
fn a_segment_can_be_withdrawn_with_either_command() {
    for command in [PROMOTE, ROLLUP] {
        let bucket = Bucket::new(command.split(' ').next().unwrap());
        bucket.succeeds(PROMOTE);
        fs::remove_dir_all(bucket.0.join("staging")).unwrap();
        let segment = bucket.sourcify_segment();
        let digest = segment.file_name().unwrap().to_str().unwrap();
        let digest = digest.strip_suffix(".ndjson.zst").unwrap().to_string();
        fs::remove_file(&segment).unwrap();

        bucket.fails(command, "--withdrawn <SHA256>");
        bucket.fails(command, &digest);
        bucket.succeeds(&format!("{command} --withdrawn {digest}"));
        assert!(!bucket.index()[0].contains(&digest));
        bucket.succeeds(command);
    }
}
