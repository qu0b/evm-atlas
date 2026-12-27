//! `progress rollup` and `dataset promote` write the same index, and neither may replace it by one
//! that lost a segment. What they and the other dataset commands print is tested here as well.

use evm_store::dataset::lock_indexes_of;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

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
        self.command(args).output().unwrap()
    }

    fn command(&self, args: &str) -> Command {
        let mut command = Command::new(Path::new(env!("CARGO_BIN_EXE_evm-atlas")));
        command.args(args.split_whitespace()).current_dir(&self.0);
        command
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
        self.segment("sourcify-refs")
    }

    fn segment(&self, kind: &str) -> PathBuf {
        let mut entries = fs::read_dir(self.0.join("segments").join(kind)).unwrap();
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

/// The other chain has its own numbers, and nothing in the old report is part of them.
#[test]
fn a_report_of_another_chain_is_not_replaced() {
    let report_only = "progress rollup --indexed segments/indexed/ --out index/progress.json";
    let rollup = format!("{ROLLUP} --sourcify segments/sourcify-refs/");
    for (n, command) in [PROMOTE, &rollup, report_only].into_iter().enumerate() {
        let bucket = Bucket::new(&format!("chain-{n}"));
        bucket.succeeds(&format!("{PROMOTE} --chain-id 10"));
        let new = bucket.0.join("staging/indexed/b.ndjson");
        fs::write(&new, "").unwrap();
        let segments = || fs::read_dir(bucket.0.join("segments/indexed")).unwrap();
        let promoted = segments().count();
        // Chain 1 is the default, so this is also what happens if the option is forgotten.
        for chain in ["", " --chain-id 1", " --chain-id 100"] {
            bucket.fails(&format!("{command}{chain}"), "the report of chain 10");
        }
        assert_eq!(segments().count(), promoted, "noticed too late");
        bucket.succeeds(&format!("{command} --chain-id 10"));

        // Reports of two chains can be next to each other, and a damaged one is written again.
        let other = report_only.replace("progress.json", "chain-1.json");
        bucket.succeeds(&other);
        let report = bucket.0.join("index/progress.json");
        let whole = fs::read(&report).unwrap();
        fs::write(&report, &whole[..whole.len() / 2]).unwrap();
        bucket.succeeds(&format!("{command} --chain-id 10"));
        fs::remove_file(&report).unwrap();
        bucket.succeeds(command);
        assert!(bucket.index()[1].contains("\"chain_id\": 1,"));
    }
}

/// What cannot be read can be the report of another chain. It is also noticed before any work.
#[test]
fn a_report_that_cannot_be_read_is_not_replaced() {
    let rollup = format!("{ROLLUP} --sourcify segments/sourcify-refs/");
    for (n, command) in [PROMOTE, &rollup].into_iter().enumerate() {
        let bucket = Bucket::new(&format!("unreadable-{n}"));
        bucket.succeeds(&format!("{PROMOTE} --chain-id 10"));
        let report = bucket.0.join("index/progress.json");
        // A directory cannot be read as a file, by nobody and on no system.
        let content = fs::read(&report).unwrap();
        fs::remove_file(&report).unwrap();
        fs::create_dir(&report).unwrap();
        let row = fs::read(bucket.0.join("staging/indexed/a.ndjson")).unwrap();
        fs::write(
            bucket.0.join("staging/indexed/b.ndjson"),
            [&row[..], &row].concat(),
        )
        .unwrap();
        let output = bucket.run(command);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("cannot tell which chain"), "{stderr}");
        let segments = fs::read_dir(bucket.0.join("segments/indexed")).unwrap();
        assert_eq!(segments.count(), 1, "noticed too late");
        fs::remove_dir(&report).unwrap();
        fs::write(&report, &content).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let allow = |mode| fs::set_permissions(&report, fs::Permissions::from_mode(mode));
            allow(0o000).unwrap();
            // Root can read it all the same.
            if fs::read(&report).is_err() {
                assert_eq!(bucket.run(command).status.code(), Some(1), "{command}");
            }
            allow(0o644).unwrap();
            assert_eq!(fs::read(&report).unwrap(), content, "{command}");
        }
    }
}

/// The first promotion of another chain can end while this one compiles or waits.
#[test]
fn a_report_of_another_chain_is_noticed_after_waiting() {
    let rollup = format!("{ROLLUP} --sourcify segments/sourcify-refs/");
    for (n, command) in [PROMOTE, &rollup].into_iter().enumerate() {
        let bucket = Bucket::new(&format!("chain-late-{n}"));
        bucket.succeeds(PROMOTE);
        let report = bucket.0.join("index/progress.json");
        let other = bucket.index()[1].replace("\"chain_id\": 1,", "\"chain_id\": 10,");
        fs::remove_file(&report).unwrap();
        let lock = fs::File::open(bucket.0.join("index/.promote.lock")).unwrap();
        lock.lock().unwrap();
        let mut waiting = bucket.command(command);
        let mut waiting = waiting.stderr(Stdio::null()).spawn().unwrap();
        sleep(Duration::from_millis(300));
        assert!(waiting.try_wait().unwrap().is_none(), "{command}");
        fs::write(&report, &other).unwrap();
        drop(lock);
        assert!(!ends(waiting), "{command}");
        assert_eq!(bucket.index()[1], other, "{command}");
    }
}

/// The manifest is public, and its paths are those in the bucket, whatever the segments were called.
#[test]
fn a_rollup_lists_the_paths_in_the_bucket() {
    let bucket = Bucket::new("paths");
    bucket.succeeds(PROMOTE);
    let [manifest, _] = bucket.index();
    let rollup = format!("{ROLLUP} --sourcify segments/sourcify-refs/");
    let root = bucket.0.to_str().unwrap();
    for (from, to) in [
        ("segments/", format!("{root}/segments/")),
        ("segments/", "./segments/".to_string()),
        ("segments/", "segments/../segments/".to_string()),
        ("index/", format!("{root}/index/")),
    ] {
        // Alone, the manifest is the first file in its directory.
        for outputs in ["--out index/progress.json ", ""] {
            let rollup = rollup.replace("--out index/progress.json ", outputs);
            fs::remove_dir_all(bucket.0.join("index")).unwrap();
            bucket.succeeds(&rollup.replace(from, &to));
            let written = fs::read_to_string(bucket.0.join("index/manifest.json")).unwrap();
            assert_eq!(written, manifest, "{outputs}{to}");
        }
    }

    // What is not in `segments/` next to the index has no path in the bucket.
    fs::create_dir(bucket.0.join("other")).unwrap();
    for (from, to, listed) in [
        ("index/", "other/deep/", "\"segments/indexed/"),
        (
            "index/manifest.json",
            "manifest.json",
            "\"segments/indexed/",
        ),
        ("segments/", "staging/", "\"staging/indexed/"),
    ] {
        let _ = fs::remove_dir_all(bucket.0.join("index"));
        bucket.succeeds(&rollup.replace(from, to));
        let path = "index/manifest.json".replace(from, to);
        let manifest = fs::read_to_string(bucket.0.join(path)).unwrap();
        assert!(manifest.contains(listed), "{to}: {manifest}");
    }
}

/// Whether the process ended by itself, successfully.
fn ends(mut child: Child) -> bool {
    let deadline = Instant::now() + Duration::from_secs(60);
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().unwrap() {
            return status.success();
        }
        sleep(Duration::from_millis(10));
    }
    child.kill().unwrap();
    child.wait().unwrap();
    false
}

/// Whoever reads the segments first must not write last: the index would lose what came between.
#[test]
fn commands_that_write_the_same_index_take_turns() {
    let other = Bucket::new("turns-other");
    let staged = other.0.join("staging/indexed/a.ndjson");
    let row = fs::read_to_string(&staged).unwrap();
    fs::write(&staged, row.replace("11", "33")).unwrap();
    other.succeeds(PROMOTE);
    let new = other.segment("indexed");
    let digest = new.file_name().unwrap().to_str().unwrap();

    // Both outputs are in one directory, also when it has two names.
    let rollup = format!("{ROLLUP} --sourcify segments/sourcify-refs/");
    let spelled = rollup.replace("index/manifest", "index/../index/manifest");
    let report_only = rollup.replace("--manifest-out index/manifest.json", "");
    for (n, command) in [PROMOTE, &rollup, &spelled, &report_only]
        .into_iter()
        .enumerate()
    {
        let bucket = Bucket::new(&format!("turns-{n}"));
        bucket.succeeds(PROMOTE);
        let index = bucket.index();
        let lock = fs::File::open(bucket.0.join("index/.promote.lock")).unwrap();
        lock.lock().unwrap();
        let start = |args: &str| bucket.command(args).stdout(Stdio::null()).spawn().unwrap();
        let mut waiting = start(command);
        sleep(Duration::from_millis(300));
        assert!(waiting.try_wait().unwrap().is_none(), "{command}");
        assert_eq!(bucket.index(), index, "{command}");

        // Another index can be written meanwhile. It keeps its lock file for whoever comes next.
        let elsewhere = rollup.replace("index/", "elsewhere/");
        assert!(ends(start(&elsewhere)));
        let entries = fs::read_dir(bucket.0.join("elsewhere")).unwrap();
        let mut names: Vec<_> = entries.map(|entry| entry.unwrap().file_name()).collect();
        names.sort();
        assert_eq!(names, [".promote.lock", "manifest.json", "progress.json"]);

        // What is added while it waits is in the index that it writes.
        fs::copy(&new, bucket.0.join("segments/indexed").join(digest)).unwrap();
        drop(lock);
        assert!(ends(waiting), "{command}");
        let [manifest, progress] = bucket.index();
        let progress: serde_json::Value = serde_json::from_str(&progress).unwrap();
        assert_eq!(progress["totals"]["total_addresses"], 2, "{command}");
        assert_eq!(manifest.contains(digest), n != 3, "{command}");
    }
}

/// The first ones to use an index directory find no lock file there, and still have to wait.
#[test]
fn the_first_commands_that_write_an_index_take_turns() {
    let spelled = "progress rollup --indexed staging/indexed/ --out index/progress.json \
                   --manifest-out index/../index/manifest.json";
    let report_only = "progress rollup --indexed staging/indexed/ --out index/progress.json";
    for (n, command) in [PROMOTE, spelled, report_only].into_iter().enumerate() {
        let bucket = Bucket::new(&format!("first-{n}"));
        let report = bucket.0.join("index/progress.json");
        // What a rollup does before it reads the segments.
        let locks = lock_indexes_of(&[&report]).unwrap();
        assert_eq!(locks.len(), 1);
        let mut waiting = bucket.command(command);
        let mut waiting = waiting.stdout(Stdio::null()).spawn().unwrap();
        sleep(Duration::from_millis(300));
        assert!(waiting.try_wait().unwrap().is_none(), "{command}");
        assert!(!report.exists(), "{command}");
        drop(locks);
        assert!(ends(waiting), "{command}");
        assert!(report.exists(), "{command}");
    }
}

/// Waiting for others is not enough: they have to wait as well, until the report is written.
#[test]
fn a_rollup_keeps_the_lock_until_its_report_is_written() {
    let bucket = Bucket::new("kept");
    // Enough rows that reading them takes much longer than the pause below.
    let staged = bucket.0.join("staging/indexed/a.ndjson");
    let row = fs::read_to_string(&staged).unwrap();
    let rows = (0..50_000).map(|n| row.replacen(&"11".repeat(20), &format!("{n:040x}"), 1));
    fs::write(&staged, rows.collect::<String>()).unwrap();
    let report = bucket.0.join("index/progress.json");
    fs::create_dir(bucket.0.join("index")).unwrap();
    // Closing the file gives up its lock.
    let lock = || fs::File::create(bucket.0.join("index/.promote.lock")).unwrap();

    let command = "progress rollup --indexed staging/indexed/ --out index/progress.json";
    // On a busy machine, a whole rollup can pass between two looks at the lock.
    let seen = (0..20).any(|_| {
        let _ = fs::remove_file(&report);
        let mut rollup = bucket.command(command);
        let mut rollup = rollup.stdout(Stdio::null()).spawn().unwrap();
        let mut is_locked = false;
        while !is_locked && rollup.try_wait().unwrap().is_none() {
            sleep(Duration::from_millis(1));
            is_locked = lock().try_lock().is_err();
        }
        if is_locked {
            let lock = lock();
            lock.lock().unwrap();
            assert!(report.exists(), "the lock was released too early");
        }
        assert!(ends(rollup));
        is_locked
    });
    assert!(seen, "the rollup never had the lock");
}

#[test]
fn what_the_commands_print_is_the_same_as_text_and_as_json() {
    let bucket = Bucket::new("printed");
    bucket.succeeds(PROMOTE);
    let db = bucket.0.join("atlas.db");
    let address = format!("0x{}", "11".repeat(20));
    let mut store = evm_store::AtlasStore::open(&db).unwrap();
    store
        .upsert_bytecode(&[0], Some(&address), Some(1), "rpc", None)
        .unwrap();
    drop(store);
    let print = |args: &str| {
        let output = bucket.run(args);
        assert!(output.status.success(), "{args}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    };

    for (args, first_line, rows) in [
        (
            "dataset export-indexed --db atlas.db --out i.ndjson",
            "exported indexed segment: ",
            1,
        ),
        // The catalog has no contract with a match on Sourcify.
        (
            "dataset export-sourcify-refs --db atlas.db --out s.ndjson",
            "exported sourcify-refs segment: ",
            0,
        ),
        (
            "dataset verify-segment --kind indexed i.ndjson",
            "verified Indexed segment: ",
            1,
        ),
    ] {
        let text = print(args);
        assert!(text.starts_with(first_line), "{text}");
        let json: serde_json::Value =
            serde_json::from_str(&print(&format!("{args} --json"))).unwrap();
        assert_eq!(json["row_count"], rows, "{args}");
        let shown = format!(
            "  rows={rows} unique_codehashes={rows} sha256={} content_sha256={}\n",
            json["sha256"].as_str().unwrap(),
            json["content_sha256"].as_str().unwrap()
        );
        assert!(text.ends_with(&shown), "{text}");
    }

    let rollup = "progress rollup --indexed segments/indexed/ --sourcify segments/sourcify-refs/";
    let report = |text: &str| -> serde_json::Value { serde_json::from_str(text).unwrap() };
    let json = print(&format!("{rollup} --json"));
    assert_eq!(
        report(&json)["totals"],
        report(&bucket.index()[1])["totals"]
    );
    assert!(print(rollup).contains("(1/1)"));
}

/// Behind the link could be a volume with most of the segments that is not mounted.
#[test]
#[cfg(unix)]
fn a_link_that_leads_nowhere_is_not_left_out_of_a_rollup() {
    let bucket = Bucket::new("nowhere");
    bucket.succeeds(PROMOTE);
    let rollup = "progress rollup --indexed segments/indexed --out new.json";
    let elsewhere = bucket.0.join("volume");
    std::os::unix::fs::symlink(&elsewhere, bucket.0.join("segments/indexed/2026")).unwrap();
    bucket.fails(rollup, "the link segments/indexed/2026 leads nowhere");
    assert!(!bucket.0.join("new.json").exists());

    fs::create_dir(&elsewhere).unwrap();
    let row = fs::read_to_string(bucket.0.join("staging/indexed/a.ndjson")).unwrap();
    fs::write(elsewhere.join("b.ndjson"), row.replace("0x11", "0x12")).unwrap();
    bucket.succeeds(rollup);
    let report = fs::read_to_string(bucket.0.join("new.json")).unwrap();
    assert!(report.contains("\"total_addresses\": 2,"), "{report}");
}
