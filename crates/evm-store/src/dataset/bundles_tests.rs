use super::*;
use crate::dataset::{PromoteOptions, PromotionSummary, promote_staging_saving_every};
use crate::segment::{Row, collect_segment_files, read_segment};
use crate::verify::{keccak256_hex, verify_submission_with_compiler};
use serde_json::{Value, json};
use std::fs;

/// A dispatcher with one function, and a constant that the source fixes.
fn dispatcher(value: u8) -> Vec<u8> {
    let mut code = hex::decode("5f3560e01c63aabbccdd14600f57005b600000").unwrap();
    code[17] = value;
    code
}

struct Setup {
    root: PathBuf,
}

impl Setup {
    /// A database with `targets`, and nothing staged.
    fn new(label: &str, targets: &[Vec<u8>]) -> Self {
        let root = std::env::temp_dir().join(format!(
            "evm_atlas_bundles_test_{label}_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("staging/bundles")).unwrap();
        let mut store = AtlasStore::open(&root.join("atlas.db")).unwrap();
        for code in targets {
            store
                .upsert_bytecode(code, None, None, "xatu", None)
                .unwrap();
        }
        Self { root }
    }

    /// Stage a bundle whose source "compiles" to `runtime`. `more` is for the fake compiler.
    fn stage(&self, name: &str, target: &[u8], runtime: &[u8], more: Value) {
        let metadata = r#"{"compiler":{"version":"0.8.26+commit.8a97fa7a"}}"#;
        let mut source = json!({"contracts": {"B.sol": {"B": {
            "metadata": metadata,
            "evm": {"deployedBytecode": {"object": hex::encode(runtime)}},
        }}}});
        let more = more.as_object().unwrap().clone();
        source.as_object_mut().unwrap().extend(more);
        let bundle = json!({
            "schema_version": 1, "codehash": keccak256_hex(target), "submitter": name,
            "license": "MIT", "language": "solidity", "compiler": "solc",
            "compiler_version": "0.8.26", "sources": {"B.sol": source.to_string()},
        });
        fs::write(self.bundle(name), bundle.to_string()).unwrap();
    }

    fn bundle(&self, name: &str) -> PathBuf {
        self.root.join(format!("staging/bundles/{name}.json"))
    }

    /// What will be published of a staged bundle.
    fn published(&self, name: &str) -> Vec<u8> {
        let staged = fs::read(self.bundle(name)).unwrap();
        let bundle: SubmissionBundle = serde_json::from_slice(&staged).unwrap();
        bundle.published().unwrap()
    }

    fn promote(&self, out: &str, jobs: usize, save_interval: Duration) -> Result<PromotionSummary> {
        let solc = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fake-solc.py");
        self.promote_with(solc, out, jobs, save_interval)
    }

    fn promote_with(
        &self,
        solc: PathBuf,
        out: &str,
        jobs: usize,
        save_interval: Duration,
    ) -> Result<PromotionSummary> {
        let opts = PromoteOptions {
            staging_dir: self.root.join("staging"),
            segments_dir: self.segments(out),
            index_dir: self.root.join(out).join("index"),
            db_path: Some(self.root.join("atlas.db")),
            compilers: Compilers {
                solc: Some(solc),
                vyper: None,
            },
            jobs: NonZeroUsize::new(jobs).unwrap(),
            confirm_refs: false,
            withdrawn: Vec::new(),
            chain_id: 1,
        };
        promote_staging_saving_every(&opts, save_interval)
    }

    fn segments(&self, out: &str) -> PathBuf {
        self.root.join(out).join("segments")
    }

    /// The bundles that were kept, by name, and the digests that the records name.
    fn kept(&self, out: &str) -> (BTreeMap<String, Vec<u8>>, BTreeSet<String>) {
        let files = fs::read_dir(self.segments(out).join("bundles")).map_or(vec![], |dir| {
            dir.map(|entry| entry.unwrap().path()).collect::<Vec<_>>()
        });
        let kept = files.iter().map(|path| {
            let name = path.file_name().unwrap().to_str().unwrap().to_string();
            (name, fs::read(path).unwrap())
        });
        let mut named = BTreeSet::new();
        for path in collect_segment_files(&[self.segments(out)]).unwrap() {
            read_segment(&path, crate::progress::SegmentKind::Submissions, |row| {
                if let Row::Submission { record, .. } = row {
                    named.extend(
                        record
                            .artifact_sha256
                            .map(|digest| format!("{digest}.json")),
                    );
                }
            })
            .unwrap();
        }
        (kept.collect(), named)
    }

    /// Who submitted the promoted records, by codehash and tier.
    fn records(&self, out: &str) -> BTreeSet<(String, u8, String)> {
        let mut records = BTreeSet::new();
        for path in collect_segment_files(&[self.segments(out)]).unwrap() {
            read_segment(&path, crate::progress::SegmentKind::Submissions, |row| {
                if let Row::Submission { record, .. } = row {
                    records.insert((record.codehash, record.tier.rank(), record.submitter));
                }
            })
            .unwrap();
        }
        records
    }
}

impl Drop for Setup {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn the_result_does_not_depend_on_the_number_of_jobs() {
    let (x, y) = (dispatcher(1), dispatcher(2));
    let setup = Setup::new("jobs", &[x.clone(), y.clone()]);
    let marker = setup.root.join("last-was-compiled");
    // The first bundle is done after the last one was compiled, which needs two jobs. It is the
    // first candidate for `x` all the same, and the exact match for `x` makes the later ones
    // duplicates, whatever they are.
    setup.stage("1-slow-t3", &x, &dispatcher(8), json!({"wait for": marker}));
    setup.stage("2-t3", &x, &dispatcher(9), json!({}));
    setup.stage("3-t0", &x, &x, json!({}));
    setup.stage("4-empty", &x, &[], json!({}));
    setup.stage("5-t0", &x, &x, json!({}));
    fs::write(setup.bundle("6-invalid"), "{").unwrap();
    setup.stage("7-empty", &y, &[], json!({}));
    setup.stage("8-t0", &y, &y, json!({"create": marker}));
    fs::copy(setup.bundle("8-t0"), setup.bundle("9-copy")).unwrap();

    fs::write(&marker, "").unwrap();
    let one = setup.promote("one", 1, Duration::MAX).unwrap();
    let counts = |s: &PromotionSummary| {
        (
            s.staged_bundles_checked,
            s.bundles_accepted,
            s.bundles_skipped_duplicate,
            s.bundles_rejected,
        )
    };
    assert_eq!(counts(&one), (9, 3, 4, 2));
    let record = |code: &[u8], tier: VerificationTier, submitter: &str| {
        (keccak256_hex(code), tier.rank(), submitter.to_string())
    };
    let expected = BTreeSet::from([
        record(&x, VerificationTier::CandidateCompiled, "1-slow-t3"),
        record(&x, VerificationTier::BytecodeExact, "3-t0"),
        record(&y, VerificationTier::BytecodeExact, "8-t0"),
    ]);
    assert_eq!(setup.records("one"), expected);

    for (jobs, save_interval) in [
        (2, Duration::MAX),
        (4, Duration::ZERO),
        (100, Duration::MAX),
    ] {
        fs::remove_file(&marker).unwrap();
        let out = format!("jobs-{jobs}");
        let many = setup.promote(&out, jobs, save_interval).unwrap();
        assert_eq!(counts(&many), counts(&one), "{jobs} jobs");
        assert_eq!(many.rejected_details, one.rejected_details, "{jobs} jobs");
        assert_eq!(many.progress, one.progress, "{jobs} jobs");
        assert_eq!(setup.records(&out), expected, "{jobs} jobs");
    }
}

/// A copy of a T1 bundle cannot improve anything, so compiling it again would only take time.
#[test]
fn a_copy_of_a_proven_bundle_is_not_compiled() {
    // PUSH32 <immutable> STOP
    let code = |value: u8| [&[0x7f][..], &[value; 32], &[0x00]].concat();
    let setup = Setup::new("copy", &[code(1)]);
    let log = setup.root.join("compiled");
    let output = json!({"B.sol": {"B": {
        "metadata": r#"{"compiler":{"version":"0.8.26+commit.8a97fa7a"}}"#,
        "evm": {"deployedBytecode": {
            "object": hex::encode(code(0)),
            "immutableReferences": {"1": [{"start": 1, "length": 32}]},
        }},
    }}});
    let more = json!({"contracts": output, "create": log});
    setup.stage("1-t1", &code(1), &[], more);
    fs::copy(setup.bundle("1-t1"), setup.bundle("2-copy")).unwrap();

    let summary = setup.promote("out", 1, Duration::MAX).unwrap();
    assert_eq!(summary.bundles_accepted, 1);
    assert_eq!(summary.bundles_skipped_duplicate, 1);
    let tiers = summary.progress.tiers;
    assert_eq!(tiers.bytecode_exact.unique_codehashes, 0);
    let record = (
        keccak256_hex(&code(1)),
        VerificationTier::BytecodeExecMatch.rank(),
        "1-t1".to_string(),
    );
    assert_eq!(setup.records("out"), BTreeSet::from([record]));
    assert_eq!(fs::read_to_string(log).unwrap(), "compiled\n");
}

fn worker<'a>(files: &'a [PathBuf], compilers: &'a Compilers, segments: &'a Path) -> Worker<'a> {
    Worker {
        // No test with this worker has a directory that changes.
        staging: files[0].parent().unwrap(),
        files,
        store: None,
        compilers,
        verify: verify_submission_with_compiler,
        submissions_dir: segments,
        bundles_dir: segments,
        save_interval: Duration::ZERO,
        state: Mutex::new(State::new(Promoted {
            tiers: BTreeMap::new(),
            without_bundle: BTreeMap::new(),
            proven_artifacts: BTreeSet::new(),
        })),
    }
}

/// The thread that fails is not the only one that has to stop.
#[test]
fn no_thread_takes_a_bundle_after_a_failure() {
    let files = ["1.json", "2.json"].map(PathBuf::from);
    let compilers = Compilers::default();
    let worker = worker(&files, &compilers, Path::new("unused"));
    assert_eq!(worker.take(), Some(0));
    worker.state().failed = Some(anyhow::anyhow!("disk full"));
    assert_eq!(worker.take(), None);
}

/// A result waits while an earlier bundle compiles, next to thousands of others.
#[test]
fn a_refused_bundle_leaves_nothing_large_behind() {
    let setup = Setup::new("large_texts", &[dispatcher(1)]);
    setup.stage("a", &dispatcher(1), &dispatcher(1), json!({}));
    let mut bundle: Value = serde_json::from_slice(&fs::read(setup.bundle("a")).unwrap()).unwrap();
    let files = [setup.bundle("a")];
    let compilers = Compilers {
        solc: Some("unused".into()),
        vyper: None,
    };
    let mut worker = worker(&files, &compilers, Path::new("unused"));
    let store = AtlasStore::open_existing(&setup.root.join("atlas.db")).unwrap();
    worker.store = Some(Mutex::new(store));
    let codehash = keccak256_hex(&dispatcher(2));
    for (codehash, kept) in [
        (codehash.clone(), Some(codehash)),
        ("f".repeat(1 << 20), None),
    ] {
        bundle["codehash"] = json!(codehash);
        fs::write(&files[0], bundle.to_string()).unwrap();
        let checked = worker.check(&files[0]);
        assert_eq!(checked.codehash, kept);
        let Err(Refusal::Rejected(reason)) = checked.record else {
            panic!("not rejected");
        };
        assert!(reason.starts_with("target codehash") && reason.len() < 5000);
    }
    let long = "x".repeat(1 << 20);
    for refusal in [
        anyhow!(long.clone()).into(),
        anyhow!(long).context(HostFault).into(),
    ] {
        let (Refusal::Rejected(reason) | Refusal::NotChecked(reason)) = refusal;
        assert!(reason.len() < 5000);
    }
}

/// With as many jobs as bundles, all of them are taken before the first one is done.
#[test]
fn a_result_is_saved_while_the_last_bundles_compile() {
    let setup = Setup::new("last", &[]);
    let segments = setup.segments("out");
    fs::create_dir_all(&segments).unwrap();
    let files = ["0", "1"].map(|name| setup.bundle(name));
    let digests: Vec<String> = ["0", "1"]
        .map(|name| {
            setup.stage(name, &[], &[], json!({}));
            sha256_hex(&setup.published(name))
        })
        .into();
    let compilers = Compilers::default();
    let worker = worker(&files, &compilers, &segments);
    assert_eq!((worker.take(), worker.take()), (Some(0), Some(1)));

    let checked = |value: u8| {
        let codehash = keccak256_hex(&dispatcher(value));
        Checked {
            artifact_sha256: Some(digests[value as usize].clone()),
            codehash: Some(codehash.clone()),
            unused_files: Vec::new(),
            record: Ok(VerifiedSubmissionRecord {
                codehash,
                tier: VerificationTier::BytecodeExact,
                submitter: "tester".to_string(),
                license: "MIT".to_string(),
                compiler: None,
                compiler_version: None,
                pass_name: None,
                model: None,
                selector_f1: None,
                artifact_sha256: Some(digests[value as usize].clone()),
                not_checked: None,
            }),
        }
    };
    let saved = || {
        collect_segment_files(std::slice::from_ref(&segments))
            .unwrap()
            .len()
    };
    // A result that waits for an earlier file is not final, so there is nothing to save.
    worker.count(1, checked(1));
    assert_eq!(saved(), 0);
    worker.count(0, checked(0));
    assert_eq!(saved(), 1);
    assert!(worker.state().records.is_empty());
}

#[test]
fn no_more_bundles_are_compiled_after_a_failure_to_save() {
    let targets: Vec<Vec<u8>> = (1..=4).map(dispatcher).collect();
    let setup = Setup::new("save", &targets);
    let compiled = |i: usize| setup.root.join(format!("compiled-{i}"));
    for (i, target) in targets.iter().enumerate() {
        let create = json!({"create": compiled(i)});
        setup.stage(&i.to_string(), target, target, create);
    }
    // With one job and a save before every bundle, the first segment has the first record.
    setup.promote("good", 1, Duration::ZERO).unwrap();
    let first = keccak256_hex(&targets[0]);
    let segment = collect_segment_files(&[setup.segments("good")])
        .unwrap()
        .into_iter()
        .find(|path| {
            let mut found = false;
            read_segment(path, crate::progress::SegmentKind::Submissions, |row| {
                found |= matches!(row, Row::Submission { record, .. } if record.codehash == first);
            })
            .unwrap();
            found
        })
        .unwrap();
    (0..4).for_each(|i| fs::remove_file(compiled(i)).unwrap());

    // A directory with the name of this segment is in the way.
    let submissions = setup.segments("bad").join("submissions");
    fs::create_dir_all(submissions.join(segment.file_name().unwrap())).unwrap();
    let err = setup.promote("bad", 1, Duration::ZERO).unwrap_err();
    assert!(err.to_string().contains("failed to replace"), "{err:#}");
    assert!(compiled(0).exists());
    assert!((1..4).all(|i| !compiled(i).exists()));
}

/// The target is the stored bytecode. The analysis next to it may come from another engine.
#[test]
fn a_target_without_a_readable_analysis_is_promoted() {
    let x = dispatcher(1);
    let setup = Setup::new("analysis", std::slice::from_ref(&x));
    let db = rusqlite::Connection::open(setup.root.join("atlas.db")).unwrap();
    db.execute("UPDATE bytecodes SET analysis_json = '{}'", [])
        .unwrap();
    setup.stage("t0", &x, &x, json!({}));
    let summary = setup.promote("out", 1, Duration::MAX).unwrap();
    assert_eq!(
        summary.bundles_accepted, 1,
        "{:?}",
        summary.rejected_details
    );
}

/// The submitter decides which code is analyzed, so one bundle must not stop the others.
#[test]
fn a_bundle_that_makes_the_verifier_panic_is_rejected_alone() {
    fn verify(
        bundle: &SubmissionBundle,
        target: &[u8],
        compilers: &Compilers,
    ) -> Result<VerificationReport> {
        match bundle.submitter.as_str() {
            "1-text" => panic!("index out of bounds"),
            "3-format" => panic!("no block at {}{}", target.len(), "é".repeat(1 << 20)),
            "4-other" => std::panic::panic_any(7u8),
            _ => verify_submission_with_compiler(bundle, target, compilers),
        }
    }
    let targets: Vec<Vec<u8>> = (0..6).map(dispatcher).collect();
    let setup = Setup::new("panic", &targets);
    let names = [
        "0-good", "1-text", "2-good", "3-format", "4-other", "5-good",
    ];
    for (name, target) in names.iter().zip(&targets) {
        setup.stage(name, target, target, json!({}));
    }
    let files = names.map(|name| setup.bundle(name));
    let compilers = Compilers {
        solc: Some(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fake-solc.py")),
        vyper: None,
    };
    for (jobs, save_interval) in [(1, Duration::MAX), (1, Duration::ZERO), (6, Duration::MAX)] {
        let out = format!("{jobs}-{}", save_interval.is_zero());
        let submissions = setup.segments(&out).join("submissions");
        let sourcify = setup.segments(&out).join("sourcify");
        for dir in [&submissions, &sourcify] {
            fs::create_dir_all(dir).unwrap();
        }
        let outcome = BundleQueue {
            staging: &setup.root,
            files: &files,
            store: Some(AtlasStore::open(&setup.root.join("atlas.db")).unwrap()),
            compilers: &compilers,
            verify,
            sourcify_dir: &sourcify,
            submissions_dir: &submissions,
            bundles_dir: &setup.segments(&out).join("bundles"),
            chain_id: 1,
            save_interval,
        }
        .run(NonZeroUsize::new(jobs).unwrap())
        .unwrap();
        let reasons: Vec<&str> = outcome.rejected.iter().map(|r| r.reason.as_str()).collect();
        assert_eq!(reasons.len(), 3, "{out}: {reasons:?}");
        assert_eq!(reasons[0], "bug in the verifier: index out of bounds");
        assert!(reasons[1].starts_with("bug in the verifier: no block at 19é"));
        assert!(reasons[1].len() < 10_000, "{}", reasons[1].len());
        assert_eq!(reasons[2], "bug in the verifier: panic without a message");
        assert_eq!(outcome.accepted, 3, "{out}");
        let saved: Vec<String> = setup.records(&out).into_iter().map(|r| r.2).collect();
        assert_eq!(
            BTreeSet::from_iter(saved),
            BTreeSet::from(["0-good", "2-good", "5-good"].map(String::from)),
            "{out}"
        );
    }
}

/// Staged files are deleted after a rejection, so a problem of this machine must not cause one.
#[test]
fn a_problem_of_the_machine_does_not_reject_a_bundle() {
    let targets: Vec<Vec<u8>> = (0..6).map(dispatcher).collect();
    let setup = Setup::new("machine", &targets);
    let problem = setup.root.join("problem");
    fs::write(&problem, "").unwrap();
    let names = [
        "0-good",
        "1-killed",
        "2-aborts",
        "3-damaged",
        "4-empty",
        "5-good",
    ];
    for (name, target) in names.iter().zip(&targets) {
        let (runtime, more) = match *name {
            "1-killed" => (&target[..], json!({"signal": [9, problem]})),
            // A compiler can end itself, by a failed assertion for example. The bundle causes that.
            "2-aborts" => (&target[..], json!({"signal": [6, setup.root]})),
            "4-empty" => (&[][..], json!({})),
            _ => (&target[..], json!({})),
        };
        setup.stage(name, target, runtime, more);
    }
    let db = rusqlite::Connection::open(setup.root.join("atlas.db")).unwrap();
    let set_code = |code: &[u8]| {
        db.execute(
            "UPDATE bytecodes SET bytecode_zstd = ?1 WHERE codehash = ?2",
            (code, keccak256_hex(&targets[3])),
        )
        .unwrap()
    };
    let staged = |details: &[RejectedBundle]| -> Vec<String> {
        let stem = |r: &RejectedBundle| Path::new(&r.path).file_stem().unwrap().to_owned();
        let names = details.iter().map(|r| stem(r).into_string().unwrap());
        names.collect()
    };

    let compress = |code: &[u8]| zstd::stream::encode_all(code, 3).unwrap();
    let stored = compress(&targets[3]);
    let incomplete = &stored[..stored.len() - 3];
    let other = &compress(&targets[0])[..];
    for (jobs, code, damage) in [
        (1, incomplete, "incomplete frame"),
        (6, incomplete, "incomplete frame"),
        (1, other, "it hashes to"),
    ] {
        let out = format!("{jobs} {damage}");
        fs::write(&problem, "").unwrap();
        assert_eq!(set_code(code), 1);
        let summary = setup.promote(&out, jobs, Duration::MAX).unwrap();
        assert_eq!(staged(&summary.rejected_details), ["2-aborts", "4-empty"]);
        assert_eq!(
            staged(&summary.not_checked_details),
            ["1-killed", "3-damaged"]
        );
        assert_eq!((summary.bundles_accepted, summary.bundles_rejected), (2, 2));
        assert_eq!(summary.bundles_not_checked, 2);
        let reasons = summary.not_checked_details.iter().map(|r| &r.reason);
        for (reason, cause) in reasons.zip(["SIGKILL", damage]) {
            assert!(
                reason.starts_with("could not be checked on this machine: "),
                "{reason}"
            );
            assert!(reason.contains(cause), "{reason}");
        }

        fs::remove_file(&problem).unwrap();
        assert_eq!(set_code(&stored), 1);
        let summary = setup.promote(&out, jobs, Duration::MAX).unwrap();
        assert_eq!(staged(&summary.rejected_details), ["2-aborts", "4-empty"]);
        assert_eq!(
            (summary.bundles_accepted, summary.bundles_not_checked),
            (2, 0)
        );
        assert_eq!(setup.records(&out).len(), 4);
    }
}

/// No other machine and no option would change that, so such a bundle must not count as not checked:
/// that makes every later run fail as well.
#[test]
fn a_language_that_no_compiler_is_for_is_rejected() {
    let targets: Vec<Vec<u8>> = (0..2).map(dispatcher).collect();
    let setup = Setup::new("language", &targets);
    for (name, target) in ["fe", "solidity"].iter().zip(&targets) {
        setup.stage(name, target, target, json!({}));
        let staged = fs::read(setup.bundle(name)).unwrap();
        let mut bundle: Value = serde_json::from_slice(&staged).unwrap();
        bundle["language"] = json!(name);
        bundle["compiler_version"] = json!("26.1.0");
        fs::write(setup.bundle(name), bundle.to_string()).unwrap();
    }
    // Without the compiler for a version, only the one in Solidity could be good.
    let empty = setup.root.join("compilers");
    fs::create_dir(&empty).unwrap();
    let summary = setup.promote_with(empty, "out", 1, Duration::MAX).unwrap();
    assert_eq!(summary.bundles_rejected, 1);
    let reason = &summary.rejected_details[0].reason;
    assert!(
        reason.contains("language \"fe\" is not supported"),
        "{reason}"
    );
    assert_eq!(summary.bundles_not_checked, 1);
    let reason = &summary.not_checked_details[0].reason;
    assert!(reason.contains("no solc 26.1.0"), "{reason}");
}

/// Staged files are deleted, so whatever a record refers to must be somewhere else by then.
#[test]
fn accepted_bundles_are_kept_with_their_sources() {
    let targets: Vec<Vec<u8>> = (0..4).map(dispatcher).collect();
    let setup = Setup::new("kept", &targets);
    setup.stage("0-t3", &targets[0], &targets[1], json!({}));
    setup.stage("1-t0", &targets[0], &targets[0], json!({}));
    setup.stage("2-t0-again", &targets[0], &targets[0], json!({}));
    setup.stage("3-t0", &targets[1], &targets[1], json!({}));
    setup.stage("4-empty", &targets[2], &[], json!({}));
    let published = |name: &str| setup.published(name);
    let expected: BTreeMap<String, Vec<u8>> = ["0-t3", "1-t0", "3-t0"]
        .map(|name| {
            (
                format!("{}.json", sha256_hex(&published(name))),
                published(name),
            )
        })
        .into();

    for jobs in [1, 5] {
        let out = format!("{jobs}");
        let summary = setup.promote(&out, jobs, Duration::MAX).unwrap();
        assert_eq!(summary.bundles_accepted, 3);
        let (kept, named) = setup.kept(&out);
        assert_eq!(kept, expected);
        assert_eq!(BTreeSet::from_iter(kept.into_keys()), named);
    }

    // Segments of an earlier version have the records only. Staging the bundles again adds them.
    let bundles = setup.segments("1").join("bundles");
    fs::remove_dir_all(&bundles).unwrap();
    let summary = setup.promote("1", 1, Duration::MAX).unwrap();
    assert_eq!(
        (summary.bundles_accepted, summary.bundles_skipped_duplicate),
        (3, 1)
    );
    assert_eq!(setup.kept("1").0, expected);
}

/// Nobody can check the record of a damaged bundle, and as long as the bundle counts as published,
/// staging it again would not replace it.
#[test]
fn a_damaged_bundle_is_reported_and_can_be_staged_again() {
    let (x, y) = (dispatcher(1), dispatcher(2));
    let setup = Setup::new("damaged", &[x.clone(), y.clone()]);
    setup.stage("0", &x, &x, json!({}));
    setup.promote("out", 1, Duration::MAX).unwrap();
    let published = setup.published("0");
    let digest = sha256_hex(&published);
    let kept = kept_path(&setup.segments("out").join("bundles"), &digest);

    let compiled = setup.root.join("compiled");
    setup.stage("1", &y, &y, json!({"create": compiled}));
    let renamed = String::from_utf8(published.clone())
        .unwrap()
        .replace(r#""submitter":"0""#, r#""submitter":"1""#);
    assert_ne!(renamed.as_bytes(), published);
    for damaged in [&b""[..], &published[1..], renamed.as_bytes()] {
        fs::write(&kept, damaged).unwrap();
        let err = format!("{:#}", setup.promote("out", 1, Duration::MAX).unwrap_err());
        assert!(err.contains("delete it and stage it again"), "{err}");
        assert!(err.contains(&digest), "{err}");
        // It takes hours to compile many bundles, so this comes first.
        assert!(!compiled.exists());
    }

    fs::remove_file(&kept).unwrap();
    let summary = setup.promote("out", 1, Duration::MAX).unwrap();
    assert_eq!(summary.bundles_accepted, 2);
    assert_eq!(fs::read(&kept).unwrap(), published);
    let again = setup.promote("out", 1, Duration::MAX).unwrap();
    assert_eq!(again.bundles_skipped_duplicate, 2);
}

#[test]
fn a_bundle_that_changes_while_it_is_checked_is_not_accepted() {
    let targets: Vec<Vec<u8>> = (0..2).map(dispatcher).collect();
    let setup = Setup::new("changed", &targets);
    // Its compiler adds a line to the bundle itself.
    let itself = json!({"create": setup.bundle("0-changes")});
    setup.stage("0-changes", &targets[0], &targets[0], itself);
    setup.stage("1-good", &targets[1], &targets[1], json!({}));
    let summary = setup.promote("out", 1, Duration::MAX).unwrap();
    assert_eq!(
        (summary.bundles_accepted, summary.bundles_not_checked),
        (1, 1)
    );
    let reason = &summary.not_checked_details[0].reason;
    assert!(reason.contains("changed or removed"), "{reason}");
    let (kept, named) = setup.kept("out");
    assert_eq!(BTreeSet::from_iter(kept.into_keys()), named);
    assert_eq!(named.len(), 1);
}

/// The new content can be a valid bundle as well, which nothing has compiled.
#[test]
fn a_bundle_is_published_only_with_the_digest_that_was_checked() {
    let setup = Setup::new("replaced", &[]);
    let bundles = setup.root.join("published");
    let (files, compilers) = ([setup.bundle("0")], Compilers::default());
    let worker = worker(&files, &compilers, &bundles);
    setup.stage("0", &dispatcher(0), &dispatcher(0), json!({}));
    let checked = setup.published("0");
    let digest = sha256_hex(&checked);

    setup.stage("0", &dispatcher(0), &dispatcher(1), json!({}));
    assert!(!worker.keep(&files[0], &[], &digest).unwrap());
    assert!(!bundles.exists());

    // Neither the formatting nor a label, which can be any text, changes what is published.
    let mut same: Value = serde_json::from_slice(&checked).unwrap();
    same["immutable_ranges"] = json!([{"offset": 0, "len": 1, "label": "any text"}]);
    fs::write(&files[0], format!("{same:#}")).unwrap();
    assert!(worker.keep(&files[0], &[], &digest).unwrap());
    assert_eq!(fs::read(kept_path(&bundles, &digest)).unwrap(), checked);

    // Files that the contract does not use are left out, and no others.
    same["sources"]["Token.sol"] = json!("contract Token {}");
    fs::write(&files[0], same.to_string()).unwrap();
    assert!(!worker.keep(&files[0], &[], &digest).unwrap());
    let unused = ["Token.sol".to_string()];
    assert!(worker.keep(&files[0], &unused, &digest).unwrap());
    assert_eq!(fs::read(kept_path(&bundles, &digest)).unwrap(), checked);
}

/// See `segment_tests.rs` for the file: it is a regular one that cannot be read.
#[cfg(target_os = "linux")]
#[test]
fn a_bundle_that_the_system_cannot_read_is_not_refused() {
    let files = [PathBuf::from("/proc/self/mem")];
    let compilers = Compilers::default();
    let worker = worker(&files, &compilers, Path::new("unused"));
    let Err(Refusal::NotChecked(reason)) = worker.check(&files[0]).record else {
        panic!("rejected");
    };
    assert!(
        reason.starts_with("could not be checked on this machine: read error: "),
        "{reason}"
    );
    assert!(reason.contains("os error 5"), "{reason}");
}

/// Nobody could check a record without its bundle.
#[test]
fn no_record_is_written_for_a_bundle_that_cannot_be_kept() {
    let x = dispatcher(1);
    let setup = Setup::new("no-room", std::slice::from_ref(&x));
    setup.stage("0", &x, &x, json!({}));
    fs::create_dir_all(setup.segments("out")).unwrap();
    fs::write(setup.segments("out").join("bundles"), "in the way").unwrap();
    setup.promote("out", 1, Duration::ZERO).unwrap_err();
    assert_eq!(setup.records("out"), BTreeSet::new());
}

/// Contributors may only be able to write to a directory of their own.
#[test]
fn bundles_are_found_in_the_directory_of_a_contributor() {
    let targets: Vec<Vec<u8>> = (0..5).map(dispatcher).collect();
    let setup = Setup::new("contributor", &targets);
    let places = [
        "bundles/a.json",
        "bundles/alice/a.json",
        "alice/bundles/a.json",
        "alice/2026/candidates/a.json",
    ];
    let lost = ["a.json", "alice/a.json", "alice/indexed/a.json"];
    let staging = setup.root.join("staging");
    for (i, place) in places.iter().chain(&lost).enumerate() {
        let target = &targets[i.min(4)];
        setup.stage("tmp", target, target, json!({}));
        fs::create_dir_all(staging.join(place).parent().unwrap()).unwrap();
        fs::rename(setup.bundle("tmp"), staging.join(place)).unwrap();
    }
    for ignored in [".DS_Store", "alice/bundles/.a.json.part"] {
        fs::write(staging.join(ignored), "").unwrap();
    }
    fs::write(staging.join("alice/bundles/README.txt"), "").unwrap();
    fs::create_dir(staging.join("bob")).unwrap();
    for link in ["alice/link", "bob/bundles"] {
        std::os::unix::fs::symlink("..", staging.join(link)).unwrap();
    }

    let summary = setup.promote("out", 1, Duration::MAX).unwrap();
    assert_eq!(summary.staged_bundles_checked, 5);
    assert_eq!(summary.bundles_accepted, 4);
    assert_eq!(summary.files_unrecognized, 5);
    let details = summary.rejected_details.iter().map(|r| {
        let path = Path::new(&r.path).strip_prefix(&staging).unwrap();
        (path.to_str().unwrap(), r.reason.split(':').next().unwrap())
    });
    assert_eq!(
        details.collect::<Vec<_>>(),
        [
            ("a.json", "not recognized"),
            ("alice/a.json", "not recognized"),
            ("alice/bundles/README.txt", "not recognized"),
            ("alice/indexed/a.json", "not recognized"),
            ("alice/link", "symbolic links cannot be staged"),
            // Its name tells what it should have been.
            ("bob/bundles", "read error"),
        ]
    );
}

/// The checks see what the JSON parser returns, and the license check only the sources. Whatever else
/// a file holds would be published unseen.
#[test]
fn only_what_was_checked_is_published() {
    let x = dispatcher(1);
    let setup = Setup::new("hidden", std::slice::from_ref(&x));
    setup.stage("0", &x, &x, json!({}));
    let staged = fs::read_to_string(setup.bundle("0")).unwrap();
    let settings = r#""compiler_settings":{"optimizer":{"enabled":true}}"#;
    let plain = staged.replacen('{', &format!("{{{settings},"), 1);
    let published = |out: &str, text: &str| {
        fs::write(setup.bundle("0"), text).unwrap();
        let summary = setup.promote(out, 1, Duration::MAX).unwrap();
        assert_eq!(summary.bundles_accepted, 1, "{out}: {summary:?}");
        let (kept, named) = setup.kept(out);
        for (name, bytes) in &kept {
            assert_eq!(*name, format!("{}.json", sha256_hex(bytes)), "{out}");
        }
        assert_eq!(BTreeSet::from_iter(kept.keys().cloned()), named, "{out}");
        kept
    };
    let expected = published("plain", &plain);

    let secret = "SPDX-License-Identifier: BUSL-1.1";
    let first = |field: &str| plain.replacen('{', &format!("{{{field},"), 1);
    let setting = |field: &str| {
        let start = r#""compiler_settings":{"#;
        plain.replacen(start, &format!("{start}{field},"), 1)
    };
    let hidden = [
        ("unknown field", first(&format!(r#""notes":"{secret}""#))),
        (
            "same source twice",
            plain.replacen(
                r#""sources":{"#,
                &format!(r#""sources":{{"B.sol":"{secret}","#),
                1,
            ),
        ),
        (
            "claimed bytecode",
            first(&format!(r#""compiled_runtime_hex":"{secret}""#)),
        ),
        // The compiler accepts it, and the contract is another one.
        (
            "unused file",
            plain.replacen(
                r#""sources":{"#,
                r#""sources":{"Token.sol":"contract Token { /* nobody can mint */ }","#,
                1,
            ),
        ),
        ("blank space", format!("{plain}{}", " \n".repeat(1000))),
        (
            "selected output",
            setting(&format!(r#""outputSelection":"{secret}""#)),
        ),
        (
            "compiled contract",
            setting(&format!(r#""compilationTarget":{{"B.sol":"{secret}"}}"#)),
        ),
    ];
    for (case, text) in hidden {
        assert_ne!(text, plain, "{case}");
        assert_eq!(published(case, &text), expected, "{case}");
    }
}

/// Whoever reads the published segments has no report. So the record of an exact match has to say that
/// its names and comments can be false, unless the code has the digest of the source.
#[test]
fn a_record_says_what_nobody_checked() {
    use crate::verify::NotChecked::{Constructor, Functions, NamesAndComments};
    use VerificationTier::{BytecodeExact, BytecodeExecMatch, CandidateCompiled};
    let with_digest = |value: u8, digest: u8| {
        let metadata = [
            &b"\xa2\x64ipfs\x58\x22\x12\x20"[..],
            &[digest; 32],
            b"\x64solc\x43\x00\x08\x1a\x00\x33",
        ];
        [dispatcher(value), metadata.concat()].concat()
    };
    let cases = [
        ("same", with_digest(1, 0xaa), with_digest(1, 0xaa)),
        ("other", with_digest(2, 0xaa), with_digest(2, 0xbb)),
        ("none", dispatcher(3), dispatcher(3)),
        ("candidate", dispatcher(4), dispatcher(5)),
    ];
    let targets = cases.each_ref().map(|(_, target, _)| target.clone());
    let setup = Setup::new("not-checked", &targets);
    for (name, target, compiled) in &cases {
        setup.stage(name, target, compiled, json!({}));
    }
    let summary = setup.promote("out", 1, Duration::MAX).unwrap();
    assert_eq!(summary.bundles_accepted, 4, "{summary:?}");

    let mut records = BTreeMap::new();
    for path in collect_segment_files(&[setup.segments("out")]).unwrap() {
        read_segment(&path, crate::progress::SegmentKind::Submissions, |row| {
            if let Row::Submission { record, .. } = row {
                records.insert(record.submitter, (record.tier, record.not_checked));
            }
        })
        .unwrap();
    }
    let expected = [
        ("same", BytecodeExact, vec![Constructor]),
        (
            "other",
            BytecodeExecMatch,
            vec![Constructor, NamesAndComments],
        ),
        ("none", BytecodeExact, vec![Constructor, NamesAndComments]),
        (
            "candidate",
            CandidateCompiled,
            vec![Constructor, Functions, NamesAndComments],
        ),
    ];
    let expected = expected.map(|(name, tier, parts)| (name.to_string(), (tier, Some(parts))));
    assert_eq!(records, BTreeMap::from(expected));
}

/// The name in a bundle can be any text.
#[test]
fn records_and_published_bundles_name_the_compiler_that_ran() {
    let targets: Vec<Vec<u8>> = (0..3).map(dispatcher).collect();
    let setup = Setup::new("compiler-name", &targets);
    let names = ["solc", "vyper", "solc 0.9.9, audited"];
    let mut published = Vec::new();
    for (i, (name, target)) in names.iter().zip(&targets).enumerate() {
        let path = setup.bundle(&i.to_string());
        for (target, digest_only) in [(&targets[0], true), (target, false)] {
            setup.stage(&i.to_string(), target, target, json!({}));
            let mut bundle: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            bundle["compiler"] = json!(name);
            if digest_only {
                bundle["submitter"] = json!("the same");
            }
            fs::write(&path, bundle.to_string()).unwrap();
            if digest_only {
                published.push(setup.published(&i.to_string()));
            }
        }
    }
    published.dedup();
    assert_eq!(published.len(), 1, "the name changes the digest");

    let summary = setup.promote("out", 1, Duration::MAX).unwrap();
    assert_eq!(summary.bundles_accepted, 3, "{summary:?}");
    let mut compilers = Vec::new();
    for path in collect_segment_files(&[setup.segments("out")]).unwrap() {
        read_segment(&path, crate::progress::SegmentKind::Submissions, |row| {
            if let Row::Submission { record, .. } = row {
                compilers.push((record.compiler, record.compiler_version));
            }
        })
        .unwrap();
    }
    let ran = ["solc", "0.8.26+commit.8a97fa7a"].map(|text| Some(text.to_string()));
    assert_eq!(compilers, vec![ran.into(); 3]);
    for (name, bundle) in setup.kept("out").0 {
        let bundle: Value = serde_json::from_slice(&bundle).unwrap();
        assert_eq!(bundle["compiler"], "solc", "{name}");
    }
}

/// Such records come from versions that checked less than this one, the licenses of the sources for
/// example. So their bundles are checked like new ones before they are published.
#[test]
fn the_bundle_of_an_old_record_is_checked_before_it_is_published() {
    let targets: Vec<Vec<u8>> = (0..2).map(dispatcher).collect();
    let setup = Setup::new("old-records", &targets);
    setup.stage("0-good", &targets[0], &targets[0], json!({}));
    let license = json!({"note": "SPDX-License-Identifier: BUSL-1.1"});
    setup.stage("1-license", &targets[1], &targets[1], license);
    let digest = sha256_hex(&fs::read(setup.bundle("0-good")).unwrap());
    // The digest of a record is optional.
    let records = [("0-good", Some(digest)), ("1-license", None)]
        .iter()
        .zip(&targets)
        .map(|((name, digest), code)| {
            json!({
                "codehash": keccak256_hex(code), "tier": "bytecode_exact", "submitter": name,
                "license": "MIT", "artifact_sha256": digest,
            })
            .to_string()
        })
        .collect::<Vec<_>>();
    let submissions = setup.segments("out").join("submissions");
    fs::create_dir_all(&submissions).unwrap();
    fs::write(submissions.join("old.ndjson"), records.join("\n")).unwrap();

    let summary = setup.promote("out", 1, Duration::MAX).unwrap();
    assert_eq!(summary.bundles_rejected, 1);
    let reason = &summary.rejected_details[0].reason;
    assert!(reason.contains("BUSL-1.1"), "{reason}");
    let (kept, _) = setup.kept("out");
    assert_eq!(kept.len(), 1);
    let again = setup.promote("out", 1, Duration::MAX).unwrap();
    assert_eq!(
        (again.bundles_accepted, again.bundles_skipped_duplicate),
        (0, 1)
    );
}

/// Without its bundle, a record is a claim that nobody can check. Progress counts it all the same, so
/// a lost `segments/bundles/` would not show anywhere.
#[test]
fn contracts_whose_bundle_is_missing_are_listed() {
    let targets: Vec<Vec<u8>> = (0..6).map(dispatcher).collect();
    let [lost, kept, lower, no_digest, sourcify, better] =
        [0, 1, 2, 3, 4, 5].map(|i| keccak256_hex(&targets[i]));
    let setup = Setup::new("without-bundle", &targets);
    setup.stage("0-lost", &targets[0], &targets[0], json!({}));
    setup.stage("1-kept", &targets[1], &targets[1], json!({}));
    // Selectors alone give T3, and this one is published.
    setup.stage("2-lower", &targets[2], &targets[1], json!({}));
    setup.stage("5-better", &targets[5], &targets[5], json!({}));
    let summary = setup.promote("out", 1, Duration::MAX).unwrap();
    assert_eq!(summary.bundles_accepted, 4);
    assert_eq!(summary.contracts_without_bundle, Vec::<String>::new());

    let segments = setup.segments("out");
    let digest = |name: &str| sha256_hex(&setup.published(name));
    let bundles = segments.join("bundles");
    fs::remove_file(kept_path(&bundles, &digest("0-lost"))).unwrap();
    let missing = Some("ab".repeat(32));
    let records = [
        (&lower, "bytecode_exact", &missing),
        (&no_digest, "bytecode_exact", &None),
        (&sourcify, "bytecode_exact", &missing),
        // The better record is published, so nothing depends on this one.
        (&better, "candidate_compiled", &missing),
    ]
    .map(|(codehash, tier, digest)| {
        json!({
            "codehash": codehash, "tier": tier, "submitter": "old", "license": "MIT",
            "artifact_sha256": digest,
        })
        .to_string()
    });
    fs::write(segments.join("submissions/old.ndjson"), records.join("\n")).unwrap();
    let reference = json!({
        "chain_id": 1, "address": format!("0x{}", "44".repeat(20)), "codehash": sourcify,
        "match_type": "exact_match",
    });
    fs::write(
        segments.join("sourcify-refs/s.ndjson"),
        reference.to_string(),
    )
    .unwrap();

    let sorted = |hashes: &[&String]| {
        let set: BTreeSet<String> = hashes.iter().map(|&hash| hash.clone()).collect();
        Vec::from_iter(set)
    };
    // Nothing is staged, as after a cleanup.
    let staged = setup.root.join("staging");
    let aside = setup.root.join("aside");
    fs::rename(&staged, &aside).unwrap();
    let summary = setup.promote("out", 1, Duration::MAX).unwrap();
    assert_eq!(
        summary.contracts_without_bundle,
        sorted(&[&lost, &lower, &no_digest])
    );
    assert!(!summary.contracts_without_bundle.contains(&kept));

    // The bundle of the first one is published again. For the third one there is only a lower tier.
    fs::rename(&aside, &staged).unwrap();
    let summary = setup.promote("out", 1, Duration::MAX).unwrap();
    assert_eq!(summary.bundles_accepted, 1);
    assert_eq!(
        summary.contracts_without_bundle,
        sorted(&[&lower, &no_digest])
    );
}

#[test]
fn the_best_earlier_result_on_the_same_chain_decides_what_is_skipped() {
    let targets: Vec<Vec<u8>> = (0..4).map(dispatcher).collect();
    let setup = Setup::new("best-earlier", &targets);
    setup.stage("0-first", &targets[0], &targets[0], json!({}));
    setup.promote("out", 1, Duration::MAX).unwrap();
    let digest = sha256_hex(&setup.published("0-first"));

    let record = |target: usize, tier: &str| {
        json!({
            "codehash": keccak256_hex(&targets[target]), "tier": tier, "submitter": "old",
            "license": "MIT", "artifact_sha256": digest,
        })
        .to_string()
    };
    let records = [
        record(1, "candidate_compiled"),
        record(1, "bytecode_exact"),
        record(2, "bytecode_exact"),
        record(2, "candidate_compiled"),
    ];
    let segments = setup.segments("out");
    fs::write(segments.join("submissions/old.ndjson"), records.join("\n")).unwrap();
    let elsewhere = json!({
        "chain_id": 10, "address": format!("0x{}", "44".repeat(20)),
        "codehash": keccak256_hex(&targets[3]), "match_type": "exact_match",
    });
    let references = segments.join("sourcify-refs/s.ndjson");
    fs::write(references, elsewhere.to_string()).unwrap();
    for (name, target) in ["1-worse-first", "2-better-first", "3-other-chain"]
        .iter()
        .zip(&targets[1..])
    {
        setup.stage(name, target, target, json!({}));
    }

    let summary = setup.promote("out", 1, Duration::MAX).unwrap();
    assert_eq!(summary.bundles_skipped_duplicate, 3);
    assert_eq!(summary.bundles_accepted, 1);
    let accepted = sha256_hex(&setup.published("3-other-chain"));
    assert!(kept_path(&segments.join("bundles"), &accepted).is_file());
}

/// A bundle that is there but cannot be read is not a missing one: the contract would be listed as
/// one without a bundle, and the next submission for it would be published in its place.
#[test]
fn a_published_bundle_that_cannot_be_read_is_an_error() {
    let targets = [dispatcher(0)];
    let setup = Setup::new("unreadable-kept", &targets);
    setup.stage("0", &targets[0], &targets[0], json!({}));
    setup.promote("out", 1, Duration::MAX).unwrap();
    let digest = sha256_hex(&setup.published("0"));
    let kept = kept_path(&setup.segments("out").join("bundles"), &digest);
    fs::remove_file(&kept).unwrap();
    fs::create_dir(&kept).unwrap();
    let err = setup.promote("out", 1, Duration::MAX).unwrap_err();
    assert!(format!("{err:#}").contains(&digest), "{err:#}");
}

/// The digest of a record becomes the name of a file. Any file that exists would make the contract
/// look like one whose bundle is published, and reading a pipe never ends.
#[test]
fn a_record_cannot_name_another_file_as_its_bundle() {
    let targets = [dispatcher(0)];
    let setup = Setup::new("other-file", &targets);
    let segments = setup.segments("out");
    fs::create_dir_all(segments.join("submissions")).unwrap();
    fs::create_dir_all(segments.join("bundles")).unwrap();
    fs::write(segments.join("other.json"), "{}").unwrap();
    let promote_record = |name: &str, digest: &str| {
        let record = json!({
            "codehash": keccak256_hex(&targets[0]), "tier": "bytecode_exact", "submitter": "mallory",
            "license": "MIT", "artifact_sha256": digest,
        });
        fs::write(segments.join("submissions").join(name), record.to_string()).unwrap();
        setup.promote("out", 1, Duration::MAX)
    };
    let summary = promote_record("0.ndjson", &"ab".repeat(32)).unwrap();
    assert_eq!(summary.contracts_without_bundle.len(), 1);
    let err = promote_record("1.ndjson", "../other").expect_err("refused");
    assert!(format!("{err:#}").contains("artifact_sha256"), "{err:#}");
}

/// The files are listed once, and the last one may be read hours later. Until then, whoever can write
/// to a directory in `staging/` can replace it by a link to one that only the promoter can read.
#[test]
fn a_directory_that_becomes_a_link_does_not_show_other_files() {
    use crate::dataset::staging;
    use crate::progress::SegmentKind;
    use crate::segment::promote_segment;
    use std::os::unix::fs::symlink;

    let x = dispatcher(1);
    for swapped in ["alice/bundles", "alice"] {
        let setup = Setup::new("swapped", std::slice::from_ref(&x));
        let staging = setup.root.join("staging");
        setup.stage("a", &x, &x, json!({}));
        let private = setup.root.join("private").join(swapped);
        for dir in [private.clone(), staging.join("alice/bundles")] {
            let dir = if dir.ends_with("alice") {
                dir.join("bundles")
            } else {
                dir
            };
            fs::create_dir_all(&dir).unwrap();
            fs::copy(setup.bundle("a"), dir.join("a.json")).unwrap();
        }
        fs::remove_file(setup.bundle("a")).unwrap();
        let files = staging::collect(&staging).unwrap().bundles;
        assert_eq!(files, [staging.join("alice/bundles/a.json")]);

        fs::rename(staging.join(swapped), setup.root.join("before")).unwrap();
        symlink(&private, staging.join(swapped)).unwrap();
        let err = read_bundle(&staging, &files[0]).unwrap_err().to_string();
        assert!(err.contains("symbolic link"), "{swapped}: {err}");
        let (kind, dest) = (SegmentKind::Indexed, setup.root.join("dest"));
        let promoted = promote_segment(&staging, &files[0], kind, &dest, |_| Ok(()));
        let err = promoted.unwrap().unwrap_err().to_string();
        assert!(err.contains("symbolic link"), "{swapped}: {err}");

        // The promoter may use a link for the whole directory.
        fs::remove_file(staging.join(swapped)).unwrap();
        fs::rename(setup.root.join("before"), staging.join(swapped)).unwrap();
        let link = setup.root.join("link");
        symlink("staging", &link).unwrap();
        let files = staging::collect(&link).unwrap().bundles;
        assert_eq!(files, [link.join("alice/bundles/a.json")]);
        read_bundle(&link, &files[0]).unwrap();
    }
}
