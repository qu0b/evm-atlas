use evm_eval::gate::{Baseline, BaselineMetrics, record_baseline, run_gate};
use evm_eval::{evaluate_corpus, load_corpus};
use evm_re::proxy::ProxyKind;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/golden")
}

fn major_minor(version: &str) -> String {
    let mut parts = version.split('.');
    match (parts.next(), parts.next()) {
        (Some(a), Some(b)) => format!("{a}.{b}"),
        _ => version.to_string(),
    }
}

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "evm-eval-golden-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(dir.join("contracts")).unwrap();
    dir
}

fn write_single_contract(dir: &Path, contract: &Value) {
    let name = contract["name"].as_str().unwrap();
    fs::write(
        dir.join("contracts/contract.json"),
        serde_json::to_string_pretty(contract).unwrap(),
    )
    .unwrap();
    fs::write(
        dir.join("manifest.toml"),
        format!(
            "schema_version = 1\n\n[[contract]]\nid = \"fixture\"\nname = \"{name}\"\npath = \"contracts/contract.json\"\ncompiler_family = \"solidity\"\ncompiler_version = \"0.8.24\"\ncategory = \"solidity-legacy\"\nlicense = \"MIT\"\nprovenance = \"synthetic\"\nvia_ir = false\n"
        ),
    )
    .unwrap();
}

fn metric_names(outcome: &evm_eval::gate::GateOutcome) -> BTreeSet<&str> {
    outcome
        .regressions
        .iter()
        .map(|regression| regression.metric.as_str())
        .collect()
}

#[test]
fn golden_corpus_meets_coverage_requirements() {
    let dir = golden_dir();
    let corpus = load_corpus(&dir).expect("load golden corpus");
    let count = corpus.contracts.len();
    assert!(
        (20..=50).contains(&count),
        "expected 20-50 contracts, got {count}"
    );

    let mut legacy_versions = BTreeSet::new();
    let mut vyper_versions = BTreeSet::new();
    let mut saw_via_ir = false;
    let mut saw_proxy = false;
    let mut saw_eip7702 = false;
    let mut total_corpus_bytes = 0usize;

    for contract in &corpus.contracts {
        let entry = &contract.entry;
        assert!(
            contract.bytecode.len() <= 1 << 20,
            "{} bytecode exceeds 1 MiB",
            entry.id
        );
        assert_eq!(entry.license, "MIT", "{} license", entry.id);
        match entry.provenance.as_str() {
            "synthetic" => {}
            "compiled" => {
                let source = dir.join(format!("sources/{}.sol", entry.name));
                let text = fs::read_to_string(&source).expect("source of compiled fixture");
                assert!(
                    text.starts_with("// SPDX-License-Identifier: MIT\n"),
                    "{} source license",
                    entry.id
                );
            }
            other => panic!("unexpected provenance {other} for {}", entry.id),
        }

        let contract_path = dir.join(&entry.path);
        let file_bytes = fs::metadata(&contract_path).unwrap().len() as usize;
        assert!(
            file_bytes <= 1 << 20,
            "{} file exceeds 1 MiB ({file_bytes} bytes)",
            entry.id
        );
        total_corpus_bytes += file_bytes;
        let raw = fs::read_to_string(&contract_path).unwrap();
        let raw_json: Value = serde_json::from_str(&raw).unwrap();
        let keys: BTreeSet<&str> = raw_json
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            BTreeSet::from(["abi", "bytecode", "name"]),
            "{} must only contain name/bytecode/abi (no verified source text)",
            entry.id
        );

        match entry.compiler_family.as_str() {
            "solidity" => {
                if entry.via_ir {
                    saw_via_ir = true;
                } else {
                    legacy_versions.insert(major_minor(&entry.compiler_version));
                }
            }
            "vyper" => {
                vyper_versions.insert(major_minor(&entry.compiler_version));
            }
            "eip7702" => {
                saw_eip7702 = true;
                assert!(
                    contract.bytecode.len() == 23
                        && contract.bytecode.starts_with(&[0xef, 0x01, 0x00]),
                    "{} is not an EIP-7702 delegation designator",
                    entry.id
                );
            }
            other => panic!("unexpected compiler family {other} for {}", entry.id),
        }
        if entry.category == "proxy" {
            saw_proxy = true;
            assert!(
                entry.proxy_kind.as_deref().is_some_and(|k| !k.is_empty()),
                "{} proxy missing proxy_kind",
                entry.id
            );
        }
    }

    for required in ["0.4", "0.5", "0.6", "0.7", "0.8"] {
        assert!(
            legacy_versions.contains(required),
            "missing Solidity legacy {required} contract; have {legacy_versions:?}"
        );
    }
    for required in ["0.2", "0.3", "0.4"] {
        assert!(
            vyper_versions.contains(required),
            "missing Vyper {required} contract; have {vyper_versions:?}"
        );
    }
    assert!(saw_via_ir, "missing via_ir contract");
    assert!(saw_proxy, "missing proxy contract");
    assert!(saw_eip7702, "missing EIP-7702 contract");

    let total_bytecode: usize = corpus.contracts.iter().map(|c| c.bytecode.len()).sum();
    assert!(
        total_bytecode <= 10 << 20,
        "corpus exceeds 10 MiB of bytecode"
    );
    assert!(
        total_corpus_bytes <= 10 << 20,
        "corpus exceeds 10 MiB of contract JSON"
    );
}

#[test]
fn golden_proxy_fixtures_match_manifest_proxy_kind() {
    let corpus = load_corpus(&golden_dir()).expect("load golden corpus");
    let mut checked = 0usize;
    for contract in &corpus.contracts {
        let Some(kind) = contract.entry.proxy_kind.as_deref() else {
            continue;
        };
        let expected = match kind {
            "eip1167-minimal-proxy" => ProxyKind::Eip1167MinimalProxy,
            "eip1967-transparent-or-uups" => ProxyKind::Eip1967TransparentOrUups,
            "eip1967-beacon-proxy" => ProxyKind::Eip1967BeaconProxy,
            "eip1822-uups" => ProxyKind::Eip1822Uups,
            "eip2535-diamond" => ProxyKind::Eip2535Diamond,
            "custom-delegatecall" => ProxyKind::CustomDelegatecallProxy,
            "eip7702-delegation" => ProxyKind::Eip7702Delegation,
            other => panic!("unmapped proxy_kind {other} for {}", contract.entry.id),
        };
        let (analysis, _, _) = evm_re::analyze_bytecode(&contract.bytecode);
        assert_eq!(
            analysis.proxy.kind, expected,
            "{} manifest proxy_kind `{kind}` does not match detected proxy",
            contract.entry.id
        );
        checked += 1;
    }
    assert!(
        checked >= 7,
        "expected at least 7 proxy fixtures, got {checked}"
    );
}

#[test]
fn golden_corpus_passes_current_baseline() {
    let dir = golden_dir();
    let outcome = run_gate(&dir, &dir.join("baseline.json")).expect("run eval gate");
    assert!(
        outcome.passed,
        "golden corpus regressed against baseline: {:?}",
        outcome.regressions
    );
    assert_eq!(outcome.report.scores.contracts_evaluated, 28);
    assert_eq!(outcome.baseline.contracts, 28);
    assert_eq!(
        BaselineMetrics::from_scores(&outcome.report.scores),
        outcome.baseline.baseline,
        "baseline.json is out of date: run `cargo run --release -p evm-eval -- --record`"
    );

    let again = run_gate(&dir, &dir.join("baseline.json")).expect("rerun eval gate");
    assert_eq!(outcome, again, "eval gate output must be deterministic");
}

#[test]
fn gate_fails_when_any_threshold_is_raised() {
    let dir = temp_dir("thresholds");
    let baseline_path = dir.join("baseline.json");
    let original: Value =
        serde_json::from_str(&fs::read_to_string(golden_dir().join("baseline.json")).unwrap())
            .unwrap();

    for metric in [
        "selector_precision",
        "selector_recall",
        "selector_f1",
        "event_precision",
        "event_recall",
        "event_f1",
        "error_precision",
        "error_recall",
        "error_f1",
        "mutability_accuracy",
    ] {
        let mut raised = original.clone();
        let value = raised["thresholds"][metric].as_f64().unwrap();
        raised["thresholds"][metric] = json!(value + 0.01);
        fs::write(
            &baseline_path,
            serde_json::to_string_pretty(&raised).unwrap(),
        )
        .unwrap();

        let outcome = run_gate(&golden_dir(), &baseline_path).expect("run gate");
        assert!(!outcome.passed, "raising {metric} must fail the gate");
        let metrics = metric_names(&outcome);
        assert!(
            metrics.contains(metric),
            "expected regression on {metric}, got {metrics:?}"
        );
    }
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn gate_fails_on_actual_missed_selector_event_and_mutability_regressions() {
    let dir = temp_dir("regressions");
    let original: Value = serde_json::from_str(
        &fs::read_to_string(golden_dir().join("contracts/sol08-vault.json")).unwrap(),
    )
    .unwrap();
    write_single_contract(&dir, &original);

    let corpus = load_corpus(&dir).unwrap();
    let report = evaluate_corpus(&corpus);
    assert_eq!(report.scores.selectors.f1, 1.0);
    assert_eq!(report.scores.events.f1, 1.0);
    assert_eq!(report.scores.mutability.accuracy, 1.0);
    let baseline = Baseline::from_scores(&report.scores);
    let baseline_path = dir.join("baseline.json");
    fs::write(
        &baseline_path,
        serde_json::to_string_pretty(&baseline).unwrap(),
    )
    .unwrap();
    let outcome = run_gate(&dir, &baseline_path).expect("passing fixture");
    assert!(outcome.passed);

    // Missed selector: expected ABI declares a function absent from the dispatcher.
    let mut missed_selector = original.clone();
    missed_selector["abi"].as_array_mut().unwrap().push(json!({
        "type": "function",
        "name": "mint",
        "inputs": [
            {"name": "", "type": "address"},
            {"name": "", "type": "uint256"}
        ],
        "outputs": [],
        "stateMutability": "nonpayable"
    }));
    write_single_contract(&dir, &missed_selector);
    let outcome = run_gate(&dir, &baseline_path).expect("run gate");
    assert!(!outcome.passed);
    let metrics = metric_names(&outcome);
    assert!(
        metrics.contains("selector_f1") && metrics.contains("selector_recall"),
        "missed selector must lower selector F1/recall: {metrics:?}"
    );

    // Missed event: expected ABI declares an event never emitted in bytecode.
    let mut missed_event = original.clone();
    missed_event["abi"].as_array_mut().unwrap().push(json!({
        "type": "event",
        "name": "EmergencyHarvest",
        "inputs": [{"name": "", "type": "address", "indexed": true}],
        "anonymous": false
    }));
    write_single_contract(&dir, &missed_event);
    let outcome = run_gate(&dir, &baseline_path).expect("run gate");
    assert!(!outcome.passed);
    let metrics = metric_names(&outcome);
    assert!(
        metrics.contains("event_f1") && metrics.contains("event_recall"),
        "missed event must lower event F1/recall: {metrics:?}"
    );

    // Regressed mutability: expected ABI changes a payable function to nonpayable.
    let mut bad_mutability = original.clone();
    let items = bad_mutability["abi"].as_array_mut().unwrap();
    let deposit = items
        .iter_mut()
        .find(|item| item["name"] == "deposit")
        .expect("deposit function");
    deposit["stateMutability"] = json!("nonpayable");
    write_single_contract(&dir, &bad_mutability);
    let outcome = run_gate(&dir, &baseline_path).expect("run gate");
    assert!(!outcome.passed);
    let metrics = metric_names(&outcome);
    assert!(
        metrics.contains("mutability_accuracy"),
        "mutability mismatch must lower mutability accuracy: {metrics:?}"
    );
    assert!(
        !metrics.contains("selector_f1"),
        "mutability-only change must not regress selector F1: {metrics:?}"
    );

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn recording_raises_a_stale_baseline_and_never_lowers_one() {
    let dir = temp_dir("record");
    let path = dir.join("baseline.json");
    let golden = golden_dir();
    let checked_in = fs::read_to_string(golden.join("baseline.json")).unwrap();
    let write = |baseline: &Value| {
        let text = serde_json::to_string_pretty(baseline).unwrap();
        fs::write(&path, text).unwrap();
    };

    // An older engine with fewer fixtures: everything is raised to exactly the checked-in file.
    let mut stale: Value = serde_json::from_str(&checked_in).unwrap();
    stale["contracts"] = json!(27);
    for part in ["baseline", "thresholds"] {
        stale[part]["error_recall"] = json!(0.01);
        stale[part]["event_f1"] = json!(0.5);
    }
    write(&stale);
    assert_eq!(record_baseline(&golden, &path).unwrap(), []);
    assert_eq!(fs::read_to_string(&path).unwrap(), checked_in);

    // One threshold above its score blocks recording, even if another score has improved.
    stale["thresholds"]["mutability_accuracy"] = json!(1.0);
    write(&stale);
    let before = fs::read_to_string(&path).unwrap();
    let regressions = record_baseline(&golden, &path).unwrap();
    assert_eq!(regressions.len(), 1);
    assert_eq!(regressions[0].metric, "mutability_accuracy");
    let output = Command::new(env!("CARGO_BIN_EXE_evm-eval"))
        .arg("--record")
        .arg("--corpus")
        .arg(&golden)
        .arg("--baseline")
        .arg(&path)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stdout).contains("regression: mutability_accuracy"));
    assert_eq!(fs::read_to_string(&path).unwrap(), before);

    // A missing file is an error, not a fresh start without thresholds.
    fs::remove_file(&path).unwrap();
    assert!(record_baseline(&golden, &path).is_err());
    assert!(!path.exists());
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn gate_rejects_baseline_contract_count_mismatch() {
    let dir = temp_dir("count");
    let baseline_path = dir.join("baseline.json");
    let mut baseline: Value =
        serde_json::from_str(&fs::read_to_string(golden_dir().join("baseline.json")).unwrap())
            .unwrap();
    baseline["contracts"] = json!(27);
    fs::write(
        &baseline_path,
        serde_json::to_string_pretty(&baseline).unwrap(),
    )
    .unwrap();
    let err = run_gate(&golden_dir(), &baseline_path).unwrap_err();
    let message = format!("{err:#}");
    assert!(
        message.contains("baseline expects 27 contracts but corpus evaluated 28"),
        "{message}"
    );
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn binary_exit_codes_and_markdown_summary() {
    let dir = temp_dir("binary");
    let golden = golden_dir();
    let baseline = golden.join("baseline.json");
    let summary = dir.join("summary.md");
    let output = Command::new(env!("CARGO_BIN_EXE_evm-eval"))
        .args([
            "--corpus",
            golden.to_str().unwrap(),
            "--baseline",
            baseline.to_str().unwrap(),
            "--summary-file",
            summary.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    for (metric, value) in Baseline::load(&baseline).unwrap().baseline.entries() {
        assert!(
            stdout.contains(&format!("{metric}={value:.4}")),
            "{metric}={value:.4} is missing in {stdout}"
        );
    }
    assert!(stdout.contains("eval-gate: PASS"));
    let markdown = fs::read_to_string(&summary).unwrap();
    assert!(markdown.contains("### Offline golden eval gate"));
    assert!(markdown.contains("| selector_f1 | 1.0000 | 1.0000 | 1.0000 | ok |"));

    let mut raised: Value = serde_json::from_str(&fs::read_to_string(&baseline).unwrap()).unwrap();
    let value = raised["thresholds"]["selector_f1"].as_f64().unwrap();
    raised["thresholds"]["selector_f1"] = json!(value + 0.01);
    let raised_path = dir.join("raised-baseline.json");
    fs::write(&raised_path, serde_json::to_string_pretty(&raised).unwrap()).unwrap();
    let fail_summary = dir.join("fail-summary.md");
    let output = Command::new(env!("CARGO_BIN_EXE_evm-eval"))
        .args([
            "--corpus",
            golden.to_str().unwrap(),
            "--baseline",
            raised_path.to_str().unwrap(),
            "--summary-file",
            fail_summary.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("regression: selector_f1"));
    assert!(stdout.contains("eval-gate: FAIL"));
    let markdown = fs::read_to_string(&fail_summary).unwrap();
    assert!(markdown.contains("FAIL (regression)"));
    assert!(markdown.contains("| selector_f1 | 1.0000 | 1.0000 | 1.0100 | FAIL |"));

    let output = Command::new(env!("CARGO_BIN_EXE_evm-eval"))
        .args([
            "--corpus",
            golden.to_str().unwrap(),
            "--baseline",
            dir.join("missing.json").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("eval-gate: error:"));

    let _ = fs::remove_dir_all(dir);
}
