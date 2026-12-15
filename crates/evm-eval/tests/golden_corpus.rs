use evm_eval::gate::{BaselineMetrics, run_gate};
use evm_eval::load_corpus;
use std::path::{Path, PathBuf};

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

#[test]
fn golden_corpus_meets_coverage_requirements() {
    let corpus = load_corpus(&golden_dir()).expect("load golden corpus");
    let count = corpus.contracts.len();
    assert!(
        (20..=50).contains(&count),
        "expected 20-50 contracts, got {count}"
    );

    let mut legacy_versions = std::collections::BTreeSet::new();
    let mut vyper_versions = std::collections::BTreeSet::new();
    let mut saw_via_ir = false;
    let mut saw_proxy = false;
    let mut saw_eip7702 = false;

    for contract in &corpus.contracts {
        let entry = &contract.entry;
        assert!(
            contract.bytecode.len() <= 1 << 20,
            "{} bytecode exceeds 1 MiB",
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
    assert_eq!(outcome.report.scores.contracts_evaluated, 24);
    assert_eq!(
        BaselineMetrics::from_scores(&outcome.report.scores),
        outcome.baseline.baseline,
        "baseline.json recorded scores must match current evm-eval output"
    );
}
