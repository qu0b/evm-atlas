//! Baseline thresholds, regression detection, and Markdown summary rendering.

use crate::corpus::load_corpus;
use crate::score::{CorpusReport, Scores, evaluate_corpus};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

/// Flat metric view matching `corpus/golden/baseline.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BaselineMetrics {
    pub selector_precision: f64,
    pub selector_recall: f64,
    pub selector_f1: f64,
    pub event_precision: f64,
    pub event_recall: f64,
    pub event_f1: f64,
    pub mutability_accuracy: f64,
}

impl BaselineMetrics {
    pub fn from_scores(scores: &Scores) -> Self {
        Self {
            selector_precision: scores.selectors.precision,
            selector_recall: scores.selectors.recall,
            selector_f1: scores.selectors.f1,
            event_precision: scores.events.precision,
            event_recall: scores.events.recall,
            event_f1: scores.events.f1,
            mutability_accuracy: scores.mutability.accuracy,
        }
    }

    /// Stable `(name, value)` view in the same order as JSON fields.
    pub fn entries(&self) -> [(&'static str, f64); 7] {
        [
            ("selector_precision", self.selector_precision),
            ("selector_recall", self.selector_recall),
            ("selector_f1", self.selector_f1),
            ("event_precision", self.event_precision),
            ("event_recall", self.event_recall),
            ("event_f1", self.event_f1),
            ("mutability_accuracy", self.mutability_accuracy),
        ]
    }
}

/// `corpus/golden/baseline.json`: recorded current baseline metrics plus enforced minimum
/// thresholds. Raising any threshold above the current score fails the gate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Baseline {
    pub schema_version: u32,
    pub contracts: usize,
    pub baseline: BaselineMetrics,
    pub thresholds: BaselineMetrics,
}

impl Baseline {
    pub fn from_scores(scores: &Scores) -> Self {
        let metrics = BaselineMetrics::from_scores(scores);
        Self {
            schema_version: 1,
            contracts: scores.contracts_evaluated,
            baseline: metrics.clone(),
            thresholds: metrics,
        }
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("read baseline {}", path.display()))?;
        let baseline: Self = serde_json::from_str(&text)
            .with_context(|| format!("parse baseline {}", path.display()))?;
        if baseline.schema_version != 1 {
            bail!(
                "unsupported baseline schema_version {} (expected 1)",
                baseline.schema_version
            );
        }
        for (name, value) in baseline.thresholds.entries() {
            if !value.is_finite() {
                bail!("baseline threshold `{name}` is not finite");
            }
        }
        Ok(baseline)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Regression {
    pub metric: String,
    pub actual: f64,
    pub threshold: f64,
}

/// Return one `Regression` for every metric whose actual score is below its threshold.
pub fn check_regressions(scores: &Scores, baseline: &Baseline) -> Vec<Regression> {
    let actual = BaselineMetrics::from_scores(scores);
    let actual_entries = actual.entries();
    let threshold_entries = baseline.thresholds.entries();
    let mut regressions = Vec::new();
    for ((name, actual_value), (_, threshold_value)) in
        actual_entries.into_iter().zip(threshold_entries)
    {
        if actual_value < threshold_value {
            regressions.push(Regression {
                metric: name.to_string(),
                actual: actual_value,
                threshold: threshold_value,
            });
        }
    }
    regressions
}

#[derive(Debug, Clone, PartialEq)]
pub struct GateOutcome {
    pub report: CorpusReport,
    pub baseline: Baseline,
    pub regressions: Vec<Regression>,
    pub passed: bool,
}

/// Load the golden corpus and baseline, evaluate every contract, and enforce thresholds.
pub fn run_gate(corpus_dir: &Path, baseline_path: &Path) -> Result<GateOutcome> {
    let corpus = load_corpus(corpus_dir)?;
    let baseline = Baseline::load(baseline_path)?;
    let report = evaluate_corpus(&corpus);
    let regressions = check_regressions(&report.scores, &baseline);
    let passed = regressions.is_empty();
    Ok(GateOutcome {
        report,
        baseline,
        regressions,
        passed,
    })
}

/// Concise Markdown summary table suitable for `$GITHUB_STEP_SUMMARY`.
pub fn render_markdown_summary(outcome: &GateOutcome) -> String {
    let actual = BaselineMetrics::from_scores(&outcome.report.scores).entries();
    let recorded = outcome.baseline.baseline.entries();
    let thresholds = outcome.baseline.thresholds.entries();

    let mut out = String::new();
    let _ = writeln!(out, "### Offline golden eval gate");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "Contracts evaluated: {} | Result: **{}**",
        outcome.report.scores.contracts_evaluated,
        if outcome.passed {
            "pass"
        } else {
            "FAIL (regression)"
        }
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "| Metric | Score | Baseline | Threshold | Status |");
    let _ = writeln!(out, "| --- | ---: | ---: | ---: | --- |");
    for (((name, actual_value), (_, baseline_value)), (_, threshold_value)) in
        actual.into_iter().zip(recorded).zip(thresholds)
    {
        let status = if actual_value < threshold_value {
            "FAIL"
        } else {
            "ok"
        };
        let _ = writeln!(
            out,
            "| {name} | {actual_value:.4} | {baseline_value:.4} | {threshold_value:.4} | {status} |"
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::score::{MutabilityMetrics, SetMetrics};

    fn sample_scores() -> Scores {
        Scores {
            contracts_evaluated: 24,
            selectors: SetMetrics {
                tp: 90,
                pred: 100,
                gt: 100,
                precision: 0.9,
                recall: 0.9,
                f1: 0.9,
            },
            events: SetMetrics {
                tp: 45,
                pred: 50,
                gt: 50,
                precision: 0.9,
                recall: 0.9,
                f1: 0.9,
            },
            mutability: MutabilityMetrics {
                exact: 80,
                checked: 90,
                accuracy: 0.8889,
            },
        }
    }

    #[test]
    fn exact_threshold_passes() {
        let scores = sample_scores();
        let baseline = Baseline::from_scores(&scores);
        assert!(check_regressions(&scores, &baseline).is_empty());
    }

    #[test]
    fn raising_any_threshold_fails() {
        let scores = sample_scores();
        let baseline = Baseline::from_scores(&scores);
        let baseline_json = serde_json::to_value(&baseline).unwrap();

        for metric in [
            "selector_precision",
            "selector_recall",
            "selector_f1",
            "event_precision",
            "event_recall",
            "event_f1",
            "mutability_accuracy",
        ] {
            let mut raised = baseline_json.clone();
            let original = raised["thresholds"][metric].as_f64().unwrap();
            raised["thresholds"][metric] = serde_json::json!(original + 0.01);
            let raised: Baseline = serde_json::from_value(raised).unwrap();
            let regressions = check_regressions(&scores, &raised);
            assert_eq!(regressions.len(), 1, "metric {metric}");
            assert_eq!(regressions[0].metric, metric);
            assert_eq!(regressions[0].actual, original);
            assert_eq!(regressions[0].threshold, original + 0.01);
        }
    }

    #[test]
    fn lower_score_is_reported_as_regression() {
        let scores = sample_scores();
        let mut baseline = Baseline::from_scores(&scores);
        baseline.thresholds.selector_f1 = 0.95;
        baseline.thresholds.mutability_accuracy = 0.9;
        let regressions = check_regressions(&scores, &baseline);
        assert_eq!(regressions.len(), 2);
        assert_eq!(regressions[0].metric, "selector_f1");
        assert_eq!(regressions[1].metric, "mutability_accuracy");
    }

    #[test]
    fn markdown_summary_contains_metrics_and_status() {
        let scores = sample_scores();
        let baseline = Baseline::from_scores(&scores);
        let outcome = GateOutcome {
            report: CorpusReport {
                scores: scores.clone(),
                per_contract: Vec::new(),
            },
            baseline,
            regressions: Vec::new(),
            passed: true,
        };
        let md = render_markdown_summary(&outcome);
        assert!(md.contains("| Metric | Score | Baseline | Threshold | Status |"));
        assert!(md.contains("selector_f1"));
        assert!(md.contains("event_f1"));
        assert!(md.contains("mutability_accuracy"));
        assert!(md.contains("**pass**"));

        let mut failed = outcome;
        failed.passed = false;
        failed.baseline.thresholds.selector_f1 = 0.95;
        let md = render_markdown_summary(&failed);
        assert!(md.contains("FAIL (regression)"));
        assert!(md.contains("| selector_f1 | 0.9000 | 0.9000 | 0.9500 | FAIL |"));
    }
}
