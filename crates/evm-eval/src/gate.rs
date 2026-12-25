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
    pub error_precision: f64,
    pub error_recall: f64,
    pub error_f1: f64,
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
            error_precision: scores.errors.precision,
            error_recall: scores.errors.recall,
            error_f1: scores.errors.f1,
            mutability_accuracy: scores.mutability.accuracy,
        }
    }

    /// Stable `(name, value)` view in the same order as JSON fields.
    pub fn entries(&self) -> [(&'static str, f64); 10] {
        [
            ("selector_precision", self.selector_precision),
            ("selector_recall", self.selector_recall),
            ("selector_f1", self.selector_f1),
            ("event_precision", self.event_precision),
            ("event_recall", self.event_recall),
            ("event_f1", self.event_f1),
            ("error_precision", self.error_precision),
            ("error_recall", self.error_recall),
            ("error_f1", self.error_f1),
            ("mutability_accuracy", self.mutability_accuracy),
        ]
    }
}

/// Treat non-finite values as failures too, so a NaN cannot silently bypass a `>= threshold` check.
fn metric_regressed(actual: f64, threshold: f64) -> bool {
    !actual.is_finite() || !threshold.is_finite() || actual < threshold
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
        baseline.validate()?;
        Ok(baseline)
    }

    /// Validate schema version and finiteness of every recorded score and threshold.
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != 1 {
            bail!(
                "unsupported baseline schema_version {} (expected 1)",
                self.schema_version
            );
        }
        for (name, value) in self.baseline.entries() {
            if !value.is_finite() {
                bail!("baseline recorded metric `{name}` is not finite");
            }
        }
        for (name, value) in self.thresholds.entries() {
            if !value.is_finite() {
                bail!("baseline threshold `{name}` is not finite");
            }
        }
        Ok(())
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
        if metric_regressed(actual_value, threshold_value) {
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

/// Raise the recorded scores and thresholds in `baseline_path` to the current scores.
///
/// Returns the regressions and leaves the file alone if any score is below its threshold, so
/// recording can never lower one. The contract count may change, because new fixtures need it.
pub fn record_baseline(corpus_dir: &Path, baseline_path: &Path) -> Result<Vec<Regression>> {
    let scores = evaluate_corpus(&load_corpus(corpus_dir)?).scores;
    let regressions = check_regressions(&scores, &Baseline::load(baseline_path)?);
    if regressions.is_empty() {
        let text = serde_json::to_string_pretty(&Baseline::from_scores(&scores))?;
        fs::write(baseline_path, text + "\n")
            .with_context(|| format!("write baseline {}", baseline_path.display()))?;
    }
    Ok(regressions)
}

/// Load the golden corpus and baseline, evaluate every contract, and enforce thresholds.
pub fn run_gate(corpus_dir: &Path, baseline_path: &Path) -> Result<GateOutcome> {
    let corpus = load_corpus(corpus_dir)?;
    let baseline = Baseline::load(baseline_path)?;
    let report = evaluate_corpus(&corpus);
    if baseline.contracts != report.scores.contracts_evaluated {
        bail!(
            "baseline expects {} contracts but corpus evaluated {}",
            baseline.contracts,
            report.scores.contracts_evaluated
        );
    }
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
        let status = if metric_regressed(actual_value, threshold_value) {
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
            errors: SetMetrics {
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
            "error_precision",
            "error_recall",
            "error_f1",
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
    fn threshold_boundary_is_exact_and_strict() {
        let scores = sample_scores();
        let baseline = Baseline::from_scores(&scores);
        assert!(check_regressions(&scores, &baseline).is_empty());

        let mut just_below = baseline.clone();
        just_below.thresholds.selector_f1 = baseline.thresholds.selector_f1 - 0.0001;
        assert!(check_regressions(&scores, &just_below).is_empty());

        let mut just_above = baseline;
        just_above.thresholds.selector_f1 += 0.0001;
        let regressions = check_regressions(&scores, &just_above);
        assert_eq!(regressions.len(), 1);
        assert_eq!(regressions[0].metric, "selector_f1");
        assert_eq!(regressions[0].actual, 0.9);
        assert_eq!(regressions[0].threshold, 0.9001);
    }

    #[test]
    fn non_finite_baselines_and_actuals_are_rejected() {
        let baseline = Baseline::from_scores(&sample_scores());
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let mut invalid = baseline.clone();
            invalid.thresholds.event_f1 = bad;
            assert!(invalid.validate().is_err());

            let mut invalid = baseline.clone();
            invalid.baseline.selector_recall = bad;
            assert!(invalid.validate().is_err());
        }
        baseline.validate().unwrap();

        let mut scores = sample_scores();
        scores.selectors.f1 = f64::NAN;
        let regressions = check_regressions(&scores, &baseline);
        assert!(
            regressions
                .iter()
                .any(|regression| regression.metric == "selector_f1")
        );
        let outcome = GateOutcome {
            report: CorpusReport {
                scores,
                per_contract: Vec::new(),
            },
            baseline,
            regressions: Vec::new(),
            passed: false,
        };
        let markdown = render_markdown_summary(&outcome);
        assert!(markdown.contains("| selector_f1 | NaN | 0.9000 | 0.9000 | FAIL |"));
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
