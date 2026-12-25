use clap::Parser;
use evm_eval::gate::{GateOutcome, Regression, record_baseline, render_markdown_summary, run_gate};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Debug, Parser)]
#[command(
    name = "evm-eval",
    about = "Offline golden-corpus ABI scorer and baseline regression gate"
)]
struct Cli {
    /// Directory containing manifest.toml, baseline.json, and contract files.
    #[arg(long, default_value = "corpus/golden")]
    corpus: PathBuf,
    /// Baseline metrics and minimum thresholds JSON file.
    #[arg(long, default_value = "corpus/golden/baseline.json")]
    baseline: PathBuf,
    /// Optional Markdown summary destination (defaults to $GITHUB_STEP_SUMMARY when set).
    #[arg(long)]
    summary_file: Option<PathBuf>,
    /// Print per-contract missed/extra selectors, events, and custom errors.
    #[arg(long)]
    verbose: bool,
    /// Raise the baseline file to the current scores first. Fails if a score is below its threshold.
    #[arg(long)]
    record: bool,
}

fn print_report(outcome: &GateOutcome, verbose: bool) {
    let scores = &outcome.report.scores;
    println!("contracts_evaluated={}", scores.contracts_evaluated);
    println!(
        "selector_precision={:.4} selector_recall={:.4} selector_f1={:.4}",
        scores.selectors.precision, scores.selectors.recall, scores.selectors.f1
    );
    println!(
        "event_precision={:.4} event_recall={:.4} event_f1={:.4}",
        scores.events.precision, scores.events.recall, scores.events.f1
    );
    println!(
        "error_precision={:.4} error_recall={:.4} error_f1={:.4}",
        scores.errors.precision, scores.errors.recall, scores.errors.f1
    );
    println!(
        "mutability_accuracy={:.4} (exact={}, checked={})",
        scores.mutability.accuracy, scores.mutability.exact, scores.mutability.checked
    );

    if verbose {
        for result in &outcome.report.per_contract {
            let has_findings = !result.missed_selectors.is_empty()
                || !result.extra_selectors.is_empty()
                || !result.missed_events.is_empty()
                || !result.extra_events.is_empty()
                || !result.missed_errors.is_empty()
                || !result.extra_errors.is_empty()
                || !result.mutability_mismatches.is_empty();
            if !has_findings {
                continue;
            }
            println!(
                "contract {} ({}): missed_selectors={:?} extra_selectors={:?} missed_events={:?} extra_events={:?} missed_errors={:?} extra_errors={:?} mutability_mismatches={:?}",
                result.contract_name,
                result.compiler_version,
                result.missed_selectors,
                result.extra_selectors,
                result.missed_events,
                result.extra_events,
                result.missed_errors,
                result.extra_errors,
                result.mutability_mismatches
            );
        }
    }

    if outcome.passed {
        println!("eval-gate: PASS");
    } else {
        print_regressions(&outcome.regressions);
    }
}

fn print_regressions(regressions: &[Regression]) {
    for regression in regressions {
        println!(
            "regression: {} actual={:.4} < threshold={:.4}",
            regression.metric, regression.actual, regression.threshold
        );
    }
    println!("eval-gate: FAIL ({} regression(s))", regressions.len());
}

fn write_summary(outcome: &GateOutcome, summary_file: Option<PathBuf>) -> Result<(), String> {
    let target = summary_file.or_else(|| {
        std::env::var_os("GITHUB_STEP_SUMMARY")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    });
    let Some(path) = target else {
        return Ok(());
    };
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|err| format!("open summary file {}: {err}", path.display()))?;
    let markdown = render_markdown_summary(outcome);
    writeln!(file, "{markdown}")
        .map_err(|err| format!("write summary file {}: {err}", path.display()))?;
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if cli.record {
        match record_baseline(&cli.corpus, &cli.baseline) {
            Ok(regressions) if regressions.is_empty() => {}
            Ok(regressions) => {
                print_regressions(&regressions);
                eprintln!("eval-gate: baseline not recorded");
                return ExitCode::from(1);
            }
            Err(err) => {
                eprintln!("eval-gate: error: {err:#}");
                return ExitCode::from(1);
            }
        }
    }
    match run_gate(&cli.corpus, &cli.baseline) {
        Ok(outcome) => {
            print_report(&outcome, cli.verbose);
            if let Err(err) = write_summary(&outcome, cli.summary_file) {
                eprintln!("eval-gate: warning: {err}");
            }
            if outcome.passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(err) => {
            eprintln!("eval-gate: error: {err:#}");
            ExitCode::from(1)
        }
    }
}
