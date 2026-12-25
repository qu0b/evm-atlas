use anyhow::{Context, Result, bail};
use evm_store::AtlasStore;
use evm_store::progress::{ProgressReport, render_progress_summary, rollup_segments};
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;

#[derive(clap::Args)]
pub struct Args {
    #[command(subcommand)]
    pub action: ProgressAction,
}

#[derive(clap::Subcommand)]
pub enum ProgressAction {
    /// Roll up indexed contract refs (e.g. Xatu), Sourcify refs, and verified submissions
    /// into a deduplicated overarching progress report and segment manifest.
    Rollup(RollupArgs),
    /// Display overarching decompilation progress from a local SQLite DB, progress.json file, or public URL.
    Show(ShowArgs),
}

#[derive(clap::Args)]
pub struct RollupArgs {
    /// One or more .ndjson / .ndjson.zst files or directories of IndexedContractRef rows.
    #[arg(long = "indexed", required = true)]
    pub indexed: Vec<PathBuf>,
    /// Optional .ndjson / .ndjson.zst files or directories of upstream SourcifyRef rows.
    #[arg(long = "sourcify")]
    pub sourcify: Vec<PathBuf>,
    /// Optional .ndjson / .ndjson.zst files or directories of VerifiedSubmissionRecord rows.
    #[arg(long = "submissions")]
    pub submissions: Vec<PathBuf>,
    /// Target EVM chain ID to aggregate.
    #[arg(long, default_value_t = 1)]
    pub chain_id: u64,
    /// Optional output path for index/progress.json.
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Optional output path for index/manifest.json.
    #[arg(long)]
    pub manifest_out: Option<PathBuf>,
    /// Print progress report as JSON instead of an ASCII progress dashboard.
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(clap::Args)]
pub struct ShowArgs {
    /// Local SQLite atlas database path.
    #[arg(long)]
    pub db: Option<PathBuf>,
    /// Local index/progress.json file path.
    #[arg(long)]
    pub file: Option<PathBuf>,
    /// Public read-only HTTPS URL pointing to index/progress.json.
    #[arg(long)]
    pub url: Option<String>,
    /// Print progress report as JSON instead of an ASCII progress dashboard.
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

pub fn run(args: Args) -> Result<()> {
    match args.action {
        ProgressAction::Rollup(r) => run_rollup(r),
        ProgressAction::Show(s) => run_show(s),
    }
}

fn run_rollup(args: RollupArgs) -> Result<()> {
    let (report, manifest) = rollup_segments(
        &args.indexed,
        &args.sourcify,
        &args.submissions,
        args.chain_id,
    )?;

    if let Some(out_path) = &args.out {
        write_json_atomic(out_path, &report)?;
    }
    if let Some(manifest_path) = &args.manifest_out {
        write_json_atomic(manifest_path, &manifest)?;
    }

    let output = if args.json {
        format!("{}\n", serde_json::to_string_pretty(&report)?)
    } else {
        render_progress_summary(&report)
    };
    write_stdout_ignore_broken_pipe(&output)
}

fn run_show(args: ShowArgs) -> Result<()> {
    let source_count = usize::from(args.db.is_some())
        + usize::from(args.file.is_some())
        + usize::from(args.url.is_some());
    if source_count > 1 {
        bail!("specify at most one of --db, --file, or --url");
    }

    let report: ProgressReport = if let Some(file_path) = &args.file {
        let raw = fs::read_to_string(file_path)
            .with_context(|| format!("failed to read {}", file_path.display()))?;
        serde_json::from_str(&raw)
            .with_context(|| format!("invalid ProgressReport JSON in {}", file_path.display()))?
    } else if let Some(url) = &args.url {
        let client = reqwest::blocking::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()?;
        let resp = client
            .get(url)
            .send()
            .with_context(|| format!("failed to fetch {url}"))?
            .error_for_status()
            .with_context(|| format!("HTTP error fetching {url}"))?;
        resp.json::<ProgressReport>()
            .with_context(|| format!("invalid ProgressReport JSON from {url}"))?
    } else {
        let db_path = args.db.unwrap_or_else(|| PathBuf::from("data/atlas.db"));
        let store = AtlasStore::open_existing(&db_path)?;
        store.progress_report()?
    };

    let output = if args.json {
        format!("{}\n", serde_json::to_string_pretty(&report)?)
    } else {
        render_progress_summary(&report)
    };
    write_stdout_ignore_broken_pipe(&output)
}

fn write_json_atomic<T: serde::Serialize>(path: &PathBuf, value: &T) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let body = format!("{}\n", serde_json::to_string_pretty(value)?);
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, body).with_context(|| format!("failed to write {}", tmp.display()))?;
    fs::rename(&tmp, path).with_context(|| format!("failed to replace {}", path.display()))?;
    Ok(())
}

fn write_stdout_ignore_broken_pipe(output: &str) -> Result<()> {
    let stdout = io::stdout();
    let mut out = stdout.lock();
    if let Err(err) = out.write_all(output.as_bytes()).and_then(|()| out.flush()) {
        if err.kind() == io::ErrorKind::BrokenPipe {
            return Ok(());
        }
        return Err(err.into());
    }
    Ok(())
}
