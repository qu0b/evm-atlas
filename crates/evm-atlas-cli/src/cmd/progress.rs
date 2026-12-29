use crate::util::{http_client, print, read_answer, without_credentials};
use anyhow::{Context, Result, bail};
use evm_store::AtlasStore;
use evm_store::dataset::{
    check_chain, check_replaces, lock_indexes_of, use_bucket_paths, write_json_atomic,
};
use evm_store::progress::{
    ProgressReport, render_progress_summary, render_unresolved, rollup_segments,
    unresolved_in_segments,
};
use std::fs;
use std::path::{Path, PathBuf};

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
    /// List the contracts that nobody has a source for yet, those whose code runs at the most
    /// addresses first. `fetch ADDRESS --block BLOCK` gets one from an archive node.
    Unresolved(UnresolvedArgs),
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
    /// Chain to aggregate. The report in --out must not be one of another chain
    #[arg(long, default_value_t = 1)]
    pub chain_id: u64,
    /// Optional output path for index/progress.json.
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Optional output path for index/manifest.json. If the file exists, every segment that it lists
    /// must be among the inputs, or nothing is written. Segments in ../segments/ of its directory are
    /// listed by their path in the bucket (segments/...), others as they are given.
    #[arg(long)]
    pub manifest_out: Option<PathBuf>,
    /// SHA-256 of a segment that was removed on purpose and may be missing (repeatable).
    #[arg(long, value_name = "SHA256", requires = "manifest_out")]
    pub withdrawn: Vec<String>,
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

#[derive(clap::Args)]
pub struct UnresolvedArgs {
    /// One or more .ndjson / .ndjson.zst files or directories of IndexedContractRef rows.
    #[arg(long = "indexed", required = true)]
    pub indexed: Vec<PathBuf>,
    /// Optional .ndjson / .ndjson.zst files or directories of upstream SourcifyRef rows.
    #[arg(long = "sourcify")]
    pub sourcify: Vec<PathBuf>,
    /// Optional .ndjson / .ndjson.zst files or directories of VerifiedSubmissionRecord rows.
    #[arg(long = "submissions")]
    pub submissions: Vec<PathBuf>,
    /// Chain to look at
    #[arg(long, default_value_t = 1)]
    pub chain_id: u64,
    /// Catalog with the code of the contracts. Those that only pass their calls on (EIP-1167 clones,
    /// EIP-7702 accounts) are left out, because no submission can be about them, and count for the
    /// contract that they call. Contracts that are the same program, but for immutables and metadata, are
    /// one entry, because one source proves them all. Without a catalog, most of the list is clones
    #[arg(long)]
    pub db: Option<PathBuf>,
    /// List at most this many programs, and as many contracts outside of the index that clones call
    #[arg(long, default_value_t = 25)]
    pub limit: usize,
    /// Print the list as JSON instead of a table
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

pub fn run(args: Args) -> Result<()> {
    match args.action {
        ProgressAction::Rollup(r) => run_rollup(r),
        ProgressAction::Show(s) => run_show(s),
        ProgressAction::Unresolved(u) => run_unresolved(u),
    }
}

fn run_unresolved(args: UnresolvedArgs) -> Result<()> {
    let catalog = args
        .db
        .as_deref()
        .map(AtlasStore::open_existing)
        .transpose()?;
    let list = unresolved_in_segments(
        &args.indexed,
        &args.sourcify,
        &args.submissions,
        args.chain_id,
        catalog.as_ref(),
        args.limit,
    )?;
    let output = if args.json {
        format!("{}\n", serde_json::to_string_pretty(&list)?)
    } else {
        render_unresolved(&list)
    };
    print(&output)
}

fn run_rollup(args: RollupArgs) -> Result<()> {
    let outputs: Vec<&Path> = [&args.out, &args.manifest_out]
        .into_iter()
        .flatten()
        .map(PathBuf::as_path)
        .collect();
    let _locks = lock_indexes_of(&outputs)?;
    if let Some(out_path) = &args.out {
        check_chain(out_path, args.chain_id)?;
    }
    let (report, mut manifest) = rollup_segments(
        &args.indexed,
        &args.sourcify,
        &args.submissions,
        args.chain_id,
    )?;

    if let Some(manifest_path) = &args.manifest_out {
        check_replaces(manifest_path, &manifest, &args.withdrawn)?;
        use_bucket_paths(&mut manifest, manifest_path)?;
    }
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
    print(&output)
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
        let resp = http_client()?
            .get(url)
            .send()
            .map_err(reqwest::Error::without_url);
        let url = without_credentials(url);
        let resp = resp
            .with_context(|| format!("failed to fetch {url}"))?
            .error_for_status()
            .map_err(reqwest::Error::without_url)
            .with_context(|| format!("HTTP error fetching {url}"))?;
        let raw = read_answer(resp).with_context(|| format!("failed to read {url}"))?;
        serde_json::from_slice(&raw)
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
    print(&output)
}
