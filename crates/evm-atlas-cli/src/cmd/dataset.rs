use crate::util::{print, print_err, printable};
use anyhow::{Result, bail};
use evm_store::AtlasStore;
use evm_store::dataset::{
    ExportIndexedOptions, PromoteOptions, RejectedBundle, export_indexed_segment,
    export_sourcify_refs_segment, promote_staging, verify_segment_file,
};
use evm_store::progress::{SegmentKind, render_progress_summary};
use evm_store::verify::Compilers;
use std::num::NonZeroUsize;
use std::path::PathBuf;

#[derive(clap::Args)]
pub struct Args {
    #[command(subcommand)]
    pub action: DatasetAction,
}

#[derive(clap::Subcommand)]
pub enum DatasetAction {
    /// Export zero-duplication IndexedContractRef rows (Xatu/Sourcify/RPC) from SQLite to .ndjson[.zst].
    ExportIndexed(ExportIndexedArgs),
    /// Export zero-source-duplication SourcifyRef rows from SQLite verified_ground_truth to .ndjson[.zst].
    ExportSourcifyRefs(ExportSourcifyRefsArgs),
    /// Deterministically verify a segment file's hashes and row schemas.
    VerifySegment(VerifySegmentArgs),
    /// Verify staged segments & submission bundles, promote into segments/, and roll up index/.
    Promote(PromoteArgs),
}

#[derive(clap::Args)]
pub struct ExportIndexedArgs {
    #[arg(long, default_value = "data/atlas.db")]
    pub db: PathBuf,
    #[arg(long)]
    pub out: PathBuf,
    #[arg(long, default_value_t = 1)]
    pub chain_id: u64,
    /// Reference kind override: auto | xatu | sourcify | rpc.
    #[arg(long, default_value = "auto")]
    pub ref_kind: String,
    #[arg(long, default_value = "mainnet")]
    pub xatu_network: String,
    #[arg(long, default_value = "canonical_execution_contracts")]
    pub xatu_table: String,
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(clap::Args)]
pub struct ExportSourcifyRefsArgs {
    #[arg(long, default_value = "data/atlas.db")]
    pub db: PathBuf,
    #[arg(long)]
    pub out: PathBuf,
    #[arg(long, default_value_t = 1)]
    pub chain_id: u64,
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(clap::ValueEnum, Clone, Copy)]
pub enum CliSegmentKind {
    Indexed,
    SourcifyRefs,
    Submissions,
}

impl From<CliSegmentKind> for SegmentKind {
    fn from(value: CliSegmentKind) -> Self {
        match value {
            CliSegmentKind::Indexed => SegmentKind::Indexed,
            CliSegmentKind::SourcifyRefs => SegmentKind::SourcifyRefs,
            CliSegmentKind::Submissions => SegmentKind::Submissions,
        }
    }
}

#[derive(clap::Args)]
pub struct VerifySegmentArgs {
    #[arg(long, value_enum)]
    pub kind: CliSegmentKind,
    pub path: PathBuf,
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(clap::Args)]
pub struct PromoteArgs {
    /// Staging directory containing untrusted submissions/segments: segments below indexed/ or
    /// sourcify-refs/, bundles below bundles/, each at the top or in a directory per contributor.
    /// What cannot be read is neither accepted nor rejected, and the exit code is 1.
    #[arg(long)]
    pub staging: PathBuf,
    /// Immutable promoted segments directory. Accepted bundles are kept with their sources in its
    /// directory bundles/, named after the artifact_sha256 of their record.
    #[arg(long)]
    pub segments: PathBuf,
    /// Index directory where manifest.json and progress.json are written atomically.
    #[arg(long)]
    pub index: PathBuf,
    /// Optional local SQLite DB used to look up target runtime bytecode for staged SubmissionBundles.
    #[arg(long)]
    pub db: Option<PathBuf>,
    /// solc binary, or directory with one per version (as kept by solc-select or svm), used to
    /// recompile staged Solidity bundles. A bundle whose version is missing is neither accepted nor
    /// rejected, and the exit code is 1.
    #[arg(long)]
    pub solc: Option<PathBuf>,
    /// Same as --solc for Vyper bundles (directory as kept by vvm, or with v<version>/vyper files).
    #[arg(long)]
    pub vyper: Option<PathBuf>,
    /// How many bundles to compile at once. Each compiler process can take up to 4 GiB of memory,
    /// although most need far less. The result does not depend on this number.
    #[arg(long, default_value = "1")]
    pub jobs: NonZeroUsize,
    /// Reject staged indexed and sourcify-refs segments that contain a row which --db does not
    /// confirm: other code, a later block, or no Sourcify match. Without this, any contributor can
    /// state that a contract is verified. Segments that are already promoted are not checked again.
    #[arg(long, requires = "db", default_value_t = false)]
    pub confirm_refs: bool,
    /// SHA-256 of a segment that was removed from --segments on purpose (repeatable). Any other
    /// segment that the manifest in --index lists must still be there.
    #[arg(long, value_name = "SHA256")]
    pub withdrawn: Vec<String>,
    /// Chain that progress.json is about. The one in --index must not be about another chain.
    #[arg(long, default_value_t = 1)]
    pub chain_id: u64,
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

pub fn run(args: Args) -> Result<()> {
    match args.action {
        DatasetAction::ExportIndexed(a) => {
            let store = AtlasStore::open_existing(&a.db)?.on_chain(a.chain_id)?;
            let entry = export_indexed_segment(
                &store,
                &a.out,
                &ExportIndexedOptions {
                    chain_id: a.chain_id,
                    ref_kind: a.ref_kind,
                    xatu_network: a.xatu_network,
                    xatu_table: a.xatu_table,
                },
            )?;
            let out = if a.json {
                format!("{}\n", serde_json::to_string_pretty(&entry)?)
            } else {
                format!(
                    "exported indexed segment: {}\n  rows={} unique_codehashes={} sha256={} content_sha256={}\n",
                    entry.path,
                    entry.row_count,
                    entry.unique_codehashes,
                    entry.sha256,
                    entry.content_sha256
                )
            };
            print(&out)
        }
        DatasetAction::ExportSourcifyRefs(a) => {
            let store = AtlasStore::open_existing(&a.db)?.on_chain(a.chain_id)?;
            let entry = export_sourcify_refs_segment(&store, &a.out, a.chain_id)?;
            let out = if a.json {
                format!("{}\n", serde_json::to_string_pretty(&entry)?)
            } else {
                format!(
                    "exported sourcify-refs segment: {}\n  rows={} unique_codehashes={} sha256={} content_sha256={}\n",
                    entry.path,
                    entry.row_count,
                    entry.unique_codehashes,
                    entry.sha256,
                    entry.content_sha256
                )
            };
            print(&out)
        }
        DatasetAction::VerifySegment(a) => {
            let entry = verify_segment_file(&a.path, a.kind.into())?;
            let out = if a.json {
                format!("{}\n", serde_json::to_string_pretty(&entry)?)
            } else {
                format!(
                    "verified {:?} segment: {}\n  rows={} unique_codehashes={} sha256={} content_sha256={}\n",
                    entry.kind,
                    entry.path,
                    entry.row_count,
                    entry.unique_codehashes,
                    entry.sha256,
                    entry.content_sha256
                )
            };
            print(&out)
        }
        DatasetAction::Promote(a) => {
            // Copying an empty bucket creates no directory, so that is no error.
            if !a.staging.exists() {
                print_err(printable(&format!(
                    "note: there is no directory {}, so nothing is staged",
                    a.staging.display()
                )));
            }
            let summary = promote_staging(&PromoteOptions {
                staging_dir: a.staging,
                segments_dir: a.segments,
                index_dir: a.index,
                db_path: a.db,
                compilers: Compilers {
                    solc: a.solc,
                    vyper: a.vyper,
                },
                jobs: a.jobs,
                confirm_refs: a.confirm_refs,
                withdrawn: a.withdrawn,
                chain_id: a.chain_id,
            })?;
            let without_bundle = match &summary.contracts_without_bundle[..] {
                [] => String::new(),
                [first, ..] => format!(
                    "  without a published bundle: {} contracts, the first is {first}\n",
                    summary.contracts_without_bundle.len()
                ),
            };
            // Contributors choose the names of their files, so they must not start a line of their own.
            let in_one_line = |file: &RejectedBundle| {
                printable(&format!("{}: {}", file.path, file.reason)).replace('\n', " ")
            };
            let rejected = summary.rejected_details.first().map(|first| {
                format!(
                    "  not accepted: {}, all are listed with --json, the first is {}\n",
                    summary.rejected_details.len(),
                    in_one_line(first)
                )
            });
            let rejected = rejected.unwrap_or_default();
            let out = if a.json {
                format!("{}\n", serde_json::to_string_pretty(&summary)?)
            } else {
                format!(
                    "promoted staging -> segments/index\n  bundles: checked={} accepted={} skipped_duplicate={} rejected={} not_checked={}\n  segments: promoted={} rejected={} not_checked={}\n  files not recognized: {}\n{rejected}{without_bundle}  manifest: {}\n  progress: {}\n\n{}",
                    summary.staged_bundles_checked,
                    summary.bundles_accepted,
                    summary.bundles_skipped_duplicate,
                    summary.bundles_rejected,
                    summary.bundles_not_checked,
                    summary.segments_promoted,
                    summary.segments_rejected,
                    summary.segments_not_checked,
                    summary.files_unrecognized,
                    summary.manifest_path,
                    summary.progress_path,
                    render_progress_summary(&summary.progress)
                )
            };
            print(&out)?;
            // Everything else is done by now. Whoever cleans up staging/ after a successful run must
            // not take these for rejected.
            if let Some(first) = summary.not_checked_details.first() {
                bail!(
                    "{} staged files or directories were neither accepted nor rejected; run this again when the cause is gone. The first is {}",
                    summary.not_checked_details.len(),
                    in_one_line(first)
                );
            }
            Ok(())
        }
    }
}
