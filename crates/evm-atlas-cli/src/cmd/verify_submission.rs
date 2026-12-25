use crate::util::load_bytecode_arg;
use anyhow::{Context, Result, bail};
use evm_store::AtlasStore;
use evm_store::progress::VerifiedSubmissionRecord;
use evm_store::verify::{Compilers, SubmissionBundle, sha256_hex, verify_submission_with_compiler};
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;

#[derive(clap::Args)]
pub struct Args {
    /// Path to a JSON submission bundle to verify deterministically.
    #[arg(long)]
    pub submission: PathBuf,
    /// Target runtime bytecode: hex (0x...), @path/to/file.hex, or - for stdin (mutually exclusive
    /// with --db).
    #[arg(long)]
    pub bytecode: Option<String>,
    /// SQLite atlas database used to look up target runtime bytecode by codehash or --address.
    #[arg(long)]
    pub db: Option<PathBuf>,
    /// Optional contract address in --db (defaults to looking up submission.codehash directly).
    #[arg(long)]
    pub address: Option<String>,
    /// solc binary, or directory with one per version (as kept by solc-select or svm). Compiles
    /// `submission.sources` instead of trusting `compiled_runtime_hex`.
    #[arg(long)]
    pub solc: Option<PathBuf>,
    /// Same as --solc for Vyper submissions (directory as kept by vvm, or with v<version>/vyper
    /// files).
    #[arg(long)]
    pub vyper: Option<PathBuf>,
    /// Optional path to write a VerifiedSubmissionRecord JSON line when accepted.
    #[arg(long)]
    pub record_out: Option<PathBuf>,
    /// Print structured JSON verification report instead of a human-readable summary.
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

pub fn run(args: Args) -> Result<()> {
    let raw_submission = fs::read(&args.submission)
        .with_context(|| format!("failed to read submission {}", args.submission.display()))?;
    let artifact_sha256 = sha256_hex(&raw_submission);
    let submission: SubmissionBundle =
        serde_json::from_slice(&raw_submission).with_context(|| {
            format!(
                "invalid SubmissionBundle JSON in {}",
                args.submission.display()
            )
        })?;

    let target_runtime = match (&args.bytecode, &args.db) {
        (Some(_), Some(_)) => bail!("specify either --bytecode or --db, not both"),
        (Some(raw), None) => load_bytecode_arg(raw)?,
        (None, Some(db_path)) => {
            let store = AtlasStore::open_existing(db_path)?;
            let stored = if let Some(addr) = &args.address {
                store.get_by_address(addr)?
            } else {
                store.get_by_codehash(&submission.codehash)?
            };
            let Some(contract) = stored else {
                bail!(
                    "target contract not found in {} for codehash {}",
                    db_path.display(),
                    submission.codehash
                );
            };
            contract.raw_bytecode
        }
        (None, None) => bail!("must specify either --bytecode or --db to resolve target bytecode"),
    };

    let compilers = Compilers {
        solc: args.solc,
        vyper: args.vyper,
    };
    let report = verify_submission_with_compiler(&submission, &target_runtime, &compilers)?;

    if report.accepted && report.recompiled_with.is_none() {
        eprintln!(
            "warning: compared the submitted compiled_runtime_hex only; pass --solc or --vyper to check that the sources produce it"
        );
    }

    if report.accepted
        && let (Some(tier), Some(record_out)) = (report.tier, &args.record_out)
    {
        if let Some(parent) = record_out.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let rec = VerifiedSubmissionRecord {
            codehash: report.target_codehash.clone(),
            tier,
            submitter: submission.submitter.clone(),
            license: submission.license.clone(),
            compiler: Some(submission.compiler.clone()),
            compiler_version: report
                .recompiled_with
                .clone()
                .or_else(|| Some(submission.compiler_version.clone())),
            pass_name: submission.pass_name.clone(),
            model: submission.model.clone(),
            selector_f1: Some(report.selector_f1),
            artifact_sha256: Some(artifact_sha256),
        };
        let line = format!("{}\n", serde_json::to_string(&rec)?);
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(record_out)
            .with_context(|| format!("failed to open {}", record_out.display()))?;
        f.write_all(line.as_bytes())?;
    }

    let output = if args.json {
        format!("{}\n", serde_json::to_string_pretty(&report)?)
    } else {
        let status = if report.accepted {
            "ACCEPTED"
        } else {
            "REJECTED"
        };
        let tier_label = report
            .tier
            .map(|t| format!("{t:?}"))
            .unwrap_or_else(|| "None".to_string());
        format!(
            "verify-submission: {status}\n\
             tier: {tier_label}\n\
             target_codehash: {}\n\
             compiled_codehash: {}\n\
             exec_len: target={} compiled={} (masked={})\n\
             selector_f1: {:.4}\n\
             recompiled_with: {}\n\
             reason: {}\n",
            report.target_codehash,
            report.compiled_codehash,
            report.target_exec_len,
            report.compiled_exec_len,
            report.masked_bytes,
            report.selector_f1,
            report.recompiled_with.as_deref().unwrap_or("none"),
            report.reason
        )
    };

    write_stdout_ignore_broken_pipe(&output)?;

    if !report.accepted {
        bail!("submission rejected: {}", report.reason);
    }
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
