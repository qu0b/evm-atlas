use crate::util::{load_bytecode_arg, print, print_err, printable};
use anyhow::{Context, Result, bail, ensure};
use evm_store::AtlasStore;
use evm_store::dataset::{read_bundle_json, write_json_new};
use evm_store::progress::VerifiedSubmissionRecord;
use evm_store::verify::{
    Compilers, NotChecked, SubmissionBundle, VerificationReport, sha256_hex,
    verify_submission_and_siblings, verify_submission_with_compiler,
    verify_submission_with_creation,
};
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

#[derive(clap::Args)]
pub struct Args {
    /// Path to a JSON submission bundle to verify deterministically, as `new-submission` makes them.
    #[arg(long)]
    pub submission: PathBuf,
    /// Target runtime bytecode: hex (0x...), @path/to/file.hex, or - for stdin (mutually exclusive
    /// with --db).
    #[arg(long)]
    pub bytecode: Option<String>,
    /// Also check the constructor, which runtime bytecode does not show: the code that created the
    /// contract with the arguments behind it, as hex (0x...) or @path/to/file.hex. This is the
    /// `input` of the transaction, or what a factory gave to CREATE or CREATE2;
    /// scripts/dev/creation_code.py gets either from public files. If it does not match, the
    /// submission is rejected. That it created this contract is not checked: compare the arguments
    /// with the immutables in the report.
    #[arg(long)]
    pub creation_bytecode: Option<String>,
    /// SQLite atlas database used to look up target runtime bytecode by codehash or --address.
    #[arg(long)]
    pub db: Option<PathBuf>,
    /// Optional contract address in --db (defaults to looking up submission.codehash directly).
    #[arg(long, requires = "db")]
    pub address: Option<String>,
    /// solc binary, or directory with one per version (as kept by solc-select or svm). Compiles
    /// `submission.sources` instead of trusting `compiled_runtime_hex`. For Solar, the directory
    /// has v<solc-compatible version>/solar files.
    #[arg(long)]
    pub solc: Option<PathBuf>,
    /// Same as --solc for Vyper submissions (directory as kept by vvm, or with v<version>/vyper
    /// files).
    #[arg(long)]
    pub vyper: Option<PathBuf>,
    /// Append a VerifiedSubmissionRecord JSON line to this file when accepted, not compressed. The
    /// record has no compiler_version unless --solc or --vyper compiled the sources.
    #[arg(long)]
    pub record_out: Option<PathBuf>,
    /// Also find the contracts in --db that the same sources and settings prove at T0 or T1, for
    /// example with other immutables, and write a submission for each to this directory, named
    /// after its codehash. They can be staged like the original. A file that is there already is not
    /// replaced, it can be a better submission. Needs --solc or --vyper. Not with --creation-bytecode,
    /// which is about one contract.
    #[arg(long, requires = "db", conflicts_with = "creation_bytecode")]
    pub siblings_out: Option<PathBuf>,
    /// Most submissions to write to --siblings-out. Each one has a copy of all sources.
    #[arg(long, default_value_t = 1000, requires = "siblings_out")]
    pub siblings_limit: usize,
    /// Print structured JSON verification report instead of a human-readable summary.
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

/// The report, and with --siblings-out also what was found.
#[derive(serde::Serialize)]
struct Output<'a> {
    #[serde(flatten)]
    report: &'a VerificationReport,
    /// The codehashes that this run has written a submission for.
    #[serde(skip_serializing_if = "Option::is_none")]
    siblings: Option<&'a [String]>,
    /// How many others already had a file in --siblings-out.
    #[serde(skip_serializing_if = "Option::is_none")]
    siblings_kept: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    siblings_omitted: Option<u64>,
}

/// Add a line to a file. If the last one has no end, because its writer was killed or somebody edited
/// the file, the new line does not become a part of it.
fn append_line(path: &Path, line: &str) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut file = fs::OpenOptions::new()
        .create(true)
        .read(true)
        .append(true)
        .open(path)?;
    let mut last = [b'\n'];
    if file.metadata()?.len() > 0 {
        file.seek(SeekFrom::End(-1))?;
        file.read_exact(&mut last)?;
    }
    let start = if last == [b'\n'] { "" } else { "\n" };
    // In one piece, so that lines of two processes do not mix.
    file.write_all(format!("{start}{line}\n").as_bytes())?;
    Ok(())
}

/// How many files that the contract does not use are named in the text report.
const UNUSED_SHOWN: usize = 10;

/// What the comparison skipped, one line each, so that nobody has to ask for the JSON report to learn
/// that a masked value is an unexpected one.
fn left_out(report: &VerificationReport) -> String {
    let mut lines = String::new();
    for (label, value) in &report.immutable_values {
        // Names of libraries and files are the submitter's.
        lines += &printable(&format!("not_compared: {label} = {value}\n"));
    }
    for (offset, digest) in &report.source_digests {
        lines += &format!("not_compared: digest of the source at offset {offset} = {digest}\n");
    }
    if let Some(creation) = report.creation.as_ref().filter(|c| c.matches) {
        for (label, value) in &creation.library_values {
            if !report.immutable_values.contains_key(label) {
                lines += &printable(&format!("not_compared: {label} = {value}\n"));
            }
        }
        for (offset, digest) in &creation.source_digests {
            lines += &format!(
                "not_compared: digest of the source at offset {offset} of the creation code = {digest}\n"
            );
        }
        let arguments = creation.constructor_arguments.as_str();
        lines += &format!(
            "constructor_arguments: {}\n",
            if arguments.is_empty() {
                "none"
            } else {
                arguments
            }
        );
    }
    // Names of files are the submitter's, too.
    for file in report.unused_files.iter().take(UNUSED_SHOWN) {
        lines += &printable(&format!("not_used: {file}\n"));
    }
    if let more @ 1.. = report.unused_files.len().saturating_sub(UNUSED_SHOWN) {
        lines += &format!("not_used: {more} more files\n");
    }
    for part in &report.not_checked {
        let how = match part {
            NotChecked::Constructor => " (--creation-bytecode compares it)",
            NotChecked::Sources
            | NotChecked::Functions
            | NotChecked::NamesAndComments
            | NotChecked::Files
            | NotChecked::FileNames => "",
        };
        lines += &format!("not_checked: {}{how}\n", part.explain());
    }
    lines
}

pub fn run(args: Args) -> Result<()> {
    if let Some(path) = &args.record_out {
        ensure!(
            path.extension().is_none_or(|ext| ext != "zst"),
            "--record-out appends plain lines, so {} could not be read as a compressed segment; \
             leave out .zst",
            path.display()
        );
    }
    let raw_submission = fs::File::open(&args.submission)
        .map_err(Into::into)
        .and_then(read_bundle_json)
        .with_context(|| format!("failed to read submission {}", args.submission.display()))?;
    let submission: SubmissionBundle =
        serde_json::from_slice(&raw_submission).with_context(|| {
            format!(
                "invalid SubmissionBundle JSON in {}",
                args.submission.display()
            )
        })?;

    let mut catalog = None;
    let target_runtime = match (&args.bytecode, &args.db) {
        (Some(_), Some(_)) => bail!("specify either --bytecode or --db, not both"),
        (Some(raw), None) => load_bytecode_arg(raw)?,
        (None, Some(db_path)) => {
            let store = AtlasStore::open_existing(db_path)?;
            let stored = if let Some(addr) = &args.address {
                store.bytecode_by_address(addr)?
            } else {
                store.bytecode_by_codehash(&submission.codehash)?
            };
            let Some(code) = stored else {
                bail!(
                    "target contract not found in {} for codehash {}",
                    db_path.display(),
                    submission.codehash
                );
            };
            catalog = Some(store);
            code
        }
        (None, None) => bail!("must specify either --bytecode or --db to resolve target bytecode"),
    };

    let compilers = Compilers {
        solc: args.solc,
        vyper: args.vyper,
    };
    let (report, siblings) = match (&args.siblings_out, &catalog, &args.creation_bytecode) {
        (Some(dir), Some(store), _) => {
            let path = |codehash: &str| dir.join(format!("{codehash}.json"));
            let (report, mut siblings) = verify_submission_and_siblings(
                &submission,
                &target_runtime,
                &compilers,
                store,
                args.siblings_limit,
                // Whatever has the name, also a link that leads nowhere.
                |codehash| path(codehash).symlink_metadata().is_ok(),
            )?;
            let used = submission.without(&report.unused_files);
            for codehash in std::mem::take(&mut siblings.codehashes) {
                if write_json_new(&path(&codehash), &used.for_codehash(&codehash))? {
                    siblings.codehashes.push(codehash);
                } else {
                    // Another process was faster.
                    siblings.known += 1;
                }
            }
            (report, Some(siblings))
        }
        (_, _, Some(raw)) => {
            ensure!(
                compilers.solc.is_some() || compilers.vyper.is_some(),
                "--creation-bytecode needs --solc or --vyper: only the sources have a constructor"
            );
            let creation_code = load_bytecode_arg(raw).context("in --creation-bytecode")?;
            let report = verify_submission_with_creation(
                &submission,
                &target_runtime,
                &creation_code,
                &compilers,
            )?;
            (report, None)
        }
        _ => {
            let report = verify_submission_with_compiler(&submission, &target_runtime, &compilers)?;
            (report, None)
        }
    };

    if report.accepted && report.recompiled_with.is_none() {
        print_err(format_args!(
            "warning: compared the submitted compiled_runtime_hex only; pass --solc or --vyper to check that the sources produce it"
        ));
    }

    if report.accepted
        && let (Some(tier), Some(record_out)) = (report.tier, &args.record_out)
    {
        let rec = VerifiedSubmissionRecord {
            codehash: report.target_codehash.clone(),
            tier,
            submitter: submission.submitter.clone(),
            license: submission.license.clone(),
            // Only what ran, as in the records of `dataset promote`, not what the submitter states.
            compiler: report
                .recompiled_with
                .is_some()
                .then(|| submission.compiler_name().to_string()),
            compiler_version: report.recompiled_with.clone(),
            pass_name: submission.pass_name.clone(),
            model: submission.model.clone(),
            selector_f1: Some(report.selector_f1),
            artifact_sha256: Some(sha256_hex(
                &submission.without(&report.unused_files).published()?,
            )),
            not_checked: Some(report.not_checked_for_codehash()),
        };
        append_line(record_out, &serde_json::to_string(&rec)?)
            .with_context(|| format!("failed to write {}", record_out.display()))?;
    }

    let output = if args.json {
        let output = Output {
            report: &report,
            siblings: siblings.as_ref().map(|s| s.codehashes.as_slice()),
            siblings_kept: siblings.as_ref().map(|s| s.known),
            siblings_omitted: siblings.as_ref().map(|s| s.omitted),
        };
        format!("{}\n", serde_json::to_string_pretty(&output)?)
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
        let siblings = siblings.as_ref().map_or_else(String::new, |s| {
            let kept = match s.known {
                0 => String::new(),
                n => format!(", {n} already there and not changed (--siblings-out)"),
            };
            let left_out = match s.omitted {
                0 => String::new(),
                more => format!(", {more} more left out (--siblings-limit)"),
            };
            format!("siblings: {}{kept}{left_out}\n", s.codehashes.len())
        });
        format!(
            "verify-submission: {status}\n\
             tier: {tier_label}\n\
             target_codehash: {}\n\
             compiled_codehash: {}\n\
             exec_len: target={} compiled={} (masked={})\n\
             selector_f1: {:.4}\n\
             recompiled_with: {}\n\
             reason: {}\n{}{siblings}",
            report.target_codehash,
            report.compiled_codehash,
            report.target_exec_len,
            report.compiled_exec_len,
            report.masked_bytes,
            report.selector_f1,
            report.recompiled_with.as_deref().unwrap_or("none"),
            report.reason,
            left_out(&report)
        )
    };

    print(&output)?;

    if !report.accepted {
        bail!("submission rejected: {}", report.reason);
    }
    Ok(())
}
