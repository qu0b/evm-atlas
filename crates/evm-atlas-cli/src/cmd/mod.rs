pub mod analyze;
pub mod dataset;
pub mod disasm;
pub mod emit;
pub mod export;
pub mod fetch;
pub mod import_signatures;
pub mod ingest_jsonl;
pub mod new_submission;
pub mod progress;
pub mod query_selector;
pub mod reanalyze;
pub mod schema;
pub mod stats;
pub mod verify_submission;
pub mod version;

use crate::api::v1::{ErrorCode, ExitCode, Stream};
use crate::util::print_err;

/// Output format of commands that speak the NDJSON contract.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum Format {
    /// Human-readable output.
    #[default]
    Human,
    /// NDJSON contract v1 records (see `schemas/cli-v1.schema.json`).
    Ndjson,
}

/// Ends a stream with an error for the whole run.
pub fn fail(
    mut stream: Stream<impl std::io::Write>,
    code: ExitCode,
    error_code: ErrorCode,
    message: String,
) -> anyhow::Result<ExitCode> {
    print_err(format_args!("error: {message}"));
    stream.fail(code, error_code, message)?;
    Ok(stream.finish()?)
}
