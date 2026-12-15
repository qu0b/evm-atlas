pub mod analyze;
pub mod disasm;
pub mod emit;
pub mod fetch;
pub mod ingest_jsonl;
pub mod query_selector;
pub mod reanalyze;
pub mod schema;
pub mod stats;
pub mod version;

/// Output format of commands that speak the NDJSON contract.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum Format {
    /// Human-readable output.
    #[default]
    Human,
    /// NDJSON contract v1 records (see `schemas/cli-v1.schema.json`).
    Ndjson,
}
