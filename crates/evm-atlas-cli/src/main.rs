mod cmd;
mod util;

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "evm-atlas",
    about = "From-scratch EVM bytecode reverse-engineering engine & deduplicated mainnet contract library"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Disassemble hex runtime bytecode (strips trailing Solidity/Vyper CBOR metadata).
    Disasm(cmd::disasm::Args),
    /// Analyze hex runtime bytecode and print structured JSON report.
    Analyze(cmd::analyze::Args),
    /// Emit a Solidity-like reverse-engineered skeleton from DB or hex bytecode.
    Emit(cmd::emit::Args),
    /// Fetch bytecode for one or more mainnet addresses from archive RPC, analyze, and store.
    Fetch(cmd::fetch::Args),
    /// Bulk-ingest a JSONL dump of {"address": "0x...", "bytecode": "0x...", "block_number": 123} rows.
    IngestJsonl(cmd::ingest_jsonl::Args),
    /// Add function, event, and custom error signatures to a signature database (`sigs.redb`).
    ImportSignatures(cmd::import_signatures::Args),
    /// Re-run evm-re analysis on all stored bytecodes in the DB (useful after upgrading evm-re).
    Reanalyze(cmd::reanalyze::Args),
    /// Show library statistics (unique bytecodes, addresses, compression ratio, selectors).
    Stats(cmd::stats::Args),
    /// Query stored contracts implementing a 4-byte selector (e.g. 0xa9059cbb).
    QuerySelector(cmd::query_selector::Args),
    /// Turn a compiler input, a build of Foundry or Hardhat, or a source file into a submission for a
    /// stored contract. It is verified first, as by verify-submission.
    NewSubmission(cmd::new_submission::Args),
    /// Deterministically verify a source/decompilation submission against target runtime bytecode.
    /// The report lists what this does not check, such as the constructor.
    VerifySubmission(cmd::verify_submission::Args),
    /// Roll up or display overarching decompilation progress across indexed contracts.
    Progress(cmd::progress::Args),
    /// Export, verify, and promote content-addressed dataset segments and staged submissions.
    Dataset(cmd::dataset::Args),
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            // Errors quote files from others, for example a source line in a compiler message.
            let err = util::printable(&format!("{err:?}"));
            util::print_err(format_args!("Error: {err}"));
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<()> {
    match cli.cmd {
        Command::Disasm(args) => cmd::disasm::run(args),
        Command::Analyze(args) => cmd::analyze::run(args),
        Command::Emit(args) => cmd::emit::run(args),
        Command::Fetch(args) => cmd::fetch::run(args),
        Command::IngestJsonl(args) => cmd::ingest_jsonl::run(args),
        Command::ImportSignatures(args) => cmd::import_signatures::run(args),
        Command::Reanalyze(args) => cmd::reanalyze::run(args),
        Command::Stats(args) => cmd::stats::run(args),
        Command::QuerySelector(args) => cmd::query_selector::run(args),
        Command::NewSubmission(args) => cmd::new_submission::run(args),
        Command::VerifySubmission(args) => cmd::verify_submission::run(args),
        Command::Progress(args) => cmd::progress::run(args),
        Command::Dataset(args) => cmd::dataset::run(args),
    }
}
