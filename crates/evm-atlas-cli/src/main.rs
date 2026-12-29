mod api;
mod cmd;
mod util;

use api::v1::{self, ErrorCode, ExitCode, Stream};
use clap::{CommandFactory, Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "evm-atlas",
    about = "From-scratch EVM bytecode reverse-engineering engine & deduplicated mainnet contract library"
)]
struct Cli {
    /// Refuse to run (exit 4) unless this engine speaks the given NDJSON contract version.
    #[arg(long, global = true, value_name = "N")]
    contract_version: Option<u32>,
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Print the engine and NDJSON contract versions.
    Version(cmd::version::Args),
    /// Disassemble hex runtime bytecode (strips trailing Solidity/Vyper CBOR metadata).
    Disasm(cmd::disasm::Args),
    /// Analyze hex runtime bytecode and print structured JSON report.
    Analyze(cmd::analyze::Args),
    /// Write or check the generated NDJSON contract JSON Schema.
    Schema(cmd::schema::Args),
    /// Emit a Solidity-like reverse-engineered skeleton from DB or hex bytecode.
    Emit(cmd::emit::Args),
    /// Fetch bytecode for one or more mainnet addresses from archive RPC, analyze, and store.
    Fetch(cmd::fetch::Args),
    /// Bulk-ingest a JSONL dump of {"address": "0x...", "bytecode": "0x...", "block_number": 123} rows.
    IngestJsonl(cmd::ingest_jsonl::Args),
    /// Add function, event, and custom error signatures to a signature database (`sigs.redb`).
    ImportSignatures(cmd::import_signatures::Args),
    /// Make up a name for a function or custom error whose real name nobody knows. It has the same
    /// selector, so a source with it can still get the code of the contract. Takes minutes.
    MineName(cmd::mine_name::Args),
    /// Re-run evm-re analysis on all stored bytecodes in the DB (useful after upgrading evm-re).
    Reanalyze(cmd::reanalyze::Args),
    /// Show library statistics (unique bytecodes, addresses, compression ratio, selectors).
    Stats(cmd::stats::Args),
    /// Query stored contracts implementing a 4-byte selector (e.g. 0xa9059cbb).
    QuerySelector(cmd::query_selector::Args),
    /// Find the contracts with a source that have the most of a contract's code, function by function.
    /// A new source for it can start with theirs. With --all, list the contracts that need no new one,
    /// because another contract with the same code has a source.
    Similar(cmd::similar::Args),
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

fn main() -> std::process::ExitCode {
    let code = match Cli::try_parse() {
        Ok(cli) => run(cli),
        // Help and `--version` displays are not errors; other parse failures are usage errors.
        Err(err) if !err.use_stderr() => err.exit(),
        Err(err) => {
            let _ = err.print();
            let message = err.to_string();
            let message = message.lines().next().unwrap_or_default();
            let message = message.strip_prefix("error: ").unwrap_or(message);
            refuse(ExitCode::Usage, ErrorCode::Usage, message)
        }
    };
    std::process::ExitCode::from(code as u8)
}

fn run(cli: Cli) -> ExitCode {
    if let Some(requested) = cli.contract_version
        && requested != v1::CONTRACT_VERSION
    {
        let message = format!(
            "contract version {requested} is not supported; this engine speaks {} v{}",
            v1::CONTRACT,
            v1::CONTRACT_VERSION
        );
        util::print_err(format_args!("error: {message}"));
        return refuse(
            ExitCode::Refused,
            ErrorCode::UnsupportedContractVersion,
            &message,
        );
    }
    run_command(cli.cmd).unwrap_or_else(|err| {
        // Errors quote files from others, for example a source line in a compiler message.
        util::print_err(format_args!(
            "Error: {}",
            util::printable(&format!("{err:?}"))
        ));
        ExitCode::Fatal
    })
}

/// A command that prints records has an exit code of its own, the others only fail or not.
fn run_command(command: Command) -> anyhow::Result<ExitCode> {
    match command {
        Command::Version(args) => return cmd::version::run(args),
        Command::Schema(args) => cmd::schema::run(args),
        Command::Disasm(args) => cmd::disasm::run(args),
        Command::Analyze(args) => return cmd::analyze::run(args),
        Command::Emit(args) => cmd::emit::run(args),
        Command::Fetch(args) => cmd::fetch::run(args),
        Command::IngestJsonl(args) => cmd::ingest_jsonl::run(args),
        Command::ImportSignatures(args) => cmd::import_signatures::run(args),
        Command::MineName(args) => cmd::mine_name::run(args),
        Command::Reanalyze(args) => cmd::reanalyze::run(args),
        Command::Stats(args) => cmd::stats::run(args),
        Command::QuerySelector(args) => cmd::query_selector::run(args),
        Command::Similar(args) => cmd::similar::run(args),
        Command::NewSubmission(args) => cmd::new_submission::run(args),
        Command::VerifySubmission(args) => cmd::verify_submission::run(args),
        Command::Progress(args) => cmd::progress::run(args),
        Command::Dataset(args) => cmd::dataset::run(args),
    }?;
    Ok(ExitCode::Ok)
}

/// Ends a run before its command starts. In NDJSON mode the client still gets a complete
/// stream (header, run-level error, summary); the human message already went to stderr.
fn refuse(code: ExitCode, error_code: ErrorCode, message: &str) -> ExitCode {
    // Not `args()`, which panics if one is not UTF-8. That is a reason to be here.
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    let ndjson = args
        .iter()
        .zip(args.iter().skip(1).map(Some).chain([None]))
        .any(|(arg, next)| {
            arg == "--format=ndjson" || (arg == "--format" && next.is_some_and(|n| n == "ndjson"))
        });
    if !ndjson {
        return code;
    }
    let commands = Cli::command();
    let command = args
        .iter()
        .find(|arg| commands.find_subcommand(arg.as_str()).is_some())
        .map_or("unknown", String::as_str);
    let write = || -> std::io::Result<ExitCode> {
        let mut stream = Stream::start(std::io::stdout().lock(), command)?;
        stream.fail(code, error_code, message.to_owned())?;
        stream.finish()
    };
    write().unwrap_or(ExitCode::Fatal)
}
