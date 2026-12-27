use crate::api::v1::{self, ErrorCode, ExitCode, Record, Stream};
use crate::cmd::Format;
use crate::util::{load_bytecode_arg, print, print_err};
use anyhow::Result;
use evm_re::emit::emit_solidity_skeleton;
use evm_re::selector::Mutability;
use evm_re::{ContractAnalysis, analyze_bytecode, decode_hex_bytecode};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};

#[derive(clap::Args)]
pub struct Args {
    /// Hex bytecode string (0x...), @path/to/file.hex, or - for stdin
    #[arg(required_unless_present = "input", conflicts_with = "input")]
    pub bytecode: Option<String>,
    #[arg(long, value_enum, default_value_t = Format::Human)]
    pub format: Format,
    /// Read one hex bytecode per non-empty line from PATH, or from stdin with `-` (NDJSON only).
    #[arg(long, value_name = "PATH")]
    pub input: Option<String>,
    /// Extra fields for each contract record (NDJSON only).
    #[arg(long, value_enum, value_delimiter = ',')]
    pub include: Vec<Include>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Include {
    Skeleton,
    Disasm,
    Analysis,
}

pub fn run(args: Args) -> Result<ExitCode> {
    if args.format == Format::Human {
        let Some(bytecode) = args.bytecode.filter(|_| args.input.is_none()) else {
            print_err(format_args!("error: --input requires --format ndjson"));
            return Ok(ExitCode::Usage);
        };
        if !args.include.is_empty() {
            print_err(format_args!("error: --include requires --format ndjson"));
            return Ok(ExitCode::Usage);
        }
        let bytes = load_bytecode_arg(&bytecode)?;
        let (analysis, _, _) = analyze_bytecode(&bytes);
        print(&format!("{}\n", serde_json::to_string_pretty(&analysis)?))?;
        return Ok(ExitCode::Ok);
    }

    let mut stream = Stream::start(std::io::stdout().lock(), "analyze")?;
    match (&args.bytecode, args.input.as_deref()) {
        (Some(arg), _) => {
            let record = match load_item(arg) {
                Ok(bytes) => analyze_item(0, &bytes, &args.include),
                Err((code, message)) => item_error(0, code, message),
            };
            stream.emit(record)?;
        }
        (None, Some(path)) => {
            let reader: Box<dyn BufRead> = if path == "-" {
                Box::new(std::io::stdin().lock())
            } else {
                match std::fs::File::open(path) {
                    Ok(file) => Box::new(BufReader::new(file)),
                    Err(err) => {
                        let message = format!("failed to open {path}: {err}");
                        return fail(stream, ExitCode::Fatal, ErrorCode::Io, message);
                    }
                }
            };
            let mut index = 0;
            let mut lines = reader.lines();
            while !stream.is_closed()
                && let Some(line) = lines.next()
            {
                let line = match line {
                    Ok(line) => line,
                    Err(err) => {
                        let message = format!("failed to read {path}: {err}");
                        return fail(stream, ExitCode::Fatal, ErrorCode::Io, message);
                    }
                };
                if line.trim().is_empty() {
                    continue;
                }
                let record = match decode_hex_bytecode(&line) {
                    Ok(bytes) => analyze_item(index, &bytes, &args.include),
                    Err(err) => item_error(index, ErrorCode::InvalidHex, err.to_string()),
                };
                stream.emit(record)?;
                index += 1;
            }
        }
        (None, None) => unreachable!("clap requires bytecode or --input"),
    }
    Ok(stream.finish()?)
}

fn fail(
    mut stream: Stream<impl Write>,
    code: ExitCode,
    error_code: ErrorCode,
    message: String,
) -> Result<ExitCode> {
    print_err(format_args!("error: {message}"));
    stream.fail(code, error_code, message)?;
    Ok(stream.finish()?)
}

/// Loads a positional hex, `@path`, or `-` (stdin) argument, like `load_bytecode_arg`. Failing to read the file (missing, a directory,
/// no permission) is an I/O error; anything that reads but does not decode is bad hex.
fn load_item(arg: &str) -> Result<Vec<u8>, (ErrorCode, String)> {
    let hex = match arg.strip_prefix('@') {
        Some(path) => std::fs::read_to_string(path)
            .map_err(|err| (ErrorCode::Io, format!("failed to read {path}: {err}")))?,
        None if arg == "-" => std::io::read_to_string(std::io::stdin())
            .map_err(|err| (ErrorCode::Io, format!("failed to read stdin: {err}")))?,
        None => arg.to_owned(),
    };
    decode_hex_bytecode(&hex).map_err(|err| {
        (
            ErrorCode::InvalidHex,
            format!("invalid hex bytecode: {err}"),
        )
    })
}

fn item_error(index: u64, code: ErrorCode, message: String) -> Record {
    Record::Error(v1::Error {
        index: Some(index),
        code,
        message,
    })
}

fn analyze_item(index: u64, bytes: &[u8], include: &[Include]) -> Record {
    // A panic in the analysis engine fails this item, not the whole stream.
    let result = std::panic::catch_unwind(|| {
        let (analysis, insns, _) = analyze_bytecode(bytes);
        let mut record = contract_record(index, &analysis);
        if include.contains(&Include::Skeleton) {
            let none = BTreeMap::new();
            record.skeleton = Some(emit_solidity_skeleton(&analysis, &none, &none));
        }
        if include.contains(&Include::Disasm) {
            record.disasm = Some(insns.iter().map(ToString::to_string).collect());
        }
        if include.contains(&Include::Analysis) {
            record.analysis = serde_json::to_value(&analysis).ok();
        }
        record
    });
    match result {
        Ok(record) => Record::Contract(Box::new(record)),
        Err(_) => item_error(index, ErrorCode::Internal, "analysis panicked".into()),
    }
}

fn contract_record(index: u64, analysis: &ContractAnalysis) -> v1::Contract {
    let dispatch = &analysis.dispatch;
    v1::Contract {
        index,
        codehash: analysis.codehash.clone(),
        raw_len: analysis.raw_len as u64,
        exec_len: analysis.exec_len as u64,
        instruction_count: analysis.instruction_count as u64,
        block_count: analysis.block_count as u64,
        functions: dispatch
            .functions
            .iter()
            .map(|f| v1::Function {
                selector: f.selector.clone(),
                mutability: match f.mutability {
                    Mutability::Pure => v1::Mutability::Pure,
                    Mutability::View => v1::Mutability::View,
                    Mutability::Nonpayable => v1::Mutability::Nonpayable,
                    Mutability::Payable => v1::Mutability::Payable,
                },
                entry_pc: f.entry_pc as u64,
            })
            .collect(),
        events: dispatch
            .events
            .iter()
            .map(|e| v1::Event {
                topic0: e.topic0.clone(),
                log_arity: e.log_arity,
                pc: e.pc as u64,
            })
            .collect(),
        has_fallback_or_receive: dispatch.has_fallback_or_receive,
        proxy: v1::Proxy {
            kind: serde_json::to_value(&analysis.proxy.kind)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default(),
            static_target: analysis.proxy.static_target.clone(),
        },
        metadata: analysis.metadata.as_ref().map(|m| v1::Metadata {
            compiler: m.compiler.clone(),
            compiler_version: m.compiler_version.clone(),
        }),
        skeleton: None,
        disasm: None,
        analysis: None,
    }
}
