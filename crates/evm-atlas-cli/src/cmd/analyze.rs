use crate::api::v1::{self, ErrorCode, ExitCode, Record, Stream};
use crate::cmd::Format;
use crate::util::{load_bytecode_arg, print, print_err};
use anyhow::Result;
use evm_re::emit::emit_solidity_skeleton_with_code;
use evm_re::selector::Mutability;
use evm_re::{ContractAnalysis, analyze_bytecode, decode_hex_bytecode};
use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read, Write};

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
        (Some(arg), _) => stream.emit(analyze_item(0, load_item(arg), &args.include))?,
        (None, Some(path)) => {
            let mut reader: Box<dyn BufRead> = if path == "-" {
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
            // Bytes, not text: a damaged line must not end the run for all lines behind it.
            let mut line = Vec::new();
            while !stream.is_closed() {
                line.clear();
                match reader.read_until(b'\n', &mut line) {
                    Ok(0) => break,
                    Ok(_) if line.trim_ascii().is_empty() => {}
                    Ok(_) => {
                        stream.emit(analyze_item(index, decode_item(&line), &args.include))?;
                        index += 1;
                    }
                    Err(err) => {
                        let message = format!("failed to read {path}: {err}");
                        return fail(stream, ExitCode::Fatal, ErrorCode::Io, message);
                    }
                }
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

/// The bytecode of one input item, or what is wrong with it.
type Item = Result<Vec<u8>, (ErrorCode, String)>;

/// Loads a positional hex, `@path`, or `-` (stdin) argument, like `load_bytecode_arg`. A file that
/// cannot be read (missing, a directory, no permission) is an I/O error.
fn load_item(arg: &str) -> Item {
    let io = |what, err: io::Error| (ErrorCode::Io, format!("failed to read {what}: {err}"));
    if let Some(path) = arg.strip_prefix('@') {
        decode_item(&std::fs::read(path).map_err(|err| io(path, err))?)
    } else if arg == "-" {
        let mut hex = Vec::new();
        let read = io::stdin().read_to_end(&mut hex);
        read.map_err(|err| io("stdin", err))?;
        decode_item(&hex)
    } else {
        decode_item(arg.as_bytes())
    }
}

/// Whatever can be read but is not hex is the fault of this item, also if it is not text at all.
fn decode_item(hex: &[u8]) -> Item {
    std::str::from_utf8(hex)
        .map_err(|err| err.to_string())
        .and_then(|hex| decode_hex_bytecode(hex).map_err(|err| err.to_string()))
        .map_err(|err| {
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

fn analyze_item(index: u64, item: Item, include: &[Include]) -> Record {
    let bytes = match item {
        Ok(bytes) => bytes,
        Err((code, message)) => return item_error(index, code, message),
    };
    // A panic in the analysis engine fails this item, not the whole stream.
    let result = std::panic::catch_unwind(|| {
        let (analysis, insns, _) = analyze_bytecode(&bytes);
        let mut record = contract_record(index, &analysis);
        if include.contains(&Include::Skeleton) {
            let none = BTreeMap::new();
            record.skeleton = Some(emit_solidity_skeleton_with_code(
                &bytes, &analysis, &none, &none,
            ));
        }
        if include.contains(&Include::Disasm) {
            record.disasm = Some(insns.iter().map(ToString::to_string).collect());
        }
        if include.contains(&Include::Analysis) {
            let json = serde_json::to_value(&analysis);
            record.analysis = Some(json.expect("an analysis has a JSON form"));
        }
        record
    });
    match result {
        Ok(record) => Record::Contract(Box::new(record)),
        Err(_) => item_error(index, ErrorCode::Internal, "analysis panicked".into()),
    }
}

/// The name of `kind` in JSON.
fn name(kind: &impl serde::Serialize) -> String {
    let value = serde_json::to_value(kind).ok();
    let name = value.as_ref().and_then(serde_json::Value::as_str);
    name.unwrap_or_default().to_owned()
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
        unlisted_logs: analysis.symbolic.unlisted_logs as u64,
        has_fallback_or_receive: dispatch.has_fallback_or_receive,
        proxy: v1::Proxy {
            kind: name(&analysis.proxy.kind),
            static_target: analysis.proxy.static_target.clone(),
            targets: analysis.proxy.targets.clone(),
            targets_incomplete: analysis.proxy.targets_incomplete,
        },
        diagnostics: analysis
            .diagnostics
            .iter()
            .map(|d| v1::Diagnostic {
                pass: d.pass.clone(),
                kind: name(&d.kind),
                message: d.message.clone(),
            })
            .collect(),
        metadata: analysis.metadata.as_ref().map(|m| v1::Metadata {
            compiler: m.compiler.clone(),
            compiler_version: m.compiler_version.clone(),
        }),
        skeleton: None,
        disasm: None,
        analysis: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use evm_re::analysis::{Diagnostic, DiagnosticKind};

    #[test]
    fn a_record_says_what_the_analysis_could_not_do() {
        let mut analysis = analyze_bytecode(&[0x00]).0;
        assert!(contract_record(0, &analysis).diagnostics.is_empty());
        let kinds = [DiagnosticKind::ExplorationCap, DiagnosticKind::Panic];
        analysis.diagnostics = kinds
            .map(|kind| Diagnostic {
                pass: "dispatch".into(),
                kind,
                message: "at 0x12".into(),
            })
            .into();
        let written = serde_json::to_value(contract_record(0, &analysis)).unwrap();
        let expected = ["exploration_cap", "panic"].map(
            |kind| serde_json::json!({"pass": "dispatch", "kind": kind, "message": "at 0x12"}),
        );
        assert_eq!(written["diagnostics"], serde_json::json!(expected));
    }
}
