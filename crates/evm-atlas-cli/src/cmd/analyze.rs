use crate::api::v1::{self, ErrorCode, ExitCode, Record, Stream};
use crate::cmd::{Format, fail};
use crate::util::{load_bytecode_arg, print, print_err};
use anyhow::Result;
use evm_re::emit::emit_solidity_skeleton_with_code;
use evm_re::selector::Mutability;
use evm_re::{ContractAnalysis, analyze_bytecode, decode_hex_bytecode};
use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::sync::mpsc::{self, Receiver};

#[derive(clap::Args)]
pub struct Args {
    /// Hex bytecode string (0x...), @path/to/file.hex, or - for stdin
    #[arg(required_unless_present = "input", conflicts_with = "input")]
    pub bytecode: Option<String>,
    #[arg(long, value_enum, default_value_t = Format::Human)]
    pub format: Format,
    /// Read one hex bytecode per non-empty line from PATH, or from stdin with `-` (NDJSON only). All cores
    /// work on them, or as many as `RAYON_NUM_THREADS` says. The records keep the order of the lines.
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
            let reader: Box<dyn BufRead + Send> = if path == "-" {
                Box::new(BufReader::new(std::io::stdin()))
            } else {
                match std::fs::File::open(path) {
                    Ok(file) => Box::new(BufReader::new(file)),
                    Err(err) => {
                        let message = format!("failed to open {path}: {err}");
                        return fail(stream, ExitCode::Fatal, ErrorCode::Io, message);
                    }
                }
            };
            let answers = analyze_lines(reader, args.include);
            if let Err(err) = write_in_order(&mut stream, &answers)? {
                let message = format!("failed to read {path}: {err}");
                return fail(stream, ExitCode::Fatal, ErrorCode::Io, message);
            }
        }
        (None, None) => unreachable!("clap requires bytecode or --input"),
    }
    Ok(stream.finish()?)
}

/// The records of all items in the order of the input, then `None`, or the error that ended the input.
type Answers = Receiver<io::Result<Option<Receiver<Record>>>>;

/// Writes the records. The inner result is the one of reading the input.
fn write_in_order(
    stream: &mut Stream<impl Write>,
    answers: &Answers,
) -> io::Result<io::Result<()>> {
    // A client that has stopped reading can leave the input open, so do not wait for it then.
    while !stream.is_closed() {
        // A panic here leaves the stream without a summary. It must not look complete.
        match answers.recv().expect("the input has an end") {
            Ok(Some(answer)) => stream.emit(answer.recv().expect("each item gets a record"))?,
            Ok(None) => break,
            Err(err) => return Ok(Err(err)),
        }
    }
    Ok(Ok(()))
}

/// How many items per core can be on their way. A slow one holds back the records of all behind it, and so
/// many can be done meanwhile. The rest of the input waits outside, however long it is.
const ITEMS_PER_CORE: usize = 16;

/// Analyzes the lines of `reader` on all cores. Each line is on its way as soon as it is there: a client may
/// wait for the record of one before it sends the next.
fn analyze_lines(mut reader: impl BufRead + Send + 'static, include: Vec<Include>) -> Answers {
    let (answers, in_order) = mpsc::sync_channel(ITEMS_PER_CORE * rayon::current_num_threads());
    // Nobody waits for this thread. It can be in a `read` that does not return.
    std::thread::spawn(move || {
        let mut index = 0;
        loop {
            // Bytes, not text: a damaged line must not end the run for all lines behind it.
            let mut line = Vec::new();
            match reader.read_until(b'\n', &mut line) {
                Ok(0) => {
                    let _ = answers.send(Ok(None));
                    break;
                }
                Ok(_) if line.trim_ascii().is_empty() => {}
                Ok(_) => {
                    let (done, answer) = mpsc::channel();
                    if answers.send(Ok(Some(answer))).is_err() {
                        break;
                    }
                    let include = include.clone();
                    rayon::spawn(move || {
                        let record = analyze_item(index, decode_item(&line), &include);
                        // Nobody waits for it if the client has stopped reading.
                        let _ = done.send(record);
                    });
                    index += 1;
                }
                Err(err) => {
                    let _ = answers.send(Err(err));
                    break;
                }
            }
        }
    });
    in_order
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
    use std::io::Cursor;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    fn index_of(record: &Record) -> Option<u64> {
        match record {
            Record::Contract(contract) => Some(contract.index),
            Record::Error(error) => error.index,
            _ => None,
        }
    }

    /// The next record of a stream that has one.
    fn next(answers: &Answers) -> Record {
        let answer = answers.recv().unwrap().unwrap().expect("another record");
        answer.recv().unwrap()
    }

    #[test]
    fn a_quick_item_does_not_wait_for_a_slow_one() {
        if rayon::current_num_threads() == 1 {
            return;
        }
        // The first one takes a hundred times as long.
        let lines = format!("0x{}\n0x00\n", "5b".repeat(24_000));
        let answers = analyze_lines(Cursor::new(lines), Vec::new());
        let [slow, quick] = [(); 2].map(|()| answers.recv().unwrap().unwrap().unwrap());
        assert_eq!(index_of(&quick.recv().unwrap()), Some(1));
        assert!(slow.try_recv().is_err(), "one core does all the work");
        assert_eq!(index_of(&slow.recv().unwrap()), Some(0));
        assert!(answers.recv().unwrap().unwrap().is_none(), "the input ends");
    }

    /// An input that ends in another way than others.
    struct Broken(fn() -> io::Result<usize>);

    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            (self.0)()
        }
    }

    #[test]
    fn only_the_end_of_the_input_looks_like_one() {
        // The last line may lack its end, and nobody knows what is missing.
        let answers = |broken| {
            let lines = Cursor::new("0x00\nbad\n0x6001\n0x6002");
            let answers = analyze_lines(lines.chain(BufReader::new(broken)), Vec::new());
            for index in 0..3 {
                assert_eq!(index_of(&next(&answers)), Some(index));
            }
            answers
        };
        let failing = answers(Broken(|| Err(io::ErrorKind::Other.into())));
        assert!(failing.recv().unwrap().is_err());
        let panicking = answers(Broken(|| panic!("not a real fault, a test")));
        assert!(panicking.recv().is_err());

        let complete = answers(Broken(|| Ok(0)));
        assert_eq!(index_of(&next(&complete)), Some(3));
        assert!(complete.recv().unwrap().unwrap().is_none());
    }

    /// The thread that reads is gone, but it has not said that this was all.
    #[test]
    #[should_panic(expected = "the input has an end")]
    fn a_stream_that_lacks_records_does_not_end_like_others() {
        let (answers, in_order) = mpsc::sync_channel(1);
        drop(answers);
        let mut stream = Stream::start(io::sink(), "analyze").unwrap();
        let _ = write_in_order(&mut stream, &in_order);
    }

    /// An input without an end. Counts the lines that were taken.
    struct Endless {
        at: usize,
        taken: Arc<AtomicUsize>,
    }

    impl Read for Endless {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            unreachable!("lines are read with `fill_buf`")
        }
    }

    impl BufRead for Endless {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            Ok(&b"0x00\n"[self.at..])
        }

        fn consume(&mut self, count: usize) {
            self.at += count;
            if self.at == 5 {
                self.at = 0;
                self.taken.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    #[test]
    fn an_input_waits_outside_until_its_records_are_wanted() {
        let taken = Arc::new(AtomicUsize::new(0));
        let input = Endless {
            at: 0,
            taken: taken.clone(),
        };
        let answers = analyze_lines(input, Vec::new());
        let on_their_way = ITEMS_PER_CORE * rayon::current_num_threads();
        for wanted in 0..3 {
            // One more is in the hands of the thread that reads.
            let limit = wanted + on_their_way + 1;
            let start = Instant::now();
            while taken.load(Ordering::Relaxed) <= limit
                && start.elapsed() < Duration::from_millis(100)
            {
                std::thread::sleep(Duration::from_millis(1));
            }
            let taken = taken.load(Ordering::Relaxed);
            assert!(taken <= limit, "{taken} lines for {wanted} records");
            assert_eq!(index_of(&next(&answers)), Some(wanted as u64));
        }
        assert!(taken.load(Ordering::Relaxed) >= 3);
    }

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
