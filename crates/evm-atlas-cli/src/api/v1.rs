//! CLI NDJSON contract v1: the only machine-readable interface between `evm-atlas` and clients
//! such as `py/evm_atlas/engine.py`.
//!
//! A machine-mode command writes UTF-8 NDJSON to stdout: one [`Record`] per line, tagged by
//! `"type"`, starting with a [`Header`] and ending with a [`Summary`]. A stream without a trailing
//! summary is truncated, whatever the exit code. Human-readable logs go to stderr.
//!
//! The records of items keep the order of the input. Each one comes as soon as it and all before it are done,
//! without waiting for more input, so a client can send the next item after the answer to the last one.
//!
//! Split the stream at `\n` only. Strings can come from the bytecode, such as a compiler version, and
//! contain U+2028 or U+0085, where some libraries end a line, too (`str.splitlines` in Python).
//!
//! Compatibility: adding optional fields, record types, or error codes keeps `CONTRACT_VERSION`;
//! clients must ignore what they do not know. Removing or changing the meaning of a field bumps it.
//! `schemas/cli-v1.schema.json` is generated from these types (`evm-atlas schema --write schemas`).
//!
//! This file depends only on external crates so integration tests can include it by path.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::io::{self, Write};

/// Contract name carried by every header and version record.
pub const CONTRACT: &str = "evm-atlas.cli";
/// Wire contract version implemented by this module.
pub const CONTRACT_VERSION: u32 = 1;
/// File name of the generated JSON Schema inside the schema directory.
pub const SCHEMA_FILE: &str = "cli-v1.schema.json";

/// One NDJSON line.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Record {
    Header(Header),
    Version(Version),
    Contract(Box<Contract>),
    Catalog(Catalog),
    Stored(Box<Stored>),
    Ingested(Ingested),
    Error(Error),
    Summary(Summary),
}

/// First record of every stream.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Header {
    /// Always [`CONTRACT`].
    pub contract: String,
    /// Always [`CONTRACT_VERSION`] for this module.
    pub contract_version: u32,
    /// Subcommand that produced the stream, such as `analyze`.
    pub command: String,
    /// `evm-atlas` crate version.
    pub engine_version: String,
}

/// Answer to `version --format ndjson`, used by clients as a handshake.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Version {
    pub contract: String,
    pub contract_version: u32,
    pub engine_version: String,
}

/// Analysis result for one input bytecode.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Contract {
    /// 0-based position of the input item. Empty lines are not items.
    pub index: u64,
    /// `0x` + lowercase keccak256 of the raw runtime bytecode.
    pub codehash: String,
    pub raw_len: u64,
    /// Length without the trailing compiler metadata.
    pub exec_len: u64,
    pub instruction_count: u64,
    pub block_count: u64,
    pub functions: Vec<Function>,
    /// Whether a call that matches none of `functions` can do something other than revert. That can be a
    /// function whose selector is not known, not only a `fallback` or `receive`.
    pub has_fallback_or_receive: bool,
    pub events: Vec<Event>,
    /// `LOG` instructions that are in no entry of `events`, because their first topic is not a constant or
    /// they have none. Behind a jump that could not be followed, there may be more.
    pub unlisted_logs: u64,
    pub proxy: Proxy,
    /// What the analysis could not do. Every list above may lack something then. An engine that writes no
    /// such field has the same limits, but does not say when it reaches one.
    #[serde(default)]
    pub diagnostics: Vec<Diagnostic>,
    /// Compiler metadata found in the bytecode tail, if any.
    pub metadata: Option<Metadata>,
    /// Solidity-like skeleton (`--include skeleton`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skeleton: Option<String>,
    /// One disassembled instruction per entry (`--include disasm`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disasm: Option<Vec<String>>,
    /// Everything that `evm-re` found (`--include analysis`), as `analyze` prints it without
    /// `--format`. Its fields are not part of this contract and can change with every build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub analysis: Option<serde_json::Value>,
}

/// A recovered external function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Function {
    /// `0x` + 8 lowercase hex chars.
    pub selector: String,
    pub mutability: Mutability,
    /// Byte offset of the function's entry block.
    pub entry_pc: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Mutability {
    Pure,
    View,
    Nonpayable,
    Payable,
}

/// A statically known event emitted by a `LOG1`..`LOG4` instruction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Event {
    /// `0x` + 64 lowercase hex chars.
    pub topic0: String,
    /// Number of topics of the LOG opcode (1..4).
    pub log_arity: u8,
    pub pc: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Proxy {
    /// Proxy classification in snake_case, such as `none` or `eip1167_minimal_proxy`.
    pub kind: String,
    /// Implementation address embedded in the bytecode, if any.
    pub static_target: Option<String>,
    /// Every place whose code a call that matches none of `functions` can run on the storage of this
    /// contract: an address, `slot 0x..`, `answer of ..` for a beacon, or a description. There can be one
    /// even if `kind` is `none`.
    pub targets: Vec<String>,
    /// Whether `targets` may lack one.
    pub targets_incomplete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Diagnostic {
    /// The part of the analysis, such as `dispatch`.
    pub pass: String,
    /// What happened, in snake_case, such as `exploration_cap` if it stopped at a limit and `panic` if its
    /// result is missing. There can be new ones without a new contract version.
    pub kind: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Metadata {
    pub compiler: Option<String>,
    pub compiler_version: Option<String>,
}

/// What `export` says about a catalog before it lists the contracts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Catalog {
    /// The chain of all addresses, null if there are none.
    pub chain_id: Option<u64>,
    /// `holdout` if the contracts are for total scores only, and nobody may look at a single one.
    pub split: Option<String>,
}

/// A contract as a catalog has it (`export`), in the order of the codehash. There is no analysis here, because
/// the one in a catalog can be from an older engine: send `bytecode` to `analyze`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Stored {
    /// 0-based position in this stream.
    pub index: u64,
    /// `0x` + lowercase keccak256 of the raw runtime bytecode.
    pub codehash: String,
    pub raw_len: u64,
    /// The address with this code that was added first, if there is one.
    pub address: Option<Address>,
    /// What is known about the source, if it is verified.
    pub verified: Option<Verified>,
    /// `0x` + lowercase hex (`--include bytecode`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytecode: Option<String>,
    /// What passes made of the contract, in the order of pass and model (`--include decompilations`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decompilations: Option<Vec<Decompilation>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Address {
    /// `0x` + 40 lowercase hex chars.
    pub address: String,
    /// The block at which it had this code, if that is known.
    pub block_number: Option<u64>,
    /// Where the bytecode is from, such as `rpc` or `sourcify_export`.
    pub source: String,
    /// The contract that it forwarded calls to, if it is a proxy and somebody has looked that up, as `fetch`
    /// does. `0x` + 40 lowercase hex chars.
    pub proxy_impl_addr: Option<String>,
}

/// What a service that verifies sources says about a contract. A row for `ingest-jsonl` can have the same.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Verified {
    /// Where this is from, such as `sourcify_v2`.
    pub provider: String,
    pub contract_name: Option<String>,
    pub compiler: Option<String>,
    pub compiler_version: Option<String>,
    /// How well the source fits, in the words of `provider`.
    pub match_type: Option<String>,
    /// The ABI as the JSON text that was stored (`--include abi`). It is not a part of this record's own JSON,
    /// because it can have numbers above 2^64, which many parsers round.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abi_json: Option<String>,
    /// The files, settings, and whatever else was stored with them, also as a JSON text (`--include sources`).
    /// Whoever adds a contract to the catalog decides what is in it, so its fields are not part of this contract.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sources_json: Option<String>,
}

/// What a pass, a model for example, has made of a contract. A row for `ingest-jsonl` can have the same.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Decompilation {
    /// What the pass is called, such as `semantic_v1`. A catalog keeps one text for each pass and model.
    pub pass_name: String,
    pub model: String,
    pub source_code: String,
    pub reasoning_effort: Option<String>,
    /// Whatever else the pass has to say, as a JSON text. Its fields are not part of this contract.
    pub summary_json: Option<String>,
    pub prompt_tokens: Option<u64>,
    pub completion_tokens: Option<u64>,
    pub elapsed_ms: Option<u64>,
}

/// A row that `ingest-jsonl` has stored, in the order of the input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Ingested {
    /// 0-based position of the row. Empty lines are not rows.
    pub index: u64,
    /// `0x` + lowercase keccak256 of the bytecode that the row is about. Null if that is empty, as for an
    /// account without code: nothing is stored then.
    pub codehash: Option<String>,
    /// Whether the catalog now has the row's `verified`, null if it has none. What the catalog has for this
    /// bytecode stays if it is better: an exact match counts first, then sources.
    pub verified: Option<bool>,
}

/// An item error (`index` set) or a fatal error for the whole run (`index` null).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Error {
    pub index: Option<u64>,
    pub code: ErrorCode,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// Input is not valid hex bytecode.
    InvalidHex,
    /// A row is not what the command takes, contradicts itself, or does not fit to the catalog.
    InvalidRow,
    /// Reading an input failed.
    Io,
    /// Invalid command-line arguments.
    Usage,
    /// The client asked for a contract version this engine does not speak.
    UnsupportedContractVersion,
    /// Analysis failed unexpectedly.
    Internal,
}

/// Last record of every complete stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Summary {
    /// Items processed: `ok + errors`.
    pub items: u64,
    pub ok: u64,
    pub errors: u64,
    /// The process exit code.
    pub exit_code: u8,
}

/// Fixed process exit codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitCode {
    Ok = 0,
    Fatal = 1,
    Usage = 2,
    ItemErrors = 3,
    Refused = 4,
}

/// The JSON Schema of [`Record`], pretty-printed with a trailing newline.
pub fn schema_json() -> String {
    let schema = schemars::schema_for!(Record);
    let mut text = serde_json::to_string_pretty(&schema).expect("a JSON Schema always serializes");
    text.push('\n');
    text
}

/// Writes one framed NDJSON stream: header on start, records, and a summary on finish.
///
/// A client may stop reading at any time, as `head -n1` does. That is not an error: the rest of the
/// stream is dropped, and `finish` returns the same exit code as for a client that reads it.
pub struct Stream<W: Write> {
    out: W,
    closed: bool,
    ok: u64,
    errors: u64,
    fatal: Option<ExitCode>,
}

impl<W: Write> Stream<W> {
    pub fn start(out: W, command: &str) -> io::Result<Self> {
        let mut stream = Self {
            out,
            closed: false,
            ok: 0,
            errors: 0,
            fatal: None,
        };
        stream.write(&Record::Header(Header {
            contract: CONTRACT.into(),
            contract_version: CONTRACT_VERSION,
            command: command.into(),
            engine_version: env!("CARGO_PKG_VERSION").into(),
        }))?;
        Ok(stream)
    }

    /// Whether the client has stopped reading, so that more records would be wasted work.
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Writes a record, counting contracts as ok items and indexed errors as failed items.
    pub fn emit(&mut self, record: Record) -> io::Result<()> {
        match &record {
            Record::Contract(_) | Record::Stored(_) | Record::Ingested(_) => self.ok += 1,
            Record::Error(Error { index: Some(_), .. }) => self.errors += 1,
            _ => {}
        }
        self.write(&record)
    }

    /// Writes a run-level error and makes `finish` return `code`.
    pub fn fail(
        &mut self,
        code: ExitCode,
        error_code: ErrorCode,
        message: String,
    ) -> io::Result<()> {
        self.fatal = Some(code);
        self.write(&Record::Error(Error {
            index: None,
            code: error_code,
            message,
        }))
    }

    /// Writes the summary and returns the exit code it reports.
    pub fn finish(mut self) -> io::Result<ExitCode> {
        let exit = match self.fatal {
            Some(code) => code,
            None if self.errors > 0 => ExitCode::ItemErrors,
            None => ExitCode::Ok,
        };
        self.write(&Record::Summary(Summary {
            items: self.ok + self.errors,
            ok: self.ok,
            errors: self.errors,
            exit_code: exit as u8,
        }))?;
        let flushed = self.out.flush();
        self.note_closed(flushed)?;
        Ok(exit)
    }

    fn write(&mut self, record: &Record) -> io::Result<()> {
        if self.closed {
            return Ok(());
        }
        let written = serde_json::to_writer(&mut self.out, record)
            .map_err(io::Error::from)
            .and_then(|()| self.out.write_all(b"\n"));
        self.note_closed(written)
    }

    fn note_closed(&mut self, result: io::Result<()>) -> io::Result<()> {
        match result {
            Err(err) if err.kind() == io::ErrorKind::BrokenPipe => {
                self.closed = true;
                Ok(())
            }
            other => other,
        }
    }
}
