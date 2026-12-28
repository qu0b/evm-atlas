use crate::api::v1::{self, ErrorCode, ExitCode, Record, Stream};
use crate::cmd::{Format, fail};
use crate::lines;
use crate::util::{parse_block_num, print};
use anyhow::{Context, Result, bail, ensure};
use evm_re::{ContractAnalysis, analyze_bytecode, decode_hex_bytecode, keccak256_hex};
use evm_store::contracts::{DecompilationEntry, VerifiedEntry};
use evm_store::{AtlasStore, normalize_hex_lower};
use serde::de::Error;
use serde::{Deserialize, Deserializer};
use std::path::PathBuf;

#[derive(clap::Args)]
pub struct Args {
    /// A file, or `-` for stdin, with one JSON object in each line: `bytecode`, and optionally `address`, `block_number`,
    /// `proxy_impl_addr`, `codehash`, and `chain_id`. The last two are compared with the bytecode and
    /// --chain-id. `verified` and `decompilations` are what is known about this bytecode, with the
    /// fields that `export` prints. A row with only these and the `codehash` adds them to a contract
    /// that the catalog has. The first row that does not fit ends the run, those before it are stored.
    pub path: PathBuf,
    #[arg(long, default_value = "data/atlas.db")]
    pub db: PathBuf,
    #[arg(long, default_value = "dataset")]
    pub source: String,
    /// Chain that the addresses are on. A database holds one chain
    #[arg(long, default_value_t = 1)]
    pub chain_id: u64,
    /// With `ndjson`, each row gets a record, and one that does not fit does not end the run
    #[arg(long, value_enum, default_value_t = Format::Human)]
    pub format: Format,
}

#[derive(Deserialize)]
struct JsonlRow {
    address: Option<String>,
    bytecode: Option<String>,
    #[serde(default, deserialize_with = "integer")]
    block_number: Option<u64>,
    proxy_impl_addr: Option<String>,
    // Not needed with a bytecode, but if a dump has them, they have to agree with the rest.
    codehash: Option<String>,
    #[serde(default, deserialize_with = "integer")]
    chain_id: Option<u64>,
    verified: Option<v1::Verified>,
    decompilations: Option<Vec<v1::Decompilation>>,
}

/// A number, also as text: BigQuery exports every integer like that.
fn integer<'de, D: Deserializer<'de>>(value: D) -> std::result::Result<Option<u64>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged, expecting = "expected a whole number")]
    enum Integer {
        Number(u64),
        Text(String),
    }
    match Option::deserialize(value)? {
        None => Ok(None),
        Some(Integer::Number(number)) => Ok(Some(number)),
        Some(Integer::Text(text)) => parse_block_num(&text)
            .map(Some)
            .ok_or_else(|| D::Error::custom(format!("{text:?} is not a whole number"))),
    }
}

/// A row that fits together.
struct Row {
    codehash: String,
    /// `None` if the catalog has the contract already.
    code: Option<Vec<u8>>,
    address: Option<String>,
    block_number: Option<u64>,
    proxy_impl_addr: Option<String>,
    verified: Option<VerifiedEntry>,
    decompilations: Vec<DecompilationEntry>,
}

/// Parse a row, and refuse one that contradicts itself or is about another chain: the code would be
/// stored as that of a contract which has another one. `None` if there is no code.
fn read_row(json: &[u8], chain_id: u64) -> Result<Option<Row>> {
    let row: JsonlRow = serde_json::from_slice(json)?;
    let code = row
        .bytecode
        .as_deref()
        .map(decode_hex_bytecode)
        .transpose()?;
    if code.as_ref().is_some_and(Vec::is_empty) {
        return Ok(None);
    }
    let chain = row.chain_id.unwrap_or(chain_id);
    ensure!(
        chain == chain_id,
        "the row is about chain {chain}, not chain {chain_id}; use --chain-id and a database for each chain"
    );
    let verified = row.verified.map(verified_entry);
    let decompilations: Vec<_> = row
        .decompilations
        .into_iter()
        .flatten()
        .map(decompilation_entry)
        .collect();
    let codehash = match &code {
        Some(code) => keccak256_hex(code),
        None => {
            let knows = verified.is_some() || !decompilations.is_empty();
            // The hash is all that such a row says about the code, and nobody can check it for an address.
            ensure!(knows && row.address.is_none(), "missing field `bytecode`");
            normalize_hex_lower(
                row.codehash
                    .as_deref()
                    .context("missing field `bytecode`")?,
            )
        }
    };
    if let Some(stated) = &row.codehash {
        ensure!(
            normalize_hex_lower(stated) == codehash,
            "the row states the codehash {stated:?}, but its bytecode hashes to {codehash}"
        );
    }
    // Now, because nothing of a row is stored if a part of it does not fit.
    verified.iter().try_for_each(VerifiedEntry::check)?;
    decompilations
        .iter()
        .try_for_each(DecompilationEntry::check)?;
    Ok(Some(Row {
        codehash,
        code,
        address: row.address,
        block_number: row.block_number,
        proxy_impl_addr: row.proxy_impl_addr,
        verified,
        decompilations,
    }))
}

fn verified_entry(verified: v1::Verified) -> VerifiedEntry {
    VerifiedEntry {
        provider: verified.provider,
        contract_name: verified.contract_name,
        compiler: verified.compiler,
        compiler_version: verified.compiler_version,
        match_type: verified.match_type,
        abi_json: verified.abi_json,
        sources_json: verified.sources_json,
    }
}

fn decompilation_entry(entry: v1::Decompilation) -> DecompilationEntry {
    DecompilationEntry {
        pass_name: entry.pass_name,
        model: entry.model,
        source_code: entry.source_code,
        reasoning_effort: entry.reasoning_effort,
        summary_json: entry.summary_json,
        prompt_tokens: entry.prompt_tokens,
        completion_tokens: entry.completion_tokens,
        elapsed_ms: entry.elapsed_ms,
    }
}

/// The analysis and the compressed code, `None` if the catalog has the contract already.
type Analyzed = Option<(ContractAnalysis, Vec<u8>)>;

/// What became of a row.
#[derive(Default)]
struct Done {
    codehash: Option<String>,
    verified: Option<bool>,
    decompilations: usize,
}

fn store_row(
    store: &mut AtlasStore,
    row: &Row,
    analyzed: Option<&(ContractAnalysis, Vec<u8>)>,
    source: &str,
) -> Result<Done> {
    if let Some((analysis, compressed)) = analyzed {
        store.upsert_preanalyzed(
            analysis,
            compressed,
            row.address.as_deref(),
            row.block_number,
            source,
            row.proxy_impl_addr.as_deref(),
        )?;
    }
    let verified = match &row.verified {
        Some(verified) => Some(store.put_verified(&row.codehash, verified)?),
        None => None,
    };
    for entry in &row.decompilations {
        store.put_decompilation(&row.codehash, entry)?;
    }
    Ok(Done {
        codehash: Some(row.codehash.clone()),
        verified,
        decompilations: row.decompilations.len(),
    })
}

/// A row that is ready to be stored, `None` if it has no code. The engine fails this row, not the whole run.
fn prepare(json: &[u8], chain_id: u64) -> Result<Option<(Row, Analyzed)>> {
    let prepared = std::panic::catch_unwind(|| {
        let Some(row) = read_row(json, chain_id)? else {
            return Ok(None);
        };
        let analyzed = row.code.as_deref().map(|code| {
            let compressed = zstd::stream::encode_all(code, 3).expect("zstd encode failed");
            (analyze_bytecode(code).0, compressed)
        });
        Ok(Some((row, analyzed)))
    });
    prepared.unwrap_or_else(|_| bail!("the analysis panicked"))
}

/// Stores the rows of a file, and tells `each` about them in their order. An error of `each` ends it.
fn ingest(args: &Args, mut each: impl FnMut(Result<Done>) -> Result<()>) -> Result<AtlasStore> {
    let chain_id = args.chain_id;
    let mut store = AtlasStore::open(&args.db)?.on_chain(chain_id)?;
    let path = args.path.display();
    let reader = lines::open(&args.path).with_context(|| format!("failed to open {path}"))?;
    // Only this thread writes, so the rows are stored in their order.
    let rows = lines::on_all_cores(reader, move |line| {
        (line.number, prepare(&line.text, chain_id))
    });
    // A thread that is gone without a message must not look like the end of the input.
    while let Some(row) = rows
        .recv()
        .expect("the input has an end")
        .with_context(|| format!("failed to read {path}"))?
    {
        let (number, row) = row.recv().expect("each line gets an answer");
        let done = row.and_then(|row| match row {
            Some((row, analyzed)) => store_row(&mut store, &row, analyzed.as_ref(), &args.source),
            None => Ok(Done::default()),
        });
        each(done.map_err(|err| {
            let what = match AtlasStore::is_fault_of_database(&err) {
                true => "failed to store the row on line",
                false => "invalid row on line",
            };
            err.context(format!("{what} {number}"))
        }))?;
    }
    Ok(store)
}

pub fn run(args: Args) -> Result<ExitCode> {
    match args.format {
        Format::Human => run_for_people(&args),
        Format::Ndjson => run_for_programs(&args),
    }
}

fn run_for_people(args: &Args) -> Result<ExitCode> {
    let (mut count, mut skipped, mut verified, mut kept, mut decompilations) =
        (0u64, 0u64, 0u64, 0u64, 0);
    let store = ingest(args, |done| {
        let done = done?;
        match done.codehash {
            Some(_) => count += 1,
            None => skipped += 1,
        }
        verified += u64::from(done.verified == Some(true));
        kept += u64::from(done.verified == Some(false));
        decompilations += done.decompilations;
        Ok(())
    })?;
    let st = store.stats()?;
    let mut about = String::new();
    if verified + kept > 0 {
        about +=
            &format!(" Stored {verified} verified sources, and left {kept} out for better ones.");
    }
    if decompilations > 0 {
        about += &format!(" Stored {decompilations} decompilations.");
    }
    print(&format!(
        "Ingested {count} rows ({skipped} empty skipped).{about} Store now has {} unique bytecodes across {} addresses.\n",
        st.unique_bytecodes, st.total_addresses
    ))?;
    Ok(ExitCode::Ok)
}

fn run_for_programs(args: &Args) -> Result<ExitCode> {
    let mut stream = Stream::start(std::io::stdout().lock(), "ingest-jsonl")?;
    let mut index = 0;
    let done = ingest(args, |done| {
        let record = match done {
            Ok(done) => Record::Ingested(v1::Ingested {
                index,
                codehash: done.codehash,
                verified: done.verified,
            }),
            // A full disk or a lock is not the fault of this row, and the next one has the same trouble.
            Err(err) if AtlasStore::is_fault_of_database(&err) => return Err(err),
            Err(err) => Record::Error(v1::Error {
                index: Some(index),
                code: ErrorCode::InvalidRow,
                message: format!("{err:#}"),
            }),
        };
        index += 1;
        // The rows are stored whether somebody reads this or not.
        Ok(stream.emit(record)?)
    });
    match done {
        Ok(_) => Ok(stream.finish()?),
        Err(err) => fail(stream, ExitCode::Fatal, ErrorCode::Io, format!("{err:#}")),
    }
}
