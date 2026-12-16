use anyhow::{Context, Result, anyhow};
use evm_re::{ContractAnalysis, analyze_bytecode, decode_hex_bytecode, keccak256_hex};
use evm_store::{AddressRow, AtlasStore, BytecodeRow, UpsertBatch};
use rayon::prelude::*;
use serde::Deserialize;
use std::collections::HashSet;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::sync::mpsc;

/// Rows per write transaction.
const BATCH_ROWS: usize = 4096;

#[derive(clap::Args)]
pub struct Args {
    pub path: PathBuf,
    #[arg(long, default_value = "data/atlas.db")]
    pub db: PathBuf,
    #[arg(long, default_value = "dataset")]
    pub source: String,
}

#[derive(Deserialize)]
struct JsonlRow {
    address: Option<String>,
    bytecode: String,
    block_number: Option<u64>,
    proxy_impl_addr: Option<String>,
}

/// One batch, ready to write: newly analyzed bytecodes and every row's address link.
struct Analyzed {
    bytecodes: Vec<(ContractAnalysis, Vec<u8>)>,
    links: Vec<(JsonlRow, String)>,
}

/// Reads and analyzes batches on this thread (analysis fans out over rayon) while a writer
/// thread commits the previous batch, one transaction per batch.
pub fn run(args: Args) -> Result<()> {
    // The reader connection only checks which codehashes are already stored.
    let reader = AtlasStore::open(&args.db)?;
    let mut writer = AtlasStore::open(&args.db)?;
    let file = File::open(&args.path)
        .with_context(|| format!("failed to open {}", args.path.display()))?;
    let source = args.source.as_str();

    let (tx, rx) = mpsc::sync_channel::<Analyzed>(1);
    let (produced, written) = std::thread::scope(|s| {
        let writer = s.spawn(move || -> Result<()> {
            for batch in rx {
                write(&mut writer, &batch, source)?;
            }
            Ok(())
        });
        let produced = produce(&reader, BufReader::new(file), &tx);
        drop(tx);
        let written = writer
            .join()
            .unwrap_or_else(|_| Err(anyhow!("ingest writer thread panicked")));
        (produced, written)
    });
    // A writer failure also stops the producer; report the writer's error.
    written?;
    let (rows, analyzed, skipped) = produced?;

    let st = reader.stats()?;
    println!(
        "Ingested {rows} rows ({skipped} empty skipped), {analyzed} newly analyzed bytecodes. Store now has {} unique bytecodes across {} addresses.",
        st.unique_bytecodes, st.total_addresses
    );
    Ok(())
}

/// Returns (rows, newly analyzed bytecodes, empty rows skipped).
fn produce(
    store: &AtlasStore,
    input: impl BufRead,
    tx: &mpsc::SyncSender<Analyzed>,
) -> Result<(u64, u64, u64)> {
    // Codehashes analyzed earlier in this run, which may not be committed yet.
    let mut scheduled = HashSet::new();
    let mut batch: Vec<(JsonlRow, Vec<u8>)> = Vec::with_capacity(BATCH_ROWS);
    let (mut rows, mut analyzed, mut skipped) = (0u64, 0u64, 0u64);
    let mut send = |batch: &mut Vec<(JsonlRow, Vec<u8>)>| -> Result<()> {
        if batch.is_empty() {
            return Ok(());
        }
        let ready = analyze_batch(store, std::mem::take(batch), &mut scheduled)?;
        rows += ready.links.len() as u64;
        analyzed += ready.bytecodes.len() as u64;
        tx.send(ready).map_err(|_| anyhow!("ingest writer stopped"))
    };
    for (lineno, line) in input.lines().enumerate() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let row: JsonlRow = serde_json::from_str(trimmed)
            .with_context(|| format!("invalid JSONL row on line {}", lineno + 1))?;
        let bytes = decode_hex_bytecode(&row.bytecode)
            .with_context(|| format!("invalid bytecode hex on line {}", lineno + 1))?;
        if bytes.is_empty() {
            skipped += 1;
            continue;
        }
        batch.push((row, bytes));
        if batch.len() >= BATCH_ROWS {
            send(&mut batch)?;
        }
    }
    send(&mut batch)?;
    Ok((rows, analyzed, skipped))
}

/// Analyzes each codehash at most once per run, and only if the store does not have it yet.
fn analyze_batch(
    store: &AtlasStore,
    batch: Vec<(JsonlRow, Vec<u8>)>,
    scheduled: &mut HashSet<String>,
) -> Result<Analyzed> {
    let codehashes: Vec<String> = batch
        .par_iter()
        .map(|(_, bytes)| keccak256_hex(bytes))
        .collect();
    let known = store.known_codehashes(&codehashes)?;
    let new: Vec<&[u8]> = batch
        .iter()
        .zip(&codehashes)
        .filter(|(_, ch)| !known.contains(*ch) && scheduled.insert((*ch).clone()))
        .map(|((_, bytes), _)| bytes.as_slice())
        .collect();
    let bytecodes = new
        .par_iter()
        .map(|bytes| {
            let (analysis, _, _) = analyze_bytecode(bytes);
            let compressed = zstd::stream::encode_all(*bytes, 3)
                .context("zstd compression of runtime bytecode failed")?;
            Ok((analysis, compressed))
        })
        .collect::<Result<_>>()?;
    let links = batch
        .into_iter()
        .map(|(row, _)| row)
        .zip(codehashes)
        .collect();
    Ok(Analyzed { bytecodes, links })
}

fn write(store: &mut AtlasStore, batch: &Analyzed, source: &str) -> Result<()> {
    store.upsert_batch(&UpsertBatch {
        bytecodes: batch
            .bytecodes
            .par_iter()
            .map(|(analysis, compressed)| BytecodeRow::new(analysis, compressed))
            .collect::<Result<_>>()?,
        ground_truth: Vec::new(),
        addresses: batch
            .links
            .iter()
            .filter_map(|(row, codehash)| {
                Some(AddressRow {
                    address: row.address.as_deref()?,
                    codehash,
                    block_number: row.block_number,
                    source,
                    proxy_impl_addr: row.proxy_impl_addr.as_deref(),
                })
            })
            .collect(),
    })
}
