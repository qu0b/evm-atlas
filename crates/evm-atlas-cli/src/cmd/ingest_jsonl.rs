use crate::util::{parse_block_num, print};
use anyhow::{Context, Result, ensure};
use evm_re::{analyze_bytecode, decode_hex_bytecode, keccak256_hex};
use evm_store::{AtlasStore, normalize_hex_lower};
use rayon::prelude::*;
use serde::de::Error;
use serde::{Deserialize, Deserializer};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;

#[derive(clap::Args)]
pub struct Args {
    /// One JSON object in each line: `bytecode`, and optionally `address`, `block_number`,
    /// `proxy_impl_addr`, `codehash`, and `chain_id`. The last two are compared with the bytecode and
    /// --chain-id, and the first row that does not fit ends the run.
    pub path: PathBuf,
    #[arg(long, default_value = "data/atlas.db")]
    pub db: PathBuf,
    #[arg(long, default_value = "dataset")]
    pub source: String,
    /// Chain that the addresses are on. A database holds one chain
    #[arg(long, default_value_t = 1)]
    pub chain_id: u64,
}

#[derive(Deserialize)]
struct JsonlRow {
    address: Option<String>,
    bytecode: String,
    #[serde(default, deserialize_with = "integer")]
    block_number: Option<u64>,
    proxy_impl_addr: Option<String>,
    // Not needed, but if a dump has them, they have to agree with the rest.
    codehash: Option<String>,
    #[serde(default, deserialize_with = "integer")]
    chain_id: Option<u64>,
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

/// Parse a row, and refuse one that contradicts itself or is about another chain: the code would be
/// stored as that of a contract which has another one. `None` if there is no code.
fn read_row(json: &str, chain_id: u64) -> Result<Option<(JsonlRow, Vec<u8>)>> {
    let row: JsonlRow = serde_json::from_str(json)?;
    let bytes = decode_hex_bytecode(&row.bytecode)?;
    if bytes.is_empty() {
        return Ok(None);
    }
    let chain = row.chain_id.unwrap_or(chain_id);
    ensure!(
        chain == chain_id,
        "the row is about chain {chain}, not chain {chain_id}; use --chain-id and a database for each chain"
    );
    if let Some(stated) = &row.codehash {
        let actual = keccak256_hex(&bytes);
        ensure!(
            normalize_hex_lower(stated) == actual,
            "the row states the codehash {stated:?}, but its bytecode hashes to {actual}"
        );
    }
    Ok(Some((row, bytes)))
}

pub fn run(args: Args) -> Result<()> {
    // Before the catalog, which would be created for a wrong path.
    let file = File::open(&args.path)
        .with_context(|| format!("failed to open {}", args.path.display()))?;
    let mut store = AtlasStore::open(&args.db)?.on_chain(args.chain_id)?;
    let reader = BufReader::new(file);
    let mut batch: Vec<(usize, JsonlRow, Vec<u8>)> = Vec::new();
    let mut count = 0u64;
    let mut skipped = 0u64;
    let source = args.source;

    let flush_batch =
        |store: &mut AtlasStore, batch: &mut Vec<(usize, JsonlRow, Vec<u8>)>| -> Result<u64> {
            if batch.is_empty() {
                return Ok(0);
            }
            // Parallelize EVM reverse-engineering + zstd compression across all CPU cores
            let analyzed: Vec<_> = batch
                .par_iter()
                .map(|(number, row, bytes)| {
                    let (analysis, _, _) = analyze_bytecode(bytes);
                    let compressed =
                        zstd::stream::encode_all(bytes.as_slice(), 3).expect("zstd encode failed");
                    (number, row, analysis, compressed)
                })
                .collect();
            let n = analyzed.len() as u64;
            for (number, row, analysis, compressed) in analyzed {
                store
                    .upsert_preanalyzed(
                        &analysis,
                        &compressed,
                        row.address.as_deref(),
                        row.block_number,
                        &source,
                        row.proxy_impl_addr.as_deref(),
                    )
                    .with_context(|| format!("failed to store the row on line {number}"))?;
            }
            batch.clear();
            Ok(n)
        };

    for (index, line) in reader.lines().enumerate() {
        let context = || format!("invalid row on line {}", index + 1);
        let line = line.with_context(context)?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((row, bytes)) = read_row(trimmed, args.chain_id).with_context(context)? else {
            skipped += 1;
            continue;
        };
        batch.push((index + 1, row, bytes));
        if batch.len() >= 1024 {
            count += flush_batch(&mut store, &mut batch)?;
        }
    }
    count += flush_batch(&mut store, &mut batch)?;
    let st = store.stats()?;
    print(&format!(
        "Ingested {count} rows ({skipped} empty skipped). Store now has {} unique bytecodes across {} addresses.\n",
        st.unique_bytecodes, st.total_addresses
    ))
}
