use crate::util::print;
use anyhow::{Context, Result};
use evm_re::{analyze_bytecode, decode_hex_bytecode};
use evm_store::AtlasStore;
use rayon::prelude::*;
use serde::Deserialize;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;

#[derive(clap::Args)]
pub struct Args {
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
    block_number: Option<u64>,
    proxy_impl_addr: Option<String>,
}

pub fn run(args: Args) -> Result<()> {
    let mut store = AtlasStore::open(&args.db)?.on_chain(args.chain_id)?;
    let file = File::open(&args.path)
        .with_context(|| format!("failed to open {}", args.path.display()))?;
    let reader = BufReader::new(file);
    let mut batch: Vec<(JsonlRow, Vec<u8>)> = Vec::new();
    let mut count = 0u64;
    let mut skipped = 0u64;
    let source = args.source;

    let flush_batch =
        |store: &mut AtlasStore, batch: &mut Vec<(JsonlRow, Vec<u8>)>| -> Result<u64> {
            if batch.is_empty() {
                return Ok(0);
            }
            // Parallelize EVM reverse-engineering + zstd compression across all CPU cores
            let analyzed: Vec<_> = batch
                .par_iter()
                .map(|(row, bytes)| {
                    let (analysis, _, _) = analyze_bytecode(bytes);
                    let compressed =
                        zstd::stream::encode_all(bytes.as_slice(), 3).expect("zstd encode failed");
                    (row, analysis, compressed)
                })
                .collect();
            let n = analyzed.len() as u64;
            for (row, analysis, compressed) in analyzed {
                store.upsert_preanalyzed(
                    &analysis,
                    &compressed,
                    row.address.as_deref(),
                    row.block_number,
                    &source,
                    row.proxy_impl_addr.as_deref(),
                )?;
            }
            batch.clear();
            Ok(n)
        };

    for line in reader.lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let row: JsonlRow = serde_json::from_str(trimmed)?;
        let bytes = decode_hex_bytecode(&row.bytecode)?;
        if bytes.is_empty() {
            skipped += 1;
            continue;
        }
        batch.push((row, bytes));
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
