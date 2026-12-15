use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use evm_re::{analyze_bytecode, decode_hex_bytecode, emit::emit_solidity_skeleton};
use evm_store::{AtlasStore, sigs::SigLookup};
use rayon::prelude::*;
use serde::Deserialize;
use serde_json::{Value, json};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::time::Duration;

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
    Disasm {
        /// Hex bytecode string (0x...) or @path/to/file.hex
        bytecode: Option<String>,
        #[arg(long)]
        address: Option<String>,
        #[arg(long)]
        codehash: Option<String>,
        #[arg(long, default_value = "data/atlas.db")]
        db: PathBuf,
        /// Limit printed instructions
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Analyze hex runtime bytecode and print structured JSON report.
    Analyze {
        /// Hex bytecode string (0x...) or @path/to/file.hex
        bytecode: String,
    },
    /// Emit a Solidity-like reverse-engineered skeleton from DB or hex bytecode.
    Emit {
        #[arg(long)]
        bytecode: Option<String>,
        #[arg(long)]
        address: Option<String>,
        #[arg(long)]
        codehash: Option<String>,
        #[arg(long, default_value = "data/atlas.db")]
        db: PathBuf,
        /// Optional path to a redb 4-byte/event signature database (`sigs.redb`)
        #[arg(long, env = "EVM_ATLAS_SIGS_DB")]
        sigs_db: Option<PathBuf>,
    },
    /// Fetch bytecode for one or more mainnet addresses from archive RPC, analyze, and store.
    Fetch {
        /// One or more Ethereum addresses (0x...)
        #[arg(required = true)]
        addresses: Vec<String>,
        #[arg(long, env = "ETH_RPC_URL", default_value = "http://127.0.0.1:8545")]
        rpc: String,
        #[arg(long, default_value = "latest")]
        block: String,
        #[arg(long, default_value = "data/atlas.db")]
        db: PathBuf,
        /// Print full JSON analysis for each contract
        #[arg(long)]
        json: bool,
    },
    /// Bulk-ingest a JSONL dump of {"address": "0x...", "bytecode": "0x...", "block_number": 123} rows.
    IngestJsonl {
        path: PathBuf,
        #[arg(long, default_value = "data/atlas.db")]
        db: PathBuf,
        #[arg(long, default_value = "dataset")]
        source: String,
    },
    /// Re-run evm-re analysis on all stored bytecodes in the DB (useful after upgrading evm-re).
    Reanalyze {
        #[arg(long, default_value = "data/atlas.db")]
        db: PathBuf,
    },
    /// Show library statistics (unique bytecodes, addresses, compression ratio, selectors).
    Stats {
        #[arg(long, default_value = "data/atlas.db")]
        db: PathBuf,
    },
    /// Query stored contracts implementing a 4-byte selector (e.g. 0xa9059cbb).
    QuerySelector {
        selector: String,
        #[arg(long, default_value = "data/atlas.db")]
        db: PathBuf,
        #[arg(long, default_value_t = 25)]
        limit: usize,
    },
}

#[derive(Deserialize)]
struct JsonlRow {
    address: Option<String>,
    bytecode: String,
    block_number: Option<u64>,
    proxy_impl_addr: Option<String>,
}

fn load_bytecode_arg(arg: &str) -> Result<Vec<u8>> {
    let raw_hex = if let Some(path) = arg.strip_prefix('@') {
        std::fs::read_to_string(path).with_context(|| format!("failed to read {path}"))?
    } else {
        arg.to_string()
    };
    decode_hex_bytecode(&raw_hex).context("invalid hex bytecode")
}

fn rpc_call(client: &reqwest::blocking::Client, rpc: &str, method: &str, params: Value) -> Result<Value> {
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    });
    let resp: Value = client
        .post(rpc)
        .json(&body)
        .send()
        .context("RPC request failed")?
        .error_for_status()
        .context("RPC returned HTTP error")?
        .json()
        .context("invalid JSON from RPC")?;
    if let Some(err) = resp.get("error") {
        bail!("RPC error for {method}: {err}");
    }
    resp.get("result")
        .cloned()
        .context("missing JSON-RPC result field")
}

fn parse_block_num(block: &str) -> Option<u64> {
    if let Some(hex_part) = block.strip_prefix("0x") {
        u64::from_str_radix(hex_part, 16).ok()
    } else {
        block.parse::<u64>().ok()
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Command::Disasm {
            bytecode,
            address,
            codehash,
            db,
            limit,
        } => {
            let bytes = if let Some(bc) = bytecode {
                load_bytecode_arg(&bc)?
            } else {
                let store = AtlasStore::open(&db)?;
                let stored = if let Some(addr) = address {
                    store.get_by_address(&addr)?
                } else if let Some(ch) = codehash {
                    store.get_by_codehash(&ch)?
                } else {
                    bail!("provide bytecode, --address, or --codehash");
                };
                stored.context("contract not found in store")?.raw_bytecode
            };
            let (analysis, insns, _) = analyze_bytecode(&bytes);
            if let Some(meta) = &analysis.metadata {
                eprintln!(
                    "; stripped {} bytes of metadata (compiler={:?}, version={:?})",
                    meta.tail_len, meta.compiler, meta.compiler_version
                );
            }
            let iter = insns.iter().take(limit.unwrap_or(usize::MAX));
            for insn in iter {
                println!("{insn}");
            }
        }
        Command::Analyze { bytecode } => {
            let bytes = load_bytecode_arg(&bytecode)?;
            let (analysis, _, _) = analyze_bytecode(&bytes);
            println!("{}", serde_json::to_string_pretty(&analysis)?);
        }
        Command::Emit {
            bytecode,
            address,
            codehash,
            db,
            sigs_db,
        } => {
            let analysis = if let Some(hex_str) = bytecode {
                let bytes = load_bytecode_arg(&hex_str)?;
                analyze_bytecode(&bytes).0
            } else {
                let store = AtlasStore::open(&db)?;
                let stored = if let Some(addr) = address {
                    store.get_by_address(&addr)?
                } else if let Some(ch) = codehash {
                    store.get_by_codehash(&ch)?
                } else {
                    bail!("provide one of --bytecode, --address, or --codehash");
                };
                stored.context("contract not found in store")?.analysis
            };

            let sigs = SigLookup::open_optional(sigs_db.as_deref());
            let sel_list: Vec<String> = analysis
                .dispatch
                .functions
                .iter()
                .map(|f| f.selector.clone())
                .collect();
            let ev_list: Vec<String> = analysis
                .dispatch
                .events
                .iter()
                .map(|e| e.topic0.clone())
                .collect();
            let fn_names = sigs.lookup_functions(&sel_list);
            let ev_names = sigs.lookup_events(&ev_list);

            print!("{}", emit_solidity_skeleton(&analysis, &fn_names, &ev_names));
        }
        Command::Fetch {
            addresses,
            rpc,
            block,
            db,
            json: as_json,
        } => {
            let client = reqwest::blocking::Client::builder()
                .timeout(Duration::from_secs(60))
                .build()?;
            let mut store = AtlasStore::open(&db)?;
            let block_tag = if let Some(n) = parse_block_num(&block) {
                format!("0x{n:x}")
            } else {
                block.clone()
            };
            let block_num_opt = if block_tag == "latest" {
                rpc_call(&client, &rpc, "eth_blockNumber", json!([]))
                    .ok()
                    .and_then(|v| v.as_str().and_then(parse_block_num))
            } else {
                parse_block_num(&block_tag)
            };

            for addr in addresses {
                let code_hex = rpc_call(&client, &rpc, "eth_getCode", json!([addr, block_tag]))?
                    .as_str()
                    .context("eth_getCode result was not a string")?
                    .to_string();
                let bytes = decode_hex_bytecode(&code_hex)?;
                if bytes.is_empty() {
                    eprintln!("{addr}: EOA or empty code at {block_tag}");
                    continue;
                }

                // If EIP-1967/1822 slots are detected, probe the first slot for live impl address.
                let (pre_analysis, _, _) = analyze_bytecode(&bytes);
                let mut proxy_impl = pre_analysis.proxy.static_target.clone();
                if proxy_impl.is_none() && !pre_analysis.proxy.slots_to_probe.is_empty() {
                    for slot in &pre_analysis.proxy.slots_to_probe {
                        if let Ok(val) = rpc_call(
                            &client,
                            &rpc,
                            "eth_getStorageAt",
                            json!([addr, slot, block_tag]),
                        ) && let Some(s) = val.as_str()
                            && s.len() == 66
                            && !s.ends_with("0000000000000000000000000000000000000000")
                        {
                            proxy_impl = Some(format!("0x{}", &s[26..66]));
                            break;
                        }
                    }
                }

                let analysis = store.upsert_bytecode(
                    &bytes,
                    Some(&addr),
                    block_num_opt,
                    "rpc",
                    proxy_impl.as_deref(),
                )?;
                if as_json {
                    println!("{}", serde_json::to_string_pretty(&analysis)?);
                } else {
                    println!(
                        "{} -> codehash={} len={}B insns={} blocks={} funcs={} events={} proxy={:?}{}",
                        addr,
                        &analysis.codehash[..14],
                        analysis.raw_len,
                        analysis.instruction_count,
                        analysis.block_count,
                        analysis.dispatch.functions.len(),
                        analysis.dispatch.events.len(),
                        analysis.proxy.kind,
                        proxy_impl
                            .as_deref()
                            .map(|p| format!(" impl={p}"))
                            .unwrap_or_default()
                    );
                }
            }
        }
        Command::IngestJsonl { path, db, source } => {
            let mut store = AtlasStore::open(&db)?;
            let file = File::open(&path).with_context(|| format!("failed to open {}", path.display()))?;
            let reader = BufReader::new(file);
            let mut batch: Vec<(JsonlRow, Vec<u8>)> = Vec::new();
            let mut count = 0u64;
            let mut skipped = 0u64;

            let flush_batch = |store: &mut AtlasStore, batch: &mut Vec<(JsonlRow, Vec<u8>)>| -> Result<u64> {
                if batch.is_empty() {
                    return Ok(0);
                }
                // Parallelize EVM reverse-engineering + zstd compression across all CPU cores
                let analyzed: Vec<_> = batch
                    .par_iter()
                    .map(|(row, bytes)| {
                        let (analysis, _, _) = analyze_bytecode(bytes);
                        let compressed = zstd::stream::encode_all(bytes.as_slice(), 3)
                            .expect("zstd encode failed");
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
            println!(
                "Ingested {count} rows ({skipped} empty skipped). Store now has {} unique bytecodes across {} addresses.",
                st.unique_bytecodes, st.total_addresses
            );
        }
        Command::Reanalyze { db } => {
            let mut store = AtlasStore::open(&db)?;
            let hashes = store.list_codehashes()?;
            println!(
                "Re-analyzing {} unique bytecodes in {} across {} threads...",
                hashes.len(),
                db.display(),
                rayon::current_num_threads()
            );
            for chunk in hashes.chunks(1024) {
                let mut raw_items = Vec::with_capacity(chunk.len());
                for ch in chunk {
                    if let Some(stored) = store.get_by_codehash(ch)? {
                        raw_items.push(stored.raw_bytecode);
                    }
                }
                let analyzed: Vec<_> = raw_items
                    .par_iter()
                    .map(|bytes| {
                        let (analysis, _, _) = analyze_bytecode(bytes);
                        let compressed = zstd::stream::encode_all(bytes.as_slice(), 3)
                            .expect("zstd encode failed");
                        (analysis, compressed)
                    })
                    .collect();
                for (analysis, compressed) in analyzed {
                    store.upsert_preanalyzed(&analysis, &compressed, None, None, "reanalyze", None)?;
                }
            }
            let st_after = store.stats()?;
            println!(
                "Done. {} bytecodes -> {} selector rows ({} unique), {} event rows.",
                st_after.unique_bytecodes,
                st_after.total_selector_rows,
                st_after.unique_selectors,
                st_after.total_event_rows
            );
        }
        Command::Stats { db } => {
            let store = AtlasStore::open(&db)?;
            let st = store.stats()?;
            println!("{}", serde_json::to_string_pretty(&st)?);
        }
        Command::QuerySelector {
            selector,
            db,
            limit,
        } => {
            let store = AtlasStore::open(&db)?;
            let rows = store.find_by_selector(&selector, limit)?;
            for (ch, addr) in rows {
                println!("{ch}\t{addr}");
            }
        }
    }
    Ok(())
}
