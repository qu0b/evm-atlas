use crate::util::{parse_block_num, rpc_call};
use anyhow::{Context, Result};
use evm_re::{analyze_bytecode, decode_hex_bytecode};
use evm_store::AtlasStore;
use serde_json::json;
use std::path::PathBuf;
use std::time::Duration;

#[derive(clap::Args)]
pub struct Args {
    /// One or more Ethereum addresses (0x...)
    #[arg(required = true)]
    pub addresses: Vec<String>,
    #[arg(long, env = "ETH_RPC_URL", default_value = "http://127.0.0.1:8545")]
    pub rpc: String,
    #[arg(long, default_value = "latest")]
    pub block: String,
    #[arg(long, default_value = "data/atlas.db")]
    pub db: PathBuf,
    /// Print full JSON analysis for each contract
    #[arg(long)]
    pub json: bool,
}

pub fn run(args: Args) -> Result<()> {
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(60))
        .build()?;
    let mut store = AtlasStore::open(&args.db)?;
    let block_tag = if let Some(n) = parse_block_num(&args.block) {
        format!("0x{n:x}")
    } else {
        args.block.clone()
    };
    let block_num_opt = if block_tag == "latest" {
        rpc_call(&client, &args.rpc, "eth_blockNumber", json!([]))
            .ok()
            .and_then(|v| v.as_str().and_then(parse_block_num))
    } else {
        parse_block_num(&block_tag)
    };

    for addr in args.addresses {
        let code_hex = rpc_call(&client, &args.rpc, "eth_getCode", json!([addr, block_tag]))?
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
                    &args.rpc,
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
        if args.json {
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
    Ok(())
}
