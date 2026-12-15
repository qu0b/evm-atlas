use crate::util::load_bytecode_arg;
use anyhow::{Context, Result, bail};
use evm_re::{analyze_bytecode, emit::emit_solidity_skeleton};
use evm_store::{AtlasStore, sigs::SigLookup};
use std::path::PathBuf;

#[derive(clap::Args)]
pub struct Args {
    #[arg(long)]
    pub bytecode: Option<String>,
    #[arg(long)]
    pub address: Option<String>,
    #[arg(long)]
    pub codehash: Option<String>,
    #[arg(long, default_value = "data/atlas.db")]
    pub db: PathBuf,
    /// Optional path to a redb 4-byte/event signature database (`sigs.redb`)
    #[arg(long, env = "EVM_ATLAS_SIGS_DB")]
    pub sigs_db: Option<PathBuf>,
}

pub fn run(args: Args) -> Result<()> {
    let analysis = if let Some(hex_str) = args.bytecode {
        let bytes = load_bytecode_arg(&hex_str)?;
        analyze_bytecode(&bytes).0
    } else {
        let store = AtlasStore::open(&args.db)?;
        let stored = if let Some(addr) = args.address {
            store.get_by_address(&addr)?
        } else if let Some(ch) = args.codehash {
            store.get_by_codehash(&ch)?
        } else {
            bail!("provide one of --bytecode, --address, or --codehash");
        };
        stored.context("contract not found in store")?.analysis
    };

    let sigs = SigLookup::open_optional(args.sigs_db.as_deref());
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

    print!(
        "{}",
        emit_solidity_skeleton(&analysis, &fn_names, &ev_names)
    );
    Ok(())
}
