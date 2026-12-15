use crate::util::load_bytecode_arg;
use anyhow::{Context, Result, bail};
use evm_re::analyze_bytecode;
use evm_store::AtlasStore;
use std::path::PathBuf;

#[derive(clap::Args)]
pub struct Args {
    /// Hex bytecode string (0x...) or @path/to/file.hex
    pub bytecode: Option<String>,
    #[arg(long)]
    pub address: Option<String>,
    #[arg(long)]
    pub codehash: Option<String>,
    #[arg(long, default_value = "data/atlas.db")]
    pub db: PathBuf,
    /// Limit printed instructions
    #[arg(long)]
    pub limit: Option<usize>,
}

pub fn run(args: Args) -> Result<()> {
    let bytes = if let Some(bc) = args.bytecode {
        load_bytecode_arg(&bc)?
    } else {
        let store = AtlasStore::open(&args.db)?;
        let stored = if let Some(addr) = args.address {
            store.get_by_address(&addr)?
        } else if let Some(ch) = args.codehash {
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
    let iter = insns.iter().take(args.limit.unwrap_or(usize::MAX));
    for insn in iter {
        println!("{insn}");
    }
    Ok(())
}
