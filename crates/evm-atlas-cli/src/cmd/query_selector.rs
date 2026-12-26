use crate::util::normalize_selector;
use anyhow::Result;
use evm_store::AtlasStore;
use std::path::PathBuf;

#[derive(clap::Args)]
pub struct Args {
    pub selector: String,
    #[arg(long, default_value = "data/atlas.db")]
    pub db: PathBuf,
    #[arg(long, default_value_t = 25)]
    pub limit: usize,
}

pub fn run(args: Args) -> Result<()> {
    let selector = normalize_selector(&args.selector)?;
    let store = AtlasStore::open_existing_or_empty(&args.db)?;
    let rows = store.find_by_selector(&selector, args.limit)?;
    for (ch, addr) in rows {
        println!("{ch}\t{addr}");
    }
    Ok(())
}
