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
    let store = AtlasStore::open(&args.db)?;
    let rows = store.find_by_selector(&args.selector, args.limit)?;
    for (ch, addr) in rows {
        println!("{ch}\t{addr}");
    }
    Ok(())
}
