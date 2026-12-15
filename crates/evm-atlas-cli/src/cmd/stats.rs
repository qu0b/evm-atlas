use anyhow::Result;
use evm_store::AtlasStore;
use std::path::PathBuf;

#[derive(clap::Args)]
pub struct Args {
    #[arg(long, default_value = "data/atlas.db")]
    pub db: PathBuf,
}

pub fn run(args: Args) -> Result<()> {
    let store = AtlasStore::open(&args.db)?;
    let st = store.stats()?;
    println!("{}", serde_json::to_string_pretty(&st)?);
    Ok(())
}
