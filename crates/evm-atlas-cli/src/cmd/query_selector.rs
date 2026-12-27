use crate::util::{normalize_selector, print, print_err};
use anyhow::Result;
use evm_store::AtlasStore;
use std::path::PathBuf;

#[derive(clap::Args)]
pub struct Args {
    pub selector: String,
    #[arg(long, default_value = "data/atlas.db")]
    pub db: PathBuf,
    /// List at most this many contracts
    #[arg(long, default_value_t = 25)]
    pub limit: usize,
}

pub fn run(args: Args) -> Result<()> {
    let selector = normalize_selector(&args.selector)?;
    let store = AtlasStore::open_existing_or_empty(&args.db)?;
    // One more than asked for shows whether the list is complete.
    let rows = store.find_by_selector(&selector, args.limit.saturating_add(1))?;
    if rows.len() > args.limit {
        print_err(format_args!(
            "warning: more than {} contracts have {selector}, the others are not listed; \
             use a larger --limit",
            args.limit
        ));
    }
    let lines = rows.iter().take(args.limit);
    print(
        &lines
            .map(|(codehash, address)| format!("{codehash}\t{address}\n"))
            .collect::<String>(),
    )
}
