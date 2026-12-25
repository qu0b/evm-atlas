use anyhow::Result;
use evm_store::AtlasStore;
use std::io::{self, Write};
use std::path::PathBuf;

#[derive(clap::Args)]
pub struct Args {
    #[arg(long, default_value = "data/atlas.db")]
    pub db: PathBuf,
    /// Print a concise human-readable summary instead of JSON
    #[arg(long, default_value_t = false)]
    pub summary: bool,
}

pub fn run(args: Args) -> Result<()> {
    let store = AtlasStore::open_existing_or_empty(&args.db)?;
    let st = store.stats()?;
    let output = if args.summary {
        format!(
            "evm-atlas store summary\n\
             unique_bytecodes: {}\n\
             total_addresses: {}\n\
             total_selector_rows: {}\n\
             unique_selectors: {}\n\
             total_event_rows: {}\n\
             verified_ground_truth_count: {}\n\
             raw_bytecode_bytes: {}\n\
             compressed_bytecode_bytes: {}\n",
            st.unique_bytecodes,
            st.total_addresses,
            st.total_selector_rows,
            st.unique_selectors,
            st.total_event_rows,
            st.verified_ground_truth_count,
            st.raw_bytecode_bytes,
            st.compressed_bytecode_bytes,
        )
    } else {
        format!("{}\n", serde_json::to_string_pretty(&st)?)
    };

    let stdout = io::stdout();
    let mut out = stdout.lock();
    if let Err(err) = out.write_all(output.as_bytes()).and_then(|()| out.flush()) {
        if err.kind() == io::ErrorKind::BrokenPipe {
            return Ok(());
        }
        return Err(err.into());
    }
    Ok(())
}
