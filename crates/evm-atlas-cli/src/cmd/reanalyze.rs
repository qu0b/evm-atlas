use crate::util::print;
use anyhow::Result;
use evm_re::{ContractAnalysis, analyze_bytecode};
use evm_store::{AtlasStore, BytecodeRow, UpsertBatch};
use rayon::prelude::*;
use std::path::PathBuf;

/// Stored bytecodes per page and write transaction.
const PAGE: usize = 1024;

#[derive(clap::Args)]
pub struct Args {
    #[arg(long, default_value = "data/atlas.db")]
    pub db: PathBuf,
}

/// Re-analyzes every stored bytecode from its compressed blob, page by page in codehash order.
/// Old `analysis_json` is never read, so rows with stale or corrupt JSON are rewritten too, and
/// the stored blob is passed back unchanged instead of being re-compressed.
pub fn run(args: Args) -> Result<()> {
    // `open` would create a missing catalog, and add tables to a database that is not one.
    AtlasStore::open_existing(&args.db)?;
    let mut store = AtlasStore::open(&args.db)?;
    print(&format!(
        "Re-analyzing {} unique bytecodes in {} across {} threads...\n",
        store.stats()?.unique_bytecodes,
        args.db.display(),
        rayon::current_num_threads()
    ))?;
    let mut cursor: Option<String> = None;
    loop {
        let page = store.bytecode_page(cursor.as_deref(), PAGE)?;
        let Some(last) = page.last() else { break };
        cursor = Some(last.codehash.clone());
        let analyses: Vec<ContractAnalysis> = page
            .par_iter()
            .map(|blob| Ok(analyze_bytecode(&blob.decode()?).0))
            .collect::<Result<_>>()?;
        let bytecodes = page
            .par_iter()
            .zip(&analyses)
            .map(|(blob, analysis)| BytecodeRow::new(analysis, &blob.bytecode_zstd))
            .collect::<Result<_>>()?;
        store.upsert_batch(&UpsertBatch {
            bytecodes,
            ..Default::default()
        })?;
    }
    let st_after = store.stats()?;
    print(&format!(
        "Done. {} bytecodes -> {} selector rows ({} unique), {} event rows.\n",
        st_after.unique_bytecodes,
        st_after.total_selector_rows,
        st_after.unique_selectors,
        st_after.total_event_rows
    ))
}
