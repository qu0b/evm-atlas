use crate::util::print;
use anyhow::Result;
use evm_re::analyze_bytecode;
use evm_re::pipeline::Pipeline;
use evm_store::AtlasStore;
use rayon::prelude::*;
use std::path::PathBuf;

#[derive(clap::Args)]
pub struct Args {
    #[arg(long, default_value = "data/atlas.db")]
    pub db: PathBuf,
    /// Only contracts whose report is not from this build of the engine. If the command is interrupted,
    /// it goes on where it stopped.
    #[arg(long, default_value_t = false)]
    pub outdated: bool,
}

pub fn run(args: Args) -> Result<()> {
    // `open` would create a missing catalog, and add tables to a database that is not one.
    AtlasStore::open_existing(&args.db)?;
    let mut store = AtlasStore::open(&args.db)?;
    let hashes = if args.outdated {
        store.outdated_codehashes(&Pipeline::standard().stamp().fingerprint)?
    } else {
        store.list_codehashes()?
    };
    print(&format!(
        "Re-analyzing {} unique bytecodes in {} across {} threads...\n",
        hashes.len(),
        args.db.display(),
        rayon::current_num_threads()
    ))?;
    for chunk in hashes.chunks(1024) {
        let mut raw_items = Vec::with_capacity(chunk.len());
        for ch in chunk {
            // Without the stored analysis, which this engine may not be able to read.
            raw_items.extend(store.bytecode_by_codehash(ch)?);
        }
        let analyzed: Vec<_> = raw_items
            .par_iter()
            .map(|bytes| {
                let (analysis, _, _) = analyze_bytecode(bytes);
                let compressed =
                    zstd::stream::encode_all(bytes.as_slice(), 3).expect("zstd encode failed");
                (analysis, compressed)
            })
            .collect();
        for (analysis, compressed) in analyzed {
            store.upsert_preanalyzed(&analysis, &compressed, None, None, "reanalyze", None)?;
        }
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
