use crate::util::load_bytecode_arg;
use anyhow::{Context, Result, bail};
use evm_re::{analyze_bytecode, emit::emit_solidity_skeleton};
use evm_store::{AtlasStore, sigs::SigLookup};
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[derive(clap::Args)]
pub struct Args {
    #[arg(long, conflicts_with_all = ["address", "codehash"])]
    pub bytecode: Option<String>,
    #[arg(long, conflicts_with = "codehash")]
    pub address: Option<String>,
    #[arg(long)]
    pub codehash: Option<String>,
    #[arg(long, default_value = "data/atlas.db")]
    pub db: PathBuf,
    /// Optional path to a redb 4-byte/event signature database (`sigs.redb`)
    #[arg(long, env = "EVM_ATLAS_SIGS_DB")]
    pub sigs_db: Option<PathBuf>,
    /// Write the generated Solidity skeleton to this file instead of stdout
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Skip signature lookups and ignore `EVM_ATLAS_SIGS_DB` / `--sigs-db`
    #[arg(long, default_value_t = false)]
    pub no_sigs: bool,
}

pub fn run(args: Args) -> Result<()> {
    let code = if let Some(hex_str) = args.bytecode {
        load_bytecode_arg(&hex_str)?
    } else {
        let store = AtlasStore::open_existing(&args.db)?;
        let stored = if let Some(addr) = args.address {
            store.bytecode_by_address(&addr)?
        } else if let Some(ch) = args.codehash {
            store.bytecode_by_codehash(&ch)?
        } else {
            bail!("provide one of --bytecode, --address, or --codehash");
        };
        stored.context("contract not found in store")?
    };
    // Not the stored analysis: an older engine may have written it.
    let analysis = analyze_bytecode(&code).0;

    let (fn_names, ev_names) = if args.no_sigs {
        (BTreeMap::new(), BTreeMap::new())
    } else {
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
        (
            sigs.lookup_functions(&sel_list),
            sigs.lookup_events(&ev_list),
        )
    };

    let skeleton = emit_solidity_skeleton(&analysis, &fn_names, &ev_names);
    if let Some(path) = args.out {
        write_output_file(&path, &skeleton)?;
    } else {
        write_stdout(&skeleton)?;
    }
    Ok(())
}

fn write_output_file(path: &Path, content: &str) -> Result<()> {
    if path.is_dir() {
        bail!("--out path {} is an existing directory", path.display());
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create dir {}", parent.display()))?;
    }
    std::fs::write(path, content).with_context(|| format!("failed to write {}", path.display()))?;
    Ok(())
}

fn write_stdout(content: &str) -> Result<()> {
    let stdout = io::stdout();
    let mut out = stdout.lock();
    if let Err(err) = out.write_all(content.as_bytes()).and_then(|()| out.flush()) {
        if err.kind() == io::ErrorKind::BrokenPipe {
            return Ok(());
        }
        return Err(err.into());
    }
    Ok(())
}
