use crate::util::load_bytecode_arg;
use anyhow::{Context, Result, bail};
use evm_re::{ContractAnalysis, analyze_bytecode, emit::emit_solidity_skeleton_with_code};
use evm_store::{
    AtlasStore,
    sigs::{
        SigLookup, SigMap, SigsError, builtin_event_sig, builtin_function_sig,
        put_standard_names_first, remove_false_names, sigs_db_from_env,
    },
};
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
    /// Optional path to a redb 4-byte/event signature database (`sigs.redb`). Names of common
    /// interfaces, such as ERC-20, are known without one. Without this option, the one that the
    /// environment variable `EVM_ATLAS_SIGS_DB` names is used, unless the variable is empty
    // Not `env` of clap: it refuses an empty variable, even with `--no-sigs`.
    #[arg(long)]
    pub sigs_db: Option<PathBuf>,
    /// Write the generated Solidity skeleton to this file instead of stdout
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Name nothing: skip all signature lookups and ignore `EVM_ATLAS_SIGS_DB` / `--sigs-db`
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
        Default::default()
    } else {
        let sigs_db = args.sigs_db.or_else(sigs_db_from_env);
        resolve_names(&analysis, sigs_db.as_deref())?
    };

    let skeleton = emit_solidity_skeleton_with_code(&code, &analysis, &fn_names, &ev_names);
    if let Some(path) = args.out {
        write_output_file(&path, &skeleton)?;
    } else {
        write_stdout(&skeleton)?;
    }
    Ok(())
}

/// Look up the names of everything the skeleton declares, as `(functions and errors, events)`:
/// those of common interfaces, and those in the signature database if there is one.
fn resolve_names(analysis: &ContractAnalysis, sigs_db: Option<&Path>) -> Result<(SigMap, SigMap)> {
    let (selectors, topics) = signature_keys(analysis);
    let (mut functions, mut events) = match sigs_db {
        Some(path) => names_in_db(&selectors, &topics, path)?,
        None => Default::default(),
    };
    put_standard_names_first(&mut functions, &selectors, builtin_function_sig);
    put_standard_names_first(&mut events, &topics, builtin_event_sig);
    Ok((functions, events))
}

/// The names that a signature database has, as `(functions and errors, events)`.
///
/// An unusable database only costs the names, so it is a warning. A locked one is an error: the
/// same command would name everything a moment later, and its output must not depend on timing.
/// Names that are not the signature of their selector or topic are left out, with a warning.
fn names_in_db(
    selectors: &[String],
    topics: &[String],
    sigs_db: &Path,
) -> Result<(SigMap, SigMap)> {
    let names = SigLookup::open(sigs_db).and_then(|sigs| {
        Ok((
            sigs.try_lookup_functions(selectors)?,
            sigs.try_lookup_events(topics)?,
        ))
    });
    match names {
        Ok((mut functions, mut events)) => {
            let mut removed = remove_false_names(&mut functions);
            removed.extend(remove_false_names(&mut events));
            if let Some((key, text)) = removed.first() {
                // The text can be of any length and contain control characters.
                let start: String = text.chars().take(80).collect();
                eprintln!(
                    "warning: ignored {} names in signature db {} that are not the signature of their key, \
                     for example {start:?} for {key}",
                    removed.len(),
                    sigs_db.display()
                );
            }
            Ok((functions, events))
        }
        Err(err @ SigsError::Locked { .. }) => Err(err.into()),
        Err(err) => {
            eprintln!("warning: {err}; emitting without its names");
            Ok(Default::default())
        }
    }
}

/// The 4-byte selectors (functions, then custom errors) and event topics to look up.
fn signature_keys(analysis: &ContractAnalysis) -> (Vec<String>, Vec<String>) {
    let functions = analysis.dispatch.functions.iter().map(|f| &f.selector);
    let selectors = functions.chain(&analysis.symbolic.revert_selectors);
    let topics = analysis.dispatch.events.iter().map(|e| &e.topic0);
    (selectors.cloned().collect(), topics.cloned().collect())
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_errors_are_looked_up_with_the_functions() {
        // Reverts with the 4-byte payload 0x12345678 and has no function dispatcher.
        let code = [
            0x63, 0x12, 0x34, 0x56, 0x78, // PUSH4 selector
            0x60, 0xe0, 0x1b, // PUSH1 224, SHL
            0x5f, 0x52, // PUSH0, MSTORE
            0x60, 0x04, 0x5f, 0xfd, // PUSH1 4, PUSH0, REVERT
        ];
        let analysis = analyze_bytecode(&code).0;
        let (selectors, topics) = signature_keys(&analysis);
        assert_eq!(selectors, ["0x12345678"]);
        assert!(topics.is_empty());
    }
}
