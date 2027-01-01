use crate::util::{print, print_err};
use anyhow::{Context, Result};
use evm_store::sigs::{IMPORT_LOCK_WAIT, Placement, import_signatures};
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::{Path, PathBuf};

#[derive(clap::Args)]
pub struct Args {
    /// Text file with one canonical signature per line, such as `transfer(address,uint256)`, or
    /// `-` for stdin. If a selector has several signatures, the first one in the file is preferred.
    pub path: PathBuf,
    /// The redb signature database to create or extend. It is replaced at the end, so other
    /// processes can use it during the import. Needs free space for a copy in the same directory
    #[arg(long, env = "EVM_ATLAS_SIGS_DB", hide_env_values = true)]
    pub sigs_db: PathBuf,
    /// Prefer the imported signatures over the ones already in the database
    #[arg(long, default_value_t = false)]
    pub prefer: bool,
}

pub fn run(args: Args) -> Result<()> {
    let input: Box<dyn BufRead> = if args.path == Path::new("-") {
        Box::new(io::stdin().lock())
    } else {
        let file = File::open(&args.path)
            .with_context(|| format!("failed to open {}", args.path.display()))?;
        Box::new(BufReader::new(file))
    };
    let placement = if args.prefer {
        Placement::BeforeExisting
    } else {
        Placement::AfterExisting
    };
    let report = import_signatures(&args.sigs_db, input, placement, IMPORT_LOCK_WAIT)?;
    if report.rejected > 0 {
        print_err(format_args!(
            "warning: skipped {} lines that are not canonical signatures, such as {:?}",
            report.rejected, report.rejected_examples
        ));
    }
    print(&format!(
        "{} lines, {} rejected, {} new signatures; {} now has {} selectors\n",
        report.lines,
        report.rejected,
        report.added,
        args.sigs_db.display(),
        report.selectors
    ))
}
