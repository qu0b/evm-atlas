use crate::util::{load_bytecode_arg, print};
use anyhow::Result;
use evm_re::analyze_bytecode;

#[derive(clap::Args)]
pub struct Args {
    /// Hex bytecode string (0x...), @path/to/file.hex, or - for stdin
    pub bytecode: String,
}

pub fn run(args: Args) -> Result<()> {
    let bytes = load_bytecode_arg(&args.bytecode)?;
    let (analysis, _, _) = analyze_bytecode(&bytes);
    print(&format!("{}\n", serde_json::to_string_pretty(&analysis)?))
}
