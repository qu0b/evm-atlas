use crate::util::load_bytecode_arg;
use anyhow::Result;
use evm_re::analyze_bytecode;

#[derive(clap::Args)]
pub struct Args {
    /// Hex bytecode string (0x...) or @path/to/file.hex
    pub bytecode: String,
}

pub fn run(args: Args) -> Result<()> {
    let bytes = load_bytecode_arg(&args.bytecode)?;
    let (analysis, _, _) = analyze_bytecode(&bytes);
    println!("{}", serde_json::to_string_pretty(&analysis)?);
    Ok(())
}
