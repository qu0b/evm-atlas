use crate::util::load_bytecode_arg;
use anyhow::{Context, Result, bail};
use evm_re::analyze_bytecode;
use evm_store::AtlasStore;
use std::io::{self, BufWriter, Write};
use std::path::PathBuf;

#[derive(clap::Args)]
pub struct Args {
    /// Hex bytecode string (0x...), @path/to/file.hex, or - for stdin
    pub bytecode: Option<String>,
    #[arg(long)]
    pub address: Option<String>,
    #[arg(long)]
    pub codehash: Option<String>,
    #[arg(long, default_value = "data/atlas.db")]
    pub db: PathBuf,
    /// Limit printed instructions
    #[arg(long)]
    pub limit: Option<usize>,
    /// Print basic-block headers before each block's instructions
    #[arg(long, default_value_t = false)]
    pub blocks: bool,
}

fn write_line(out: &mut impl Write, line: &str) -> Result<bool> {
    match writeln!(out, "{line}") {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(false),
        Err(err) => Err(err.into()),
    }
}

pub fn run(args: Args) -> Result<()> {
    let bytes = if let Some(bc) = args.bytecode {
        load_bytecode_arg(&bc)?
    } else {
        let store = AtlasStore::open(&args.db)?;
        let stored = if let Some(addr) = args.address {
            store.get_by_address(&addr)?
        } else if let Some(ch) = args.codehash {
            store.get_by_codehash(&ch)?
        } else {
            bail!("provide bytecode, --address, or --codehash");
        };
        stored.context("contract not found in store")?.raw_bytecode
    };
    let (analysis, insns, cfg) = analyze_bytecode(&bytes);
    if let Some(meta) = &analysis.metadata {
        eprintln!(
            "; stripped {} bytes of metadata (compiler={:?}, version={:?})",
            meta.tail_len, meta.compiler, meta.compiler_version
        );
    }

    let limit = args.limit.unwrap_or(usize::MAX);
    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());

    if args.blocks {
        let mut remaining = limit;
        for block in cfg.blocks.values() {
            if remaining == 0 {
                break;
            }
            let end = block.insn_end.min(insns.len());
            if block.insn_start >= end {
                continue;
            }
            let take = (end - block.insn_start).min(remaining);
            let edges = block
                .edges
                .iter()
                .map(|e| format!("0x{:04x}:{:?}", e.target_pc, e.kind))
                .collect::<Vec<_>>()
                .join(", ");
            let header = format!(
                "; --- block 0x{:04x}..0x{:04x} edges=[{}] ---",
                block.start_pc, block.end_pc, edges
            );
            if !write_line(&mut out, &header)? {
                return Ok(());
            }
            for insn in &insns[block.insn_start..block.insn_start + take] {
                if !write_line(&mut out, &insn.to_string())? {
                    return Ok(());
                }
                remaining -= 1;
            }
        }
    } else {
        for insn in insns.iter().take(limit) {
            if !write_line(&mut out, &insn.to_string())? {
                return Ok(());
            }
        }
    }

    match out.flush() {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(err) => Err(err.into()),
    }
}
