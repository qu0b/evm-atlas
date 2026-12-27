use crate::util::load_bytecode_arg;
use anyhow::{Context, Result, bail};
use evm_re::analyze_bytecode;
use evm_store::AtlasStore;
use std::io::{self, BufWriter, Write};
use std::path::PathBuf;

#[derive(clap::Args)]
pub struct Args {
    /// Hex bytecode string (0x...), @path/to/file.hex, or - for stdin
    #[arg(conflicts_with_all = ["address", "codehash"])]
    pub bytecode: Option<String>,
    #[arg(long, conflicts_with = "codehash")]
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
        if let Some(addr) = args.address {
            store
                .get_by_address(&addr)?
                .with_context(|| format!("contract not found in store for address {addr}"))?
                .raw_bytecode
        } else if let Some(ch) = args.codehash {
            store
                .get_by_codehash(&ch)?
                .with_context(|| format!("contract not found in store for codehash {ch}"))?
                .raw_bytecode
        } else {
            bail!("provide bytecode, --address, or --codehash");
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    struct FailWriter {
        kind: io::ErrorKind,
    }

    impl Write for FailWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(self.kind, "injected write failure"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn write_line_stops_cleanly_on_broken_pipe() {
        let mut out = FailWriter {
            kind: io::ErrorKind::BrokenPipe,
        };
        assert!(!write_line(&mut out, "0x0000: STOP").unwrap());
    }

    #[test]
    fn write_line_propagates_other_write_errors() {
        let mut out = FailWriter {
            kind: io::ErrorKind::Other,
        };
        let err = write_line(&mut out, "0x0000: STOP").unwrap_err();
        assert!(err.to_string().contains("injected write failure"));
    }
}
