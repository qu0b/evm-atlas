pub mod analysis;
pub mod cfa;
pub mod cfg;
pub mod disasm;
pub mod emit;
pub mod ir;
pub mod metadata;
pub mod opcode;
pub mod passes;
pub mod pipeline;
pub mod proxy;
pub mod selector;

pub use analysis::ContractAnalysis;

use cfg::ControlFlowGraph;
use disasm::{Instruction, disassemble};
use metadata::strip_metadata;
use tiny_keccak::{Hasher, Keccak};

/// Compute `0x` + lowercase hex keccak256 hash of `bytes`.
pub fn keccak256_hex(bytes: &[u8]) -> String {
    let mut hasher = Keccak::v256();
    let mut out = [0u8; 32];
    hasher.update(bytes);
    hasher.finalize(&mut out);
    format!("0x{}", hex::encode(out))
}

/// Decode hex bytecode string (with or without `0x` prefix, ignoring whitespace).
pub fn decode_hex_bytecode(input: &str) -> Result<Vec<u8>, hex::FromHexError> {
    let cleaned: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    let stripped = cleaned
        .strip_prefix("0x")
        .or_else(|| cleaned.strip_prefix("0X"))
        .unwrap_or(&cleaned);
    hex::decode(stripped)
}

/// Run the full `evm-re` analysis pipeline on raw runtime bytecode.
pub fn analyze_bytecode(
    raw_bytecode: &[u8],
) -> (ContractAnalysis, Vec<Instruction>, ControlFlowGraph) {
    let codehash = keccak256_hex(raw_bytecode);
    let (exec_slice, metadata) = strip_metadata(raw_bytecode);
    let insns = disassemble(exec_slice);
    let cfg = ControlFlowGraph::build(&insns);

    let analysis = ContractAnalysis::new_base(
        codehash,
        raw_bytecode.len(),
        exec_slice.len(),
        insns.len(),
        cfg.blocks.len(),
        cfg.valid_jumpdests.len(),
        cfg.dynamic_jump_blocks.len(),
        metadata,
    );

    let mut cx = pipeline::Cx::new(raw_bytecode, exec_slice, &insns, &cfg, analysis);
    pipeline::Pipeline::standard().run(&mut cx);
    let analysis = cx.analysis;

    (analysis, insns, cfg)
}
