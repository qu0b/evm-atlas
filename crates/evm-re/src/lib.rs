pub mod cfa;
pub mod cfg;
pub mod disasm;
pub mod emit;
pub mod ir;
pub mod metadata;
pub mod opcode;
pub mod proxy;
pub mod selector;

use cfg::ControlFlowGraph;
use disasm::{Instruction, disassemble};
use ir::{SymbolicSummary, analyze_symbolic};
use metadata::{ContractMetadata, strip_metadata};
use proxy::{ProxyInfo, detect_proxy};
use selector::{DispatchAnalysis, analyze_dispatch_and_events};
use serde::{Deserialize, Serialize};
use tiny_keccak::{Hasher, Keccak};

/// Complete Stage 1+2 static & symbolic reverse-engineering report for a single runtime bytecode.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractAnalysis {
    pub codehash: String,
    pub raw_len: usize,
    pub exec_len: usize,
    pub instruction_count: usize,
    pub block_count: usize,
    pub valid_jumpdest_count: usize,
    pub dynamic_jump_block_count: usize,
    pub metadata: Option<ContractMetadata>,
    pub proxy: ProxyInfo,
    pub dispatch: DispatchAnalysis,
    pub symbolic: SymbolicSummary,
}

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
    let code = runnable_code(&insns);
    let entry_cfg = (code.len() < insns.len()).then(|| ControlFlowGraph::build(code));
    let code_cfg = entry_cfg.as_ref().unwrap_or(&cfg);
    let proxy = detect_proxy(raw_bytecode, code);
    let dispatch = analyze_dispatch_and_events(code, code_cfg);
    let symbolic = analyze_symbolic(code, code_cfg);

    let analysis = ContractAnalysis {
        codehash,
        raw_len: raw_bytecode.len(),
        exec_len: exec_slice.len(),
        instruction_count: insns.len(),
        block_count: cfg.blocks.len(),
        valid_jumpdest_count: cfg.valid_jumpdests.len(),
        dynamic_jump_block_count: cfg.dynamic_jump_blocks.len(),
        metadata,
        proxy,
        dispatch,
        symbolic,
    };

    (analysis, insns, cfg)
}

/// The part of a contract's instructions that the findings of a report come from.
///
/// Contracts that store data (SSTORE2, ERC-5202 blueprints) start with an instruction that halts.
/// Execution starts there too, so nothing behind it can run. [`analyze_bytecode`] still returns the
/// instructions and the CFG of all bytes, so that a listing can show the data.
pub fn runnable_code(insns: &[Instruction]) -> &[Instruction] {
    match insns {
        [first, ..] if first.opcode.is_halting() => &insns[..1],
        _ => insns,
    }
}
