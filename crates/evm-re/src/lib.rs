pub mod analysis;
pub mod cfa;
pub mod cfg;
pub mod disasm;
pub mod emit;
pub mod ir;
pub mod metadata;
pub mod opcode;
mod passes;
pub mod pipeline;
pub mod proxy;
pub mod selector;

pub use analysis::ContractAnalysis;

use analysis::ANALYSIS_VERSION;
use cfg::ControlFlowGraph;
use disasm::{Instruction, disassemble};
use ir::SymbolicSummary;
use metadata::strip_metadata;
use pipeline::{Cx, Pipeline};
use proxy::{ProxyInfo, ProxyKind};
use selector::DispatchAnalysis;
use std::sync::LazyLock;
use tiny_keccak::{Hasher, Keccak};

static STANDARD_PIPELINE: LazyLock<Pipeline> = LazyLock::new(Pipeline::standard);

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
    analyze_with_pipeline(raw_bytecode, &STANDARD_PIPELINE)
}

/// Decode and disassemble `raw_bytecode`, then fill the analysis by running `pipeline`.
/// Fields owned by a pass that fails keep their empty values.
fn analyze_with_pipeline(
    raw_bytecode: &[u8],
    pipeline: &Pipeline,
) -> (ContractAnalysis, Vec<Instruction>, ControlFlowGraph) {
    let codehash = keccak256_hex(raw_bytecode);
    let (exec_slice, metadata) = strip_metadata(raw_bytecode);
    let insns = disassemble(exec_slice);
    let cfg = ControlFlowGraph::build(&insns);

    let mut analysis = ContractAnalysis {
        analysis_version: ANALYSIS_VERSION,
        engine: None,
        codehash,
        raw_len: raw_bytecode.len(),
        exec_len: exec_slice.len(),
        instruction_count: insns.len(),
        block_count: cfg.blocks.len(),
        valid_jumpdest_count: cfg.valid_jumpdests.len(),
        dynamic_jump_block_count: cfg.dynamic_jump_blocks.len(),
        metadata,
        proxy: ProxyInfo {
            kind: ProxyKind::None,
            static_target: None,
            slots_to_probe: Vec::new(),
            has_delegatecall: false,
        },
        dispatch: DispatchAnalysis {
            functions: Vec::new(),
            events: Vec::new(),
            has_fallback_or_receive: false,
            dispatcher_blocks: Vec::new(),
            resolved_dynamic_jump_blocks: 0,
            cfa_states_explored: 0,
        },
        symbolic: SymbolicSummary {
            storage_slots: Vec::new(),
            calldata_offsets: Vec::new(),
            external_call_count: 0,
            staticcall_count: 0,
            delegatecall_count: 0,
            create_count: 0,
            selfdestruct_count: 0,
        },
        sections: Default::default(),
        diagnostics: Vec::new(),
    };
    pipeline.run(&mut Cx {
        raw_bytecode,
        insns: &insns,
        cfg: &cfg,
        analysis: &mut analysis,
    });

    (analysis, insns, cfg)
}
