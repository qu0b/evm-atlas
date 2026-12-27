pub mod cfa;
pub mod cfg;
pub mod disasm;
pub mod emit;
pub mod ir;
pub mod metadata;
pub mod opcode;
pub mod proxy;
pub mod selector;

use cfa::ResolvedLogTopic;
use cfg::ControlFlowGraph;
use disasm::{Instruction, disassemble};
use ir::{SymbolicSummary, symbolic_and_topics};
use metadata::{ContractMetadata, strip_metadata};
use proxy::{ProxyInfo, detect_proxy};
use selector::{DispatchAnalysis, EventTopic, analyze_dispatch_and_events, data_start_pc};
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

/// Split runtime bytecode into the bytes that the EVM can execute and the compiler metadata.
///
/// An EIP-7702 delegation designator (`0xef0100 || address`) has neither: a call to the account runs
/// the code at `address`, so the address bytes are data and must not be read as opcodes or CBOR.
pub fn split_executable(raw_bytecode: &[u8]) -> (&[u8], Option<ContractMetadata>) {
    match raw_bytecode {
        [0xef, 0x01, 0x00, address @ ..] if address.len() == 20 => (&[], None),
        _ => strip_metadata(raw_bytecode),
    }
}

/// Run the full `evm-re` analysis pipeline on raw runtime bytecode.
pub fn analyze_bytecode(
    raw_bytecode: &[u8],
) -> (ContractAnalysis, Vec<Instruction>, ControlFlowGraph) {
    let codehash = keccak256_hex(raw_bytecode);
    let (exec_slice, metadata) = split_executable(raw_bytecode);
    let insns = disassemble(exec_slice);
    let cfg = ControlFlowGraph::build(&insns);
    let proxy = detect_proxy(raw_bytecode, &insns);
    let mut dispatch = analyze_dispatch_and_events(&insns, &cfg);
    let (symbolic, topics) = symbolic_and_topics(&insns, &cfg);
    // The exploration for `dispatch` has a lower limit, which large contracts reach.
    // Respect the same appended-data/creation-code boundary as `selector::events`.
    if !topics.is_empty() {
        let entry_pcs: Vec<usize> = dispatch.functions.iter().map(|f| f.entry_pc).collect();
        let data_start = data_start_pc(&insns, &cfg, &entry_pcs);
        for (_, topic) in topics {
            let ResolvedLogTopic {
                topic0,
                log_arity,
                pc,
            } = topic;
            if pc < data_start && dispatch.events.iter().all(|known| known.topic0 != topic0) {
                dispatch.events.push(EventTopic {
                    topic0,
                    log_arity,
                    pc,
                });
            }
        }
    }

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
