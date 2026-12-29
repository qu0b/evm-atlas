//! Contract summary: storage layout, ERC-7201 namespaces, revert selectors, calldata offsets.

mod errors;
mod expr;
mod params;
mod storage;

pub mod ssa;
pub mod structure;

pub use expr::SymExpr;
pub use params::{UNKNOWN_TYPE, parameter_types};
pub use storage::{StorageAccessKind, StorageSlotSummary};

use crate::cfa::{ResolvedLogTopic, contract_facts};
use crate::cfg::ControlFlowGraph;
use crate::disasm::Instruction;
use errors::recover_revert_selectors;
use serde::{Deserialize, Serialize};
use storage::summarize_storage;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolicSummary {
    /// Recovered static storage slots & mapping base slots.
    pub storage_slots: Vec<StorageSlotSummary>,
    /// How many `SSTORE`s may write to a slot that is not known, for example because the caller chooses it. If there is
    /// one, any slot above may be written, also if its access is only `read`.
    ///
    /// If the code limits an index, but not to its array, the slots above that are within reach have the access of a write,
    /// and the `SSTORE` does not count here.
    ///
    /// This is about the code of the contract itself. The code that a `DELEGATECALL` or `CALLCODE` runs can write any slot
    /// as well, so a variable that is only `read` may still change if there is one of them.
    ///
    /// A list whose length only the constructor stored is taken for an honest one. No runtime code can tell whether that is
    /// a length, but the slot on chain shows it.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub unresolved_storage_writes: usize,
    /// Static calldata byte offsets loaded via `CALLDATALOAD` (excluding 0x0 selector read).
    pub calldata_offsets: Vec<u64>,
    /// Count of `CALL` / `STATICCALL` / `DELEGATECALL` instructions.
    pub external_call_count: usize,
    pub staticcall_count: usize,
    pub delegatecall_count: usize,
    /// Count of `CALLCODE` instructions. They run the code of another contract on the storage of this one, as
    /// `DELEGATECALL` does. solc called libraries with it before there was `DELEGATECALL`.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub callcode_count: usize,
    /// Count of the `LOG`s whose event is not in the list of events: their first topic is not a constant, as in some
    /// anonymous events, or they have none. Behind a jump that nobody could follow, there may be more.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub unlisted_logs: usize,
    pub create_count: usize,
    pub selfdestruct_count: usize,
    /// 4-byte revert/custom-error selectors found feeding `REVERT`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revert_selectors: Vec<String>,
    /// ERC-7201 namespaced storage base constants (`PUSH32 <slot>` feeding storage).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub erc7201_slots: Vec<String>,
}

fn is_zero(count: &usize) -> bool {
    *count == 0
}

/// Recover storage slots, ERC-7201 namespaces, revert selectors, and calldata argument offsets from
/// whole-contract data flow, and count calls.
pub fn analyze_symbolic(insns: &[Instruction], cfg: &ControlFlowGraph) -> SymbolicSummary {
    symbolic_and_topics(insns, cfg).0
}

/// [`analyze_symbolic`], and the constant topic0 of each `LOG` that the exploration for it reached.
pub(crate) fn symbolic_and_topics(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
) -> (SymbolicSummary, Vec<(usize, ResolvedLogTopic)>) {
    let (summary, topics, _) = symbolic_topics_and_limit(insns, cfg);
    (summary, topics)
}

/// [`symbolic_and_topics`], and whether a limit cut that exploration short, so that something may be missing in both.
pub(crate) fn symbolic_topics_and_limit(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
) -> (SymbolicSummary, Vec<(usize, ResolvedLogTopic)>, bool) {
    let count = |op: u8| {
        let blocks = cfg.blocks.values();
        let insns = blocks.flat_map(|blk| &insns[blk.insn_start..blk.insn_end]);
        insns.filter(|insn| insn.opcode.byte == op).count()
    };
    let facts = contract_facts(insns, cfg);
    let (storage_slots, erc7201_slots) = summarize_storage(insns, &facts);

    let summary = SymbolicSummary {
        storage_slots,
        unresolved_storage_writes: facts.unknown_writes.len(),
        calldata_offsets: facts.calldata_offsets.iter().copied().collect(),
        external_call_count: count(0xf1),
        staticcall_count: count(0xfa),
        delegatecall_count: count(0xf4),
        callcode_count: count(0xf2),
        unlisted_logs: facts.unlisted_logs.len(),
        create_count: count(0xf0) + count(0xf5),
        selfdestruct_count: count(0xff),
        revert_selectors: recover_revert_selectors(insns, cfg, &facts),
        erc7201_slots,
    };
    (summary, facts.log_topics, facts.is_cut_off)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disasm::disassemble;

    #[test]
    fn recovers_solidity_mapping_slot() {
        // CALLER; PUSH0; MSTORE; PUSH1 0x03; PUSH1 0x20; MSTORE; PUSH1 0x40; PUSH0; KECCAK256; SLOAD; STOP
        let code = [
            0x33, 0x5f, 0x52, // mstore(0x00, msg.sender)
            0x60, 0x03, 0x60, 0x20, 0x52, // mstore(0x20, 0x03)
            0x60, 0x40, 0x5f, 0x20, // keccak256(0x00, 0x40)
            0x54, 0x00, // sload, stop
        ];
        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        let sym = analyze_symbolic(&insns, &cfg);
        assert_eq!(sym.storage_slots.len(), 1);
        assert_eq!(sym.storage_slots[0].slot, "0x3");
        assert!(sym.storage_slots[0].is_mapping);
        assert_eq!(sym.storage_slots[0].access, StorageAccessKind::Read);
    }

    /// Calls one function `calls` times. It runs through `blocks` blocks before it returns.
    fn calls_through_blocks(calls: usize, blocks: usize) -> Vec<u8> {
        const CALL: usize = 8;
        let callee = calls * CALL + 1;
        let push2 = |pc: usize| [&[0x61][..], &(pc as u16).to_be_bytes()].concat();
        let mut code = Vec::new();
        for at in 0..calls {
            let go_on = at * CALL + CALL - 1;
            code.extend([push2(go_on), push2(callee), vec![0x56, 0x5b]].concat());
        }
        code.push(0x00);
        code.extend(vec![0x5b; blocks]);
        code.push(0x56);
        code
    }

    #[test]
    fn a_summary_says_whether_a_limit_cut_it_short() {
        let is_cut_off = |calls, blocks| {
            let insns = disassemble(&calls_through_blocks(calls, blocks));
            symbolic_topics_and_limit(&insns, &ControlFlowGraph::build(&insns)).2
        };
        // Each call takes a state for itself and one for each block. One exploration has 120,000 of them.
        assert!(is_cut_off(1_300, 100));
        // From the 48,000th on, functions share the states that are new. That is no end.
        assert!(!is_cut_off(600, 100));
        assert!(!is_cut_off(3, 100));
    }
}
