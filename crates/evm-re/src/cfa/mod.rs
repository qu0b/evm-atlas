//! Stage 3A: Return-Continuation Control-Flow Analysis (`RC-CFA`).
//!
//! Resolves dynamic `JUMP` targets (Solidity legacy/via-ir stack-passed return PCs and
//! Vyper 0.2/0.3 static-memory return PCs), tracks 256-bit constants across basic blocks
//! for exact `LOG1..LOG4` `topic0` extraction, and identifies global/dominating
//! `CALLVALUE == 0` revert guards.

mod bounds;
mod domain;
pub(crate) mod hash;
mod hash_end;
mod limit;
#[cfg(test)]
mod lockstep;
mod reachability;
mod step;
mod values;
pub(crate) mod word;

pub use domain::{CfaResult, ResolvedLogTopic};
pub(crate) use domain::{EntryState, StorageAccess};
pub(crate) use reachability::{ContractFacts, contract_facts};
pub use reachability::{Functions, run_rc_cfa};
pub(crate) use step::returns_data;
pub(crate) use word::{Word, fold_binary, fold_unary, is_namespace, keccak};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cfg::ControlFlowGraph;
    use crate::disasm::disassemble;

    #[test]
    fn resolves_stack_return_jump_and_cross_block_log() {
        // 0x00: PUSH1 0x0e (ret_pc), PUSH1 0x06 (helper), JUMP
        // 0x06: JUMPDEST, PUSH32 <topic>, SWAP1, JUMP  <-- dynamic return jump!
        // 0x0e: JUMPDEST (stack has <topic>), PUSH0, PUSH0, LOG1, STOP
        let mut code = vec![0x60, 0x2b, 0x60, 0x05, 0x56]; // 0x00..0x05
        // 0x05: JUMPDEST (1) + PUSH32 (33) + SWAP1 (1) + JUMP (1) = 36 bytes -> ends at 0x29 -> wait 5+36=41=0x29
        code[1] = 0x29;
        code.push(0x5b); // 0x05
        code.push(0x7f); // 0x06
        code.extend_from_slice(&[0xaa; 32]); // 0x07..0x27
        code.push(0x90); // 0x27 SWAP1
        code.push(0x56); // 0x28 JUMP
        // 0x29: JUMPDEST, PUSH0, PUSH0, LOG1, STOP
        code.extend_from_slice(&[0x5b, 0x5f, 0x5f, 0xa1, 0x00]);

        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        let cfa = run_rc_cfa(&insns, &cfg, &[]);
        assert!(
            cfa.resolved_dynamic_edges
                .get(&0x05)
                .is_some_and(|s| s.contains(&0x29)),
            "dynamic return jump 0x05 -> 0x29 should resolve"
        );
        assert_eq!(cfa.resolved_log_topics.len(), 1);
        assert_eq!(cfa.resolved_log_topics[0].log_arity, 1);
    }
}
