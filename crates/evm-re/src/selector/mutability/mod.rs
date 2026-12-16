//! Function mutability from `CALLVALUE` guard idioms and the state reads and writes reachable
//! from the function entry.

mod idioms;

use super::types::Mutability;
use crate::cfa::CfaResult;
use crate::cfg::ControlFlowGraph;
use crate::disasm::Instruction;

/// Infer mutability for a function entrypoint using RC-CFA global/dominating `CALLVALUE == 0`
/// guards, bounded prologue guard scanning (handling Vyper `@nonreentrant` decorators),
/// and resolved-CFG reachability across dynamic return `JUMP`s.
pub(super) fn infer_function_mutability(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    cfa: &CfaResult,
    entry_pc: usize,
) -> (Mutability, bool, usize, bool) {
    let guard_ctx = idioms::Ctx {
        insns,
        cfg,
        cfa,
        entry_pc,
    };
    let has_nonpayable_guard = idioms::all()
        .iter()
        .any(|idiom| (idiom.detects)(&guard_ctx));
    let (reachable, has_unresolved_dynamic_jumps) =
        CfaResult::reachable_from_context_sensitive(insns, cfg, entry_pc, 2_048);
    let mut modifies_state = false;
    let mut reads_state = false;

    for &pc in &reachable {
        let Some(blk) = cfg.blocks.get(&pc) else {
            continue;
        };
        for insn in &insns[blk.insn_start..blk.insn_end] {
            if insn.opcode.is_state_modifying {
                modifies_state = true;
            }
            if insn.opcode.is_state_reading {
                reads_state = true;
            }
        }
    }

    let mutability = if !has_nonpayable_guard {
        Mutability::Payable
    } else if modifies_state {
        Mutability::Nonpayable
    } else if reads_state || has_unresolved_dynamic_jumps {
        Mutability::View
    } else {
        Mutability::Pure
    };

    (
        mutability,
        has_nonpayable_guard,
        reachable.len(),
        has_unresolved_dynamic_jumps,
    )
}
