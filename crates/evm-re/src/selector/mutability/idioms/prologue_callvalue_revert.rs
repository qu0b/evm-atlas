//! A `CALLVALUE; ...; JUMPI` whose branch reverts (directly or through one `JUMP`), found within
//! four non-reverting hops of the function entry. Covers trampolines and Vyper `@nonreentrant`
//! pre-checks.

use super::{Ctx, Entry};
use crate::cfg::{BasicBlock, ControlFlowGraph, EdgeKind};
use crate::disasm::Instruction;
use std::collections::{BTreeSet, VecDeque};

pub(crate) const ENTRY: Entry = Entry { detects };

/// Check whether the function prologue (up to 4 non-reverting hops from `entry_pc`, handling
/// trampolines and Vyper `@nonreentrant` pre-checks) enforces a `CALLVALUE` revert guard.
fn detects(c: &Ctx) -> bool {
    let (insns, cfg, entry_pc) = (c.insns, c.cfg, c.entry_pc);
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(entry_pc);
    queue.push_back((entry_pc, 0usize));

    while let Some((pc, depth)) = queue.pop_front() {
        let Some(blk) = cfg.blocks.get(&pc) else {
            continue;
        };
        if block_has_callvalue_guard(insns, cfg, blk) {
            return true;
        }
        if depth >= 4 {
            continue;
        }
        // Only follow straight-line/guard-pass edges (not into state writes or revert sinks).
        let writes_state = insns[blk.insn_start..blk.insn_end]
            .iter()
            .any(|i| matches!(i.opcode.byte, 0xa0..=0xa4 | 0xf0..=0xf2 | 0xf4 | 0xf5 | 0xff));
        if writes_state {
            continue;
        }
        for edge in &blk.edges {
            if let Some(next_blk) = cfg.blocks.get(&edge.target_pc)
                && !next_blk.ends_with_revert
                && visited.insert(edge.target_pc)
            {
                queue.push_back((edge.target_pc, depth + 1));
            }
        }
    }
    false
}

fn block_has_callvalue_guard(
    insns: &[Instruction],
    cfg: &ControlFlowGraph,
    blk: &BasicBlock,
) -> bool {
    let slice = &insns[blk.insn_start..blk.insn_end];
    let has_callvalue = slice.iter().any(|i| i.opcode.byte == 0x34);
    if !has_callvalue {
        return false;
    }
    let has_jumpi = slice.last().is_some_and(|i| i.opcode.byte == 0x57);
    if !has_jumpi {
        return false;
    }
    // Check if either branch goes straight to a reverting block (directly or via 1-hop jump).
    blk.edges.iter().any(|e| {
        cfg.blocks.get(&e.target_pc).is_some_and(|t| {
            t.ends_with_revert
                || (t.edges.len() == 1
                    && t.edges[0].kind == EdgeKind::Jump
                    && cfg
                        .blocks
                        .get(&t.edges[0].target_pc)
                        .is_some_and(|tt| tt.ends_with_revert))
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cfa::CfaResult;
    use crate::disasm::disassemble;

    fn check(code: &[u8]) -> bool {
        let insns = disassemble(code);
        let cfg = ControlFlowGraph::build(&insns);
        detects(&Ctx {
            insns: &insns,
            cfg: &cfg,
            cfa: &CfaResult::default(),
            entry_pc: 0,
        })
    }

    #[test]
    fn detects_callvalue_iszero_revert() {
        // 00: JUMPDEST CALLVALUE ISZERO PUSH1 0x0a JUMPI PUSH0 PUSH0 REVERT STOP
        // 0a: JUMPDEST STOP
        assert!(check(&[
            0x5b, 0x34, 0x15, 0x60, 0x0a, 0x57, 0x5f, 0x5f, 0xfd, 0x00, 0x5b, 0x00
        ]));
    }

    #[test]
    fn ignores_callvalue_without_revert_branch() {
        // 00: JUMPDEST CALLVALUE ISZERO PUSH1 0x08 JUMPI STOP STOP
        // 08: JUMPDEST STOP
        assert!(!check(&[0x5b, 0x34, 0x15, 0x60, 0x08, 0x57, 0x00, 0x00, 0x5b, 0x00]));
    }
}
