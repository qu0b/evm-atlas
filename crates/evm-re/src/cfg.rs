use crate::disasm::Instruction;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EdgeKind {
    Fallthrough,
    Jump,
    ConditionalJumpTrue,
    ConditionalJumpFalse,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CfgEdge {
    pub target_pc: usize,
    pub kind: EdgeKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BasicBlock {
    pub start_pc: usize,
    pub end_pc: usize,
    /// Indices into the full instruction slice `[insn_start..insn_end)`.
    pub insn_start: usize,
    pub insn_end: usize,
    pub edges: Vec<CfgEdge>,
    /// True if this block ends in a JUMP/JUMPI whose destination was not a static immediate PUSH.
    pub has_dynamic_jump: bool,
    pub ends_with_revert: bool,
    pub ends_with_return: bool,
    pub ends_with_stop: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlFlowGraph {
    pub blocks: BTreeMap<usize, BasicBlock>,
    pub valid_jumpdests: BTreeSet<usize>,
    pub dynamic_jump_blocks: Vec<usize>,
}

impl ControlFlowGraph {
    /// Build a static basic-block CFG from decoded instructions.
    pub fn build(insns: &[Instruction]) -> Self {
        if insns.is_empty() {
            return Self {
                blocks: BTreeMap::new(),
                valid_jumpdests: BTreeSet::new(),
                dynamic_jump_blocks: Vec::new(),
            };
        }

        let mut valid_jumpdests = BTreeSet::new();
        let mut leaders = BTreeSet::new();
        leaders.insert(0usize); // index 0 is always a block leader

        for (idx, insn) in insns.iter().enumerate() {
            if insn.opcode.byte == 0x5b {
                // JUMPDEST starts a new basic block
                valid_jumpdests.insert(insn.pc);
                leaders.insert(idx);
            }
            if insn.opcode.is_terminator && idx + 1 < insns.len() {
                leaders.insert(idx + 1);
            }
        }

        let leader_vec: Vec<usize> = leaders.into_iter().collect();
        let mut blocks = BTreeMap::new();
        let mut dynamic_jump_blocks = Vec::new();

        for (i, &start_idx) in leader_vec.iter().enumerate() {
            let end_idx = if i + 1 < leader_vec.len() {
                leader_vec[i + 1]
            } else {
                insns.len()
            };
            if start_idx >= end_idx {
                continue;
            }

            let start_pc = insns[start_idx].pc;
            let last_insn = &insns[end_idx - 1];
            let end_pc = last_insn.pc + last_insn.byte_len();
            let mut edges = Vec::new();
            let mut has_dynamic_jump = false;

            let next_pc = if end_idx < insns.len() {
                Some(insns[end_idx].pc)
            } else {
                None
            };

            match last_insn.opcode.byte {
                0x56 => {
                    // JUMP: check if immediately preceded by a PUSH within this block
                    if let Some(target) = resolve_static_jump_target(insns, start_idx, end_idx - 1)
                        && valid_jumpdests.contains(&target)
                    {
                        edges.push(CfgEdge {
                            target_pc: target,
                            kind: EdgeKind::Jump,
                        });
                    } else {
                        has_dynamic_jump = true;
                        dynamic_jump_blocks.push(start_pc);
                    }
                }
                0x57 => {
                    // JUMPI: conditional true target + fallthrough false target
                    if let Some(target) = resolve_static_jump_target(insns, start_idx, end_idx - 1)
                        && valid_jumpdests.contains(&target)
                    {
                        edges.push(CfgEdge {
                            target_pc: target,
                            kind: EdgeKind::ConditionalJumpTrue,
                        });
                    } else {
                        has_dynamic_jump = true;
                        dynamic_jump_blocks.push(start_pc);
                    }
                    if let Some(fall) = next_pc {
                        edges.push(CfgEdge {
                            target_pc: fall,
                            kind: EdgeKind::ConditionalJumpFalse,
                        });
                    }
                }
                0x00 | 0xf3 | 0xfd | 0xfe | 0xff => {
                    // Halting terminators (STOP, RETURN, REVERT, INVALID, SELFDESTRUCT)
                }
                _ => {
                    // Non-terminator ended by a JUMPDEST leader -> fallthrough
                    if !last_insn.opcode.is_terminator
                        && let Some(fall) = next_pc
                    {
                        edges.push(CfgEdge {
                            target_pc: fall,
                            kind: EdgeKind::Fallthrough,
                        });
                    }
                }
            }

            blocks.insert(
                start_pc,
                BasicBlock {
                    start_pc,
                    end_pc,
                    insn_start: start_idx,
                    insn_end: end_idx,
                    edges,
                    has_dynamic_jump,
                    ends_with_revert: last_insn.opcode.byte == 0xfd
                        || last_insn.opcode.byte == 0xfe,
                    ends_with_return: last_insn.opcode.byte == 0xf3,
                    ends_with_stop: last_insn.opcode.byte == 0x00,
                },
            );
        }

        Self {
            blocks,
            valid_jumpdests,
            dynamic_jump_blocks,
        }
    }

    /// Breadth-first traversal of all statically reachable block start PCs from `entry_pc`.
    pub fn reachable_from(&self, entry_pc: usize, max_blocks: usize) -> BTreeSet<usize> {
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        if self.blocks.contains_key(&entry_pc) {
            visited.insert(entry_pc);
            queue.push_back(entry_pc);
        }
        while let Some(pc) = queue.pop_front() {
            if visited.len() >= max_blocks {
                break;
            }
            if let Some(block) = self.blocks.get(&pc) {
                for edge in &block.edges {
                    if self.blocks.contains_key(&edge.target_pc) && visited.insert(edge.target_pc) {
                        queue.push_back(edge.target_pc);
                    }
                }
            }
        }
        visited
    }
}

/// Look back at the instruction immediately before JUMP/JUMPI for a constant PUSH target.
fn resolve_static_jump_target(
    insns: &[Instruction],
    block_start: usize,
    jump_idx: usize,
) -> Option<usize> {
    if jump_idx <= block_start {
        return None;
    }
    let prev = &insns[jump_idx - 1];
    if prev.opcode.is_push() {
        return prev.imm_as_u64().and_then(|v| usize::try_from(v).ok());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disasm::disassemble;

    #[test]
    fn resolves_static_jump_edges() {
        // 0: PUSH1 0x05, 2: JUMP, 3: STOP, 4: INVALID, 5: JUMPDEST, 6: STOP
        let code = [0x60, 0x05, 0x56, 0x00, 0xfe, 0x5b, 0x00];
        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        assert!(cfg.valid_jumpdests.contains(&5));
        let entry = cfg.blocks.get(&0).unwrap();
        assert_eq!(entry.edges.len(), 1);
        assert_eq!(entry.edges[0].target_pc, 5);
        assert_eq!(entry.edges[0].kind, EdgeKind::Jump);
        let reach = cfg.reachable_from(0, 64);
        assert!(reach.contains(&5));
        assert!(!reach.contains(&3));
    }
}
