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

/// A natural loop identified by a single header and one or more back-edge tails.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NaturalLoop {
    pub header_pc: usize,
    pub back_edges: Vec<usize>,
    pub body_pcs: BTreeSet<usize>,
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

    /// Return the basic block whose `[start_pc, end_pc)` range contains `pc`.
    pub fn block_containing_pc(&self, pc: usize) -> Option<&BasicBlock> {
        let (_, block) = self.blocks.range(..=pc).next_back()?;
        if pc < block.end_pc { Some(block) } else { None }
    }

    /// Sorted, deduplicated predecessor block PCs for every block in the CFG.
    pub fn predecessors(&self) -> BTreeMap<usize, Vec<usize>> {
        let mut preds: BTreeMap<usize, BTreeSet<usize>> = self
            .blocks
            .keys()
            .map(|&pc| (pc, BTreeSet::new()))
            .collect();
        for (&src_pc, block) in &self.blocks {
            for edge in &block.edges {
                if self.blocks.contains_key(&edge.target_pc) {
                    preds.entry(edge.target_pc).or_default().insert(src_pc);
                }
            }
        }
        preds
            .into_iter()
            .map(|(pc, set)| (pc, set.into_iter().collect()))
            .collect()
    }

    /// Deterministic reverse postorder of all blocks reachable from `entry_pc`.
    pub fn reverse_postorder(&self, entry_pc: usize) -> Vec<usize> {
        if !self.blocks.contains_key(&entry_pc) {
            return Vec::new();
        }
        let mut visited = BTreeSet::new();
        let mut postorder = Vec::new();
        let mut stack: Vec<(usize, usize)> = vec![(entry_pc, 0)];
        visited.insert(entry_pc);

        while let Some((pc, edge_idx)) = stack.last_mut() {
            let Some(block) = self.blocks.get(pc) else {
                stack.pop();
                continue;
            };
            if *edge_idx < block.edges.len() {
                let target_pc = block.edges[*edge_idx].target_pc;
                *edge_idx += 1;
                if self.blocks.contains_key(&target_pc) && visited.insert(target_pc) {
                    stack.push((target_pc, 0));
                }
            } else {
                let done_pc = *pc;
                stack.pop();
                postorder.push(done_pc);
            }
        }

        postorder.reverse();
        postorder
    }

    /// Immediate dominators of all blocks reachable from `entry_pc`, computed with the
    /// Cooper-Harvey-Kennedy iterative algorithm. `entry_pc` dominates itself.
    pub fn immediate_dominators(&self, entry_pc: usize) -> BTreeMap<usize, usize> {
        let rpo = self.reverse_postorder(entry_pc);
        if rpo.is_empty() {
            return BTreeMap::new();
        }
        let index: BTreeMap<usize, usize> =
            rpo.iter().enumerate().map(|(i, &pc)| (pc, i)).collect();
        let preds = self.predecessors();
        let entry_idx = index[&entry_pc];
        let mut dom: Vec<Option<usize>> = vec![None; rpo.len()];
        dom[entry_idx] = Some(entry_pc);

        let mut changed = true;
        while changed {
            changed = false;
            for (i, &block_pc) in rpo.iter().enumerate() {
                if i == entry_idx {
                    continue;
                }
                let Some(block_preds) = preds.get(&block_pc) else {
                    continue;
                };
                let mut new_idom: Option<usize> = None;
                for &pred_pc in block_preds {
                    let Some(&pred_idx) = index.get(&pred_pc) else {
                        continue;
                    };
                    if dom[pred_idx].is_none() {
                        continue;
                    }
                    new_idom = Some(match new_idom {
                        None => pred_pc,
                        Some(current) => intersect_dominators(pred_pc, current, &dom, &index),
                    });
                }
                if let Some(candidate) = new_idom
                    && dom[i] != Some(candidate)
                {
                    dom[i] = Some(candidate);
                    changed = true;
                }
            }
        }

        rpo.iter()
            .enumerate()
            .filter_map(|(i, &pc)| dom[i].map(|idom| (pc, idom)))
            .collect()
    }

    /// True if block `dom` dominates block `node` in the dominator map `idom`.
    pub fn dominates(&self, idom: &BTreeMap<usize, usize>, dom: usize, node: usize) -> bool {
        if !idom.contains_key(&node) {
            return false;
        }
        if dom == node {
            return true;
        }
        let mut seen = BTreeSet::new();
        let mut current = node;
        while let Some(&parent) = idom.get(&current) {
            if parent == current || !seen.insert(current) {
                break;
            }
            if parent == dom {
                return true;
            }
            current = parent;
        }
        false
    }

    /// Natural loops reachable from `entry_pc`, one per header with sorted back-edge tails and
    /// a deterministic reverse-DFS loop body.
    pub fn natural_loops(&self, entry_pc: usize) -> Vec<NaturalLoop> {
        let idom = self.immediate_dominators(entry_pc);
        if idom.is_empty() {
            return Vec::new();
        }
        let preds = self.predecessors();
        let mut back_edges_by_header: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();

        // A back edge is src -> dst where the target (loop header) dominates the source (tail).
        for (&src_pc, block) in &self.blocks {
            if !idom.contains_key(&src_pc) {
                continue;
            }
            for edge in &block.edges {
                let header_pc = edge.target_pc;
                if idom.contains_key(&header_pc) && self.dominates(&idom, header_pc, src_pc) {
                    back_edges_by_header
                        .entry(header_pc)
                        .or_default()
                        .insert(src_pc);
                }
            }
        }

        let mut loops = Vec::with_capacity(back_edges_by_header.len());
        for (header_pc, tails) in back_edges_by_header {
            let mut body_pcs = BTreeSet::new();
            body_pcs.insert(header_pc);
            let mut stack: Vec<usize> = tails.iter().copied().collect();
            while let Some(node_pc) = stack.pop() {
                if !body_pcs.insert(node_pc) {
                    continue;
                }
                if let Some(node_preds) = preds.get(&node_pc) {
                    for &pred_pc in node_preds {
                        // Only traverse blocks reachable from `entry_pc`; a dead predecessor
                        // feeding into a loop body is not part of the reachable loop.
                        if idom.contains_key(&pred_pc) && !body_pcs.contains(&pred_pc) {
                            stack.push(pred_pc);
                        }
                    }
                }
            }
            loops.push(NaturalLoop {
                header_pc,
                back_edges: tails.into_iter().collect(),
                body_pcs,
            });
        }
        loops
    }

    /// Block start PCs that are not statically reachable from `entry_pc`.
    pub fn unreachable_blocks(&self, entry_pc: usize) -> BTreeSet<usize> {
        let reachable = self.reachable_from(entry_pc, self.blocks.len().max(1));
        self.blocks
            .keys()
            .copied()
            .filter(|pc| !reachable.contains(pc))
            .collect()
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

/// Cooper-Harvey-Kennedy dominator intersection using reverse-postorder indices.
fn intersect_dominators(
    mut b1: usize,
    mut b2: usize,
    dom: &[Option<usize>],
    index: &BTreeMap<usize, usize>,
) -> usize {
    while b1 != b2 {
        while index.get(&b1).copied().unwrap_or(usize::MAX)
            > index.get(&b2).copied().unwrap_or(usize::MAX)
        {
            match index.get(&b1).and_then(|&i| dom[i]) {
                Some(next) => b1 = next,
                None => return b1,
            }
        }
        while index.get(&b2).copied().unwrap_or(usize::MAX)
            > index.get(&b1).copied().unwrap_or(usize::MAX)
        {
            match index.get(&b2).and_then(|&i| dom[i]) {
                Some(next) => b2 = next,
                None => return b2,
            }
        }
    }
    b1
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
