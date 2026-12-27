use evm_re::cfg::{BasicBlock, CfgEdge, ControlFlowGraph, EdgeKind, NaturalLoop};
use evm_re::disasm::{disassemble, format_listing, instruction_at_pc};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

fn block_pcs(cfg: &ControlFlowGraph) -> Vec<usize> {
    cfg.blocks.keys().copied().collect()
}

fn edge_targets(cfg: &ControlFlowGraph, pc: usize) -> Vec<(usize, EdgeKind)> {
    cfg.blocks[&pc]
        .edges
        .iter()
        .map(|e| (e.target_pc, e.kind.clone()))
        .collect()
}

#[test]
fn push_immediate_jumpdest_byte_not_decoded() {
    // PUSH1 0x5b followed by STOP: the 0x5b byte is an immediate, not a JUMPDEST.
    let code = [0x60, 0x5b, 0x00];
    let insns = disassemble(&code);
    assert_eq!(insns.len(), 2);
    assert_eq!(insns[0].pc, 0);
    assert_eq!(insns[0].opcode.name, "PUSH1");
    assert_eq!(insns[0].immediate, vec![0x5b]);
    assert_eq!(insns[1].pc, 2);
    assert_eq!(insns[1].opcode.name, "STOP");
    assert!(instruction_at_pc(&insns, 1).is_none());

    let cfg = ControlFlowGraph::build(&insns);
    assert!(cfg.valid_jumpdests.is_empty());
    assert_eq!(block_pcs(&cfg), vec![0]);
    assert!(cfg.blocks[&0].edges.is_empty());

    // PUSH32 with every immediate byte equal to 0x5b, then an actual JUMPDEST.
    let mut code = vec![0x7f];
    code.extend_from_slice(&[0x5b; 32]);
    code.push(0x5b);
    code.push(0x00);
    let insns = disassemble(&code);
    assert_eq!(insns.len(), 3);
    assert_eq!(insns[0].pc, 0);
    assert_eq!(insns[0].immediate.len(), 32);
    assert_eq!(insns[0].byte_len(), 33);
    assert_eq!(insns[1].pc, 33);
    assert_eq!(insns[1].opcode.name, "JUMPDEST");
    assert_eq!(insns[2].pc, 34);

    let cfg = ControlFlowGraph::build(&insns);
    assert_eq!(
        cfg.valid_jumpdests.iter().copied().collect::<Vec<_>>(),
        vec![33]
    );
    assert_eq!(block_pcs(&cfg), vec![0, 33]);
    assert_eq!(edge_targets(&cfg, 0), vec![(33, EdgeKind::Fallthrough)]);
    assert_eq!(edge_targets(&cfg, 33), Vec::<(usize, EdgeKind)>::new());
}

#[test]
fn truncated_pushes_are_zero_padded() {
    // PUSH1 at EOF with no immediate byte.
    let insns = disassemble(&[0x60]);
    assert_eq!(insns.len(), 1);
    assert_eq!(insns[0].pc, 0);
    assert_eq!(insns[0].byte_len(), 2);
    assert_eq!(insns[0].immediate, vec![0x00]);
    assert_eq!(insns[0].imm_as_u64(), Some(0));

    // PUSH2 with one immediate byte at EOF.
    let insns = disassemble(&[0x61, 0xab]);
    assert_eq!(insns.len(), 1);
    assert_eq!(insns[0].pc, 0);
    assert_eq!(insns[0].byte_len(), 3);
    assert_eq!(insns[0].immediate, vec![0xab, 0x00]);
    assert_eq!(insns[0].imm_as_u64(), Some(0xab00));

    // PUSH32 with two immediate bytes at EOF.
    let insns = disassemble(&[0x7f, 0xde, 0xad]);
    assert_eq!(insns.len(), 1);
    assert_eq!(insns[0].pc, 0);
    assert_eq!(insns[0].byte_len(), 33);
    assert_eq!(insns[0].immediate.len(), 32);
    assert_eq!(&insns[0].immediate[..2], &[0xde, 0xad]);
    assert!(insns[0].immediate[2..].iter().all(|&b| b == 0));
    // The significant immediate is still 32 bytes wide, so it does not fit in u64.
    assert_eq!(insns[0].imm_as_u64(), None);

    // Truncated PUSH followed by an opcode must not consume bytes past code length in bad ways.
    let insns = disassemble(&[0x60, 0x80, 0x60, 0x40, 0x52, 0x5b, 0x00]);
    assert_eq!(insns.len(), 5);
    assert_eq!(
        insns.iter().map(|i| i.pc).collect::<Vec<_>>(),
        vec![0, 2, 4, 5, 6]
    );
    for insn in &insns {
        assert_eq!(insn.byte_len(), 1 + insn.immediate.len());
    }
}

#[test]
fn immediate_helper_edge_cases_and_listing_helpers() {
    // PUSH0, PUSH1, PUSH4, PUSH5, leading-zero PUSH32, and wide non-zero PUSH9.
    let mut code = vec![
        0x5f, // PUSH0
        0x60, 0x05, // PUSH1 0x05
        0x63, 0xaa, 0xbb, 0xcc, 0xdd, // PUSH4
        0x64, 0x01, 0x02, 0x03, 0x04, 0x05, // PUSH5
        0x7f, // PUSH32
    ];
    code.extend_from_slice(&[0u8; 31]);
    code.push(5); // PUSH32 0x00..0005
    code.push(0x68); // PUSH9
    code.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0, 0]); // 9 significant bytes
    let insns = disassemble(&code);
    assert_eq!(insns.len(), 6);

    assert_eq!(insns[0].imm_as_u64(), Some(0));
    assert_eq!(insns[0].imm_as_word32(), Some([0u8; 32]));
    assert_eq!(insns[0].imm_as_selector4(), None);

    assert_eq!(insns[1].imm_as_u64(), Some(5));
    assert_eq!(insns[1].imm_as_selector4(), Some([0, 0, 0, 5]));

    assert_eq!(insns[2].imm_as_u64(), Some(0xaabb_ccdd));
    assert_eq!(insns[2].imm_as_selector4(), Some([0xaa, 0xbb, 0xcc, 0xdd]));

    assert_eq!(insns[3].imm_as_u64(), Some(0x0001_0203_0405));
    assert_eq!(insns[3].imm_as_selector4(), None);

    let mut expected_word = [0u8; 32];
    expected_word[31] = 5;
    assert_eq!(insns[4].imm_as_u64(), Some(5));
    assert_eq!(insns[4].imm_as_word32(), Some(expected_word));

    assert_eq!(insns[5].imm_as_u64(), None);
    let wide_word = insns[5].imm_as_word32().unwrap();
    assert_eq!(wide_word[23], 1);
    assert!(wide_word[..23].iter().all(|&b| b == 0));
    assert!(wide_word[24..].iter().all(|&b| b == 0));

    // Listing + binary-search PC lookup.
    let listing_code = [0x60, 0x80, 0x60, 0x40, 0x52, 0x5b, 0x00];
    let insns = disassemble(&listing_code);
    assert_eq!(
        format_listing(&insns),
        "0x0000: PUSH1 0x80\n\
         0x0002: PUSH1 0x40\n\
         0x0004: MSTORE\n\
         0x0005: JUMPDEST\n\
         0x0006: STOP"
    );
    assert_eq!(instruction_at_pc(&insns, 0).unwrap().opcode.name, "PUSH1");
    assert_eq!(instruction_at_pc(&insns, 2).unwrap().pc, 2);
    assert_eq!(
        instruction_at_pc(&insns, 5).unwrap().opcode.name,
        "JUMPDEST"
    );
    assert_eq!(instruction_at_pc(&insns, 6).unwrap().opcode.name, "STOP");
    assert!(instruction_at_pc(&insns, 1).is_none());
    assert!(instruction_at_pc(&insns, 3).is_none());
    assert!(instruction_at_pc(&insns, 7).is_none());
    assert!(instruction_at_pc(&insns, usize::MAX).is_none());
}

#[test]
fn empty_bytecode_is_handled_without_panicking() {
    let insns = disassemble(&[]);
    assert!(insns.is_empty());
    assert_eq!(format_listing(&insns), "");
    assert!(instruction_at_pc(&insns, 0).is_none());

    let cfg = ControlFlowGraph::build(&insns);
    assert!(cfg.blocks.is_empty());
    assert!(cfg.valid_jumpdests.is_empty());
    assert!(cfg.dynamic_jump_blocks.is_empty());
    assert!(cfg.block_containing_pc(0).is_none());
    assert!(cfg.predecessors().is_empty());
    assert!(cfg.reverse_postorder(0).is_empty());
    assert!(cfg.immediate_dominators(0).is_empty());
    assert!(cfg.natural_loops(0).is_empty());
    assert!(cfg.unreachable_blocks(0).is_empty());
    assert!(cfg.reachable_from(0, 64).is_empty());
}

#[test]
fn jump_to_non_jumpdest_is_dynamic_without_invalid_edge() {
    // PUSH1 0x03, JUMP -> target pc3 is STOP, not JUMPDEST.
    let code = [0x60, 0x03, 0x56, 0x00];
    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    assert!(cfg.valid_jumpdests.is_empty());
    assert_eq!(block_pcs(&cfg), vec![0, 3]);
    assert!(cfg.blocks[&0].has_dynamic_jump);
    assert!(cfg.blocks[&0].edges.is_empty());
    assert_eq!(cfg.dynamic_jump_blocks, vec![0]);
    assert!(cfg.reachable_from(0, 64) == BTreeSet::from([0]));
    assert_eq!(cfg.unreachable_blocks(0), BTreeSet::from([3]));
}

#[test]
fn jumpi_emits_true_and_false_edges_and_omits_fallthrough_at_eof() {
    // Conditional jump with fallthrough.
    // 0: PUSH1 5, 2: JUMPI, 3: STOP, 4: INVALID, 5: JUMPDEST, 6: STOP
    let code = [0x60, 0x05, 0x57, 0x00, 0xfe, 0x5b, 0x00];
    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    assert_eq!(
        edge_targets(&cfg, 0),
        vec![
            (5, EdgeKind::ConditionalJumpTrue),
            (3, EdgeKind::ConditionalJumpFalse)
        ]
    );
    assert!(!cfg.blocks[&0].has_dynamic_jump);
    assert!(cfg.dynamic_jump_blocks.is_empty());

    // JUMPI as the final instruction: true target present, no false fallthrough edge.
    // 0: JUMPDEST, 1: PUSH1 0, 3: JUMPI
    let code = [0x5b, 0x60, 0x00, 0x57];
    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    assert_eq!(block_pcs(&cfg), vec![0]);
    assert_eq!(
        edge_targets(&cfg, 0),
        vec![(0, EdgeKind::ConditionalJumpTrue)]
    );
    assert!(!cfg.blocks[&0].has_dynamic_jump);
    assert!(
        cfg.blocks[&0]
            .edges
            .iter()
            .all(|e| e.kind != EdgeKind::ConditionalJumpFalse)
    );

    // Dynamic JUMPI still has its conditional false fallthrough.
    // 0: PUSH1 3, 2: JUMPI, 3: STOP (target 3 is not a JUMPDEST)
    let code = [0x60, 0x03, 0x57, 0x00];
    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    assert_eq!(
        edge_targets(&cfg, 0),
        vec![(3, EdgeKind::ConditionalJumpFalse)]
    );
    assert!(cfg.blocks[&0].has_dynamic_jump);
    assert_eq!(cfg.dynamic_jump_blocks, vec![0]);
}

#[test]
fn diamond_cfg_dominators_and_rpo() {
    // 0: PUSH1 6, 2: JUMPI (true -> 6, false -> 3)
    // 3: PUSH1 10, 5: JUMP -> 10
    // 6: JUMPDEST, 7: PUSH1 10, 9: JUMP -> 10
    // 10: JUMPDEST, 11: STOP
    let code = [
        0x60, 0x06, 0x57, 0x60, 0x0a, 0x56, 0x5b, 0x60, 0x0a, 0x56, 0x5b, 0x00,
    ];
    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    assert_eq!(block_pcs(&cfg), vec![0, 3, 6, 10]);

    assert_eq!(
        cfg.predecessors(),
        BTreeMap::from([(0, vec![]), (3, vec![0]), (6, vec![0]), (10, vec![3, 6]),])
    );
    assert_eq!(cfg.reverse_postorder(0), vec![0, 3, 6, 10]);

    let idom = cfg.immediate_dominators(0);
    assert_eq!(idom, BTreeMap::from([(0, 0), (3, 0), (6, 0), (10, 0)]));
    assert!(cfg.dominates(&idom, 0, 10));
    assert!(cfg.dominates(&idom, 0, 0));
    assert!(!cfg.dominates(&idom, 3, 10));
    assert!(!cfg.dominates(&idom, 6, 10));
    assert!(cfg.dominates(&idom, 3, 3));
    assert!(!cfg.dominates(&idom, 10, 3));
    assert!(cfg.natural_loops(0).is_empty());
    assert!(cfg.unreachable_blocks(0).is_empty());

    // Block lookup by PC, including interior PCs.
    assert_eq!(cfg.block_containing_pc(0).unwrap().start_pc, 0);
    assert_eq!(cfg.block_containing_pc(2).unwrap().start_pc, 0);
    assert_eq!(cfg.block_containing_pc(3).unwrap().start_pc, 3);
    assert_eq!(cfg.block_containing_pc(5).unwrap().start_pc, 3);
    assert_eq!(cfg.block_containing_pc(6).unwrap().start_pc, 6);
    assert_eq!(cfg.block_containing_pc(10).unwrap().start_pc, 10);
    assert_eq!(cfg.block_containing_pc(11).unwrap().start_pc, 10);
    assert!(cfg.block_containing_pc(12).is_none());
    assert!(cfg.blocks.get(&0).unwrap().end_pc == 3);
}

#[test]
fn single_loop_and_self_loop() {
    // Single loop: header pc0, body/latch pc6, exit pc9.
    // 0: JUMPDEST, 1: PUSH1 0, 3: PUSH1 9, 5: JUMPI (true -> 9, false -> 6)
    // 6: PUSH1 0, 8: JUMP -> 0
    // 9: JUMPDEST, 10: STOP
    let code = [
        0x5b, 0x60, 0x00, 0x60, 0x09, 0x57, 0x60, 0x00, 0x56, 0x5b, 0x00,
    ];
    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    assert_eq!(block_pcs(&cfg), vec![0, 6, 9]);
    assert_eq!(
        cfg.predecessors(),
        BTreeMap::from([(0, vec![6]), (6, vec![0]), (9, vec![0])])
    );
    assert_eq!(cfg.reverse_postorder(0), vec![0, 6, 9]);

    let idom = cfg.immediate_dominators(0);
    assert_eq!(idom, BTreeMap::from([(0, 0), (6, 0), (9, 0)]));
    assert!(cfg.dominates(&idom, 0, 6));
    assert!(cfg.dominates(&idom, 0, 9));

    assert_eq!(
        cfg.natural_loops(0),
        vec![NaturalLoop {
            header_pc: 0,
            back_edges: vec![6],
            body_pcs: BTreeSet::from([0, 6]),
        }]
    );
    assert!(cfg.unreachable_blocks(0).is_empty());

    // Self-loop: JUMPDEST; PUSH1 header; JUMP.
    let code = [0x5b, 0x60, 0x00, 0x56];
    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    assert_eq!(block_pcs(&cfg), vec![0]);
    assert_eq!(cfg.predecessors(), BTreeMap::from([(0, vec![0])]));
    let idom = cfg.immediate_dominators(0);
    assert_eq!(idom, BTreeMap::from([(0, 0)]));
    assert!(cfg.dominates(&idom, 0, 0));
    assert_eq!(
        cfg.natural_loops(0),
        vec![NaturalLoop {
            header_pc: 0,
            back_edges: vec![0],
            body_pcs: BTreeSet::from([0]),
        }]
    );
}

#[test]
fn nested_loops() {
    // Outer header pc0 (loop back edge from pc15); inner header pc6 (back edge from pc12).
    let code = [
        0x5b, 0x60, 0x00, 0x60, 0x13, 0x57, // 0: outer header, JUMPI -> 19 / 6
        0x5b, 0x60, 0x00, 0x60, 0x0f, 0x57, // 6: inner header, JUMPI -> 15 / 12
        0x60, 0x06, 0x56, // 12: PUSH1 6, JUMP -> 6
        0x5b, 0x60, 0x00, 0x56, // 15: PUSH1 0, JUMP -> 0
        0x5b, 0x00, // 19: JUMPDEST, STOP
    ];
    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    assert_eq!(block_pcs(&cfg), vec![0, 6, 12, 15, 19]);
    assert_eq!(
        cfg.predecessors(),
        BTreeMap::from([
            (0, vec![15]),
            (6, vec![0, 12]),
            (12, vec![6]),
            (15, vec![6]),
            (19, vec![0]),
        ])
    );

    let idom = cfg.immediate_dominators(0);
    assert_eq!(
        idom,
        BTreeMap::from([(0, 0), (6, 0), (12, 6), (15, 6), (19, 0)])
    );
    assert!(cfg.dominates(&idom, 0, 12));
    assert!(cfg.dominates(&idom, 6, 12));
    assert!(!cfg.dominates(&idom, 12, 6));
    assert!(cfg.dominates(&idom, 0, 15));

    assert_eq!(
        cfg.natural_loops(0),
        vec![
            NaturalLoop {
                header_pc: 0,
                back_edges: vec![15],
                body_pcs: BTreeSet::from([0, 6, 12, 15]),
            },
            NaturalLoop {
                header_pc: 6,
                back_edges: vec![12],
                body_pcs: BTreeSet::from([6, 12]),
            },
        ]
    );
    assert!(cfg.unreachable_blocks(0).is_empty());
}

#[test]
fn multi_latch_loop_merges_back_edges() {
    // Header pc0 splits to latch A (pc6) and latch B (pc9); both jump back to pc0.
    let code = [
        0x5b, 0x60, 0x00, 0x60, 0x09, 0x57, // 0: header, JUMPI -> 9 / 6
        0x60, 0x00, 0x56, // 6: latch A -> 0
        0x5b, 0x60, 0x00, 0x56, // 9: latch B -> 0
    ];
    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    assert_eq!(block_pcs(&cfg), vec![0, 6, 9]);
    assert_eq!(
        cfg.predecessors(),
        BTreeMap::from([(0, vec![6, 9]), (6, vec![0]), (9, vec![0])])
    );
    let idom = cfg.immediate_dominators(0);
    assert_eq!(idom, BTreeMap::from([(0, 0), (6, 0), (9, 0)]));
    assert!(cfg.dominates(&idom, 0, 6));
    assert!(cfg.dominates(&idom, 0, 9));
    assert_eq!(
        cfg.natural_loops(0),
        vec![NaturalLoop {
            header_pc: 0,
            back_edges: vec![6, 9],
            body_pcs: BTreeSet::from([0, 6, 9]),
        }]
    );
}

#[test]
fn irreducible_cfg_has_no_natural_loops() {
    // Entry pc0 branches to B (pc5) and A (pc9); B -> A and A -> B with no single dominator.
    let code = [
        0x60, 0x00, 0x60, 0x09, 0x57, // 0: PUSH1 0, PUSH1 9, JUMPI -> 9 / 5
        0x5b, 0x60, 0x09, 0x56, // 5: JUMPDEST B, PUSH1 9, JUMP -> 9
        0x5b, 0x60, 0x05, 0x56, // 9: JUMPDEST A, PUSH1 5, JUMP -> 5
    ];
    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    assert_eq!(block_pcs(&cfg), vec![0, 5, 9]);
    assert_eq!(
        cfg.predecessors(),
        BTreeMap::from([(0, vec![]), (5, vec![0, 9]), (9, vec![0, 5])])
    );
    let idom = cfg.immediate_dominators(0);
    assert_eq!(idom, BTreeMap::from([(0, 0), (5, 0), (9, 0)]));
    assert!(!cfg.dominates(&idom, 5, 9));
    assert!(!cfg.dominates(&idom, 9, 5));
    assert!(cfg.natural_loops(0).is_empty());
    assert!(cfg.unreachable_blocks(0).is_empty());
}

#[test]
fn unreachable_blocks_are_detected() {
    // Entry pc0 is STOP; the remaining blocks cannot be reached statically.
    // 0: STOP, 1: JUMPDEST, 2: STOP, 3: JUMPDEST, 4: PUSH1 1, 6: JUMP -> 1
    let code = [0x00, 0x5b, 0x00, 0x5b, 0x60, 0x01, 0x56];
    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    assert_eq!(block_pcs(&cfg), vec![0, 1, 3]);
    assert_eq!(cfg.reverse_postorder(0), vec![0]);
    assert_eq!(cfg.immediate_dominators(0), BTreeMap::from([(0, 0)]));
    assert_eq!(cfg.unreachable_blocks(0), BTreeSet::from([1, 3]));
    assert_eq!(
        cfg.predecessors(),
        BTreeMap::from([(0, vec![]), (1, vec![3]), (3, vec![])])
    );
    assert!(cfg.natural_loops(0).is_empty());
    // A non-existent entry has no reachable blocks, so every block is unreachable.
    assert_eq!(cfg.unreachable_blocks(99), BTreeSet::from([0, 1, 3]));
    assert!(cfg.reverse_postorder(99).is_empty());
    assert!(cfg.immediate_dominators(99).is_empty());
    assert!(cfg.block_containing_pc(99).is_none());
}

fn edge(target_pc: usize, kind: EdgeKind) -> CfgEdge {
    CfgEdge { target_pc, kind }
}

fn synthetic_cfg(blocks: &[(usize, Vec<CfgEdge>)]) -> ControlFlowGraph {
    let blocks: BTreeMap<usize, BasicBlock> = blocks
        .iter()
        .map(|(pc, edges)| {
            (
                *pc,
                BasicBlock {
                    start_pc: *pc,
                    end_pc: *pc + 1,
                    insn_start: 0,
                    insn_end: 0,
                    edges: edges.clone(),
                    has_dynamic_jump: false,
                    ends_with_revert: false,
                    ends_with_return: false,
                    ends_with_stop: false,
                },
            )
        })
        .collect();
    ControlFlowGraph {
        blocks,
        valid_jumpdests: BTreeSet::new(),
        dynamic_jump_blocks: Vec::new(),
    }
}

struct Lcg(u64);

impl Lcg {
    fn next_u64(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next_u64() >> 33) as usize % bound
    }
}

fn random_cfg(rng: &mut Lcg, idx: usize) -> (ControlFlowGraph, Vec<usize>) {
    let n = 1 + rng.below(10);
    let pcs: Vec<usize> = (0..n)
        .map(|i| {
            if idx.is_multiple_of(7) {
                i * 5 + 3
            } else {
                i * 4
            }
        })
        .collect();
    let mut blocks = BTreeMap::new();
    for &pc in &pcs {
        let edge_count = rng.below(4);
        let mut edges = Vec::with_capacity(edge_count);
        for _ in 0..edge_count {
            let target_pc = if rng.below(12) == 0 {
                10_000 + idx
            } else {
                pcs[rng.below(n)]
            };
            let kind = match rng.below(4) {
                0 => EdgeKind::Fallthrough,
                1 => EdgeKind::Jump,
                2 => EdgeKind::ConditionalJumpTrue,
                _ => EdgeKind::ConditionalJumpFalse,
            };
            edges.push(edge(target_pc, kind));
        }
        blocks.insert(
            pc,
            BasicBlock {
                start_pc: pc,
                end_pc: pc + 1,
                insn_start: 0,
                insn_end: 1,
                edges,
                has_dynamic_jump: false,
                ends_with_revert: false,
                ends_with_return: false,
                ends_with_stop: false,
            },
        );
    }
    let cfg = ControlFlowGraph {
        blocks,
        valid_jumpdests: BTreeSet::new(),
        dynamic_jump_blocks: Vec::new(),
    };
    (cfg, pcs)
}

fn oracle_reachable(cfg: &ControlFlowGraph, entry_pc: usize) -> BTreeSet<usize> {
    let mut visited = BTreeSet::new();
    if !cfg.blocks.contains_key(&entry_pc) {
        return visited;
    }
    visited.insert(entry_pc);
    let mut queue = VecDeque::from([entry_pc]);
    while let Some(pc) = queue.pop_front() {
        if let Some(block) = cfg.blocks.get(&pc) {
            for edge in &block.edges {
                if cfg.blocks.contains_key(&edge.target_pc) && visited.insert(edge.target_pc) {
                    queue.push_back(edge.target_pc);
                }
            }
        }
    }
    visited
}

fn oracle_predecessors(cfg: &ControlFlowGraph) -> BTreeMap<usize, BTreeSet<usize>> {
    let mut preds: BTreeMap<usize, BTreeSet<usize>> =
        cfg.blocks.keys().map(|&pc| (pc, BTreeSet::new())).collect();
    for (&src, block) in &cfg.blocks {
        for edge in &block.edges {
            if let Some(target_preds) = preds.get_mut(&edge.target_pc) {
                target_preds.insert(src);
            }
        }
    }
    preds
}

fn oracle_rpo(cfg: &ControlFlowGraph, entry_pc: usize) -> Vec<usize> {
    fn dfs(
        pc: usize,
        cfg: &ControlFlowGraph,
        visited: &mut BTreeSet<usize>,
        postorder: &mut Vec<usize>,
    ) {
        visited.insert(pc);
        if let Some(block) = cfg.blocks.get(&pc) {
            for edge in &block.edges {
                if cfg.blocks.contains_key(&edge.target_pc) && !visited.contains(&edge.target_pc) {
                    dfs(edge.target_pc, cfg, visited, postorder);
                }
            }
        }
        postorder.push(pc);
    }
    if !cfg.blocks.contains_key(&entry_pc) {
        return Vec::new();
    }
    let mut visited = BTreeSet::new();
    let mut postorder = Vec::new();
    dfs(entry_pc, cfg, &mut visited, &mut postorder);
    postorder.reverse();
    postorder
}

fn oracle_dominator_sets(
    cfg: &ControlFlowGraph,
    entry_pc: usize,
) -> BTreeMap<usize, BTreeSet<usize>> {
    let reachable = oracle_reachable(cfg, entry_pc);
    if reachable.is_empty() {
        return BTreeMap::new();
    }
    let preds = oracle_predecessors(cfg);
    let mut dom: BTreeMap<usize, BTreeSet<usize>> = reachable
        .iter()
        .map(|&pc| {
            let initial = if pc == entry_pc {
                BTreeSet::from([pc])
            } else {
                reachable.clone()
            };
            (pc, initial)
        })
        .collect();
    loop {
        let mut changed = false;
        for &pc in &reachable {
            if pc == entry_pc {
                continue;
            }
            let mut intersection: Option<BTreeSet<usize>> = None;
            for &pred in &preds[&pc] {
                if !reachable.contains(&pred) {
                    continue;
                }
                intersection = Some(match intersection {
                    None => dom[&pred].clone(),
                    Some(current) => current.intersection(&dom[&pred]).copied().collect(),
                });
            }
            let mut next = intersection.unwrap_or_default();
            next.insert(pc);
            if next != dom[&pc] {
                dom.insert(pc, next);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    dom
}

fn oracle_idom_from_dom(
    dom: &BTreeMap<usize, BTreeSet<usize>>,
    entry_pc: usize,
) -> BTreeMap<usize, usize> {
    let mut idom = BTreeMap::new();
    for (&node, dom_node) in dom {
        if node == entry_pc {
            idom.insert(node, node);
            continue;
        }
        let best = dom_node
            .iter()
            .copied()
            .filter(|&candidate| candidate != node)
            .max_by_key(|candidate| dom[candidate].len())
            .expect("reachable non-entry block must have a strict dominator");
        idom.insert(node, best);
    }
    idom
}

fn oracle_natural_loops_from_dom(
    cfg: &ControlFlowGraph,
    dom: &BTreeMap<usize, BTreeSet<usize>>,
) -> Vec<NaturalLoop> {
    if dom.is_empty() {
        return Vec::new();
    }
    let preds = oracle_predecessors(cfg);
    let mut by_header: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for (&src, block) in &cfg.blocks {
        let Some(src_dom) = dom.get(&src) else {
            continue;
        };
        for edge in &block.edges {
            let header = edge.target_pc;
            if dom.contains_key(&header) && src_dom.contains(&header) {
                by_header.entry(header).or_default().insert(src);
            }
        }
    }
    let mut loops = Vec::new();
    for (header, tails) in by_header {
        let mut body = BTreeSet::from([header]);
        let mut stack: Vec<usize> = tails.iter().copied().collect();
        while let Some(node) = stack.pop() {
            if !body.insert(node) {
                continue;
            }
            if let Some(node_preds) = preds.get(&node) {
                for &pred in node_preds {
                    if dom.contains_key(&pred) && !body.contains(&pred) {
                        stack.push(pred);
                    }
                }
            }
        }
        loops.push(NaturalLoop {
            header_pc: header,
            back_edges: tails.into_iter().collect(),
            body_pcs: body,
        });
    }
    loops
}

fn assert_cfg_analysis_matches_oracle(cfg: &ControlFlowGraph, entry_pc: usize, label: &str) {
    let reachable = oracle_reachable(cfg, entry_pc);
    let rpo = cfg.reverse_postorder(entry_pc);
    assert_eq!(rpo, oracle_rpo(cfg, entry_pc), "{label}: reverse_postorder");
    assert_eq!(
        rpo.iter().copied().collect::<BTreeSet<_>>(),
        reachable,
        "{label}: reverse_postorder set"
    );
    assert_eq!(
        rpo.len(),
        reachable.len(),
        "{label}: reverse_postorder duplicates"
    );
    if reachable.is_empty() {
        assert!(rpo.is_empty(), "{label}: rpo must be empty");
    } else {
        assert_eq!(rpo[0], entry_pc, "{label}: rpo must start at entry");
    }
    assert_eq!(
        cfg.reverse_postorder(entry_pc),
        rpo,
        "{label}: reverse_postorder determinism"
    );

    let preds = oracle_predecessors(cfg);
    let expected_preds: BTreeMap<usize, Vec<usize>> = preds
        .iter()
        .map(|(&pc, set)| (pc, set.iter().copied().collect()))
        .collect();
    assert_eq!(cfg.predecessors(), expected_preds, "{label}: predecessors");

    let dom_sets = oracle_dominator_sets(cfg, entry_pc);
    let expected_idom = oracle_idom_from_dom(&dom_sets, entry_pc);
    let idom = cfg.immediate_dominators(entry_pc);
    assert_eq!(idom, expected_idom, "{label}: immediate_dominators");

    let nodes: Vec<usize> = cfg.blocks.keys().copied().collect();
    for &a in &nodes {
        for &b in &nodes {
            let expected = dom_sets.get(&b).is_some_and(|dom_b| dom_b.contains(&a));
            assert_eq!(
                cfg.dominates(&idom, a, b),
                expected,
                "{label}: dominates({a}, {b})"
            );
            assert_eq!(
                cfg.dominates(&expected_idom, a, b),
                expected,
                "{label}: oracle-idom dominates({a}, {b})"
            );
        }
        assert!(
            !cfg.dominates(&idom, a, usize::MAX),
            "{label}: dominates missing node {a}"
        );
    }
    let missing_dom = 100_000 + entry_pc;
    for &b in &nodes {
        assert!(
            !cfg.dominates(&idom, missing_dom, b),
            "{label}: unreachable dom dominates {b}"
        );
    }

    let expected_loops = oracle_natural_loops_from_dom(cfg, &dom_sets);
    assert_eq!(
        cfg.natural_loops(entry_pc),
        expected_loops,
        "{label}: natural_loops"
    );

    let expected_unreachable: BTreeSet<usize> = nodes
        .iter()
        .copied()
        .filter(|pc| !reachable.contains(pc))
        .collect();
    assert_eq!(
        cfg.unreachable_blocks(entry_pc),
        expected_unreachable,
        "{label}: unreachable_blocks"
    );
}

#[test]
fn differential_random_cfgs_match_brute_force_oracle() {
    let mut rng = Lcg(0x5eed_1234_9abc_def1);
    for idx in 0..140 {
        let (cfg, pcs) = random_cfg(&mut rng, idx);
        for &entry_pc in &pcs {
            assert_cfg_analysis_matches_oracle(
                &cfg,
                entry_pc,
                &format!("random cfg {idx} entry {entry_pc}"),
            );
        }
        assert_cfg_analysis_matches_oracle(
            &cfg,
            100_000 + idx,
            &format!("random cfg {idx} missing entry"),
        );
    }
}

#[test]
fn targeted_cfg_families_match_oracle() {
    // Irreducible two-entry loop plus a disconnected self-loop.
    let irreducible = synthetic_cfg(&[
        (
            0,
            vec![
                edge(10, EdgeKind::ConditionalJumpTrue),
                edge(20, EdgeKind::ConditionalJumpFalse),
            ],
        ),
        (10, vec![edge(20, EdgeKind::Jump)]),
        (20, vec![edge(10, EdgeKind::Jump)]),
        (40, vec![edge(40, EdgeKind::Jump)]),
    ]);
    for entry in [0, 10, 20, 40, 999] {
        assert_cfg_analysis_matches_oracle(&irreducible, entry, "irreducible/disconnected");
    }
    assert!(irreducible.natural_loops(0).is_empty());
    assert_eq!(
        irreducible.immediate_dominators(10),
        BTreeMap::from([(10, 10), (20, 10)])
    );
    assert_eq!(
        irreducible.natural_loops(10),
        vec![NaturalLoop {
            header_pc: 10,
            back_edges: vec![20],
            body_pcs: BTreeSet::from([10, 20]),
        }]
    );
    assert_eq!(irreducible.unreachable_blocks(0), BTreeSet::from([40]));

    // Nested loops sharing one latch tail that branches back to both headers.
    let shared_latch = synthetic_cfg(&[
        (0, vec![edge(10, EdgeKind::Fallthrough)]),
        (10, vec![edge(20, EdgeKind::Fallthrough)]),
        (
            20,
            vec![
                edge(10, EdgeKind::ConditionalJumpTrue),
                edge(0, EdgeKind::ConditionalJumpFalse),
            ],
        ),
    ]);
    for entry in [0, 10, 20, 999] {
        assert_cfg_analysis_matches_oracle(&shared_latch, entry, "shared latch");
    }
    assert_eq!(
        shared_latch.natural_loops(0),
        vec![
            NaturalLoop {
                header_pc: 0,
                back_edges: vec![20],
                body_pcs: BTreeSet::from([0, 10, 20]),
            },
            NaturalLoop {
                header_pc: 10,
                back_edges: vec![20],
                body_pcs: BTreeSet::from([10, 20]),
            },
        ]
    );

    // Dead cycle, plus a dead predecessor feeding a reachable loop body.
    let dead_into_loop = synthetic_cfg(&[
        (0, vec![edge(10, EdgeKind::Fallthrough)]),
        (10, vec![edge(0, EdgeKind::Jump)]),
        (30, vec![edge(10, EdgeKind::Jump)]),
        (40, vec![edge(50, EdgeKind::Jump)]),
        (50, vec![edge(40, EdgeKind::Jump)]),
    ]);
    for entry in [0, 10, 40, 999] {
        assert_cfg_analysis_matches_oracle(&dead_into_loop, entry, "dead into loop");
    }
    assert_eq!(
        dead_into_loop.natural_loops(0),
        vec![NaturalLoop {
            header_pc: 0,
            back_edges: vec![10],
            body_pcs: BTreeSet::from([0, 10]),
        }]
    );
    assert_eq!(
        dead_into_loop.unreachable_blocks(0),
        BTreeSet::from([30, 40, 50])
    );

    // Shared header with multiple tails, ordered deterministically by tail PC.
    let multi_tail = synthetic_cfg(&[
        (0, vec![edge(10, EdgeKind::Fallthrough)]),
        (
            10,
            vec![
                edge(30, EdgeKind::ConditionalJumpTrue),
                edge(20, EdgeKind::ConditionalJumpFalse),
            ],
        ),
        (20, vec![edge(10, EdgeKind::Jump)]),
        (30, vec![edge(10, EdgeKind::Jump)]),
    ]);
    assert_cfg_analysis_matches_oracle(&multi_tail, 0, "multi-tail shared header");
    assert_eq!(
        multi_tail.natural_loops(0),
        vec![NaturalLoop {
            header_pc: 10,
            back_edges: vec![20, 30],
            body_pcs: BTreeSet::from([10, 20, 30]),
        }]
    );

    // Non-zero entry ordering: loops sorted by header PC regardless of insertion order.
    let ordering = synthetic_cfg(&[
        (5, vec![edge(5, EdgeKind::Jump)]),
        (15, vec![edge(20, EdgeKind::Fallthrough)]),
        (20, vec![edge(15, EdgeKind::Jump)]),
        (
            30,
            vec![
                edge(40, EdgeKind::ConditionalJumpTrue),
                edge(15, EdgeKind::ConditionalJumpFalse),
            ],
        ),
        (40, vec![edge(30, EdgeKind::Jump)]),
    ]);
    for entry in [5, 15, 30, 999] {
        assert_cfg_analysis_matches_oracle(&ordering, entry, "ordering");
    }
    assert_eq!(
        ordering.natural_loops(5),
        vec![NaturalLoop {
            header_pc: 5,
            back_edges: vec![5],
            body_pcs: BTreeSet::from([5]),
        }]
    );
    assert_eq!(
        ordering.natural_loops(30),
        vec![
            NaturalLoop {
                header_pc: 15,
                back_edges: vec![20],
                body_pcs: BTreeSet::from([15, 20]),
            },
            NaturalLoop {
                header_pc: 30,
                back_edges: vec![40],
                body_pcs: BTreeSet::from([30, 40]),
            },
        ]
    );
}

#[test]
fn nonzero_entry_pc_on_bytecode_cfg() {
    // pc0: STOP; pc1: JUMPDEST; pc2: PUSH1 0x01; pc4: JUMP -> 1.
    let code = [0x00, 0x5b, 0x60, 0x01, 0x56];
    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    assert_eq!(block_pcs(&cfg), vec![0, 1]);
    assert_cfg_analysis_matches_oracle(&cfg, 0, "bytecode entry 0");
    assert_cfg_analysis_matches_oracle(&cfg, 1, "bytecode entry 1");
    assert_eq!(cfg.reverse_postorder(1), vec![1]);
    assert_eq!(cfg.immediate_dominators(1), BTreeMap::from([(1, 1)]));
    assert_eq!(
        cfg.natural_loops(1),
        vec![NaturalLoop {
            header_pc: 1,
            back_edges: vec![1],
            body_pcs: BTreeSet::from([1]),
        }]
    );
    assert_eq!(cfg.unreachable_blocks(1), BTreeSet::from([0]));
    assert!(cfg.reverse_postorder(77).is_empty());
    assert!(cfg.immediate_dominators(77).is_empty());
    assert!(cfg.natural_loops(77).is_empty());
    assert_eq!(cfg.unreachable_blocks(77), BTreeSet::from([0, 1]));
}

#[test]
fn block_and_instruction_lookup_boundaries() {
    // pc0 PUSH2 0x12 0x34 [0,3), pc3 JUMPDEST, pc4 PUSH1 0x05 [4,6), pc6 STOP.
    let code = [0x61, 0x12, 0x34, 0x5b, 0x60, 0x05, 0x00];
    let insns = disassemble(&code);
    assert_eq!(
        insns.iter().map(|i| i.pc).collect::<Vec<_>>(),
        vec![0, 3, 4, 6]
    );
    assert_eq!(instruction_at_pc(&insns, 0).unwrap().opcode.name, "PUSH2");
    assert!(instruction_at_pc(&insns, 1).is_none());
    assert!(instruction_at_pc(&insns, 2).is_none());
    assert_eq!(
        instruction_at_pc(&insns, 3).unwrap().opcode.name,
        "JUMPDEST"
    );
    assert_eq!(instruction_at_pc(&insns, 4).unwrap().opcode.name, "PUSH1");
    assert!(instruction_at_pc(&insns, 5).is_none());
    assert_eq!(instruction_at_pc(&insns, 6).unwrap().opcode.name, "STOP");
    assert!(instruction_at_pc(&insns, 7).is_none());

    let cfg = ControlFlowGraph::build(&insns);
    assert_eq!(block_pcs(&cfg), vec![0, 3]);
    assert_eq!(cfg.blocks[&0].end_pc, 3);
    assert_eq!(cfg.blocks[&3].end_pc, 7);
    assert_eq!(cfg.block_containing_pc(0).unwrap().start_pc, 0);
    assert_eq!(cfg.block_containing_pc(1).unwrap().start_pc, 0);
    assert_eq!(cfg.block_containing_pc(2).unwrap().start_pc, 0);
    assert_eq!(cfg.block_containing_pc(3).unwrap().start_pc, 3);
    assert_eq!(cfg.block_containing_pc(4).unwrap().start_pc, 3);
    assert_eq!(cfg.block_containing_pc(5).unwrap().start_pc, 3);
    assert_eq!(cfg.block_containing_pc(6).unwrap().start_pc, 3);
    assert!(cfg.block_containing_pc(7).is_none());
    assert!(cfg.block_containing_pc(8).is_none());
    assert!(cfg.block_containing_pc(usize::MAX).is_none());

    // Truncated trailing PUSH32 is zero-padded, so its virtual range is [0, 33).
    let insns = disassemble(&[0x7f, 0xaa]);
    let cfg = ControlFlowGraph::build(&insns);
    let block = cfg.block_containing_pc(1).unwrap();
    assert_eq!(block.start_pc, 0);
    assert_eq!(block.end_pc, 33);
    assert_eq!(cfg.block_containing_pc(32).unwrap().start_pc, 0);
    assert!(cfg.block_containing_pc(33).is_none());

    // Synthetic CFG with a non-zero block start.
    let synthetic = synthetic_cfg(&[(5, vec![])]);
    assert!(synthetic.block_containing_pc(0).is_none());
    assert!(synthetic.block_containing_pc(4).is_none());
    assert_eq!(synthetic.block_containing_pc(5).unwrap().start_pc, 5);
    assert!(synthetic.block_containing_pc(6).is_none());
}

/// How a block ends follows from its last instruction, for every byte.
#[test]
fn every_opcode_ends_a_block_in_its_own_way() {
    for byte in 0..=u8::MAX {
        // The instruction with its immediate, then JUMPDEST; STOP.
        let immediate = usize::from(evm_re::opcode::decode_opcode(byte).immediate_len);
        let mut code = vec![0x00; 1 + immediate];
        code[0] = byte;
        let next = code.len();
        code.extend([0x5b, 0x00]);
        let cfg = ControlFlowGraph::build(&disassemble(&code));
        let block = &cfg.blocks[&0];
        assert_eq!(block.end_pc, next, "{byte:#x}");
        let ends = [
            block.ends_with_revert,
            block.ends_with_return,
            block.ends_with_stop,
            block.has_dynamic_jump,
        ];
        let expected = [
            matches!(byte, 0xfd | 0xfe),
            byte == 0xf3,
            byte == 0x00,
            matches!(byte, 0x56 | 0x57),
        ];
        assert_eq!(ends, expected, "{byte:#x}");
        // An undefined opcode halts, as far as the static CFG is concerned.
        let undefined = evm_re::opcode::decode_opcode(byte).is_unknown();
        let edges = match byte {
            0x57 => vec![(next, EdgeKind::ConditionalJumpFalse)],
            0x00 | 0x56 | 0xf3 | 0xfd | 0xfe | 0xff => vec![],
            _ if undefined => vec![],
            _ => vec![(next, EdgeKind::Fallthrough)],
        };
        assert_eq!(edge_targets(&cfg, 0), edges, "{byte:#x}");
    }
}

#[test]
fn reachable_blocks_are_limited() {
    // Four times JUMPDEST: a chain of blocks.
    let cfg = ControlFlowGraph::build(&disassemble(&[0x5b; 4]));
    for limit in 1..=5 {
        let expected: BTreeSet<usize> = (0..limit.min(4)).collect();
        assert_eq!(cfg.reachable_from(0, limit), expected, "{limit}");
    }
}

#[test]
fn public_serialization_fields_are_unchanged() {
    use serde_json::{Value, json};

    let fields = |value: &Value| -> BTreeSet<String> {
        value
            .as_object()
            .expect("JSON object")
            .keys()
            .cloned()
            .collect()
    };

    let insns = disassemble(&[0x00]);
    let cfg = ControlFlowGraph::build(&insns);

    let insn_json = serde_json::to_value(&insns[0]).unwrap();
    assert_eq!(
        fields(&insn_json),
        BTreeSet::from([
            "pc".to_string(),
            "opcode".to_string(),
            "immediate".to_string(),
        ])
    );
    assert_eq!(
        fields(&insn_json["opcode"]),
        BTreeSet::from([
            "byte".to_string(),
            "name".to_string(),
            "immediate_len".to_string(),
            "inputs".to_string(),
            "outputs".to_string(),
            "is_terminator".to_string(),
            "is_state_modifying".to_string(),
            "is_state_reading".to_string(),
        ])
    );
    assert_eq!(
        insn_json,
        json!({
            "pc": 0,
            "opcode": {
                "byte": 0,
                "name": "STOP",
                "immediate_len": 0,
                "inputs": 0,
                "outputs": 0,
                "is_terminator": true,
                "is_state_modifying": false,
                "is_state_reading": false
            },
            "immediate": []
        })
    );

    let cfg_json = serde_json::to_value(&cfg).unwrap();
    assert_eq!(
        fields(&cfg_json),
        BTreeSet::from([
            "blocks".to_string(),
            "valid_jumpdests".to_string(),
            "dynamic_jump_blocks".to_string(),
        ])
    );
    let block_json = &cfg_json["blocks"]["0"];
    assert_eq!(
        fields(block_json),
        BTreeSet::from([
            "start_pc".to_string(),
            "end_pc".to_string(),
            "insn_start".to_string(),
            "insn_end".to_string(),
            "edges".to_string(),
            "has_dynamic_jump".to_string(),
            "ends_with_revert".to_string(),
            "ends_with_return".to_string(),
            "ends_with_stop".to_string(),
        ])
    );
    assert_eq!(
        cfg_json,
        json!({
            "blocks": {
                "0": {
                    "start_pc": 0,
                    "end_pc": 1,
                    "insn_start": 0,
                    "insn_end": 1,
                    "edges": [],
                    "has_dynamic_jump": false,
                    "ends_with_revert": false,
                    "ends_with_return": false,
                    "ends_with_stop": true
                }
            },
            "valid_jumpdests": [],
            "dynamic_jump_blocks": []
        })
    );
    let roundtrip: ControlFlowGraph = serde_json::from_value(cfg_json.clone()).unwrap();
    assert_eq!(serde_json::to_value(&roundtrip).unwrap(), cfg_json);
    let roundtrip_block: BasicBlock = serde_json::from_value(block_json.clone()).unwrap();
    assert_eq!(roundtrip_block, cfg.blocks[&0]);

    // CfgEdge fields are unchanged as well.
    let edge_code = [0x60, 0x05, 0x57, 0x00, 0xfe, 0x5b, 0x00];
    let edge_insns = disassemble(&edge_code);
    let edge_cfg = ControlFlowGraph::build(&edge_insns);
    let edge_json = serde_json::to_value(&edge_cfg.blocks[&0].edges[0]).unwrap();
    assert_eq!(
        fields(&edge_json),
        BTreeSet::from(["target_pc".to_string(), "kind".to_string()])
    );
    assert_eq!(
        edge_json,
        json!({"target_pc": 5, "kind": "ConditionalJumpTrue"})
    );
}
