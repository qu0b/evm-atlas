use evm_re::cfg::{ControlFlowGraph, EdgeKind, NaturalLoop};
use evm_re::disasm::{disassemble, format_listing, instruction_at_pc};
use std::collections::{BTreeMap, BTreeSet};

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
