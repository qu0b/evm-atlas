//! Integration tests for Return-Continuation CFA (`evm_re::cfa`).

mod timing;

use evm_re::cfa::{CfaResult, Functions, ResolvedLogTopic, run_rc_cfa};
use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use std::collections::HashMap;

#[derive(Default)]
struct Asm {
    code: Vec<u8>,
    labels: HashMap<String, usize>,
    fixups: Vec<(String, usize)>,
}

impl Asm {
    fn new() -> Self {
        Self::default()
    }

    fn here(&self) -> usize {
        self.code.len()
    }

    fn op(&mut self, byte: u8) -> &mut Self {
        self.code.push(byte);
        self
    }

    fn push0(&mut self) -> &mut Self {
        self.op(0x5f)
    }

    fn push1(&mut self, value: u8) -> &mut Self {
        self.op(0x60);
        self.op(value)
    }

    fn push1_label(&mut self, label: &str) -> &mut Self {
        self.op(0x60);
        let immediate_pos = self.code.len();
        self.code.push(0);
        self.fixups.push((label.to_string(), immediate_pos));
        self
    }

    fn push32(&mut self, word: &[u8; 32]) -> &mut Self {
        self.op(0x7f);
        self.code.extend_from_slice(word);
        self
    }

    fn label(&mut self, name: &str) -> &mut Self {
        assert!(
            self.labels
                .insert(name.to_string(), self.code.len())
                .is_none(),
            "duplicate label {name}"
        );
        self
    }

    fn finish(self) -> Vec<u8> {
        let Asm {
            mut code,
            labels,
            fixups,
        } = self;
        for (name, pos) in fixups {
            let target = *labels
                .get(&name)
                .unwrap_or_else(|| panic!("missing label {name}"));
            assert!(
                target <= u8::MAX as usize,
                "label {name} at {target:#x} does not fit PUSH1"
            );
            code[pos] = target as u8;
        }
        code
    }
}

fn word(byte: u8) -> [u8; 32] {
    [byte; 32]
}

fn word_hex(byte: u8) -> String {
    format!("0x{}", format!("{byte:02x}").repeat(32))
}

#[test]
fn stack_passed_return_jump_resolves_across_blocks() {
    let mut a = Asm::new();
    a.push1_label("ret");
    a.push1_label("helper");
    a.op(0x56); // JUMP

    let helper_pc = a.here();
    a.label("helper");
    a.op(0x5b); // JUMPDEST
    a.push32(&word(0xab));
    a.op(0x90); // SWAP1 -> [topic, ret_pc]
    a.op(0x56); // dynamic return JUMP

    let ret_pc = a.here();
    a.label("ret");
    a.op(0x5b); // JUMPDEST
    a.push0();
    a.push0();
    let log_pc = a.here();
    a.op(0xa1); // LOG1
    a.op(0x00); // STOP
    let code = a.finish();

    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let cfa = run_rc_cfa(&insns, &cfg, &[]);

    assert_eq!(helper_pc, 0x05);
    assert_eq!(ret_pc, 0x29);
    assert!(
        cfg.blocks
            .get(&helper_pc)
            .is_some_and(|b| b.has_dynamic_jump)
    );
    assert!(
        cfa.resolved_dynamic_edges
            .get(&helper_pc)
            .is_some_and(|targets| targets.contains(&ret_pc)),
        "stack-passed return PC should resolve {helper_pc:#x} -> {ret_pc:#x}"
    );
    assert_eq!(
        cfa.resolved_log_topics,
        vec![ResolvedLogTopic {
            topic0: word_hex(0xab),
            log_arity: 1,
            pc: log_pc,
        }]
    );

    let (blocks, unresolved) = CfaResult::reachable_from_context_sensitive(&insns, &cfg, 0, 1_024);
    assert!(!unresolved);
    assert!(blocks.contains(&0));
    assert!(blocks.contains(&helper_pc));
    assert!(blocks.contains(&ret_pc));
}

#[test]
fn vyper_pc_add_return_jump_resolves() {
    let mut a = Asm::new();
    // At PC 0x02, `PUSH1 0x08; PC; ADD` yields return PC 0x02 + 0x08 = 0x0a.
    a.push1(0x08);
    let pc_insn = a.here();
    a.op(0x58); // PC
    a.op(0x01); // ADD
    a.push1_label("callee");
    a.op(0x56); // JUMP

    let callee_pc = a.here();
    a.label("callee");
    a.op(0x5b); // JUMPDEST
    a.op(0x56); // dynamic return JUMP
    a.op(0x00); // STOP (padding)

    let ret_pc = a.here();
    a.label("ret");
    a.op(0x5b); // JUMPDEST
    a.op(0x00); // STOP
    let code = a.finish();

    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let cfa = run_rc_cfa(&insns, &cfg, &[]);

    assert_eq!(pc_insn, 0x02);
    assert_eq!(callee_pc, 0x07);
    assert_eq!(ret_pc, 0x0a);
    assert_eq!(ret_pc - pc_insn, 0x08);
    assert!(
        cfg.blocks
            .get(&callee_pc)
            .is_some_and(|b| b.has_dynamic_jump)
    );
    assert!(
        cfa.resolved_dynamic_edges
            .get(&callee_pc)
            .is_some_and(|targets| targets.contains(&ret_pc)),
        "Vyper PC; ADD return PC should resolve {callee_pc:#x} -> {ret_pc:#x}"
    );

    let (blocks, unresolved) = CfaResult::reachable_from_context_sensitive(&insns, &cfg, 0, 1_024);
    assert!(!unresolved);
    assert!(blocks.contains(&0));
    assert!(blocks.contains(&callee_pc));
    assert!(blocks.contains(&ret_pc));
}

#[test]
fn vyper_static_memory_return_slot_resolves_successive_returns() {
    let mut a = Asm::new();
    a.push1_label("ret1");
    a.push1(0x40);
    a.op(0x52); // MSTORE(0x40, ret1)
    a.push1_label("helper");
    a.op(0x56); // JUMP

    let ret1_pc = a.here();
    a.label("ret1");
    a.op(0x5b); // JUMPDEST
    a.push1_label("ret2");
    a.push1(0x40);
    a.op(0x52); // MSTORE(0x40, ret2)
    a.push1_label("helper");
    a.op(0x56); // JUMP

    let ret2_pc = a.here();
    a.label("ret2");
    a.op(0x5b); // JUMPDEST
    a.op(0x00); // STOP

    let helper_pc = a.here();
    a.label("helper");
    a.op(0x5b); // JUMPDEST
    a.push1(0x40);
    a.op(0x51); // MLOAD(0x40)
    a.op(0x56); // dynamic return JUMP
    let code = a.finish();

    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let cfa = run_rc_cfa(&insns, &cfg, &[]);

    assert_eq!(ret1_pc, 0x08);
    assert_eq!(ret2_pc, 0x11);
    assert_eq!(helper_pc, 0x13);
    assert!(
        cfg.blocks
            .get(&helper_pc)
            .is_some_and(|b| b.has_dynamic_jump)
    );
    let targets = cfa
        .resolved_dynamic_edges
        .get(&helper_pc)
        .expect("static-memory return helper should have resolved edges");
    assert!(
        targets.contains(&ret1_pc),
        "first MLOAD return should resolve to ret1"
    );
    assert!(
        targets.contains(&ret2_pc),
        "overwritten MLOAD return should resolve to ret2"
    );
    assert_eq!(targets.len(), 2);

    let (blocks, unresolved) = CfaResult::reachable_from_context_sensitive(&insns, &cfg, 0, 1_024);
    assert!(!unresolved);
    assert!(blocks.contains(&ret1_pc));
    assert!(blocks.contains(&ret2_pc));
    assert!(blocks.contains(&helper_pc));
}

#[test]
fn propagates_solidity_callvalue_guard_to_downstream_blocks() {
    let mut a = Asm::new();
    a.op(0x34); // CALLVALUE
    a.op(0x15); // ISZERO
    a.push1_label("ok");
    a.op(0x57); // JUMPI: jump to body if msg.value == 0

    let revert_pc = a.here();
    a.label("revert");
    a.op(0x5b); // JUMPDEST
    a.push0();
    a.push0();
    a.op(0xfd); // REVERT

    let ok_pc = a.here();
    a.label("ok");
    a.op(0x5b); // JUMPDEST
    a.push1_label("body");
    a.op(0x56); // JUMP
    let body_pc = a.here();
    a.label("body");
    a.op(0x5b); // JUMPDEST
    a.op(0x00); // STOP
    let code = a.finish();

    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let cfa = run_rc_cfa(&insns, &cfg, &[]);

    assert!(cfa.callvalue_guarded_blocks.contains(&ok_pc));
    assert!(
        cfa.callvalue_guarded_blocks.contains(&body_pc),
        "CALLVALUE == 0 guard must propagate through the static JUMP into body"
    );
    assert!(!cfa.callvalue_guarded_blocks.contains(&0));
    assert!(!cfa.callvalue_guarded_blocks.contains(&revert_pc));
}

#[test]
fn propagates_vyper_callvalue_guard_to_fallthrough() {
    let mut a = Asm::new();
    a.op(0x34); // CALLVALUE
    a.push1_label("revert");
    a.op(0x57); // JUMPI: jump to revert if msg.value != 0

    let body_pc = a.here();
    a.label("body");
    a.op(0x5b); // JUMPDEST
    a.op(0x00); // STOP

    let revert_pc = a.here();
    a.label("revert");
    a.op(0x5b); // JUMPDEST
    a.push0();
    a.push0();
    a.op(0xfd); // REVERT
    let code = a.finish();

    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let cfa = run_rc_cfa(&insns, &cfg, &[]);

    assert!(cfa.callvalue_guarded_blocks.contains(&body_pc));
    assert!(!cfa.callvalue_guarded_blocks.contains(&revert_pc));
    assert!(!cfa.callvalue_guarded_blocks.contains(&0));
}

#[test]
fn callvalue_guard_intersection_keeps_shared_block_unguarded() {
    let mut a = Asm::new();
    a.op(0x34); // CALLVALUE
    a.op(0x15); // ISZERO
    a.push1_label("ok");
    a.op(0x57); // JUMPI

    // Unguarded fallthrough path to shared.
    a.push1_label("shared");
    a.op(0x56);

    let ok_pc = a.here();
    a.label("ok");
    a.op(0x5b); // JUMPDEST
    a.push1_label("shared");
    a.op(0x56);

    let shared_pc = a.here();
    a.label("shared");
    a.op(0x5b); // JUMPDEST
    a.op(0x00); // STOP
    let code = a.finish();

    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let cfa = run_rc_cfa(&insns, &cfg, &[]);

    assert!(cfa.callvalue_guarded_blocks.contains(&ok_pc));
    assert!(!cfa.callvalue_guarded_blocks.contains(&shared_pc));
}

#[test]
fn cross_block_log1_to_log4_topics_resolve() {
    let mut a = Asm::new();
    let mut expected = Vec::new();
    let mut log_pcs = Vec::new();
    for arity in 1u8..=4 {
        let topic_byte = 0x10 + arity;
        expected.push((topic_byte, arity));
        // Extra topics below topic0 for LOG2..LOG4.
        for extra in 0..(arity - 1) {
            a.push1(0x40 + extra);
        }
        a.push32(&word(topic_byte));
        let target_label = format!("log{arity}");
        a.push1_label(&target_label);
        a.op(0x56); // JUMP: topic0 crosses the block boundary on the stack

        a.label(&target_label);
        a.op(0x5b); // JUMPDEST
        a.push0(); // size
        a.push0(); // offset
        let log_pc = a.here();
        a.op(0xa0 + arity); // LOG1..LOG4
        log_pcs.push(log_pc);
    }
    a.op(0x00); // STOP
    let code = a.finish();

    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let cfa = run_rc_cfa(&insns, &cfg, &[]);

    assert_eq!(cfa.resolved_log_topics.len(), 4);
    for ((actual, (topic_byte, arity)), log_pc) in
        cfa.resolved_log_topics.iter().zip(expected).zip(log_pcs)
    {
        assert_eq!(actual.topic0, word_hex(topic_byte));
        assert_eq!(actual.log_arity, arity);
        assert_eq!(actual.pc, log_pc);
    }
    assert!(cfa.resolved_dynamic_edges.is_empty());
}

#[test]
fn resolves_log_topic_from_static_memory_across_blocks() {
    let mut a = Asm::new();
    a.push32(&word(0xcd));
    a.push1(0x40);
    a.op(0x52); // MSTORE(0x40, topic)
    a.push1_label("body");
    a.op(0x56); // JUMP

    let body_pc = a.here();
    a.label("body");
    a.op(0x5b); // JUMPDEST
    a.push1(0x40);
    a.op(0x51); // MLOAD(0x40) -> topic0
    a.push0(); // size
    a.push0(); // offset
    let log_pc = a.here();
    a.op(0xa1); // LOG1
    a.op(0x00); // STOP
    let code = a.finish();

    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let cfa = run_rc_cfa(&insns, &cfg, &[]);

    assert!(cfg.blocks.contains_key(&body_pc));
    assert_eq!(
        cfa.resolved_log_topics,
        vec![ResolvedLogTopic {
            topic0: word_hex(0xcd),
            log_arity: 1,
            pc: log_pc,
        }]
    );
}

#[test]
fn extra_root_recovers_log_without_guard_status() {
    let mut a = Asm::new();
    a.op(0x00); // STOP at PC 0

    let root_pc = a.here();
    a.label("root");
    a.op(0x5b); // JUMPDEST
    a.push32(&word(0xef));
    a.push0();
    a.push0();
    a.op(0xa1); // LOG1
    a.op(0x00); // STOP
    let code = a.finish();

    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let cfa = run_rc_cfa(&insns, &cfg, &[root_pc]);

    assert_eq!(cfa.resolved_log_topics.len(), 1);
    assert_eq!(cfa.resolved_log_topics[0].topic0, word_hex(0xef));
    assert!(!cfa.callvalue_guarded_blocks.contains(&root_pc));
}

#[test]
fn malformed_and_truncated_bytecode_never_panics() {
    let cases: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x60],
        vec![0x7f, 0x01, 0x02],
        vec![0x7f; 32],
        vec![0x5b],
        vec![0x56],
        vec![0x57],
        vec![0x60, 0xff, 0x56],
        vec![0xa1, 0xa2, 0xa3, 0xa4],
        vec![0x80, 0x81, 0x8f, 0x90, 0x9f],
        vec![0x5f, 0x5f, 0x52, 0x51, 0x56],
        vec![0x60, 0x03, 0x56, 0x5b, 0x7f],
        vec![0xff; 64],
    ];

    for code in cases {
        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        const EXTRA_ROOTS: [&[usize]; 3] = [&[], &[0], &[1, 2, 0xffff]];
        for extra in EXTRA_ROOTS {
            let cfa = run_rc_cfa(&insns, &cfg, extra);
            assert!(cfa.states_explored <= 24_000);
        }
        for entry in [0usize, 1, 0xffff] {
            let (blocks, unresolved) =
                CfaResult::reachable_from_context_sensitive(&insns, &cfg, entry, 256);
            assert!(blocks.len() <= 256);
            if !cfg.blocks.contains_key(&entry) {
                assert!(blocks.is_empty());
                assert!(!unresolved);
            }
        }
    }
}

/// What is known about the code serves all functions, so none may leave anything behind for the next one.
#[test]
fn functions_explored_together_are_explored_like_each_on_its_own() {
    let matrix = include_str!("fixtures/internal_functions/matrix.txt");
    let mut found = 0;
    for row in matrix.lines().filter(|line| !line.starts_with('#')) {
        let code = hex::decode(row.rsplit(' ').next().unwrap()).unwrap();
        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        let functions = Functions::new(&insns, &cfg);
        // Each block with a `JUMPDEST` can be the start of one. The low limit cuts some of them short.
        let starts = cfg
            .blocks
            .values()
            .filter(|b| insns[b.insn_start].opcode.byte == 0x5b);
        for start in starts.step_by(7).map(|block| block.start_pc) {
            for max_states in [20, 1_024] {
                let alone =
                    CfaResult::reachable_from_context_sensitive(&insns, &cfg, start, max_states);
                assert_eq!(
                    functions.reachable_from(start, max_states),
                    alone,
                    "{start}"
                );
                found += usize::from(alone.0.len() > 1);
            }
        }
    }
    assert!(found > 100, "{found}");
}

#[test]
fn nested_internal_helper_calls_unwind_return_stack() {
    let mut a = Asm::new();
    a.push1_label("ret_a");
    a.push1_label("helper_a");
    a.op(0x56); // JUMP

    // helper_a calls helper_b, then its continuation returns to ret_a.
    let helper_a_pc = a.here();
    a.label("helper_a");
    a.op(0x5b);
    a.push1_label("ret_b");
    a.push1_label("helper_b");
    a.op(0x56);

    let ret_b_pc = a.here();
    a.label("ret_b");
    a.op(0x5b);
    a.op(0x56); // dynamic JUMP back to ret_a

    // helper_b calls helper_c, then its continuation returns to ret_b.
    let helper_b_pc = a.here();
    a.label("helper_b");
    a.op(0x5b);
    a.push1_label("ret_c");
    a.push1_label("helper_c");
    a.op(0x56);

    let ret_c_pc = a.here();
    a.label("ret_c");
    a.op(0x5b);
    a.op(0x56); // dynamic JUMP back to ret_b

    // helper_c returns to ret_c.
    let helper_c_pc = a.here();
    a.label("helper_c");
    a.op(0x5b);
    a.op(0x56); // dynamic JUMP back to ret_c

    // ret_a emits a log so we can assert the final unwound state is correct.
    let ret_a_pc = a.here();
    a.label("ret_a");
    a.op(0x5b);
    a.push32(&word(0x5a));
    a.push0();
    a.push0();
    let log_pc = a.here();
    a.op(0xa1);
    a.op(0x00);
    let code = a.finish();

    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let cfa = run_rc_cfa(&insns, &cfg, &[]);

    let edges = &cfa.resolved_dynamic_edges;
    assert!(
        edges
            .get(&helper_c_pc)
            .is_some_and(|targets| targets.contains(&ret_c_pc)),
        "helper_c should return to ret_c"
    );
    assert!(
        edges
            .get(&ret_c_pc)
            .is_some_and(|targets| targets.contains(&ret_b_pc)),
        "ret_c should return to ret_b"
    );
    assert!(
        edges
            .get(&ret_b_pc)
            .is_some_and(|targets| targets.contains(&ret_a_pc)),
        "ret_b should return to ret_a"
    );
    assert_eq!(
        cfa.resolved_log_topics,
        vec![ResolvedLogTopic {
            topic0: word_hex(0x5a),
            log_arity: 1,
            pc: log_pc,
        }]
    );

    let (blocks, unresolved) = CfaResult::reachable_from_context_sensitive(&insns, &cfg, 0, 1_024);
    assert!(!unresolved);
    for pc in [
        helper_a_pc,
        helper_b_pc,
        helper_c_pc,
        ret_a_pc,
        ret_b_pc,
        ret_c_pc,
    ] {
        assert!(
            blocks.contains(&pc),
            "missing block {pc:#x} in reachability"
        );
    }
}

#[test]
fn shared_callvalue_helper_returns_guarded_states_to_all_callers() {
    let mut a = Asm::new();
    a.push1_label("ret1");
    a.push1_label("helper");
    a.op(0x56);

    let ret1_pc = a.here();
    a.label("ret1");
    a.op(0x5b);
    a.push1_label("ret2");
    a.push1_label("helper");
    a.op(0x56);

    let ret2_pc = a.here();
    a.label("ret2");
    a.op(0x5b);
    a.op(0x00);

    let helper_pc = a.here();
    a.label("helper");
    a.op(0x5b);
    a.op(0x34); // CALLVALUE
    a.op(0x15); // ISZERO
    a.push1_label("ok");
    a.op(0x57); // JUMPI
    let revert_pc = a.here();
    a.label("revert");
    a.op(0x5b);
    a.push0();
    a.push0();
    a.op(0xfd); // REVERT
    let ok_pc = a.here();
    a.label("ok");
    a.op(0x5b);
    a.op(0x56); // dynamic return to ret1 or ret2
    let code = a.finish();

    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let cfa = run_rc_cfa(&insns, &cfg, &[]);

    assert!(cfa.callvalue_guarded_blocks.contains(&ok_pc));
    assert!(cfa.callvalue_guarded_blocks.contains(&ret1_pc));
    assert!(cfa.callvalue_guarded_blocks.contains(&ret2_pc));
    assert!(!cfa.callvalue_guarded_blocks.contains(&0));
    assert!(!cfa.callvalue_guarded_blocks.contains(&helper_pc));
    assert!(!cfa.callvalue_guarded_blocks.contains(&revert_pc));

    let targets = cfa
        .resolved_dynamic_edges
        .get(&ok_pc)
        .expect("shared helper return should have resolved edges");
    assert!(targets.contains(&ret1_pc));
    assert!(targets.contains(&ret2_pc));
    assert_eq!(targets.len(), 2);
}

#[test]
fn guarded_loop_does_not_mask_later_unguarded_reach() {
    let mut a = Asm::new();
    a.op(0x34); // CALLVALUE
    a.op(0x15); // ISZERO
    a.push1_label("guarded");
    a.op(0x57); // JUMPI

    // Unguarded path takes a longer static-jump chain to `shared`.
    a.push1_label("u1");
    a.op(0x56);
    for i in 1..=5 {
        let label = format!("u{i}");
        a.label(&label);
        a.op(0x5b);
        let next = format!("u{}", i + 1);
        a.push1_label(&next);
        a.op(0x56);
    }
    a.label("u6");
    a.op(0x5b);
    a.push1_label("shared");
    a.op(0x56);

    let guarded_pc = a.here();
    a.label("guarded");
    a.op(0x5b);
    a.push1_label("shared");
    a.op(0x56);

    // `shared` is first reached guarded, loops on itself three times (filling the
    // per-context visit cap), then the longer unguarded path arrives with the same
    // stack shape. The unguarded path must still win the guard intersection.
    let shared_pc = a.here();
    a.label("shared");
    a.op(0x5b);
    a.op(0x42); // TIMESTAMP (unknown condition)
    a.push1_label("shared");
    a.op(0x57); // JUMPI true -> shared, false -> STOP
    a.op(0x00);
    let code = a.finish();

    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let cfa = run_rc_cfa(&insns, &cfg, &[]);

    assert!(cfa.callvalue_guarded_blocks.contains(&guarded_pc));
    assert!(
        !cfa.callvalue_guarded_blocks.contains(&shared_pc),
        "unguarded path must clear the earlier guarded reach even after visit-cap saturation"
    );
}

#[test]
fn eq_callvalue_zero_guard_propagates_in_both_operand_orders() {
    for callvalue_first in [true, false] {
        let mut a = Asm::new();
        if callvalue_first {
            a.op(0x34); // CALLVALUE
            a.push0();
        } else {
            a.push0();
            a.op(0x34); // CALLVALUE
        }
        a.op(0x14); // EQ(CALLVALUE, 0)
        a.push1_label("ok");
        a.op(0x57); // JUMPI
        let revert_pc = a.here();
        a.label("revert");
        a.op(0x5b);
        a.push0();
        a.push0();
        a.op(0xfd);
        let ok_pc = a.here();
        a.label("ok");
        a.op(0x5b);
        a.op(0x00);
        let code = a.finish();

        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        let cfa = run_rc_cfa(&insns, &cfg, &[]);

        assert!(cfa.callvalue_guarded_blocks.contains(&ok_pc));
        assert!(!cfa.callvalue_guarded_blocks.contains(&revert_pc));
        assert!(!cfa.callvalue_guarded_blocks.contains(&0));
    }
}

#[test]
fn push_widths_and_dup_swap_depths_preserve_operands() {
    // PUSH1..PUSH32 + DUP1/POP before a dynamic JUMP must preserve the target exactly.
    for width in 1usize..=32 {
        let target = width + 4;
        let be = (target as u64).to_be_bytes();
        let copy = be.len().min(width);
        let mut imm = vec![0u8; width];
        imm[width - copy..].copy_from_slice(&be[be.len() - copy..]);

        let mut code = vec![0x5f + width as u8]; // PUSH1=0x60 .. PUSH32=0x7f
        code.extend_from_slice(&imm);
        code.extend_from_slice(&[0x80, 0x50, 0x56, 0x5b, 0x00]); // DUP1; POP; JUMP; JUMPDEST; STOP
        assert_eq!(code.len(), target + 2);
        assert_eq!(code[target], 0x5b);

        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        let cfa = run_rc_cfa(&insns, &cfg, &[]);
        assert!(
            cfa.resolved_dynamic_edges
                .get(&0)
                .is_some_and(|targets| targets.contains(&target)),
            "PUSH{width} dynamic JUMP should resolve to {target:#x}"
        );
    }

    // PUSH0 followed by DUP1/POP/JUMP resolves to JUMPDEST at PC 0.
    let code = [0x5b, 0x5f, 0x80, 0x50, 0x56];
    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let cfa = run_rc_cfa(&insns, &cfg, &[]);
    assert!(
        cfa.resolved_dynamic_edges
            .get(&0)
            .is_some_and(|targets| targets.contains(&0)),
        "PUSH0 should resolve to JUMPDEST at PC 0"
    );

    // POP removes exactly the top operand before a dynamic JUMP.
    let mut a = Asm::new();
    a.push1_label("target");
    a.push1(0x11);
    a.op(0x50); // POP
    a.op(0x56); // JUMP
    let target_pc = a.here();
    a.label("target");
    a.op(0x5b);
    a.op(0x00);
    let code = a.finish();
    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let cfa = run_rc_cfa(&insns, &cfg, &[]);
    assert!(
        cfa.resolved_dynamic_edges
            .get(&0)
            .is_some_and(|targets| targets.contains(&target_pc))
    );

    // DUP1..DUP16 copy the operand at the exact requested depth.
    for depth in 1usize..=16 {
        let mut a = Asm::new();
        a.push1_label("target");
        for _ in 0..depth - 1 {
            a.push1(0x00);
        }
        a.op(0x7f + depth as u8); // DUP1=0x80
        a.op(0x56);
        let target_pc = a.here();
        a.label("target");
        a.op(0x5b);
        a.op(0x00);
        let code = a.finish();

        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        let cfa = run_rc_cfa(&insns, &cfg, &[]);
        assert!(
            cfa.resolved_dynamic_edges
                .get(&0)
                .is_some_and(|targets| targets.contains(&target_pc)),
            "DUP{depth} should copy the target at depth {depth} to the top"
        );
    }

    // SWAP1..SWAP16 swap the top operand with the exact requested depth.
    for depth in 1usize..=16 {
        let mut a = Asm::new();
        a.push1_label("target");
        for _ in 0..depth {
            a.push1(0x00);
        }
        a.op(0x8f + depth as u8); // SWAP1=0x90
        a.op(0x56);
        let target_pc = a.here();
        a.label("target");
        a.op(0x5b);
        a.op(0x00);
        let code = a.finish();

        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        let cfa = run_rc_cfa(&insns, &cfg, &[]);
        assert!(
            cfa.resolved_dynamic_edges
                .get(&0)
                .is_some_and(|targets| targets.contains(&target_pc)),
            "SWAP{depth} should move the target at depth {depth} to the top"
        );
    }
}

#[test]
fn constant_condition_jumpi_folds_taken_and_untaken_branches() {
    // PUSH0; ISZERO -> constant 1, so the JUMPI target is always taken and the
    // fallthrough block is unreachable.
    let mut a = Asm::new();
    a.push0();
    a.op(0x15); // ISZERO -> 1
    a.push1_label("taken");
    a.op(0x57); // JUMPI
    let fallthrough_pc = a.here();
    a.label("fallthrough");
    a.op(0x5b);
    a.push32(&word(0xba));
    a.push0();
    a.push0();
    a.op(0xa1);
    a.op(0x00);
    let taken_pc = a.here();
    a.label("taken");
    a.op(0x5b);
    a.push32(&word(0xab));
    a.push0();
    a.push0();
    let log_pc = a.here();
    a.op(0xa1);
    a.op(0x00);
    let code = a.finish();

    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let cfa = run_rc_cfa(&insns, &cfg, &[]);

    assert_eq!(cfa.resolved_log_topics.len(), 1);
    assert_eq!(cfa.resolved_log_topics[0].topic0, word_hex(0xab));
    assert_eq!(cfa.resolved_log_topics[0].pc, log_pc);
    let (blocks, _) = CfaResult::reachable_from_context_sensitive(&insns, &cfg, 0, 1_024);
    assert!(blocks.contains(&taken_pc));
    assert!(!blocks.contains(&fallthrough_pc));
}

#[test]
fn halting_opcodes_have_no_successors() {
    for halt in [0x00u8, 0xf3, 0xfd, 0xfe, 0xff] {
        let code = [halt, 0x5b, 0x00];
        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        let cfa = run_rc_cfa(&insns, &cfg, &[]);

        assert_eq!(cfa.states_explored, 1, "halt opcode {halt:#x}");
        assert!(cfa.resolved_dynamic_edges.is_empty());
        let (blocks, unresolved) =
            CfaResult::reachable_from_context_sensitive(&insns, &cfg, 0, 128);
        assert_eq!(blocks.len(), 1);
        assert!(blocks.contains(&0));
        assert!(!unresolved);
    }
}

#[test]
fn empty_cfg_unreachable_entry_and_invalid_target_are_safe() {
    let insns = disassemble(&[]);
    let cfg = ControlFlowGraph::build(&insns);
    let cfa = run_rc_cfa(&insns, &cfg, &[0, 1]);
    assert_eq!(cfa.states_explored, 0);
    assert!(!cfa.hit_state_cap);
    assert!(cfa.resolved_dynamic_edges.is_empty());
    assert!(cfa.callvalue_guarded_blocks.is_empty());
    assert!(cfa.resolved_log_topics.is_empty());
    let (blocks, unresolved) = CfaResult::reachable_from_context_sensitive(&insns, &cfg, 0, 128);
    assert!(blocks.is_empty());
    assert!(!unresolved);

    // Valid blocks exist only at PC 0 and PC 2; mid-block/nonexistent entries are unreachable.
    let code = [0x5b, 0x00, 0x5b, 0x00];
    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    for entry in [1usize, 3, 0xff] {
        let (blocks, unresolved) =
            CfaResult::reachable_from_context_sensitive(&insns, &cfg, entry, 128);
        assert!(blocks.is_empty(), "entry {entry:#x} should not be a block");
        assert!(!unresolved);
    }

    // Constant target that is not a JUMPDEST must not resolve or create an edge.
    let code = [0x60, 0xff, 0x56, 0x5b, 0x00];
    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let cfa = run_rc_cfa(&insns, &cfg, &[]);
    assert!(cfa.resolved_dynamic_edges.is_empty());
    assert_eq!(cfa.states_explored, 1);
    let (blocks, unresolved) = CfaResult::reachable_from_context_sensitive(&insns, &cfg, 0, 128);
    assert_eq!(blocks.len(), 1);
    assert!(blocks.contains(&0));
    assert!(unresolved);
}

#[test]
fn stack_underflow_before_jump_is_bounded_and_unresolved() {
    let cases: [&[u8]; 5] = [
        &[0x56],                   // JUMP with empty stack
        &[0x90, 0x56],             // SWAP1 underflow, then JUMP
        &[0x8f, 0x90, 0x56],       // SWAP16 underflow, then JUMP
        &[0x80, 0x50, 0x56],       // DUP1/POP underflow, then JUMP
        &[0x60, 0x05, 0x50, 0x56], // PUSH1/POP, then JUMP with empty stack
    ];
    for code in cases {
        let insns = disassemble(code);
        let cfg = ControlFlowGraph::build(&insns);
        let cfa = run_rc_cfa(&insns, &cfg, &[]);
        assert!(cfa.states_explored <= 4);
        assert!(cfa.resolved_dynamic_edges.is_empty());
        let (blocks, unresolved) =
            CfaResult::reachable_from_context_sensitive(&insns, &cfg, 0, 128);
        assert!(unresolved, "underflowed JUMP must be reported unresolved");
        assert!(blocks.contains(&0));
        assert_eq!(blocks.len(), 1);
    }
}

#[test]
fn stack_overflow_flood_is_capped_and_jump_still_resolves() {
    let mut code = vec![0x5f; 1_100]; // 1,100 PUSH0 values
    let target = 1_100 + 3 + 1 + 1 + 1;
    let be = (target as u16).to_be_bytes();
    code.extend_from_slice(&[0x61, be[0], be[1], 0x80, 0x50, 0x56, 0x5b, 0x00]);
    assert_eq!(code[target], 0x5b);

    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let cfa = run_rc_cfa(&insns, &cfg, &[]);
    assert!(!cfa.hit_state_cap);
    assert!(
        cfa.resolved_dynamic_edges
            .get(&0)
            .is_some_and(|targets| targets.contains(&target))
    );
    assert_eq!(cfa.states_explored, 2);

    let (blocks, unresolved) = CfaResult::reachable_from_context_sensitive(&insns, &cfg, 0, 128);
    assert!(!unresolved);
    assert!(blocks.contains(&0));
    assert!(blocks.contains(&target));
    assert_eq!(blocks.len(), 2);
}

#[test]
fn self_looping_jumpdest_and_recursive_helper_cycle_terminate() {
    // Static self-loop at a JUMPDEST must stop at the per-context visit cap.
    let code = [0x5b, 0x60, 0x00, 0x56];
    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let cfa = run_rc_cfa(&insns, &cfg, &[]);
    assert!(!cfa.hit_state_cap);
    assert!(cfa.states_explored > 0 && cfa.states_explored <= 64);

    // Recursive helper: one branch tail-recurses with the same return PC on the
    // stack, the other falls through to a dynamic return. Unique call_string dedup
    // keeps the recursive context key stable so exploration terminates.
    let mut a = Asm::new();
    a.push1_label("ret");
    a.push1_label("helper");
    a.op(0x56);
    let ret_pc = a.here();
    a.label("ret");
    a.op(0x5b);
    a.op(0x00);
    let helper_pc = a.here();
    a.label("helper");
    a.op(0x5b);
    a.op(0x42); // TIMESTAMP (unknown condition)
    a.push1_label("helper");
    a.op(0x57); // JUMPI true -> recursive call, false -> dynamic return bridge
    let bridge_pc = a.here();
    a.op(0x56); // dynamic JUMP to ret_pc
    let code = a.finish();

    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let cfa = run_rc_cfa(&insns, &cfg, &[]);
    assert!(!cfa.hit_state_cap);
    assert!(cfa.states_explored <= 64);
    assert!(
        cfa.resolved_dynamic_edges
            .get(&bridge_pc)
            .is_some_and(|targets| targets.contains(&ret_pc))
    );
    let (blocks, unresolved) = CfaResult::reachable_from_context_sensitive(&insns, &cfg, 0, 1_024);
    assert!(!unresolved);
    assert!(blocks.contains(&ret_pc));
    assert!(blocks.contains(&helper_pc));
    assert!(blocks.contains(&bridge_pc));
}

#[test]
fn twenty_four_kilobyte_jump_flood_is_bounded() {
    let blocks = 4_914usize;
    let mut code = Vec::with_capacity(blocks * 5 + 2);
    for i in 0..blocks {
        let target = (i + 1) * 5;
        code.extend_from_slice(&[
            0x5b,
            0x61,
            (target >> 8) as u8,
            target as u8,
            0x56, // JUMPDEST; PUSH2 target; JUMP
        ]);
    }
    code.extend_from_slice(&[0x5b, 0x00]);
    assert!(code.len() <= 24 * 1024);

    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let cfa = run_rc_cfa(&insns, &cfg, &[]);
    assert!(!cfa.hit_state_cap);
    assert!(cfa.states_explored > 4_000);
    assert!(cfa.states_explored <= 24_000);

    let (reachable, unresolved) =
        CfaResult::reachable_from_context_sensitive(&insns, &cfg, 0, 2_048);
    assert!(!unresolved);
    assert!(reachable.len() <= 2_048);
    assert!(reachable.contains(&0));
}

#[test]
fn context_fanout_hits_state_cap_cleanly() {
    // Nine 3-way diamonds: each path pushes a distinct valid JUMPDEST constant so
    // call-string contexts multiply (3^9 combinations) and exhaust the 24k state cap.
    let levels = 9usize;
    let mut a = Asm::new();
    for i in 0..levels {
        let cur = format!("cur{i}");
        a.label(&cur);
        a.op(0x5b); // JUMPDEST
        a.op(0x42); // TIMESTAMP (unknown condition)
        a.push1_label(&format!("t0_{i}"));
        a.op(0x57); // JUMPI

        // Second condition block (fallthrough after first JUMPI).
        a.op(0x42);
        a.push1_label(&format!("t1_{i}"));
        a.op(0x57);

        let join = if i + 1 < levels {
            format!("cur{}", i + 1)
        } else {
            "done".to_string()
        };

        // Third outcome (fallthrough after second JUMPI).
        let t2 = format!("t2_{i}");
        a.label(&t2);
        a.op(0x5b);
        a.push1_label(&t2);
        a.push1_label(&join);
        a.op(0x56);

        for prefix in ["t0", "t1"] {
            let label = format!("{prefix}_{i}");
            a.label(&label);
            a.op(0x5b);
            a.push1_label(&label);
            a.push1_label(&join);
            a.op(0x56);
        }
    }
    a.label("done");
    a.op(0x5b);
    a.op(0x00);
    let code = a.finish();

    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let cfa = run_rc_cfa(&insns, &cfg, &[]);
    assert!(cfa.hit_state_cap, "fanout should reach the 24k state cap");
    assert_eq!(cfa.states_explored, 24_000);
}

#[test]
fn repeated_runs_are_deterministic() {
    let mut a = Asm::new();
    a.op(0x34); // CALLVALUE
    a.op(0x15); // ISZERO
    a.push1_label("guard_ok");
    a.op(0x57);
    let revert_pc = a.here();
    a.label("revert");
    a.op(0x5b);
    a.push0();
    a.push0();
    a.op(0xfd);

    let guard_ok_pc = a.here();
    a.label("guard_ok");
    a.op(0x5b);
    for arity in 1u8..=4 {
        for extra in 0..(arity - 1) {
            a.push1(0x40 + extra);
        }
        a.push32(&word(0x30 + arity));
        a.push1_label(&format!("log{arity}"));
        a.op(0x56);
        let log_label = format!("log{arity}");
        a.label(&log_label);
        a.op(0x5b);
        a.push0();
        a.push0();
        a.op(0xa0 + arity);
    }
    a.op(0x00);
    let code = a.finish();

    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let baseline = run_rc_cfa(&insns, &cfg, &[guard_ok_pc, revert_pc]);
    let baseline_reach =
        CfaResult::reachable_from_context_sensitive(&insns, &cfg, guard_ok_pc, 1_024);

    for _ in 0..8 {
        let again = run_rc_cfa(&insns, &cfg, &[guard_ok_pc, revert_pc]);
        assert_eq!(
            again.resolved_dynamic_edges,
            baseline.resolved_dynamic_edges
        );
        assert_eq!(
            again.callvalue_guarded_blocks,
            baseline.callvalue_guarded_blocks
        );
        assert_eq!(again.resolved_log_topics, baseline.resolved_log_topics);
        assert_eq!(again.states_explored, baseline.states_explored);
        assert_eq!(again.hit_state_cap, baseline.hit_state_cap);
        let reach = CfaResult::reachable_from_context_sensitive(&insns, &cfg, guard_ok_pc, 1_024);
        assert_eq!(reach, baseline_reach);
    }
}

fn push_u16(code: &mut Vec<u8>, value: u16) {
    code.push(0x61);
    code.extend_from_slice(&value.to_be_bytes());
}

/// PR #54 pathological reproducer: ~1,000 distinct `PUSH0; PUSH2 <slot>; MSTORE`
/// writes followed by a long conditional diamond chain, padded to 24,576 bytes.
fn const_mem_clone_bomb_bytecode() -> Vec<u8> {
    const TARGET_LEN: usize = 24_576;
    let mut code = Vec::new();
    for i in 0..1000u16 {
        code.extend_from_slice(&[0x5f, 0x61, (i >> 8) as u8, i as u8, 0x52]);
    }
    let layers = (TARGET_LEN - code.len() - 2) / 11;
    let diamond_start = code.len();
    for layer in 0..layers {
        let next_pc = (diamond_start + (layer + 1) * 11) as u16;
        code.push(0x5b);
        code.push(0x36);
        push_u16(&mut code, next_pc);
        code.push(0x57);
        code.push(0x5b);
        push_u16(&mut code, next_pc);
        code.push(0x56);
    }
    code.push(0x5b);
    code.push(0x00);
    while code.len() < TARGET_LEN {
        code.push(0x00);
    }
    assert_eq!(code.len(), TARGET_LEN);
    code
}

/// ~1,000 distinct constant-memory writes interleaved with conditional diamonds so
/// every diamond branch inherits a growing `const_mem` map.
fn interleaved_const_mem_diamond_bomb_bytecode() -> Vec<u8> {
    const TARGET_LEN: usize = 24_576;
    const LAYERS: usize = 1_000;
    let mut code = Vec::with_capacity(TARGET_LEN);
    for i in 0..LAYERS as u16 {
        let layer_start = code.len();
        let next_pc = (layer_start + 16) as u16;
        // Block A: JUMPDEST; PUSH0; PUSH2 i; MSTORE; CALLDATASIZE; PUSH2 next; JUMPI
        code.extend_from_slice(&[0x5b, 0x5f, 0x61, (i >> 8) as u8, i as u8, 0x52, 0x36]);
        push_u16(&mut code, next_pc);
        code.push(0x57);
        // Block B: JUMPDEST; PUSH2 next; JUMP
        code.push(0x5b);
        push_u16(&mut code, next_pc);
        code.push(0x56);
        assert_eq!(code.len() - layer_start, 16);
    }
    code.extend_from_slice(&[0x5b, 0x00]);
    while code.len() < TARGET_LEN {
        code.push(0x00);
    }
    assert_eq!(code.len(), TARGET_LEN);
    code
}

#[test]
fn const_mem_clone_bomb_and_interleaved_diamonds_complete_fast() {
    for (name, code) in [
        ("sequential", const_mem_clone_bomb_bytecode()),
        ("interleaved", interleaved_const_mem_diamond_bomb_bytecode()),
    ] {
        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        let (cfa, elapsed) = timing::timed(|| run_rc_cfa(&insns, &cfg, &[]));
        eprintln!(
            "{name}: {} ms, states={}",
            elapsed.as_millis(),
            cfa.states_explored
        );
        assert!(
            elapsed.as_millis() < 500,
            "{name} const_mem diamond bomb took {elapsed:?} ({} states)",
            cfa.states_explored
        );
    }
}
