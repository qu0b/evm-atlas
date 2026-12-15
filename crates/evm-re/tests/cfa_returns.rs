//! Integration tests for Return-Continuation CFA (`evm_re::cfa`).

use evm_re::cfa::{CfaResult, ResolvedLogTopic, run_rc_cfa};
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
