//! Functions behind more waiting calls than the contexts of a block usually tell apart.
//!
//! Each `return` jumps to an address on the stack. Where many calls wait, and states that differ only in the farthest of
//! them are joined, nobody knows any more where the last one returns to. Then every `SSTORE` of the contract may be the
//! next to run, on any slot.

use evm_re::analyze_bytecode;
use evm_re::cfa::run_rc_cfa;
use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::ir::StorageAccessKind::{Read, Write};
use std::collections::BTreeMap;

/// `probe.sol` with solc 0.5.17 to 0.8.39.
const MATRIX: &str = include_str!("fixtures/call_chains/matrix.txt");

const TIMESTAMP: u8 = 0x42;
const SSTORE: u8 = 0x55;
const JUMP: u8 = 0x56;
const JUMPI: u8 = 0x57;
const JUMPDEST: u8 = 0x5b;
const SWAP1: u8 = 0x90;
const STOP: u8 = 0x00;

/// Bytecode with jump targets by name.
#[derive(Default)]
struct Code {
    bytes: Vec<u8>,
    labels: BTreeMap<String, usize>,
    uses: Vec<(usize, String)>,
}

impl Code {
    fn ops(&mut self, ops: &[u8]) -> &mut Self {
        self.bytes.extend(ops);
        self
    }

    fn push_label(&mut self, name: &str) -> &mut Self {
        self.uses.push((self.bytes.len() + 1, name.into()));
        self.ops(&[0x61, 0, 0])
    }

    fn label(&mut self, name: &str) -> &mut Self {
        let known = self.labels.insert(name.into(), self.bytes.len());
        assert!(known.is_none(), "test bug: {name} is defined twice");
        self.ops(&[JUMPDEST])
    }

    /// Call `function` and go on behind the call.
    fn call(&mut self, function: &str) -> &mut Self {
        let back = format!("back{}", self.bytes.len());
        self.push_label(&back).push_label(function).ops(&[JUMP]);
        self.label(&back)
    }

    fn finish(mut self) -> Vec<u8> {
        for (at, name) in &self.uses {
            let pc = u16::try_from(self.labels[name]).expect("fits PUSH2");
            self.bytes[*at..at + 2].copy_from_slice(&pc.to_be_bytes());
        }
        self.bytes
    }
}

/// Calls the first of `length` functions, each of which calls the next one, from `sites` places. Then it stores to slot 7,
/// whose number lies on the stack from the start.
fn chain(sites: usize, length: usize) -> Vec<u8> {
    let mut code = Code::default();
    code.ops(&[0x60, 7]);
    for _ in 0..sites {
        code.call("f0");
    }
    code.ops(&[0x60, 1, SWAP1, SSTORE, STOP]);
    for i in 0..length {
        code.label(&format!("f{i}"));
        if i + 1 < length {
            code.call(&format!("f{}", i + 1));
        }
        code.ops(&[JUMP]);
    }
    code.finish()
}

#[test]
fn stores_behind_long_chains_of_calls_have_their_slot() {
    let mut builds = 0;
    for row in MATRIX.lines().filter(|row| !row.starts_with('#')) {
        let [version, settings, runtime] = row.split(' ').collect::<Vec<_>>()[..] else {
            panic!("fixture row: {row}");
        };
        let report = analyze_bytecode(&hex::decode(runtime).expect("fixture hex")).0;
        let slots = report.symbolic.storage_slots.iter();
        let slots: Vec<_> = slots.map(|s| (s.slot.as_str(), s.is_mapping)).collect();
        assert_eq!(
            slots,
            [("0x0", false), ("0x1", false)],
            "{version} {settings}"
        );
        assert_eq!(
            report.symbolic.unresolved_storage_writes, 0,
            "{version} {settings}"
        );
        builds += 1;
    }
    assert_eq!(builds, 17);
}

#[test]
fn the_farthest_of_many_waiting_calls_is_known() {
    for length in [2, 7, 8, 9, 12, 13, 20, 40, 63] {
        let report = analyze_bytecode(&chain(8, length)).0.symbolic;
        let slots: Vec<_> = report
            .storage_slots
            .iter()
            .map(|s| (s.slot.as_str(), &s.access))
            .collect();
        assert_eq!(slots, [("0x7", &Write)], "{length} functions");
        assert_eq!(report.unresolved_storage_writes, 0, "{length} functions");
    }
}

/// Nobody writes so many functions into each other, so what is lost there is only admitted.
#[test]
fn a_chain_beyond_the_limit_does_not_hide_a_write() {
    for length in [64, 70, 200] {
        let report = analyze_bytecode(&chain(8, length)).0.symbolic;
        let is_listed = report
            .storage_slots
            .iter()
            .any(|s| s.slot == "0x7" && s.access != Read);
        assert!(
            is_listed || report.unresolved_storage_writes > 0,
            "{length} functions"
        );
    }
}

/// Every level of a recursion adds a call that waits already, so contexts must not grow with them.
#[test]
fn recursion_does_not_use_up_the_budget() {
    // A cycle of `length` functions. The last one calls the first again or returns, from two places.
    for length in [1, 2, 5, 14] {
        let mut code = Code::default();
        code.call("f0")
            .call("f0")
            .ops(&[0x60, 1, 0x60, 7, SSTORE, STOP]);
        for i in 0..length {
            code.label(&format!("f{i}"));
            if i + 1 < length {
                code.call(&format!("f{}", i + 1));
            } else {
                for _ in 0..2 {
                    let skip = format!("skip{}", code.bytes.len());
                    code.ops(&[TIMESTAMP]).push_label(&skip).ops(&[JUMPI]);
                    code.call("f0").label(&skip);
                }
            }
            code.ops(&[JUMP]);
        }
        let code = code.finish();
        let insns = disassemble(&code);
        let cfa = run_rc_cfa(&insns, &ControlFlowGraph::build(&insns), &[]);
        eprintln!("{length} functions: {} states", cfa.states_explored);
        assert!(
            !cfa.hit_state_cap,
            "{length} functions: {} states",
            cfa.states_explored
        );
    }
}

/// Numbers that look like return addresses, pushed by a loop: a chain that no compiler makes.
#[test]
fn hostile_chains_and_truncated_programs_end() {
    let mut code = Code::default();
    for i in 0..60 {
        code.label(&format!("d{i}"));
    }
    code.label("loop");
    for i in 0..60 {
        let skip = format!("skip{i}");
        code.ops(&[TIMESTAMP]).push_label(&skip).ops(&[JUMPI]);
        code.push_label(&format!("d{i}")).label(&skip);
    }
    code.push_label("loop").ops(&[JUMP]);
    let code = code.finish();
    let insns = disassemble(&code);
    assert!(run_rc_cfa(&insns, &ControlFlowGraph::build(&insns), &[]).states_explored <= 24_000);
    let code = chain(3, 20);
    for len in 0..code.len() {
        analyze_bytecode(&code[..len]);
    }
}
