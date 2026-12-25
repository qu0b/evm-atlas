//! Soundness of RC-CFA constant propagation: folding, memory clobbering, immutables, and widening.
//!
//! Hand-assembled programs end in a `LOG1` block on the path under test, so "that block is reached"
//! is exactly "the analysis did not prune or lose that path".

use evm_re::cfa::{CfaResult, run_rc_cfa};
use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::{analyze_bytecode, keccak256_hex};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

const JUMPDEST: u8 = 0x5b;

/// `JUMPDEST; PUSH32 0x7777..77; PUSH1 0; PUSH1 0; LOG1; STOP`.
fn sink_block() -> Vec<u8> {
    let mut code = vec![JUMPDEST];
    code.extend(push32([0x77; 32]));
    code.extend([0x60, 0, 0x60, 0, 0xa1, 0x00]);
    code
}

/// Whether the sink block at `pc` is reached. The per-function exploration (visited blocks) and the
/// whole-contract one (recovered topics) must agree.
fn reaches(code: &[u8], pc: usize) -> bool {
    let insns = disassemble(code);
    let cfg = ControlFlowGraph::build(&insns);
    assert!(cfg.valid_jumpdests.contains(&pc), "test bug: bad {pc:#x}");
    let (blocks, _) = CfaResult::reachable_from_context_sensitive(&insns, &cfg, 0, 2_048);
    let cfa = run_rc_cfa(&insns, &cfg, &[]);
    assert!(!cfa.hit_state_cap);
    assert_eq!(blocks.contains(&pc), !cfa.resolved_log_topics.is_empty());
    blocks.contains(&pc)
}

fn has_unresolved_jump(code: &[u8]) -> bool {
    let insns = disassemble(code);
    let cfg = ControlFlowGraph::build(&insns);
    CfaResult::reachable_from_context_sensitive(&insns, &cfg, 0, 2_048).1
}

/// `<prefix> PUSH2 <sink> <suffix>; <sink>`. Returns the code and the sink block's PC.
fn with_target(prefix: &[u8], suffix: &[u8]) -> (Vec<u8>, usize) {
    let pc = prefix.len() + 3 + suffix.len() + 1;
    let mut code = prefix.to_vec();
    code.extend([0x61, (pc >> 8) as u8, pc as u8]);
    code.extend(suffix);
    code.push(0x00);
    code.extend(sink_block());
    (code, pc)
}

fn push32(word: [u8; 32]) -> Vec<u8> {
    let mut out = vec![0x7f];
    out.extend(word);
    out
}

fn low_word(v: u8) -> [u8; 32] {
    let mut w = [0; 32];
    w[31] = v;
    w
}

// ---------------------------------------------------------------------------------------------
// Compiler matrix
// ---------------------------------------------------------------------------------------------

/// Every `(contract, solc, mode, runtime)` row of the checked-in compiler matrix.
fn matrix() -> Vec<(&'static str, String, &'static str)> {
    include_str!("fixtures/const_prop/matrix.txt")
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| {
            let cols: Vec<&str> = l.split(' ').collect();
            let [contract, solc, mode, code] = cols[..] else {
                panic!("malformed matrix row");
            };
            (contract, format!("{contract} {solc} {mode}"), code)
        })
        .collect()
}

#[test]
fn compiled_mutability_and_events_match_source_across_solc_versions() {
    let flow: &[(&str, &str)] = &[
        ("total()", "view"),
        ("add(uint256)", "nonpayable"),
        ("fold(uint256)", "nonpayable"),
        ("make(address,uint256)", "nonpayable"),
        ("peek(uint256)", "view"),
        ("mix(uint256)", "pure"),
    ];
    let immutable: &[(&str, &str)] = &[
        ("total()", "view"),
        ("active()", "view"),
        ("run(uint256)", "nonpayable"),
        ("twice(uint256)", "pure"),
    ];
    let rows = matrix();
    assert_eq!(rows.len(), 19);
    for (contract, label, code) in rows {
        let (functions, events): (_, &[&str]) = match contract {
            "FlowProbe" => (
                flow,
                &["Added(uint256)", "Folded(uint256)", "Made(address)"],
            ),
            _ => (immutable, &[]),
        };
        let analysis = analyze_bytecode(&hex::decode(code).expect("hex runtime")).0;
        let got: BTreeMap<String, String> = analysis
            .dispatch
            .functions
            .iter()
            .map(|f| {
                let mutability = format!("{:?}", f.mutability).to_lowercase();
                (f.selector.clone(), mutability)
            })
            .collect();
        let want: BTreeMap<String, String> = functions
            .iter()
            .map(|(sig, m)| (keccak256_hex(sig.as_bytes())[..10].into(), (*m).into()))
            .collect();
        assert_eq!(got, want, "{label}: functions");

        let got: BTreeSet<String> = analysis
            .dispatch
            .events
            .iter()
            .map(|e| e.topic0.clone())
            .collect();
        let want: BTreeSet<String> = events.iter().map(|s| keccak256_hex(s.as_bytes())).collect();
        assert_eq!(got, want, "{label}: events");
    }
}

#[test]
fn truncated_compiler_output_never_panics() {
    for (_, _, code) in matrix() {
        let code = hex::decode(code).expect("hex runtime");
        for len in (0..code.len()).step_by(97) {
            analyze_bytecode(&code[..len]);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Constant folding of jump targets
// ---------------------------------------------------------------------------------------------

#[test]
fn masked_internal_jump_target_resolves() {
    // PUSH4 0xffffffff; PUSH2 target; AND; JUMP
    let (code, pc) = with_target(&[0x63, 0xff, 0xff, 0xff, 0xff], &[0x16, 0x56]);
    assert!(reaches(&code, pc));
    assert!(!has_unresolved_jump(&code));
}

#[test]
fn mask_that_changes_the_target_or_an_unknown_mask_does_not_resolve() {
    // Low byte cleared: the masked value is not a JUMPDEST.
    let (code, pc) = with_target(&[0x61, 0xff, 0x00], &[0x16, 0x56]);
    assert!(!reaches(&code, pc));
    assert!(has_unresolved_jump(&code));
    // CALLDATASIZE as the mask: the target is input-dependent.
    let (code, pc) = with_target(&[0x36], &[0x16, 0x56]);
    assert!(!reaches(&code, pc));
    assert!(has_unresolved_jump(&code));
}

#[test]
fn addition_does_not_wrap_at_64_bits() {
    // (2^64 - 1) + (target + 1) is 2^64 + target, which is not a jump destination.
    let mut prefix = vec![0x67];
    prefix.extend([0xff; 8]);
    prefix.extend([0x60, 1, 0x01]); // ... + 1 == 2^64
    let (code, pc) = with_target(&prefix, &[0x01, 0x56]);
    assert!(!reaches(&code, pc));
    assert!(has_unresolved_jump(&code));
}

#[test]
fn branch_conditions_wider_than_64_bits_are_decided() {
    // PUSH1 1; PUSH1 200; SHL (= 2^200); PUSH2 target; JUMPI; <fallthrough STOP>
    let (code, pc) = with_target(&[0x60, 1, 0x60, 200, 0x1b], &[0x57]);
    assert!(reaches(&code, pc));
    // The same word shifted out entirely is zero, so the branch is never taken.
    let (code, pc) = with_target(&[0x60, 1, 0x61, 1, 0, 0x1b], &[0x57]);
    assert!(!reaches(&code, pc));
}

// ---------------------------------------------------------------------------------------------
// Memory clobbering
// ---------------------------------------------------------------------------------------------

/// Store zero at `mem[0x40]`, run `writer`, then branch to the sink block on `mem[0x40]`.
/// Only a possible overwrite makes the sink block reachable.
fn branch_after_writer(writer: &[u8]) -> bool {
    let mut prefix = vec![0x60, 0, 0x60, 0x40, 0x52];
    prefix.extend(writer);
    prefix.extend([0x60, 0x40, 0x51]);
    let (code, pc) = with_target(&prefix, &[0x57]);
    reaches(&code, pc)
}

/// `PUSH1` each operand so that the first listed ends on top of the stack, then `op` (and `POP`).
fn call_op(op: u8, operands: &[u8], pops_result: bool) -> Vec<u8> {
    let mut code: Vec<u8> = operands.iter().rev().flat_map(|&v| [0x60, v]).collect();
    code.push(op);
    if pops_result {
        code.push(0x50);
    }
    code
}

#[test]
fn every_memory_writer_invalidates_exactly_the_words_it_overlaps() {
    // For each writer: the operands for a given (offset, length).
    type Operands = fn(u8, u8) -> Vec<u8>;
    let writers: [(u8, bool, Operands); 9] = [
        (0x37, false, |o, l| vec![o, 0, l]),            // CALLDATACOPY
        (0x39, false, |o, l| vec![o, 0, l]),            // CODECOPY
        (0x3e, false, |o, l| vec![o, 0, l]),            // RETURNDATACOPY
        (0x5e, false, |o, l| vec![o, 0, l]),            // MCOPY
        (0x3c, false, |o, l| vec![9, o, 0, l]),         // EXTCODECOPY
        (0xf1, true, |o, l| vec![9, 9, 0, 0, 0, o, l]), // CALL
        (0xf2, true, |o, l| vec![9, 9, 0, 0, 0, o, l]), // CALLCODE
        (0xf4, true, |o, l| vec![9, 9, 0, 0, o, l]),    // DELEGATECALL
        (0xfa, true, |o, l| vec![9, 9, 0, 0, o, l]),    // STATICCALL
    ];
    for (op, pops, operands) in writers {
        let hits = |o, l| branch_after_writer(&call_op(op, &operands(o, l), pops));
        assert!(hits(0x40, 0x20), "{op:#x}: exact overwrite");
        assert!(hits(0x5f, 1), "{op:#x}: last byte");
        assert!(hits(0x00, 0x41), "{op:#x}: range ending on the first byte");
        assert!(!hits(0x60, 0x20), "{op:#x}: adjacent above");
        assert!(!hits(0x20, 0x20), "{op:#x}: adjacent below");
        assert!(!hits(0x40, 0), "{op:#x}: empty range");
    }
}

#[test]
fn partial_word_stores_invalidate_only_overlapping_words() {
    let mstore = |off| branch_after_writer(&call_op(0x52, &[off, 7], false));
    assert!(mstore(0x21) && mstore(0x40) && mstore(0x5f));
    assert!(!mstore(0x20) && !mstore(0x60));
    let mstore8 = |off| branch_after_writer(&call_op(0x53, &[off, 7], false));
    assert!(mstore8(0x40) && mstore8(0x5f));
    assert!(!mstore8(0x3f) && !mstore8(0x60));
}

#[test]
fn unknown_length_or_offset_is_treated_as_possible_overwrite() {
    // CALLDATACOPY(dst, 0, CALLDATASIZE)
    let copy_to = |dst: u8| branch_after_writer(&[0x36, 0x60, 0, 0x60, dst, 0x37]);
    assert!(copy_to(0x40) && copy_to(0x00));
    assert!(!copy_to(0x60), "copies grow upward from their offset");
    // CALLDATACOPY(CALLDATASIZE, 0, 1)
    assert!(branch_after_writer(&[0x60, 1, 0x60, 0, 0x36, 0x37]));
    // Truncated stack: every operand is unknown.
    assert!(branch_after_writer(&[0x37]));
}

// ---------------------------------------------------------------------------------------------
// Immutables
// ---------------------------------------------------------------------------------------------

#[test]
fn immutable_conditions_keep_both_branches_but_literals_fold() {
    let (code, pc) = with_target(&push32([0; 32]), &[0x57]);
    assert!(reaches(&code, pc), "immutable zero must not prune");
    // The property survives arithmetic: AND with a mask, then ISZERO twice.
    let mut masked = push32([0; 32]);
    masked.extend([0x60, 0xff, 0x16, 0x15, 0x15]);
    let (code, pc) = with_target(&masked, &[0x57]);
    assert!(reaches(&code, pc));
    // Negative: a literal zero, and a full-width literal compared with a different one.
    let (code, pc) = with_target(&[0x60, 0], &[0x57]);
    assert!(!reaches(&code, pc));
    let mut unequal = push32([0xaa; 32]);
    unequal.extend(push32([0xbb; 32]));
    unequal.push(0x14);
    let (code, pc) = with_target(&unequal, &[0x57]);
    assert!(!reaches(&code, pc));
}

#[test]
fn immutable_function_pointer_still_resolves() {
    // PUSH32 <target>; PUSH4 0xffffffff; AND; JUMP; STOP; <sink>
    let pc = 33 + 5 + 3;
    let mut code = push32(low_word(pc as u8));
    code.extend([0x63, 0xff, 0xff, 0xff, 0xff, 0x16, 0x56, 0x00]);
    code.extend(sink_block());
    assert!(reaches(&code, pc));
    assert!(!has_unresolved_jump(&code));
}

// ---------------------------------------------------------------------------------------------
// Widening
// ---------------------------------------------------------------------------------------------

/// `i = 0; while (i < bound) { i += step } `, then the sink. Returns the code and the sink block's PC.
fn counted_loop(bound: u8, step: u8) -> (Vec<u8>, usize) {
    #[rustfmt::skip]
    let mut code = vec![
        0x60, 0,                                // 00: i = 0
        JUMPDEST,                               // 02: header
        0x60, bound, 0x81, 0x10, 0x15,          // 03: ISZERO(i < bound)
        0x60, 17, 0x57,                         // 08: JUMPI exit
        0x60, step, 0x01,                       // 0b: i += step
        0x60, 2, 0x56,                          // 0e: JUMP header
    ];
    let pc = code.len();
    code.extend(sink_block());
    (code, pc)
}

#[test]
fn code_after_a_constant_bound_loop_is_reachable() {
    for bound in [0, 1, 2, 3, 4, 9, 200] {
        let (code, pc) = counted_loop(bound, 1);
        assert!(reaches(&code, pc), "bound {bound}");
    }
}

#[test]
fn code_after_an_infinite_loop_stays_unreachable() {
    // `while (true) {}` with an invariant condition never widens past a constant.
    let (code, pc) = counted_loop(1, 0);
    assert!(!reaches(&code, pc));
}

#[test]
fn widening_covers_every_caller_of_a_shared_block() {
    // CALLDATASIZE picks how many times to add 1 to x along a chain of merges, then branches on
    // `x == last`. Only the state with the largest x takes the branch; it must not be dropped.
    let layers = 12u8;
    let mut code = vec![0x60, 0];
    for _ in 0..layers {
        // JUMPDEST; CALLDATASIZE; PUSH1 next; JUMPI; PUSH1 1; ADD; <next>
        let next = code.len() + 8;
        code.extend([JUMPDEST, 0x36, 0x60, next as u8, 0x57, 0x60, 1, 0x01]);
    }
    code.extend([JUMPDEST, 0x60, layers, 0x14]);
    let (code, pc) = with_target(&code, &[0x57]);
    assert!(reaches(&code, pc));
}

// ---------------------------------------------------------------------------------------------
// Robustness
// ---------------------------------------------------------------------------------------------

#[test]
fn arbitrary_bytecode_is_total_and_deterministic() {
    // Every opcode on an empty stack, then behind 0..8 small operands.
    for op in 0..=255u8 {
        for depth in 0..8usize {
            let mut code = [0x60, 0x20].repeat(depth);
            code.push(op);
            analyze_bytecode(&code);
        }
    }
    // Pseudo-random programs biased toward the opcodes this analysis models.
    let ops: Vec<u8> = (0x01..=0x1d)
        .chain([0x37, 0x39, 0x3c, 0x3e, 0x51, 0x52, 0x53, 0x5e, 0xf1, 0xfa])
        .chain([JUMPDEST, 0x56, 0x57, 0x80, 0x81, 0x90, 0x91, 0x36, 0x7f])
        .collect();
    let mut x = 0x2545_f491_4f6c_dd1d_u64;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for _ in 0..200 {
        let mut code = Vec::new();
        while code.len() < 240 {
            let r = next();
            if r & 1 == 0 {
                code.extend([0x60, (r >> 8) as u8]);
            } else {
                code.push(ops[(r >> 8) as usize % ops.len()]);
            }
        }
        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        let (a, b) = (run_rc_cfa(&insns, &cfg, &[]), run_rc_cfa(&insns, &cfg, &[]));
        assert!(a.states_explored <= 24_000);
        assert_eq!(a.states_explored, b.states_explored);
        assert_eq!(a.resolved_dynamic_edges, b.resolved_dynamic_edges);
        assert_eq!(a.resolved_log_topics, b.resolved_log_topics);
    }
}

#[test]
fn diverging_memory_joins_stay_bounded() {
    // More constant words than a state tracks, then diamonds whose arms store different constants, so
    // no two states share a memory map and every merge has to join all entries.
    let mut code = Vec::new();
    for i in 0..512u16 {
        let slot = i * 32;
        code.extend([0x60, 1, 0x61, (slot >> 8) as u8, slot as u8, 0x52]);
    }
    let mut layer = 0u16;
    while code.len() + 19 < 24_576 {
        let next = code.len() + 17;
        let slot = (layer % 512) * 32;
        code.extend([JUMPDEST, 0x36, 0x61, (next >> 8) as u8, next as u8, 0x57]);
        code.extend([0x61, (layer >> 8) as u8, layer as u8]);
        code.extend([0x61, (slot >> 8) as u8, slot as u8, 0x52]);
        code.extend([0x36, 0x50, 0x36, 0x50]);
        layer += 1;
    }
    code.extend([JUMPDEST, 0x00]);
    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let started = Instant::now();
    let cfa = run_rc_cfa(&insns, &cfg, &[]);
    let elapsed = started.elapsed();
    eprintln!("{} states in {elapsed:?}", cfa.states_explored);
    assert!(!cfa.hit_state_cap, "joins must converge");
    assert!(elapsed < Duration::from_secs(2), "took {elapsed:?}");
}
