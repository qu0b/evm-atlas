//! Soundness of RC-CFA constant propagation: folding, memory clobbering, immutables, and widening.
//!
//! Hand-assembled programs end in a `LOG1` block on the path under test, so "that block is reached"
//! is exactly "the analysis did not prune or lose that path".

mod timing;

use evm_re::cfa::{CfaResult, run_rc_cfa};
use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::{analyze_bytecode, keccak256_hex};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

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
    let data: &[(&str, &str)] = &[
        ("mint(uint256)", "nonpayable"),
        ("burn(uint256)", "nonpayable"),
        ("move(address,uint256)", "nonpayable"),
        ("topic()", "pure"),
    ];
    let spill: &[(&str, &str)] = &[
        ("move(uint256)", "nonpayable"),
        ("turn(uint256)", "nonpayable"),
        ("peek(uint256)", "view"),
        ("mix(uint256)", "pure"),
    ];
    let attempts: &[(&str, &str)] = &[
        ("attempt(address)", "nonpayable"),
        ("explain(address)", "nonpayable"),
        ("probe(address)", "view"),
    ];
    let reserved: &[(&str, &str)] = &[(
        "run(uint256,uint256,uint256,uint256,uint256[])",
        "nonpayable",
    )];
    let rows = matrix();
    assert_eq!(rows.len(), 49);
    for (contract, label, code) in rows {
        let (functions, events): (_, &[&str]) = match contract {
            "FlowProbe" => (
                flow,
                &["Added(uint256)", "Folded(uint256)", "Made(address)"],
            ),
            "DataProbe" => (data, &["Moved(address,address,uint256)"]),
            "SpillProbe" => (spill, &["Moved(uint256)", "Turned(uint256)"]),
            "TryProbe" => (
                attempts,
                &["Got(uint256)", "Failed(uint256)", "Refused(bytes)"],
            ),
            "FallbackProbe" => (&[], &["Kept(uint256)", "Replaced(uint256)"]),
            "ReservedProbe" => (reserved, &["Done(uint256)"]),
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
        let unresolved = analysis.dispatch.functions.iter();
        let unresolved = unresolved.filter(|f| f.has_dynamic_jumps).count();
        assert_eq!(unresolved, 0, "{label}: functions with an unknown jump");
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
    // CALLDATASIZE as the mask: the target is input-dependent. With as many bytes of call data as the
    // address of the sink, this is where the jump goes.
    let (code, pc) = with_target(&[0x36], &[0x16, 0x56]);
    assert!(reaches(&code, pc));
    assert!(has_unresolved_jump(&code));
    // The same with a word of call data added: nothing bounds the target.
    let (code, pc) = with_target(&[0x36], &[0x16, 0x5f, 0x35, 0x01, 0x56]);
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
fn powers_of_two_fold_in_masks_and_targets() {
    // solc before 0.5 writes the 160-bit mask as `2 ** 0xa0 - 1`. Operands: 1, 0xa0, 2.
    let mask = [0x60, 1, 0x60, 0xa0, 0x60, 2, 0x0a, 0x03];
    let (code, pc) = with_target(&mask, &[0x16, 0x56]);
    assert!(reaches(&code, pc));
    // `0xa0 ** 2 - 1` is 0x63ff, which clears bits of the target or keeps it: use the exponent 0.
    let zero = [0x60, 1, 0x60, 0, 0x60, 2, 0x0a, 0x03];
    let (code, pc) = with_target(&zero, &[0x16, 0x56]);
    assert!(!reaches(&code, pc), "2 ** 0 - 1 masks everything");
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
// Values that a branch tested before
// ---------------------------------------------------------------------------------------------

/// `<first>; JUMPI`, then `<second>; PUSH2 <sink>; JUMPI` on the branch that is `taken` or not.
fn tested_twice(first: &[u8], taken: bool, second: &[u8]) -> bool {
    let mut prefix = first.to_vec();
    let at = prefix.len() as u8;
    if taken {
        prefix.extend([0x60, at + 4, 0x57, 0x00, JUMPDEST]);
    } else {
        // The other branch stops.
        prefix.extend([0x60, at + 6, 0x57, 0x60, at + 8, 0x56, JUMPDEST, 0x00]);
        prefix.push(JUMPDEST);
    }
    prefix.extend(second);
    let (code, sink) = with_target(&prefix, &[0x57]);
    reaches(&code, sink)
}

const DUP1: u8 = 0x80;
const ISZERO: u8 = 0x15;
const EQ: u8 = 0x14;
const LT: u8 = 0x10;
/// Something that is not known: `CALLDATASIZE`.
const X: u8 = 0x36;

#[test]
fn a_value_that_was_tested_to_be_zero_stays_zero() {
    // The value itself or its negation was the condition.
    assert!(!tested_twice(&[X, DUP1, ISZERO], true, &[]));
    assert!(!tested_twice(&[X, DUP1], false, &[]));
    assert!(!tested_twice(&[X, DUP1, ISZERO, ISZERO], false, &[]));
    assert!(tested_twice(&[X, DUP1], false, &[ISZERO]));
    // The copy may lie below others: `x y -> y x` with `x` tested.
    let below = [X, 0x5a, 0x81, ISZERO];
    assert!(!tested_twice(&below, true, &[0x90]));
    assert!(tested_twice(&below, true, &[]), "GAS was not tested");
}

#[test]
fn a_value_that_is_not_zero_may_be_any_other_number() {
    let is_not_one = [0x60, 1, EQ, ISZERO];
    assert!(tested_twice(&[X, DUP1], true, &is_not_one));
    assert!(tested_twice(&[X, DUP1, ISZERO], false, &is_not_one));
    assert!(tested_twice(&[X, DUP1], true, &[]));
    // Neither is the result of arithmetic, such as `x & 3`: AND, OR, XOR, NOT, BYTE, SHR, SUB, MOD.
    for op in [0x16, 0x17, 0x18, 0x19, 0x1a, 0x1c, 0x03, 0x06] {
        let first = [X, 0x5a, op, DUP1];
        assert!(tested_twice(&first, true, &is_not_one), "{op:#x}");
    }
    // A comparison or a negation is 0 or 1.
    for flag in [&[X, 0x5a, LT][..], &[X, 0x5a, EQ], &[X, ISZERO]] {
        let first = [flag, &[DUP1]].concat();
        assert!(!tested_twice(&first, true, &is_not_one), "{flag:x?}");
        assert!(!tested_twice(&first, true, &[ISZERO]), "{flag:x?}");
        assert!(!tested_twice(&first, false, &[]), "{flag:x?}");
    }
}

#[test]
fn a_test_says_nothing_about_other_values() {
    // The tested value is gone, and the one below it is another one.
    assert!(tested_twice(&[X, 0x5a, ISZERO], true, &[]));
    assert!(tested_twice(&[X, 0x5a], false, &[]));
    // `x + 1` was tested, or `x == 7`, and the copy is `x`.
    assert!(tested_twice(&[X, DUP1, 0x60, 1, 0x01, ISZERO], true, &[]));
    assert!(tested_twice(&[X, DUP1, 0x60, 7, EQ, ISZERO], true, &[]));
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

/// The start of a via-IR contract with one variable in memory, at 0x80: `mstore(64, 160)` and a test of the length of
/// the call data. Then `mstore(slot, value); mstore(calldatasize(), 7); mload(slot)`.
fn unknown_write_beside_variable(slot: u8, value: u8) -> Vec<u8> {
    let mut code = vec![0x60, 0xa0, 0x60, 0x40, 0x52, 0x60, 4, 0x36, 0x10];
    let too_short = code.len() as u8 + 6;
    code.extend([0x60, too_short, 0x57, 0x60, too_short + 2, 0x56]);
    code.extend([JUMPDEST, 0x00, JUMPDEST]);
    code.extend([0x60, value, 0x60, slot, 0x52, 0x60, 7, 0x36, 0x52]);
    code.extend([0x60, slot, 0x51]);
    code
}

const BESIDE_VARIABLES: [u8; 9] = [0, 0x20, 0x60, 0x70, 0x7f, 0x81, 0x90, 0xa0, 0xc0];

#[test]
fn an_unknown_write_may_reach_all_memory() {
    // solc would not write to its variables like this, but only the beginning looks like solc.
    for slot in [&[0x80], &BESIDE_VARIABLES[..]].concat() {
        let (code, pc) = with_target(&unknown_write_beside_variable(slot, 0), &[0x57]);
        assert!(reaches(&code, pc), "{slot:#x}");
    }
}

#[test]
fn an_unknown_write_spares_only_variables_for_findings() {
    // sstore(mload(slot), calldatasize())
    let finds = |slot: u8| {
        let mut code = unknown_write_beside_variable(slot, 5);
        code.extend([0x36, 0x90, 0x55, 0]);
        let analysis = analyze_bytecode(&code).0;
        let mut slots = analysis.symbolic.storage_slots.iter();
        slots.any(|s| s.slot == "0x5")
    };
    assert!(finds(0x80));
    // Scratch space, words that begin or end in front of the heap, and the heap.
    for slot in BESIDE_VARIABLES {
        assert!(!finds(slot), "{slot:#x}");
    }
}

// ---------------------------------------------------------------------------------------------
// Constants in a data section
// ---------------------------------------------------------------------------------------------

/// Emit `mem[load]` as an event topic after `CODECOPY(0, <data> + skip, len)`, where the data section
/// is the word `0xab..ab` followed by eight more bytes. Returns the reported topics.
fn topics_from_data(skip: u8, len: &[u8], load: u8) -> Vec<String> {
    let mut code = len.to_vec();
    let data = code.len() + 15;
    code.extend([0x60, data as u8 + skip, 0x60, 0, 0x39]);
    code.extend([0x60, load, 0x51, 0x60, 0, 0x60, 0, 0xa1]);
    code.extend([0x00, 0xfe]);
    assert_eq!(code.len(), data, "test bug");
    code.extend([0xab; 32]);
    code.extend([0xcd; 8]);
    let insns = disassemble(&code);
    let cfa = run_rc_cfa(&insns, &ControlFlowGraph::build(&insns), &[]);
    let topics = cfa.resolved_log_topics.into_iter();
    topics.map(|t| t.topic0).collect()
}

#[test]
fn a_word_copied_from_the_code_is_a_constant() {
    let word = |bytes: [u8; 32]| vec![format!("0x{}", hex::encode(bytes))];
    let one_word = [0x60, 0x20];
    assert_eq!(topics_from_data(0, &one_word, 0), word([0xab; 32]));
    let shifted = std::array::from_fn(|i| if i < 24 { 0xab } else { 0xcd });
    assert_eq!(topics_from_data(8, &one_word, 0), word(shifted));
    // The copy ends behind the known code: metadata may follow, so the bytes are unknown.
    assert!(topics_from_data(9, &one_word, 0).is_empty());
    // Another length, an unknown length, and a load that is not aligned with the copy.
    assert!(topics_from_data(0, &[0x60, 0x1f], 0).is_empty());
    assert!(topics_from_data(0, &[0x36, 0x5b], 0).is_empty());
    assert!(topics_from_data(0, &one_word, 1).is_empty());
}

#[test]
fn a_word_copied_from_the_code_never_prunes_a_branch() {
    // Vyper keeps immutables behind the code. Here one is zero, which another deployment may not have:
    // CODECOPY(0, <data>, 32); if (mem[0]) { sink }
    let program = |data: u8| {
        let copy = [0x60, 0x20, 0x60, data, 0x60, 0, 0x39, 0x60, 0, 0x51];
        with_target(&copy, &[0x57])
    };
    let data = program(0).0.len() as u8;
    let (mut code, pc) = program(data);
    code.extend([0; 32]);
    code.push(0xfe); // Keeps the zeros from looking like padding.
    assert!(reaches(&code, pc));
    // Known to be zero because memory was overwritten with a literal.
    let overwrite = [0x60, 0, 0x60, 0, 0x52, 0x60, 0, 0x51];
    let (code, pc) = with_target(&overwrite, &[0x57]);
    assert!(!reaches(&code, pc));
}

#[test]
fn the_hash_of_a_word_copied_from_the_code_never_prunes_a_branch() {
    // if (keccak256(0, 19) == 0x1111..) { sink }, with 31 bytes, because a longer word may be an immutable
    let compare = [&[0x60, 19, 0x60, 0, 0x20, 0x7e][..], &[0x11; 31], &[0x14]].concat();
    let program = |data: u8| {
        let copy = [0x60, 0x20, 0x60, data, 0x60, 0, 0x39];
        with_target(&[&copy[..], &compare].concat(), &[0x57])
    };
    let data = program(0).0.len() as u8;
    let (mut code, pc) = program(data);
    code.extend([0; 32]);
    code.push(0xfe);
    assert!(reaches(&code, pc));
    // The same word as a literal has the same hash in every deployment.
    let literal = [0x60, 0, 0x60, 0, 0x52];
    let (code, pc) = with_target(&[&literal[..], &compare].concat(), &[0x57]);
    assert!(!reaches(&code, pc));
}

#[test]
fn padding_of_a_truncated_push_is_not_data() {
    // CODECOPY(0, 15, 32); LOG1(0, 0, mem[0]); STOP. The code ends inside the operand of a `PUSH32`,
    // which the disassembler pads with zeros up to 33 bytes.
    let program = |data: &[u8]| {
        let head = [
            0x60, 0x20, 0x60, 15, 0x60, 0, 0x39, 0x5f, 0x51, 0x5f, 0x5f, 0xa1, 0x00, 0xfe, 0xfe,
        ];
        let insns = disassemble(&[&head, data].concat());
        run_rc_cfa(&insns, &ControlFlowGraph::build(&insns), &[])
    };
    let mut data = vec![0x7f];
    data.extend([0xab; 32]);
    assert_eq!(program(&data).resolved_log_topics.len(), 1);
    assert!(program(&data[..20]).resolved_log_topics.is_empty());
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
    // So does an immutable without a zero byte, such as a hash that is compared with another one.
    let unequal = |len: usize| {
        let push = |byte: u8| [vec![0x5f + len as u8], vec![byte; len]].concat();
        [push(0xaa), push(0xbb), vec![0x14]].concat()
    };
    let (code, pc) = with_target(&unequal(32), &[0x57]);
    assert!(reaches(&code, pc));
    // Negative: a literal zero, and shorter literals that differ. An immutable always takes a whole word.
    let (code, pc) = with_target(&[0x60, 0], &[0x57]);
    assert!(!reaches(&code, pc));
    for len in [1, 4, 20, 31] {
        let (code, pc) = with_target(&unequal(len), &[0x57]);
        assert!(!reaches(&code, pc), "{len} bytes");
    }
    // Nor do negative numbers and masks, which need 32 bytes as well: 1 - 1, and 31 & ~31.
    let mut mask = [0xff; 32];
    mask[31] = 0xe0;
    for (word, other, op) in [([0xff; 32], 1, 0x01), (mask, 31, 0x16)] {
        let (code, pc) = with_target(&[push32(word), vec![0x60, other, op]].concat(), &[0x57]);
        assert!(!reaches(&code, pc), "{other}");
    }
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
// Contexts
// ---------------------------------------------------------------------------------------------

#[test]
fn nested_calls_of_one_helper_are_separate_contexts() {
    // The helper `JUMPDEST; JUMP` returns to itself several times before it returns to the sink.
    for nesting in 1..=11u8 {
        let helper = 3 + usize::from(nesting) * 2 + 1;
        let sink = helper + 2;
        let mut code = vec![0x61, 0, sink as u8];
        code.extend([0x60, helper as u8].repeat(nesting.into()));
        code.extend([0x56, JUMPDEST, 0x56]);
        code.extend(sink_block());
        assert!(reaches(&code, sink), "nesting {nesting}");
        assert!(!has_unresolved_jump(&code), "nesting {nesting}");
    }
}

#[test]
fn a_log_shared_by_many_events_reports_every_topic() {
    // if (CALLDATASIZE == i) { topic = 0x5i5i..5i; goto log; } for each i, then one LOG1.
    let events = 9u8;
    let mut code = Vec::new();
    for i in 0..events {
        let next = u16::from(i + 1) * 46;
        let log = u16::from(events) * 46 + 2;
        code.extend([JUMPDEST, 0x36, 0x60, i, 0x18, 0x61]);
        code.extend(next.to_be_bytes());
        code.push(0x57);
        code.extend(push32([0x50 + i; 32]));
        code.push(0x61);
        code.extend(log.to_be_bytes());
        code.push(0x56);
    }
    code.extend([JUMPDEST, 0x00, JUMPDEST, 0x60, 0, 0x60, 0, 0xa1, 0x00]);
    let insns = disassemble(&code);
    let cfa = run_rc_cfa(&insns, &ControlFlowGraph::build(&insns), &[]);
    let topics: BTreeSet<String> = cfa
        .resolved_log_topics
        .into_iter()
        .map(|t| t.topic0)
        .collect();
    let expected = (0..events).map(|i| format!("0x{}", hex::encode([0x50 + i; 32])));
    assert_eq!(topics, expected.collect());
}

#[test]
fn computed_words_do_not_multiply_contexts() {
    // h = <literal>; while (GAS) { h = h * 31 + 1; }, then the sink. Every round yields a new long
    // constant, but only literals in the code tell contexts apart.
    let mut code = push32([0x5a; 32]);
    let header = code.len() as u8;
    code.extend([JUMPDEST, 0x5a, 0x15, 0x60, header + 15, 0x57]);
    code.extend([0x60, 31, 0x02, 0x60, 1, 0x01, 0x60, header, 0x56]);
    let pc = code.len();
    assert_eq!(pc, usize::from(header) + 15, "test bug");
    code.extend(sink_block());
    assert!(reaches(&code, pc));
    let insns = disassemble(&code);
    let cfa = run_rc_cfa(&insns, &ControlFlowGraph::build(&insns), &[]);
    assert!(cfa.states_explored < 20, "{} states", cfa.states_explored);
}

/// Saves one word per turn on top of a return address, as Vyper 0.2 does with the variables of a
/// caller, drops `restored` of them in a second loop, and returns. The sink is the return address.
fn save_and_restore(saved: &[u8], restored: &[u8]) -> (Vec<u8>, usize) {
    // for (mem[0x40] = 0; ; ) { <body>; mem[0x40] += 1; if (mem[0x40] >= <turns>) break; }
    let count = |pc: usize, body: u8, turns: &[u8]| {
        let mut code = vec![0x60, 0, 0x60, 0x40, 0x52];
        let head = (pc + code.len()) as u8;
        code.extend([JUMPDEST, body, 0x60, 0x40, 0x51, 0x60, 1, 0x01]);
        code.extend([0x60, 0x40, 0x52]);
        code.extend(turns);
        code.extend([0x60, 0x40, 0x51, 0x10, 0x60, head, 0x57]);
        code
    };
    let (gas, pop) = (0x5a, 0x50);
    let mut loops = count(3, gas, saved);
    loops.extend(count(3 + loops.len(), pop, restored));
    let sink = 3 + loops.len() + 1;
    let mut code = vec![0x61, 0, sink as u8];
    code.extend(loops);
    code.push(0x56);
    code.extend(sink_block());
    (code, sink)
}

#[test]
fn a_return_address_survives_words_saved_in_a_loop() {
    for words in [1, 3, 4, 12, 90] {
        let (code, sink) = save_and_restore(&[0x60, words], &[0x60, words]);
        assert!(reaches(&code, sink), "{words} words");
        assert!(!has_unresolved_jump(&code), "{words} words");
    }
}

#[test]
fn a_loop_that_leaves_saved_words_does_not_return() {
    // One word too many is on top of the return address, or the address itself was dropped.
    for (saved, restored) in [(12, 11), (4, 3), (12, 13)] {
        let (code, sink) = save_and_restore(&[0x60, saved], &[0x60, restored]);
        assert!(!reaches(&code, sink), "{saved} saved, {restored} restored");
        assert!(has_unresolved_jump(&code));
    }
    // Nothing relates two unknown numbers, so every height is possible.
    let (code, _) = save_and_restore(&[0x36], &[0x3d]);
    assert!(has_unresolved_jump(&code));
}

/// Saves `words` words of memory from 0xc0 on, one of which is the return address at 0x100, overwrites
/// that one, and restores all of them, each `shift` bytes higher than it was.
fn return_address_saved_from_memory(words: u16, shift: u8) -> (Vec<u8>, usize) {
    // The counter is at 0x40.
    let end = (0xc0 + words * 0x20).to_be_bytes();
    let mut body = vec![0x61, 0x01, 0x00, 0x52, 0x60, 0xc0, 0x60, 0x40, 0x52];
    let save = 3 + body.len() as u8;
    body.extend([JUMPDEST, 0x60, 0x40, 0x51, 0x51]);
    body.extend([0x60, 0x20, 0x60, 0x40, 0x51, 0x01, 0x60, 0x40, 0x52]);
    body.extend([
        0x61, end[0], end[1], 0x60, 0x40, 0x51, 0x10, 0x60, save, 0x57,
    ]);
    body.extend([0x60, 0, 0x61, 0x01, 0x00, 0x52]);
    body.extend([0x60, shift, 0x60, 0x40, 0x51, 0x01, 0x60, 0x40, 0x52]);
    let restore = 3 + body.len() as u8;
    body.extend([
        JUMPDEST, 0x60, 0x20, 0x60, 0x40, 0x51, 0x03, 0x60, 0x40, 0x52,
    ]);
    body.extend([0x60, 0x40, 0x51, 0x52]);
    body.extend([
        0x60,
        0xc0 + shift,
        0x60,
        0x40,
        0x51,
        0x11,
        0x60,
        restore,
        0x57,
    ]);
    body.extend([0x61, 0x01, 0x00, 0x51, 0x56]);
    with_target(&[], &body)
}

#[test]
fn a_return_address_in_memory_survives_being_saved_in_a_loop() {
    for words in [3, 5, 6, 12, 30] {
        let (code, sink) = return_address_saved_from_memory(words, 0);
        assert!(reaches(&code, sink), "{words} words");
        assert!(!has_unresolved_jump(&code), "{words} words");
        // The word before it, which is unknown, takes its place.
        let (code, sink) = return_address_saved_from_memory(words, 0x20);
        assert!(!reaches(&code, sink), "{words} words, shifted");
        assert!(has_unresolved_jump(&code), "{words} words, shifted");
    }
}

#[test]
fn callers_that_keep_their_return_address_at_different_depths_are_separate() {
    // Six callers of one helper. Below its return address, even ones have the sink and then an unknown
    // word, odd ones the other way round, and mem[0x40] tells which. mem[0x60] differs for all.
    const CALLER: usize = 28;
    let helper = 6 * CALLER + 2;
    let (back, drop_one) = (helper + 2, helper + 10);
    let sink = drop_one + 3;
    let mut code = Vec::new();
    for i in 0..6u8 {
        let next = (usize::from(i) + 1) * CALLER;
        code.extend([JUMPDEST, 0x36, 0x60, i, 0x18, 0x60, next as u8, 0x57]);
        code.extend([0x60, i, 0x60, 0x60, 0x52, 0x60, i % 2, 0x60, 0x40, 0x52]);
        let words = [0x5a, 0x60, sink as u8, 0x60, sink as u8, 0x5a];
        code.extend(&words[usize::from(i % 2) * 3..][..3]);
        code.extend([0x60, back as u8, 0x60, helper as u8, 0x56]);
        code.resize(next, 0x00);
    }
    code.extend([JUMPDEST, 0x00, JUMPDEST, 0x56]);
    code.extend([JUMPDEST, 0x60, 0x40, 0x51, 0x60, drop_one as u8, 0x57, 0x56]);
    code.extend([JUMPDEST, 0x50, 0x56]);
    assert_eq!(code.len(), sink, "test bug");
    code.extend(sink_block());
    assert!(reaches(&code, sink));
    assert!(!has_unresolved_jump(&code));
}

#[test]
fn a_loop_that_only_pushes_ends_with_the_stack() {
    // while (true) { push GAS }, with a return address below: a new height on every turn.
    let insns = disassemble(&[0x60, 5, 0x60, 5, 0x5a, JUMPDEST, 0x5a, 0x60, 5, 0x56]);
    let cfa = run_rc_cfa(&insns, &ControlFlowGraph::build(&insns), &[]);
    assert!(cfa.states_explored < 500, "{} states", cfa.states_explored);
}

/// `f() { if (..) return; else if (..) f(); else { <words> f() } .. }`, where both calls return to the
/// same address, after which the function may call itself again. The sink follows the first call.
fn recursion_at_several_depths(words: &[u8]) -> (Vec<u8>, usize) {
    let function = 3 + 3;
    let deeper = function + 14;
    let back = deeper + 1 + words.len() + 5;
    let mut body = vec![0x60, function as u8, 0x56, JUMPDEST];
    let exit = back + 5;
    body.extend([0x5a, 0x60, exit as u8, 0x57, 0x5a, 0x60, deeper as u8, 0x57]);
    body.extend([0x60, back as u8, 0x60, function as u8, 0x56, JUMPDEST]);
    body.extend(words);
    body.extend([0x60, back as u8, 0x60, function as u8, 0x56]);
    body.extend([JUMPDEST, 0x5a, 0x60, function as u8, 0x57]);
    body.extend([JUMPDEST, 0x56]);
    with_target(&[], &body)
}

#[test]
fn recursion_at_several_depths_stays_within_the_budget() {
    for words in 0..4 {
        let (code, sink) = recursion_at_several_depths(&vec![0x5a; words]);
        assert!(reaches(&code, sink), "{words} words");
        let insns = disassemble(&code);
        let cfa = run_rc_cfa(&insns, &ControlFlowGraph::build(&insns), &[]);
        eprintln!("{words} words: {} states", cfa.states_explored);
        assert!(!cfa.hit_state_cap, "{words} words");
    }
}

// ---------------------------------------------------------------------------------------------
// Memory writes through a bounded address
// ---------------------------------------------------------------------------------------------

/// `mem[0x80] = <sink>; <index>; <check>; mem[base + index * 32] = 7; goto mem[0x80]`, where a check
/// is a condition on the index and stops the program if it does not hold.
fn write_beside_return_address(index: &[u8], check: &[u8], base: u8) -> (Vec<u8>, usize) {
    let mut body = vec![0x60, 0x80, 0x52];
    body.extend(index);
    if !check.is_empty() {
        body.extend(check);
        let ok = 3 + body.len() + 4;
        body.extend([0x60, ok as u8, 0x57, 0x00, JUMPDEST]);
    }
    body.extend([0x60, 0x20, 0x02, 0x60, base, 0x01, 0x60, 7, 0x90, 0x52]);
    body.extend([0x60, 0x80, 0x51, 0x56]);
    with_target(&[], &body)
}

const ARGUMENT: [u8; 3] = [0x60, 4, 0x35];
/// `index < 3`.
const BELOW_3: [u8; 4] = [0x60, 3, 0x81, 0x10];

#[test]
fn a_checked_index_writes_only_within_its_array() {
    let survives = |check: &[u8], base: u8| {
        let (code, sink) = write_beside_return_address(&ARGUMENT, check, base);
        let survives = reaches(&code, sink);
        assert_eq!(survives, !has_unresolved_jump(&code));
        survives
    };
    // Three words that end right before the return address, or start right behind it.
    assert!(survives(&BELOW_3, 0x20));
    assert!(survives(&BELOW_3, 0xa0));
    // One byte further, or with the address as last, second, or first element.
    for base in [0x21, 0x40, 0x60, 0x80, 0x9f] {
        assert!(!survives(&BELOW_3, base), "array at {base:#x}");
    }
    // No check, the opposite one, one that allows one more element, one of another number, and one that allows one more
    // and is followed by one of another number whose result is dropped.
    for check in [
        &[][..],
        &[0x60, 3, 0x81, 0x11],
        &[0x60, 4, 0x81, 0x10],
        &[0x60, 3, 0x36, 0x10],
        &[0x60, 4, 0x81, 0x10, 0x60, 3, 0x36, 0x10, 0x50],
    ] {
        assert!(!survives(check, 0x20), "check {check:x?}");
    }
    // Without a bound the address may even wrap around to one before the array.
    assert!(!survives(&[], 0xa0));
}

#[test]
fn numbers_of_different_paths_form_a_range() {
    // index = CALLDATASIZE ? <a> : <b>, without a check. Both paths meet before the write.
    let survives = |a: u8, b: u8| {
        // PUSH2 sink; PUSH1 0x80; MSTORE takes six bytes.
        let index = [0x60, a, 0x36, 0x60, 6 + 9, 0x57, 0x50, 0x60, b, JUMPDEST];
        let (code, sink) = write_beside_return_address(&index, &[], 0x20);
        let (blocks, unresolved) = reach_within(&code, 2_048);
        assert_eq!(blocks.contains(&sink), !(unresolved && a > 2 && b > 2));
        !unresolved
    };
    assert!(survives(0, 2) && survives(2, 1));
    // Word 3 is the return address, and 4 the one behind it.
    assert!(!survives(0, 3) && !survives(3, 3));
    assert!(survives(4, 9));
}

#[test]
fn a_loop_over_an_array_keeps_the_return_address() {
    // mem[0x80] = <sink>; mem[0x40] = <first>;
    // do { i = mem[0x40]; <check>; mem[0xa0 + i * 32] = 7; mem[0x40] = i + 1 } while (i + 1 != 10);
    // goto mem[0x80]
    let program = |first: &[u8], check: &[u8]| {
        let mut body = vec![0x60, 0x80, 0x52];
        body.extend(first);
        body.extend([0x60, 0x40, 0x52]);
        let head = 3 + body.len() as u8;
        body.extend([JUMPDEST, 0x60, 0x40, 0x51]);
        if !check.is_empty() {
            body.extend(check);
            let ok = 3 + body.len() + 4;
            body.extend([0x60, ok as u8, 0x57, 0x00, JUMPDEST]);
        }
        body.extend([0x60, 0x20, 0x02, 0x60, 0xa0, 0x01, 0x60, 7, 0x90, 0x52]);
        body.extend([0x60, 0x40, 0x51, 0x60, 1, 0x01, 0x60, 0x40, 0x52]);
        body.extend([0x60, 0x40, 0x51, 0x60, 10, 0x18, 0x60, head, 0x57]);
        body.extend([0x60, 0x80, 0x51, 0x56]);
        with_target(&[], &body)
    };
    let (zero, word_of_caller) = ([0x60, 0], [0x60, 4, 0x35]);
    let is_below_ten = [0x60, 10, 0x81, 0x10];
    // From 0 on, every turn stores behind the return address, with or without the check.
    for (first, check) in [
        (&zero[..], &is_below_ten[..]),
        (&zero, &[]),
        (&word_of_caller, &is_below_ten),
    ] {
        let (code, sink) = program(first, check);
        assert!(reaches(&code, sink));
        assert!(!has_unresolved_jump(&code));
    }
    // An index of -1 would overwrite it.
    let (code, _) = program(&word_of_caller, &[]);
    assert!(has_unresolved_jump(&code), "nothing bounds the index");
}

#[test]
fn a_range_does_not_follow_a_loop_turn_by_turn() {
    let (code, sink) = counted_loop(200, 1);
    assert!(reaches(&code, sink));
    let insns = disassemble(&code);
    let cfa = run_rc_cfa(&insns, &ControlFlowGraph::build(&insns), &[]);
    assert!(cfa.states_explored < 20, "{} states", cfa.states_explored);
}

// ---------------------------------------------------------------------------------------------
// Exhausted budget
// ---------------------------------------------------------------------------------------------

/// Blocks found from PC 0 within a budget, and whether a jump target is unknown.
fn reach_within(code: &[u8], states: usize) -> (BTreeSet<usize>, bool) {
    let insns = disassemble(code);
    let cfg = ControlFlowGraph::build(&insns);
    CfaResult::reachable_from_context_sensitive(&insns, &cfg, 0, states)
}

/// `calls` calls of one helper, then `tail`. `call` emits the return address, given the PC it is
/// emitted at and the PC to return to, with a fixed length. The code is 0x400 bytes long and has one
/// more JUMPDEST, at 0x300, that nothing calls. Every call enters the helper in another context, so
/// there are almost twice as many states as blocks.
fn repeated_calls(calls: usize, call: impl Fn(usize, usize) -> Vec<u8>, tail: &[u8]) -> Vec<u8> {
    let helper = 0x200u16.to_be_bytes();
    let mut code = Vec::new();
    for _ in 0..calls {
        let pc = code.len();
        let ret = pc + call(pc, 0).len() + 4;
        code.extend(call(pc, ret));
        code.extend([0x61, helper[0], helper[1], 0x56, JUMPDEST]);
    }
    code.extend(tail);
    for island in [0x200, 0x300] {
        code.resize(island, 0x00);
        code.extend([JUMPDEST, 0x56]);
    }
    code.resize(0x400, 0x00);
    code
}

#[test]
fn an_exhausted_budget_keeps_every_block() {
    let literal = |_: usize, ret: usize| vec![0x61, (ret >> 8) as u8, ret as u8];
    // solc function pointers hold the creation address above the runtime address.
    let pointer = |_: usize, ret: usize| {
        let mut word = [0; 32];
        word[24..].copy_from_slice(&[0, 0, 0x03, 0, 0, 0, (ret >> 8) as u8, ret as u8]);
        [push32(word), vec![0x63, 0xff, 0xff, 0xff, 0xff, 0x16]].concat()
    };
    // Vyper adds the PC of the second instruction.
    let relative = |pc: usize, ret: usize| vec![0x60, ret.wrapping_sub(pc + 2) as u8, 0x58, 0x01];
    let programs = [
        repeated_calls(10, literal, &[0x00]),
        repeated_calls(10, pointer, &[0x00]),
        repeated_calls(10, relative, &[0x00]),
    ];
    for code in programs {
        let (blocks, unresolved) = reach_within(&code, 2_048);
        assert_eq!(blocks.len(), 12, "10 calls, the end, and the helper");
        assert!(!unresolved && !blocks.contains(&0x300));
        assert_eq!(reach_within(&code, 21), (blocks.clone(), false));
        // Exploring takes 21 states; with fewer, contexts are ignored for the rest. The helper may return to a place then
        // that nobody has seen.
        for budget in 12..21 {
            assert_eq!(reach_within(&code, budget), (blocks.clone(), true));
        }
        for budget in 0..12 {
            assert_eq!(reach_within(&code, budget).0.len(), budget, "bound");
        }
    }
}

#[test]
fn short_literals_and_unrelated_sums_are_not_addresses() {
    let literal = |_: usize, ret: usize| vec![0x61, (ret >> 8) as u8, ret as u8];
    // With a budget of 13, one block more than are reachable fits in.
    let blocks = |tail: &[u8]| reach_within(&repeated_calls(10, literal, tail), 13).0;
    let first_return = 7;
    assert!(blocks(&[0x61, 0x03, 0x00, 0x00]).contains(&0x300));
    assert!(!blocks(&[0x61, 0x03, 0x01, 0x00]).contains(&0x300));
    // The code needs two-byte addresses, so `PUSH1` is an offset or a length.
    let one_byte = repeated_calls(10, |_, _| vec![0x60, first_return], &[0x00]);
    assert_eq!(reach_within(&one_byte, 2).0, [0x00, 0x200].into());
    // `n + PC` must be a sum.
    let tail_pc = 80;
    let relative = |op: u8| {
        let distance = (0x300 - (tail_pc + 3) as u16).to_be_bytes();
        blocks(&[0x61, distance[0], distance[1], 0x58, op, 0x00]).contains(&0x300)
    };
    assert!(relative(0x01));
    assert!(!relative(0x02));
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
    let (cfa, elapsed) = timing::timed(|| run_rc_cfa(&insns, &cfg, &[]));
    eprintln!("{} states in {elapsed:?}", cfa.states_explored);
    assert!(!cfa.hit_state_cap, "joins must converge");
    assert!(elapsed < Duration::from_secs(2), "took {elapsed:?}");
}

/// `for (i = n; ; ) { i--; if (i < list.length) list[i] }` with `n = 0` on one path has `MAX < list.length` there.
#[test]
fn a_comparison_that_no_number_meets_is_not_followed() {
    // 2^255, the lowest number if the sign counts
    let lowest = [0x60, 1, 0x60, 0xff, 0x1b];
    let next = [&lowest[..], &[0x60, 1, 0x17]].concat();
    let not = |code: &[u8]| [code, &[0x19]].concat();
    let number = |first: u8, between: u8, last: u8| {
        let mut word = [between; 32];
        (word[0], word[31]) = (first, last);
        word
    };
    // Both ends of each order, and the numbers next to them.
    let constants = [
        (number(0, 0, 0), vec![0x60, 0]),
        (number(0, 0, 1), vec![0x60, 1]),
        (number(0xff, 0xff, 0xff), vec![0x60, 0, 0x19]),
        (number(0xff, 0xff, 0xfe), vec![0x60, 1, 0x19]),
        (number(0x80, 0, 0), lowest.to_vec()),
        (number(0x80, 0, 1), next.clone()),
        (number(0x7f, 0xff, 0xff), not(&lowest)),
        (number(0x7f, 0xff, 0xfe), not(&next)),
    ];
    let mut followed = 0;
    for (op, is_signed, is_greater) in [
        (0x10, false, false),
        (0x11, false, true),
        (0x12, true, false),
        (0x13, true, true),
    ] {
        // With the first bit flipped, signed numbers are in the order of unsigned ones.
        let order = |mut word: [u8; 32]| {
            word[0] ^= if is_signed { 0x80 } else { 0 };
            word
        };
        for ((constant, push), is_first) in constants.iter().flat_map(|c| [(c, false), (c, true)]) {
            // One of these numbers meets the condition if any does.
            let can_be_met = constants
                .iter()
                .any(|&(x, _)| match is_first != is_greater {
                    true => order(*constant) < order(x),
                    false => order(x) < order(*constant),
                });
            // SLOAD, CALLDATALOAD, and CALLVALUE. The first operand is pushed last.
            for unknown in [&[0x60, 0, 0x54][..], &[0x60, 4, 0x35], &[0x34]] {
                let compare = |constant: &[u8]| match is_first {
                    true => [unknown, constant, &[op]].concat(),
                    false => [constant, unknown, &[op]].concat(),
                };
                let is_followed = |condition: &[u8]| {
                    let (code, sink) = with_target(condition, &[0x57]);
                    reaches(&code, sink)
                };
                let condition = compare(push);
                let name = hex::encode(&condition);
                assert_eq!(is_followed(&condition), can_be_met, "{name}");
                let opposite = [&condition[..], &[0x15]].concat();
                assert!(is_followed(&opposite), "{name}");
                followed += usize::from(can_be_met);
            }
        }
    }
    // Of the eight constants on either side of a comparison, one is at the end that cannot be passed.
    assert_eq!(followed, 3 * 4 * 2 * 7);
}

/// `if (block.timestamp > cap)` with an `immutable cap`: the next deployment can have another number there, also if this
/// one has 0 or the largest number, which means "no limit".
#[test]
fn an_immutable_decides_no_branch_whatever_its_value_is() {
    for value in [[0; 32], [0xff; 32], low_word(7)] {
        let immutable = push32(value);
        for op in [0x10, 0x11, 0x12, 0x13, 0x14] {
            // TIMESTAMP, and the same immutable once more. The largest number is also what a search returns for "not
            // found", so that is not asked for here, see `wide_immutables.rs`.
            let is_not_found = value == [0xff; 32] && op == 0x14;
            let itself = (!is_not_found).then(|| immutable.clone());
            for other in [Some(vec![0x42]), itself].into_iter().flatten() {
                for condition in [
                    [&immutable[..], &other, &[op]].concat(),
                    [&other[..], &immutable, &[op]].concat(),
                ] {
                    let opposite = [&condition[..], &[0x15]].concat();
                    for condition in [condition, opposite] {
                        let (code, sink) = with_target(&condition, &[0x57]);
                        assert!(reaches(&code, sink), "{}", hex::encode(&condition));
                    }
                }
            }
        }
    }
}

/// solc writes `i - 1` as `i + (2^256 - 1)`, and as a `PUSH32` if that is cheaper for the runs that it was told.
#[test]
fn a_loop_that_counts_down_ends_whatever_way_one_is_subtracted() {
    let largest = push32([0xff; 32]);
    let ways = [
        // SUB(i, 1), ADD(NOT(0), i), ADD(largest, i), ADD(i, largest)
        vec![0x60, 1, 0x90, 0x03],
        vec![0x5f, 0x19, 0x01],
        [&largest[..], &[0x01]].concat(),
        [&largest[..], &[0x90, 0x01]].concat(),
    ];
    for minus_one in ways {
        for start in [1, 5] {
            // for (i = start; i != 0; i--) {}  if (i != 0) sink();
            let mut code = vec![0x60, start, 0x5b, 0x80, 0x15, 0x60, 0, 0x57];
            code.extend([&minus_one[..], &[0x60, 2, 0x56]].concat());
            code[6] = code.len() as u8;
            code.push(0x5b);
            let (code, sink) = with_target(&code, &[0x57]);
            assert!(!reaches(&code, sink), "{}", hex::encode(&code));
        }
    }
}
