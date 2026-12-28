//! Custom errors whose encoding is shared by callers that each revert in code of their own.
//!
//! The trace of an error begins where its selector is pushed, so it does not know to which caller the shared code
//! returns. All callers together are known, but only for a jump that never runs without that `PUSH`.

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::ir::analyze_symbolic;

const MATRIX: &str = include_str!("fixtures/shared_errors/matrix.txt");
const PANIC: &str = "0x4e487b71";

#[test]
fn shared_errors_are_found_and_shared_calls_are_not_errors() {
    let mut rows = 0;
    for row in MATRIX.lines().filter(|row| !row.starts_with('#')) {
        let (label, runtime) = row.rsplit_once(' ').expect("malformed matrix row");
        let insns = disassemble(&hex::decode(runtime).expect("fixture hex"));
        let found = analyze_symbolic(&insns, &ControlFlowGraph::build(&insns)).revert_selectors;
        let expected = match label.split(' ').next() {
            Some("SharedErrorProbe") => ["0x02f2e273", PANIC], // Shared(uint128,bool)
            Some("SharedCallProbe") => ["0x4cfa3fcd", PANIC], // Plain(), but not note(uint128,bool)
            _ => panic!("unknown contract in {label}"),
        };
        assert_eq!(found, expected, "{label}");
        rows += 1;
    }
    assert_eq!(rows, 24);
}

/// Four functions. Two store 0x11223344 at 0x80 and call somebody with it, two store 0x55667788 there and revert with
/// it. All return through one block, `JUMPDEST SWAP1 JUMP`, so its targets are the callers of both.
const SHARED_END: &str = concat!(
    "60003560f81c80600014610027578060011461002f5780600214610037578060031461003f57005b610047610099565b6100",
    "66610099565b6100856100ab565b61008f6100ab565b60016000600460246000505050505060006000602460806000335af1",
    "50005b60026000600460246000505050505060006000602460806000335af150005b5060035060046080fd5b506004506004",
    "6080fd5b631122334460e01b60805260806100bd565b635566778860e01b60805260806100bd565b9056",
);

#[test]
fn a_shared_end_of_unrelated_functions_does_not_turn_a_call_into_an_error() {
    let insns = disassemble(&hex::decode(SHARED_END).expect("fixture hex"));
    let found = analyze_symbolic(&insns, &ControlFlowGraph::build(&insns)).revert_selectors;
    assert_eq!(found, ["0x55667788"]);
}

/// The same, but the code behind 0x55667788 runs into the shared end instead of jumping there, so its address is
/// pushed only once.
const FALLS_INTO_SHARED_END: &str = concat!(
    "60003560f81c80600014610027578060011461002f5780600214610037578060031461003f57005b610047610099565b6100",
    "66610099565b6100856100ab565b61008f6100ab565b60016000600460246000505050505060006000602460806000335af1",
    "50005b60026000600460246000505050505060006000602460806000335af150005b5060035060046080fd5b506004506004",
    "6080fd5b631122334460e01b60805260806100b9565b635566778860e01b60805260805b9056",
);

#[test]
fn an_end_that_other_code_falls_into_does_not_turn_a_call_into_an_error() {
    let insns = disassemble(&hex::decode(FALLS_INTO_SHARED_END).expect("fixture hex"));
    assert_eq!(insns.iter().rev().nth(2).map(|insn| insn.pc), Some(0xb9));
    let found = analyze_symbolic(&insns, &ControlFlowGraph::build(&insns)).revert_selectors;
    assert_eq!(found, ["0x55667788"]);
}
