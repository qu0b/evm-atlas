//! A list of functions looks complete, whether it is or not. The report has to say if a limit ended the search.

use evm_re::analysis::DiagnosticKind;
use evm_re::analyze_bytecode;

const MAX_CODE_LEN: usize = 65_536;

const STOP: u8 = 0x00;
const EQ: u8 = 0x14;
const SHR: u8 = 0x1c;
const CALLDATALOAD: u8 = 0x35;
const CALLDATASIZE: u8 = 0x36;
const JUMP: u8 = 0x56;
const JUMPI: u8 = 0x57;
const JUMPDEST: u8 = 0x5b;
const PUSH0: u8 = 0x5f;
const PUSH1: u8 = 0x60;
const PUSH4: u8 = 0x63;
const DUP1: u8 = 0x80;
const REVERT: u8 = 0xfd;

fn push2(address: usize) -> [u8; 3] {
    let [high, low] = u16::try_from(address).unwrap().to_be_bytes();
    [0x61, high, low]
}

/// Calls without data go to a fallback, all others are compared with one selector after the other. In the fallback,
/// each of `branches` conditions leaves another word on the stack, so there are twice as many states behind each. The
/// conditions are about the arguments and not about the selector.
fn contract(functions: usize, branches: usize) -> Vec<u8> {
    const HEAD: usize = 10;
    let function = HEAD + 11 * functions + 3;
    let fallback = function + 2;
    let mut code = vec![CALLDATASIZE, 0x15];
    code.extend(push2(fallback));
    code.extend([JUMPI, PUSH0, CALLDATALOAD, PUSH1, 0xe0, SHR]);
    let shift = code.len() - HEAD;
    for selector in 1..=functions as u32 {
        code.extend([DUP1, PUSH4]);
        code.extend(selector.to_be_bytes());
        code.push(EQ);
        code.extend(push2(function + shift));
        code.push(JUMPI);
    }
    code.extend([PUSH0, PUSH0, REVERT, JUMPDEST, STOP]);
    assert_eq!(code.len(), fallback + shift);
    code[2..5].copy_from_slice(&push2(fallback + shift));
    code.push(JUMPDEST);
    for branch in 0..branches as u8 {
        let start = code.len();
        code.extend([PUSH1, 4 + branch, CALLDATALOAD]);
        code.extend(push2(start + 13));
        code.extend([JUMPI, PUSH1, 1]);
        code.extend(push2(start + 16));
        code.extend([JUMP, JUMPDEST, PUSH1, 2, JUMPDEST]);
    }
    code.push(STOP);
    code
}

/// How many functions the report has, and whether it says that some may be missing.
fn found(code: &[u8]) -> (usize, bool) {
    let analysis = analyze_bytecode(code).0;
    let mut notes = analysis.diagnostics.iter();
    let is_cut_off =
        notes.any(|note| note.pass == "dispatch" && note.kind == DiagnosticKind::ExplorationCap);
    (analysis.dispatch.functions.len(), is_cut_off)
}

/// The walk also ends early in a costly fallback. That alone is no reason to doubt the list.
#[test]
fn a_report_says_if_functions_are_missing() {
    let plain = [1, 60, 2_000, 5_900].map(|functions| (functions, 0));
    let with_a_fallback = [(0, 20), (1, 20), (60, 3), (60, 20)];
    for (functions, branches) in plain.into_iter().chain(with_a_fallback) {
        let code = contract(functions, branches);
        assert!(code.len() <= MAX_CODE_LEN);
        let (found, is_cut_off) = found(&code);
        assert_eq!(
            is_cut_off,
            found < functions,
            "{found} of {functions}, {branches} branches"
        );
    }
}

/// Without a contract that reaches the limit, the test above would say nothing.
#[test]
fn more_functions_than_are_followed_leave_a_note() {
    let (found, is_cut_off) = found(&contract(5_900, 0));
    assert!(is_cut_off && 0 < found && found < 5_900, "{found}");
}
