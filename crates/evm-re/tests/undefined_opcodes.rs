//! A report says that a call may run into an opcode that the engine does not know. Execution fails there today, but the
//! next fork may define the opcode, and then what the code does behind it counts.
//!
//! No test names such an opcode: what is not known today may be in the table tomorrow.

use evm_re::analysis::{Diagnostic, DiagnosticKind};
use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::opcode::decode_opcode;
use evm_re::{ContractAnalysis, analyze_bytecode, runnable_cfg};

/// `SSTORE(7, 1); STOP`
const WRITE: [u8; 6] = [0x60, 0x01, 0x60, 0x07, 0x55, 0x00];

/// Where the body of [`function`] begins behind `before`.
const BODY: usize = 0x1d;

/// `before`, and a contract with one function, 0x11111111, which takes no value and runs `body`.
fn function(before: &[u8], body: &[u8]) -> Vec<u8> {
    let at = |pc: usize| u8::try_from(before.len() + pc).unwrap();
    // PUSH0; CALLDATALOAD; PUSH1 0xe0; SHR; PUSH4 0x11111111; EQ; PUSH1 f; JUMPI; PUSH0; PUSH0; REVERT
    let dispatcher = [
        &[0x5f, 0x35, 0x60, 0xe0, 0x1c, 0x63, 0x11, 0x11, 0x11, 0x11][..],
        &[0x14, 0x60, at(0x11), 0x57, 0x5f, 0x5f, 0xfd],
    ];
    // f: JUMPDEST; CALLVALUE; DUP1; ISZERO; PUSH1 body; JUMPI; PUSH0; PUSH0; REVERT; body: JUMPDEST; POP
    let check = [
        &[0x5b, 0x34, 0x80, 0x15, 0x60, at(0x1b), 0x57][..],
        &[0x5f, 0x5f, 0xfd, 0x5b, 0x50],
    ];
    let code = [before, &dispatcher.concat(), &check.concat(), body].concat();
    assert_eq!(code.len(), before.len() + BODY + body.len());
    code
}

fn undefined() -> Vec<u8> {
    let bytes = (0..=u8::MAX).filter(|&byte| decode_opcode(byte).is_unknown());
    let bytes: Vec<u8> = bytes.collect();
    assert!(bytes.len() > 16, "too few for these tests: {bytes:x?}");
    bytes
}

/// What the report says about undefined opcodes. It must have no other diagnostic.
fn note(analysis: &ContractAnalysis) -> Option<&str> {
    match analysis.diagnostics.as_slice() {
        [] => None,
        [
            Diagnostic {
                kind: DiagnosticKind::UndefinedOpcode,
                message,
                ..
            },
        ] => Some(message),
        others => panic!("{others:?}"),
    }
}

/// Without the note, the report of a function that writes looks like that of one that does not.
#[test]
fn a_function_that_runs_into_an_undefined_opcode_is_noted() {
    let undefined = undefined();
    for byte in 0..=u8::MAX {
        let code = function(&[], &[&[byte][..], &WRITE].concat());
        let analysis = analyze_bytecode(&code).0;
        assert_eq!(analysis.dispatch.functions.len(), 1, "{byte:#04x}");
        let place = format!("{byte:#04x} at {BODY:#06x}");
        let is_named = note(&analysis).map(|note| note.contains(&place));
        let expected = undefined.contains(&byte).then_some(true);
        assert_eq!(is_named, expected, "{byte:#04x}: {:?}", note(&analysis));
    }
}

#[test]
fn an_undefined_opcode_before_the_dispatcher_explains_why_there_are_no_functions() {
    for byte in undefined() {
        let analysis = analyze_bytecode(&function(&[byte], &WRITE)).0;
        assert!(analysis.dispatch.functions.is_empty(), "{byte:#04x}");
        let note = note(&analysis).unwrap_or_else(|| panic!("{byte:#04x}: no note"));
        assert!(note.contains(&format!("({byte:#04x} at 0x0000)")), "{note}");
    }
}

/// Behind a branch that a call can take, and in code that only a resolved jump leads to.
#[test]
fn one_way_to_an_undefined_opcode_is_enough() {
    for byte in undefined() {
        let end = BODY as u8;
        // CALLER; PUSH1 end; JUMPI; the opcode; end: JUMPDEST; STOP
        let branch = [0x33, 0x60, end + 5, 0x57, byte, 0x5b, 0x00];
        // PUSH1 back; PUSH1 f; JUMP; back: JUMPDEST; the opcode; f: JUMPDEST; JUMP
        let call = [0x60, end + 5, 0x60, end + 7, 0x56, 0x5b, byte, 0x5b, 0x56];
        for (body, at) in [(&branch[..], 4), (&call, 6)] {
            let analysis = analyze_bytecode(&function(&[], body)).0;
            let place = format!("({byte:#04x} at {:#06x})", BODY + at);
            let note = note(&analysis).unwrap_or_else(|| panic!("{body:x?}: no note"));
            assert!(note.contains(&place), "{note}");
        }
    }
}

/// Undefined opcodes that no call runs: data, operands, and code that nothing leads to.
#[test]
fn bytes_that_no_call_runs_are_not_noted() {
    for byte in undefined() {
        let data = [byte; 32];
        let metadata = [
            &b"\xa2\x64ipfs\x58\x22\x12\x20"[..],
            &data,
            b"\x64solc\x43\x00\x08\x1c\x00\x33",
        ];
        let push = [&[0x7f][..], &data, &[0x50], &WRITE].concat();
        let end = BODY as u8 + 4;
        let jump = [&[0x60, end, 0x56, byte, 0x5b][..], &WRITE].concat();
        let cases = [
            ("behind STOP", function(&[], &[&WRITE[..], &data].concat())),
            ("an operand", function(&[], &push)),
            ("jumped over", function(&[], &jump)),
            (
                "metadata",
                function(&[], &[&WRITE[..], &[0xfe], &metadata.concat()].concat()),
            ),
            ("stored data", [&[0x00][..], &data].concat()),
            ("a blueprint", [&[0xfe, 0x71, 0x00][..], &data].concat()),
            (
                "a delegation",
                [&[0xef, 0x01, 0x00][..], &data[..20]].concat(),
            ),
        ];
        for (what, code) in cases {
            let analysis = analyze_bytecode(&code).0;
            assert_eq!(note(&analysis), None, "{what}, {byte:#04x}");
        }
        // The same bytes are noted if a call gets to them.
        let analysis = analyze_bytecode(&function(&[], &data)).0;
        assert!(note(&analysis).is_some(), "{byte:#04x}");
    }
}

/// What an undefined opcode leaves on the stack is not known. So where jumps behind it land is not known either, and even
/// data counts as code there. That says nothing about the contract, and would hide the opcodes that matter.
#[test]
fn only_the_first_undefined_opcode_on_a_way_is_named() {
    let undefined = undefined();
    for three in undefined.windows(3) {
        let &[first, second, third] = three else {
            unreachable!()
        };
        let other = BODY as u8 + 7;
        let body = [
            // CALLER; PUSH1 other; JUMPI; CALLVALUE; the first one; JUMP
            &[0x33, 0x60, other, 0x57, 0x34, first, 0x56][..],
            // other: JUMPDEST; CALLVALUE; the second one; JUMP
            &[0x5b, 0x34, second, 0x56],
            // Data that holds a JUMPDEST and the third one. Only a jump with an unknown target can get here.
            &[0x00, 0x5b, third, 0x00],
        ];
        let code = function(&[], &body.concat());
        let analysis = analyze_bytecode(&code).0;
        let (one, two) = (BODY + 5, BODY + 9);
        let expected = format!("({first:#04x} at {one:#06x}, {second:#04x} at {two:#06x})");
        let note = note(&analysis).unwrap_or_else(|| panic!("{three:x?}: no note"));
        assert!(note.contains(&expected), "{three:x?}: {note}");
        // The walk behind `runnable_cfg` goes on, so the third one is not left out because nothing leads to it.
        let insns = disassemble(&code);
        let runnable = runnable_cfg(&insns, &ControlFlowGraph::build(&insns));
        assert!(runnable.blocks.contains_key(&(BODY + 12)), "{three:x?}");
    }
}

/// A jump table lies in the code. Read as opcodes, its bytes can be undefined ones, or the operand of a `PUSH` that the end of
/// the code cuts off. Neither may change which jumps the table allows.
#[test]
fn an_undefined_opcode_behind_a_jump_table_is_named() {
    const TABLE: usize = 0x100;
    const KECCAK256: u8 = 0x20;
    const PUSH2: u8 = 0x61;
    let undefined = undefined();
    let opcode = undefined[0];
    let targets: Vec<u8> = undefined.into_iter().filter(|&at| at >= 0x80).collect();
    assert!(targets.len() > 16, "{targets:x?}");
    for to in targets {
        // The first entry leads to a block that halts. The second one is an opcode of its own behind 0x20 and an operand
        // behind 0x61.
        for first in [KECCAK256, PUSH2] {
            // CODECOPY(30, 0x100 + 2 * (CALLDATALOAD(0) % 2), 2); JUMP(MLOAD(0))
            let mut code = vec![0x60, 2, 0x60, 2, 0x5f, 0x35, 0x06, 0x60, 2, 0x02];
            code.extend([0x61, 0x01, 0x00, 0x01, 0x60, 30, 0x39, 0x5f, 0x51, 0x56]);
            code.resize(TABLE, 0x00);
            code[usize::from(first)] = 0x5b;
            code[usize::from(to)..][..2].copy_from_slice(&[0x5b, opcode]);
            // No entry leads here.
            code[0x40..0x42].copy_from_slice(&[0x5b, opcode]);
            code.extend([0x00, first, 0x00, to]);
            let analysis = analyze_bytecode(&code).0;
            let place = format!("({opcode:#04x} at {:#06x})", usize::from(to) + 1);
            let note =
                note(&analysis).unwrap_or_else(|| panic!("{first:#04x}, {to:#04x}: no note"));
            assert!(note.contains(&place), "{first:#04x}, {to:#04x}: {note}");
        }
    }
}

/// The code decides how many ways lead to such opcodes, but not how long the note is.
#[test]
fn a_note_names_a_few_places_and_counts_the_others() {
    const WAY: usize = 7;
    let byte = undefined()[0];
    let noted = |ways: usize| {
        // CALLVALUE; PUSH2 next; JUMPI; the opcode; next: JUMPDEST
        let way = |at: usize| {
            let [high, low] = u16::try_from(WAY * at + 6).unwrap().to_be_bytes();
            [0x34, 0x61, high, low, 0x57, byte, 0x5b]
        };
        let code: Vec<u8> = (0..ways).flat_map(way).collect();
        let analysis = analyze_bytecode(&code).0;
        let json = serde_json::to_string(&analysis).unwrap();
        let read = ContractAnalysis::from_json(&json).unwrap();
        assert_eq!(read.diagnostics, analysis.diagnostics);
        note(&analysis).unwrap().to_string()
    };
    let place = |way: usize| format!("{byte:#04x} at {:#06x}", WAY * way + 5);
    let all: Vec<String> = (0..8).map(place).collect();
    let eight = noted(8);
    assert!(eight.contains(&format!("({})", all.join(", "))), "{eight}");
    let many = noted(9_000);
    let expected = format!("({}, and 8992 more)", all.join(", "));
    assert!(many.contains(&expected), "{many}");
}
