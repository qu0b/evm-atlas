//! Code that does the same has the same report.
//!
//! A rule that knows the order in which one compiler writes its instructions is right for that compiler only,
//! and scores on compiled contracts do not show it. So each form here replaces a few instructions by others that
//! do the same. They take as many bytes, so nothing moves and every jump lands where it did. This needs neither
//! a compiler nor an ABI: whatever the report on a contract is, the one on the new code has to be equal.

mod golden;

use evm_re::analyze_bytecode;
use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use serde_json::Value;

const ADD: u8 = 0x01;
const MUL: u8 = 0x02;
const SUB: u8 = 0x03;
const LT: u8 = 0x10;
const GT: u8 = 0x11;
const SLT: u8 = 0x12;
const SGT: u8 = 0x13;
const EQ: u8 = 0x14;
const ISZERO: u8 = 0x15;
const AND: u8 = 0x16;
const OR: u8 = 0x17;
const XOR: u8 = 0x18;
const CALLVALUE: u8 = 0x34;
const JUMPI: u8 = 0x57;
const PUSH0: u8 = 0x5f;
const PUSH1: u8 = 0x60;
const PUSH4: u8 = 0x63;
const PUSH32: u8 = 0x7f;
const DUP1: u8 = 0x80;
const DUP15: u8 = 0x8e;

/// The operation that gives the same result if its operands change places.
fn swapped(op: u8) -> Option<u8> {
    match op {
        ADD | MUL | EQ | AND | OR | XOR => Some(op),
        LT => Some(GT),
        GT => Some(LT),
        SLT => Some(SGT),
        SGT => Some(SLT),
        _ => None,
    }
}

/// A `PUSH` of the same value with `more` zeros in front, to take the place of instructions that are left out.
fn wider(push: &[u8], more: u8) -> Option<Vec<u8>> {
    let (&op, value) = push.split_first()?;
    let is_wide_enough = (PUSH0..=PUSH32 - more).contains(&op);
    is_wide_enough.then(|| [&[op + more][..], &vec![0; more.into()], value].concat())
}

/// Takes the instructions from some place to the end of the block. Says how many of them it replaces, and by what.
type Form = fn(&[&[u8]]) -> Option<(usize, Vec<u8>)>;

const FORMS: [(&str, Form); 6] = [
    ("DUPn, PUSH x, op: PUSH x, DUPn+1, op", |code| match code {
        [[dup @ DUP1..=DUP15], push @ [PUSH0..=PUSH32, ..], [op], ..] => {
            Some((3, [*push, &[dup + 1, swapped(*op)?]].concat()))
        }
        _ => None,
    }),
    (
        "PUSH x, PUSH y, op: PUSH y, PUSH x, op",
        |code| match code {
            [x @ [PUSH0..=PUSH32, ..], y @ [PUSH0..=PUSH32, ..], [op], ..] => {
                Some((3, [*y, *x, &[swapped(*op)?]].concat()))
            }
            _ => None,
        },
    ),
    ("ISZERO, ISZERO, JUMPI: JUMPI", |code| match code {
        [[ISZERO], [ISZERO], to, [JUMPI], ..] => Some((3, wider(to, 2)?)),
        _ => None,
    }),
    ("EQ, ISZERO, JUMPI: SUB, JUMPI", |code| match code {
        [[EQ], [ISZERO], to, [JUMPI], ..] => Some((3, [&[SUB][..], &wider(to, 1)?].concat())),
        _ => None,
    }),
    ("PUSH1 0: PUSH0", |code| match code {
        [[PUSH1, 0], next, ..] => Some((2, [&[PUSH0][..], &wider(next, 1)?].concat())),
        _ => None,
    }),
    ("CALLVALUE, DUP1: CALLVALUE, CALLVALUE", |code| match code {
        [[CALLVALUE], [DUP1], ..] => Some((2, vec![CALLVALUE, CALLVALUE])),
        _ => None,
    }),
];

/// `code` with one of `forms` wherever it fits, and the number of these places. Metadata stays as it is.
fn rewritten(code: &[u8], forms: &[Form]) -> (Vec<u8>, usize) {
    let end = analyze_bytecode(code).0.exec_len;
    let insns = disassemble(&code[..end]);
    let (mut new_code, mut places) = (code.to_vec(), 0);
    for block in ControlFlowGraph::build(&insns).blocks.values() {
        let insns = &insns[block.insn_start..block.insn_end];
        let bytes: Vec<&[u8]> = (insns.iter())
            .map(|insn| &code[insn.pc..end.min(insn.pc + insn.byte_len())])
            .collect();
        let mut at = 0;
        while at < insns.len() {
            let Some((replaced, new)) = forms.iter().find_map(|form| form(&bytes[at..])) else {
                at += 1;
                continue;
            };
            let old = bytes[at..at + replaced].concat();
            assert_eq!(old.len(), new.len(), "{old:02x?} {new:02x?}");
            let start = insns[at].pc;
            new_code[start..start + new.len()].copy_from_slice(&new);
            places += 1;
            at += replaced;
        }
    }
    (new_code, places)
}

/// What a report says about the contract, without what it says about the bytes.
fn findings(code: &[u8]) -> Value {
    let mut report =
        serde_json::to_value(analyze_bytecode(code).0).expect("a report is valid JSON");
    for of_the_bytes in ["codehash", "instruction_count"] {
        report[of_the_bytes] = Value::Null;
    }
    report["dispatch"]["cfa_states_explored"] = Value::Null;
    report
}

/// The golden contracts, and one contract as several releases of solc compile it, also without the optimizer and
/// via-IR. Not every form occurs in the golden ones.
fn contracts() -> Vec<(String, Vec<u8>)> {
    let matrix = include_str!("fixtures/equal_code/matrix.txt");
    let rows = matrix.lines().filter(|line| !line.starts_with('#'));
    let compiled = rows.map(|line| {
        let (compiler, code) = line.split_once('|').expect("compiler|runtime");
        (
            compiler.to_string(),
            hex::decode(code).expect("hex runtime"),
        )
    });
    golden::contracts().into_iter().chain(compiled).collect()
}

#[test]
fn other_instructions_that_do_the_same_change_no_finding() {
    let contracts = contracts();
    let all = ("all of them", FORMS.map(|(_, form)| form).to_vec());
    let each = FORMS.map(|(name, form)| (name, vec![form]));
    for (name, forms) in each.into_iter().chain([all]) {
        let mut places = 0;
        for (path, code) in &contracts {
            let (new_code, found) = rewritten(code, &forms);
            places += found;
            assert_eq!(new_code == *code, found == 0, "{name}, {path}");
            if found > 0 {
                assert_eq!(findings(&new_code), findings(code), "{name}, {path}");
            }
        }
        println!("{name}: {places} places");
        assert!(places > 0, "{name} does not occur");
    }
}

/// The other direction: the comparison above sees it if a form does not do the same.
#[test]
fn a_selector_with_another_bit_is_a_finding() {
    let form: Form = |code| match code {
        [[PUSH4, first, rest @ ..], [EQ], ..] => {
            Some((2, [&[PUSH4, first ^ 1], rest, &[EQ]].concat()))
        }
        _ => None,
    };
    let mut changed = 0;
    for (path, code) in contracts() {
        let (new_code, places) = rewritten(&code, &[form]);
        if places > 0 {
            assert_ne!(findings(&new_code), findings(&code), "{path}");
            changed += 1;
        }
    }
    assert!(changed >= 5, "{changed} contracts");
}
