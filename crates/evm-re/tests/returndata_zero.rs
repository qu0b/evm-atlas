//! `RETURNDATASIZE` is 0 until the first call or creation (EIP-211), and compilers and hand-written code
//! use it as a cheap zero. The same compilers find functions through tables of jumps.
//!
//! Every rejection is paired with a near-identical accepted program, so a test cannot pass by recovering
//! nothing.

mod timing;

use evm_re::cfa::{CfaResult, run_rc_cfa};
use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::ir::{StorageAccessKind, analyze_symbolic};
use std::collections::BTreeSet;
use std::time::Duration;

const STOP: u8 = 0x00;
const ADD: u8 = 0x01;
const MUL: u8 = 0x02;
const DIV: u8 = 0x04;
const MOD: u8 = 0x06;
const LT: u8 = 0x10;
const AND: u8 = 0x16;
const BYTE: u8 = 0x1a;
const KECCAK256: u8 = 0x20;
const CALLER: u8 = 0x33;
const CALLDATALOAD: u8 = 0x35;
const RETURNDATASIZE: u8 = 0x3d;
const POP: u8 = 0x50;
const MSTORE: u8 = 0x52;
const SLOAD: u8 = 0x54;
const JUMP: u8 = 0x56;
const JUMPI: u8 = 0x57;
const JUMPDEST: u8 = 0x5b;
const PUSH0: u8 = 0x5f;
const PUSH1: u8 = 0x60;
const PUSH2: u8 = 0x61;
const PUSH4: u8 = 0x63;
const PUSH32: u8 = 0x7f;
const LOG1: u8 = 0xa1;
const DUP1: u8 = 0x80;
const SWAP1: u8 = 0x90;
const REVERT: u8 = 0xfd;

const MATRIX: &str = include_str!("fixtures/returndata_zero/matrix.txt");

/// CREATE, CALL, CALLCODE, DELEGATECALL, CREATE2, STATICCALL, with their numbers of operands.
const CALLS: [(u8, usize); 6] = [
    (0xf0, 3),
    (0xf1, 7),
    (0xf2, 7),
    (0xf4, 6),
    (0xf5, 4),
    (0xfa, 6),
];

/// Storage accesses as `<slot> <r|w|rw>`, with mappings written as `map <slot> ..`, and custom errors.
fn analyze(code: &[u8]) -> (BTreeSet<String>, Vec<String>) {
    let insns = disassemble(code);
    let summary = analyze_symbolic(&insns, &ControlFlowGraph::build(&insns));
    let slots = summary.storage_slots.iter().map(|s| {
        let access = match s.access {
            StorageAccessKind::Read => "r",
            StorageAccessKind::Write => "w",
            StorageAccessKind::ReadWrite => "rw",
        };
        let prefix = if s.is_mapping { "map " } else { "" };
        format!("{prefix}{} {access}", s.slot)
    });
    (slots.collect(), summary.revert_selectors)
}

fn storage(code: &[u8]) -> Vec<String> {
    analyze(code).0.into_iter().collect()
}

fn concat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// A call or creation with zeros as operands, whose result is dropped.
fn call(op: u8, operands: usize) -> Vec<u8> {
    let mut code = vec![PUSH0; operands];
    code.extend([op, POP]);
    code
}

fn rows() -> Vec<(String, Vec<u8>)> {
    let rows = MATRIX.lines().filter(|row| !row.starts_with('#'));
    rows.map(|row| {
        let (label, runtime) = row.rsplit_once(' ').expect("matrix row");
        (
            label.to_string(),
            hex::decode(runtime).expect("runtime hex"),
        )
    })
    .collect()
}

#[test]
fn contracts_of_solar_report_their_layout_and_errors() {
    let layout = [
        "0x0 rw",
        "0x3 r",
        "0x4 w",
        "0x9 rw",
        "map 0x1 rw",
        "map 0x2 rw",
        "map 0x8 rw",
        "map 0xa rw",
    ];
    // Panic, Unauthorized(address), Paused(), HookFailed()
    let errors = ["0x4e487b71", "0x8e4a23d6", "0x9e87fac8", "0xe2853741"];
    let rows = rows();
    assert_eq!(rows.len(), 12);
    for (label, code) in &rows {
        assert_eq!(
            analyze(code),
            (
                layout.map(String::from).into(),
                errors.map(String::from).into()
            ),
            "{label}"
        );
    }
}

#[test]
fn malformed_contracts_do_not_panic() {
    for (_, code) in rows().iter().step_by(3) {
        for end in (0..code.len()).step_by(3) {
            analyze(&code[..end]);
            // Damage what the table of jumps is computed from.
            let mut damaged = code.clone();
            damaged[end] ^= 0xff;
            analyze(&damaged);
        }
    }
}

#[test]
fn the_size_of_return_data_is_zero_until_something_is_called() {
    let read = [RETURNDATASIZE, SLOAD, POP, STOP];
    assert_eq!(storage(&read), ["0x0 r"]);
    for (op, operands) in CALLS {
        let call = call(op, operands);
        assert_eq!(
            storage(&concat(&[&call, &[PUSH0, SLOAD, POP, STOP]])),
            ["0x0 r"]
        );
        assert!(storage(&concat(&[&call, &read])).is_empty(), "{op:#x}");
        // What was pushed before the call stays zero.
        let before = concat(&[&[RETURNDATASIZE], &call, &[SLOAD, POP, STOP]]);
        assert_eq!(storage(&before), ["0x0 r"], "{op:#x}");
    }
}

#[test]
fn zero_is_an_address_in_memory() {
    // mapping(address => ..) at slot 5, hashed at RETURNDATASIZE.
    let hash = [
        CALLER,
        RETURNDATASIZE,
        MSTORE,
        PUSH1,
        5,
        PUSH1,
        0x20,
        MSTORE,
        PUSH1,
        0x40,
        RETURNDATASIZE,
        KECCAK256,
        SLOAD,
        POP,
        STOP,
    ];
    assert_eq!(storage(&hash), ["map 0x5 r"]);
    assert!(storage(&concat(&[&call(0xf1, 7), &hash])).is_empty());
}

#[test]
fn a_call_on_one_path_is_enough_to_forget_the_size() {
    // if (msg.data[0:32] != 0) { <branch> } sload(returndatasize())
    let program = |branch: &[u8]| {
        let end = u8::try_from(6 + branch.len()).expect("short");
        let test = [PUSH0, CALLDATALOAD, PUSH1, end, JUMPI];
        // One byte so that the branch does not begin at the jump.
        concat(&[
            &test,
            &[JUMPDEST],
            branch,
            &[JUMPDEST, RETURNDATASIZE, SLOAD, POP, STOP],
        ])
    };
    assert_eq!(storage(&program(&[CALLER, POP])), ["0x0 r"]);
    // The path without the call reads slot 0, and the other one any slot. Only what holds for some path is
    // reported, so look at a function that nobody but a caller behind the call enters.
    let behind = concat(&[&call(0xf1, 7), &[PUSH1, 14, JUMP]]);
    assert_eq!(behind.len(), 12);
    let code = concat(&[
        &behind,
        &[STOP, STOP, JUMPDEST, RETURNDATASIZE, SLOAD, POP, STOP],
    ]);
    assert!(storage(&code).is_empty());
}

#[test]
fn in_a_loop_the_size_is_only_zero_before_the_first_call() {
    // while (true) { <body>; if (msg.data[0:32] != 0) break; } sload(returndatasize())
    let program = |body: &[u8]| {
        let end = u8::try_from(1 + body.len() + 7).expect("short");
        let test = [PUSH0, CALLDATALOAD, PUSH1, end, JUMPI, PUSH0, JUMP];
        concat(&[
            &[JUMPDEST],
            body,
            &test,
            &[JUMPDEST, RETURNDATASIZE, SLOAD, POP, STOP],
        ])
    };
    assert!(storage(&program(&call(0xfa, 6))).is_empty());
    assert_eq!(storage(&program(&[CALLER, POP])), ["0x0 r"]);
}

#[test]
fn errors_are_built_at_zero_unless_something_was_called() {
    // mstore(returndatasize(), 0xaabbccdd); revert(28, 4)
    let error = [
        PUSH4,
        0xaa,
        0xbb,
        0xcc,
        0xdd,
        RETURNDATASIZE,
        MSTORE,
        PUSH1,
        4,
        PUSH1,
        28,
        REVERT,
    ];
    assert_eq!(analyze(&error).1, ["0xaabbccdd"]);
    // The next block still knows it.
    let next_block = concat(&[&[CALLER, POP, JUMPDEST], &error]);
    assert_eq!(analyze(&next_block).1, ["0xaabbccdd"]);
    for (op, operands) in CALLS {
        let call = call(op, operands);
        assert!(analyze(&concat(&[&call, &error])).1.is_empty(), "{op:#x}");
        let next_block = concat(&[&call, &[JUMPDEST], &error]);
        assert!(analyze(&next_block).1.is_empty(), "{op:#x}");
    }
}

#[test]
fn nothing_is_assumed_where_the_way_to_the_code_is_unknown() {
    // jump(msg.data[0:32]), and code that no known jump leads to: it may run behind a call.
    let program = |zero: u8| [PUSH0, CALLDATALOAD, JUMP, JUMPDEST, zero, SLOAD, POP, STOP];
    assert_eq!(storage(&program(PUSH0)), ["0x0 r"]);
    assert!(storage(&program(RETURNDATASIZE)).is_empty());
}

const TABLE: u8 = 0x40;
const GAP: u8 = 0x30;

/// Which of four blocks the jump in `<address> JUMP` leads to. They start at `TABLE`, one every `GAP` bytes.
/// The exploration of a function (blocks) and the one of the whole contract (topics) must agree, and both
/// must say that a target is unknown.
fn entered(address: &[u8]) -> Vec<u8> {
    let mut code = concat(&[address, &[JUMP]]);
    let start = |n: u8| usize::from(TABLE + n * GAP);
    for n in 0..4 {
        code.resize(start(n), STOP);
        code.extend([JUMPDEST, PUSH32]);
        code.extend([0x77 + n; 32]);
        code.extend([PUSH0, PUSH0, LOG1, STOP]);
    }
    let insns = disassemble(&code);
    let cfg = ControlFlowGraph::build(&insns);
    let (blocks, is_unresolved) =
        CfaResult::reachable_from_context_sensitive(&insns, &cfg, 0, 1_000);
    assert!(is_unresolved);
    let topics = run_rc_cfa(&insns, &cfg, &[]).resolved_log_topics;
    let topics: BTreeSet<String> = topics.into_iter().map(|t| t.topic0).collect();
    let topic = |n: u8| format!("0x{}", hex::encode([0x77 + n; 32]));
    let entered: Vec<u8> = (0..4).filter(|&n| blocks.contains(&start(n))).collect();
    assert_eq!(topics, entered.iter().map(|&n| topic(n)).collect());
    entered
}

#[test]
fn a_bounded_number_chooses_from_a_table_of_jumps() {
    let argument = [PUSH0, CALLDATALOAD];
    let entry = [PUSH1, GAP, MUL, PUSH1, TABLE, ADD];
    // <TABLE> + <GAP> * (argument & 1), and the same with `% 3`
    let masked = concat(&[&argument, &[PUSH1, 1, AND], &entry]);
    assert_eq!(entered(&masked), [0, 1]);
    let remainder = concat(&[&[PUSH1, 3], &argument, &[MOD], &entry]);
    assert_eq!(entered(&remainder), [0, 1, 2]);
    // 3 % argument is no remainder of a division by a known number.
    let swapped = concat(&[&argument, &[PUSH1, 3, MOD], &entry]);
    assert!(entered(&swapped).is_empty());
    // argument % 0 is 0, but nothing computes that on purpose.
    let by_zero = concat(&[&[PUSH0], &argument, &[MOD], &entry]);
    assert!(entered(&by_zero).is_empty());
    let sum = concat(&[&argument, &[PUSH1, TABLE, ADD]]);
    assert!(entered(&sum).is_empty());
    // 4,096 bytes are followed, and not one more.
    let wide = |high: u8, low: u8| concat(&[&argument, &[PUSH2, high, low, AND]]);
    assert_eq!(entered(&wide(0x10, 0x00)), [0, 1, 2, 3]);
    assert!(entered(&wide(0x10, 0x01)).is_empty());
}

#[test]
fn a_table_may_be_a_word() {
    let starts = [0, 2, 1, 3].map(|n| TABLE + n * GAP);
    // byte(<first> + (argument & 1), 0x00..<starts>)
    let lookup = |first: u8| {
        let index = [PUSH0, CALLDATALOAD, PUSH1, 1, AND, PUSH1, first, ADD, BYTE];
        concat(&[&[PUSH4], &starts, &index])
    };
    // What lies between two entries may be one of the word's.
    assert_eq!(entered(&lookup(28)), [0, 1, 2]);
    assert_eq!(entered(&lookup(29)), [1, 2]);
    assert_eq!(entered(&lookup(30)), [1, 2, 3]);
    // The byte behind the word is 0, and so are those in front of the table.
    assert_eq!(entered(&lookup(31)), [0, 1, 2, 3]);
    assert!(entered(&lookup(20)).is_empty());
    // Nothing bounds the index, or the word is unknown.
    assert!(entered(&concat(&[&[PUSH4], &starts, &[PUSH0, CALLDATALOAD, BYTE]])).is_empty());
    let unknown_word = [
        PUSH0,
        CALLDATALOAD,
        PUSH0,
        CALLDATALOAD,
        PUSH1,
        1,
        AND,
        BYTE,
    ];
    assert!(entered(&unknown_word).is_empty());
}

/// Eight paths that each run `path(n)` and go on in `end`. An exploration does not follow that many one by one,
/// so it joins their states. Returns the topics that are logged.
fn joined(path: impl Fn(u8) -> Vec<u8>, end: &[u8], blocks: &[(usize, u8)]) -> Vec<u8> {
    let length: usize = (0..8).map(|n| path(n).len() + 10).sum();
    let mut code = Vec::new();
    for n in 0..8 {
        let next = code.len() + path(n).len() + 10;
        let next = u8::try_from(next).expect("short") - 1;
        code.extend([PUSH1, n, CALLDATALOAD, PUSH1, next, JUMPI]);
        code.extend(path(n));
        // The last test falls through or stops.
        code.extend([PUSH1, u8::try_from(length).expect("short"), JUMP, JUMPDEST]);
    }
    code[length - 1] = STOP;
    assert_eq!(code.len(), length);
    code.push(JUMPDEST);
    code.extend(end);
    for &(at, topic) in blocks {
        assert!(code.len() <= at, "{} > {at}", code.len());
        code.resize(at, STOP);
        code.extend([JUMPDEST, PUSH32]);
        code.extend([topic; 32]);
        code.extend([PUSH0, PUSH0, LOG1, STOP]);
    }
    let insns = disassemble(&code);
    let topics = run_rc_cfa(&insns, &ControlFlowGraph::build(&insns), &[]).resolved_log_topics;
    let topic = |t: String| hex::decode(&t[2..]).expect("hex")[0];
    let topics: BTreeSet<u8> = topics.into_iter().map(|t| topic(t.topic0)).collect();
    topics.into_iter().collect()
}

#[test]
fn joined_constants_do_not_lead_to_what_lies_between() {
    // jump(0x100 + 0x30 * number), where the paths have the number 0 or 2
    let end = [PUSH1, 0x30, MUL, PUSH2, 1, 0, ADD, JUMP];
    let blocks = [(0x100, 0x77), (0x130, 0x78), (0x160, 0x79)];
    let found = joined(|n| vec![PUSH1, n % 2 * 2], &end, &blocks);
    assert_eq!(found, [0x77, 0x79]);
}

#[test]
fn a_joined_state_has_returned_data_if_one_of_its_paths_has() {
    // if (returndatasize() != 0) log1(0, 0, 0x77..), and only the last path has called something.
    let end = [POP, RETURNDATASIZE, PUSH2, 1, 0, JUMPI, STOP];
    let found = |last: Vec<u8>| {
        let path = |n: u8| {
            let number = [PUSH1, n + 1];
            if n == 7 {
                concat(&[&last, &number])
            } else {
                number.to_vec()
            }
        };
        joined(path, &end, &[(0x100, 0x77)])
    };
    assert_eq!(found(call(0xfa, 6)), [0x77]);
    assert!(found(vec![PUSH0; 6]).is_empty());
}

/// The bound of a number may be assumed, so code that no jump is known to reach is still analyzed.
#[test]
fn a_table_does_not_hide_the_rest_of_the_code() {
    // if (argument < sload(9)) jump(<base> + argument / 2^90)
    let mut code = vec![
        PUSH1,
        9,
        SLOAD,
        PUSH0,
        CALLDATALOAD,
        DUP1,
        SWAP1,
        0x91,
        SWAP1,
        LT,
    ];
    code.extend([PUSH1, 0x10, JUMPI, STOP]);
    code.resize(0x10, STOP);
    code.extend([JUMPDEST, PUSH1, 90, PUSH1, 2, 0x0a, SWAP1, DIV]);
    code.extend([PUSH1, 0x30, ADD, JUMP]);
    code.resize(0x30, STOP);
    code.extend([JUMPDEST, PUSH1, 1, SLOAD, POP, STOP]);
    // Further away than the assumed bound allows.
    code.resize(0x200, STOP);
    code.extend([JUMPDEST, PUSH1, 2, SLOAD, POP, STOP]);
    assert_eq!(storage(&code), ["0x1 r", "0x2 r", "0x9 r"]);
}

#[test]
fn tables_of_jumps_stay_within_the_budget() {
    // Blocks that each jump anywhere into 4,096 bytes, with a different stack.
    let mut code = Vec::new();
    while code.len() < 24_000 {
        code.extend([JUMPDEST, PUSH1, code.len() as u8, PUSH0, CALLDATALOAD]);
        code.extend([PUSH2, 0x0f, 0xff, AND, JUMP]);
    }
    let dense = [
        vec![PUSH0, CALLDATALOAD, PUSH2, 0x0f, 0xff, AND, JUMP],
        vec![JUMPDEST; 24_000],
    ];
    for code in [code, dense.concat()] {
        let (_, spent) = timing::timed(|| analyze(&code));
        assert!(spent < Duration::from_secs(8), "{spent:?}");
    }
}
