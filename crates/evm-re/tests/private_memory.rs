//! solc keeps some variables in front of the heap and reaches them by literal addresses only. Code that
//! merely begins like solc's may write there with any address, and nothing that it does may be hidden.

use evm_re::analyze_bytecode;

const LT: u8 = 0x10;
const NOT: u8 = 0x19;
const CALLDATASIZE: u8 = 0x36;
const CALLDATALOAD: u8 = 0x35;
const CALLDATACOPY: u8 = 0x37;
const MLOAD: u8 = 0x51;
const MSTORE: u8 = 0x52;
const MSTORE8: u8 = 0x53;
const SSTORE: u8 = 0x55;
const JUMP: u8 = 0x56;
const JUMPI: u8 = 0x57;
const JUMPDEST: u8 = 0x5b;
const PUSH0: u8 = 0x5f;
const LOG1: u8 = 0xa1;
const REVERT: u8 = 0xfd;

/// `mstore(0x40, 0xe0)`, and the question whether the call data has a selector.
const PROLOGUE: [u8; 13] = [
    0x60,
    0xe0,
    0x60,
    0x40,
    MSTORE,
    0x60,
    4,
    CALLDATASIZE,
    LT,
    0x60,
    12,
    JUMPI,
    JUMPDEST,
];
/// `mstore(0x80, 1)`
const VARIABLE: [u8; 5] = [0x60, 1, 0x60, 0x80, MSTORE];

/// Whether each of a storage write to slot 5, an event with topic `11..`, and the error `aabbccdd` is reported.
fn findings(code: &[u8]) -> [bool; 3] {
    let analysis = analyze_bytecode(code).0;
    let topic = format!("0x{}", "11".repeat(32));
    let symbolic = &analysis.symbolic;
    [
        symbolic.storage_slots.iter().any(|s| s.slot == "0x5"),
        analysis.dispatch.events.iter().any(|e| e.topic0 == topic),
        symbolic.revert_selectors.iter().any(|s| s == "0xaabbccdd"),
    ]
}

/// Writes slot 5, logs, and reverts with an error.
fn effects() -> Vec<u8> {
    let mut code = vec![0x60, 7, 0x60, 5, SSTORE, 0x7f];
    code.extend([0x11; 32]);
    code.extend([PUSH0, PUSH0, LOG1, 0x63, 0xaa, 0xbb, 0xcc, 0xdd]);
    code.extend([PUSH0, MSTORE, 0x60, 4, 0x60, 0x1c, REVERT]);
    code
}

/// The variable, then `write`, and then the effects unless the variable is still 1.
fn program(prologue: &[u8], write: &[u8]) -> Vec<u8> {
    let mut code = [prologue, &VARIABLE, write].concat();
    let effects = effects();
    let end = code.len() + 6 + effects.len();
    code.extend([0x60, 0x80, MLOAD, 0x60, end as u8, JUMPI]);
    code.extend(effects);
    code.extend([JUMPDEST, 0]);
    code
}

#[test]
fn a_write_to_a_computed_address_hides_nothing() {
    // The address is 0x80 for the right call.
    let writes: [&[u8]; 7] = [
        &[PUSH0, CALLDATASIZE, MSTORE],
        &[PUSH0, 0x60, 4, CALLDATALOAD, MSTORE],
        &[
            PUSH0,
            0x60,
            4,
            CALLDATALOAD,
            MSTORE8,
            PUSH0,
            0x60,
            0x9f,
            MSTORE8,
        ],
        &[0x60, 0x20, CALLDATASIZE, CALLDATASIZE, CALLDATACOPY],
        // The address goes through memory: next to the variable, and in front of it.
        &[
            CALLDATASIZE,
            0x60,
            0xa0,
            MSTORE,
            PUSH0,
            0x60,
            0xa0,
            MLOAD,
            MSTORE,
        ],
        &[CALLDATASIZE, PUSH0, MSTORE, PUSH0, PUSH0, MLOAD, MSTORE],
        // mstore(0xa0, 0xc0); mstore(calldatasize(), 0x80); mstore(mload(0xa0), 0)
        &[
            0x60,
            0xc0,
            0x60,
            0xa0,
            MSTORE,
            0x60,
            0x80,
            CALLDATASIZE,
            MSTORE,
            PUSH0,
            0x60,
            0xa0,
            MLOAD,
            MSTORE,
        ],
    ];
    for write in writes {
        let found = findings(&program(&PROLOGUE, write));
        assert_eq!(found, [true; 3], "{write:02x?}");
    }
    // Without such a write the variable is 1, and the code behind the test is dead. Slots tell, while events
    // and errors of dead code are reported as well.
    for write in [&[][..], &[PUSH0, 0x60, 0xa0, MSTORE]] {
        assert!(!findings(&program(&PROLOGUE, write))[0], "{write:02x?}");
    }
}

#[test]
fn a_jump_through_such_memory_hides_nothing() {
    // mstore(0x80, first); mstore(calldataload(4), second); jump(mload(0x80)), and the effects are at `second`.
    let program = |write: bool| {
        let mut code = PROLOGUE.to_vec();
        let write_len = if write { 6 } else { 0 };
        let first = code.len() + 5 + write_len + 4;
        code.extend([0x60, first as u8, 0x60, 0x80, MSTORE]);
        if write {
            code.extend([0x60, first as u8 + 2, 0x60, 4, CALLDATALOAD, MSTORE]);
        }
        code.extend([0x60, 0x80, MLOAD, JUMP, JUMPDEST, 0, JUMPDEST]);
        code.extend(effects());
        code
    };
    assert_eq!(findings(&program(true)), [true; 3]);
    assert!(!findings(&program(false))[0]);
}

#[test]
fn findings_that_need_the_assumption_are_listed_once() {
    // mstore(0x80, value); mstore(calldatasize(), 7); then `body` with mload(0x80) on the stack.
    let analysis = |value: &[u8], body: &[u8]| {
        let mut code = [&PROLOGUE, value, &[0x60, 0x80, MSTORE]].concat();
        code.extend([0x60, 7, CALLDATASIZE, MSTORE, JUMPDEST, 0x60, 0x80, MLOAD]);
        code.extend(body);
        analyze_bytecode(&code).0
    };
    // One event only has its topic in that memory, as a negated literal of another block. The other
    // one is known in any case.
    let known = [0x22; 32];
    let topic = [&[0x7f][..], &[0xee; 32], &[NOT]].concat();
    let body = [
        &[PUSH0, PUSH0, LOG1, 0x7f][..],
        &known,
        &[PUSH0, PUSH0, LOG1, 0],
    ]
    .concat();
    let events = analysis(&topic, &body).dispatch.events;
    let mut topics: Vec<&str> = events.iter().map(|e| &e.topic0[..4]).collect();
    topics.sort_unstable();
    assert_eq!(topics, ["0x11", "0x22"]);
    // sstore(0, calldataload(mload(0x80)))
    let body = [CALLDATALOAD, PUSH0, SSTORE, 0];
    let offsets = analysis(&[0x60, 0x24], &body).symbolic.calldata_offsets;
    assert_eq!(offsets, [0x24]);
}

#[test]
fn truncated_programs_do_not_panic() {
    let code = program(&PROLOGUE, &[PUSH0, CALLDATASIZE, MSTORE]);
    for len in 0..code.len() {
        analyze_bytecode(&code[..len]);
    }
}
