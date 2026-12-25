//! Data that compilers append to the code: creation code of contracts to deploy, strings, tables. It
//! must not show up in the findings, and code that is hard to get to must not be taken for it.

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::ir::{SymbolicSummary, analyze_symbolic};
use evm_re::proxy::ProxyKind;
use evm_re::{analyze_bytecode, runnable_cfg};
use std::time::{Duration, Instant};

const MATRIX: &str = include_str!("fixtures/appended_data/matrix.txt");

/// `(compiler and mode, runtime)` of every build of a contract in the fixtures.
fn builds(contract: &str) -> Vec<(String, Vec<u8>)> {
    let rows = MATRIX.lines().filter(|line| !line.starts_with('#'));
    let builds: Vec<_> = rows
        .map(|line| line.split(' ').collect::<Vec<_>>())
        .filter(|row| row[0] == contract)
        .map(|row| (row[1..3].join(" "), hex::decode(row[3]).unwrap()))
        .collect();
    assert!(builds.len() >= 4);
    builds
}

/// Calls, static calls, delegate calls, creations, and selfdestructs.
fn operations(s: &SymbolicSummary) -> [usize; 5] {
    [
        s.external_call_count,
        s.staticcall_count,
        s.delegatecall_count,
        s.create_count,
        s.selfdestruct_count,
    ]
}

/// `Factory` deploys `Child`, which has a mapping, an error, a delegate call, and a selfdestruct.
/// The static call is in a function that only a pointer in storage leads to.
#[test]
fn a_deployed_contract_is_not_reported_for_its_factory() {
    for (build, code) in builds("Factory") {
        let (analysis, insns, cfg) = analyze_bytecode(&code);
        let everything = analyze_symbolic(&insns, &cfg);
        assert!(everything.delegatecall_count > 0 && everything.selfdestruct_count > 0);

        let found = &analysis.symbolic;
        assert_eq!(operations(found), [0, 1, 0, 1, 0], "{build}");
        // The factory has one variable. Whether the engine finds it is not the point here.
        for slot in &found.storage_slots {
            assert_eq!(
                (slot.slot.as_str(), slot.is_mapping),
                ("0x0", false),
                "{build}"
            );
        }
        // Only the child has an event.
        assert_eq!(analysis.dispatch.events, [], "{build}");
        assert_eq!(analysis.proxy.kind, ProxyKind::None, "{build}");
        assert!(!analysis.proxy.has_delegatecall, "{build}");
        assert_eq!(analysis.block_count, cfg.blocks.len(), "{build}");
    }
}

/// Only a jump table, which is data, holds the addresses of these functions.
#[test]
fn functions_behind_a_jump_table_are_kept() {
    for (build, code) in builds("Tables") {
        let found = analyze_bytecode(&code).0.symbolic;
        assert_eq!(operations(&found), [1, 0, 1, 1, 1], "{build}");
    }
}

/// `head`, one instruction that halts or jumps, and `PUSH1 0; JUMPDEST; CALLER; SELFDESTRUCT`.
/// Returns whether the selfdestruct is reported.
fn tail_is_reported(head: &[u8], end: &[u8]) -> bool {
    let code = [head, end, &[0x60, 0x00, 0x5b, 0x33, 0xff]].concat();
    analyze_bytecode(&code).0.symbolic.selfdestruct_count == 1
}

const COMPUTED_JUMP: [u8; 3] = [0x5f, 0x35, 0x56];

#[test]
fn a_computed_jump_does_not_land_in_mentioned_data() {
    // PUSH1 6; DUP1. The tail starts at 6, and its JUMPDEST is at 8.
    assert!(!tail_is_reported(&[0x60, 6, 0x80], &COMPUTED_JUMP));
    // Not mentioned, or a number that is no address of an instruction, or of one that can run.
    assert!(tail_is_reported(&[0x60, 0, 0x80], &COMPUTED_JUMP));
    assert!(tail_is_reported(&[0x60, 7, 0x80], &COMPUTED_JUMP));
    assert!(tail_is_reported(&[0x60, 3, 0x80], &COMPUTED_JUMP));
}

/// Dead code can lie at an address that equals some other number. Vyper leaves a jump behind the `RETURN`
/// of a function, and one of them was at 0xe0, by which every dispatcher shifts the selector.
#[test]
fn a_number_that_no_copy_can_read_from_names_no_data() {
    // The tail starts behind the number, `uses`, and the computed jump.
    let named = |uses: &[u8]| {
        let data = 2 + uses.len() + COMPUTED_JUMP.len();
        let head = [&[0x60, data as u8], uses].concat();
        !tail_is_reported(&head, &COMPUTED_JUMP)
    };
    // CALLDATASIZE; SWAP1; and SHR, LT, MSTORE as the offset, or a sum that MLOAD reads from; then POP
    for uses in [
        &[0x36, 0x90, 0x1c, 0x50][..],
        &[0x36, 0x90, 0x10, 0x50],
        &[0x36, 0x90, 0x52],
        &[0x36, 0x01, 0x51, 0x50],
        &[0x50],
        // CALLDATASIZE; SWAP1; PUSH0; CODECOPY: the length. PUSH0; SWAP2; CODECOPY: the destination.
        &[0x36, 0x5f, 0x39],
        &[0x5f, 0x36, 0x91, 0x39],
    ] {
        assert!(!named(uses), "{uses:x?}");
    }
    // The source of a copy, also as a sum or difference and through DUP and SWAP, or still on the stack.
    for uses in [
        &[0x36, 0x90, 0x5f, 0x39][..],
        &[0x36, 0x01, 0x36, 0x90, 0x5f, 0x39],
        &[0x36, 0x90, 0x03, 0x36, 0x01, 0x36, 0x90, 0x5f, 0x39],
        &[0x80, 0x36, 0x90, 0x5f, 0x39, 0x50],
        &[],
        &[0x36, 0x01],
    ] {
        assert!(named(uses), "{uses:x?}");
    }
}

/// An instruction that halts discards the stack, so a number that is left on it cannot reach a copy.
#[test]
fn a_number_that_is_left_when_execution_halts_names_no_data() {
    // PUSH0; CALLDATALOAD; PUSH1 10; JUMPI; PUSH1 data; PUSH0; PUSH0; `end`; JUMPDEST. The data is at 14.
    let named = |end: u8| {
        let head = [0x5f, 0x35, 0x60, 10, 0x57, 0x60, 14, 0x5f, 0x5f, end, 0x5b];
        let code = [&head[..], &COMPUTED_JUMP, &[0x60, 0x00, 0x5b, 0x33, 0xff]].concat();
        let before = usize::from(end == 0xff);
        analyze_bytecode(&code).0.symbolic.selfdestruct_count == before
    };
    // STOP, RETURN, REVERT, INVALID, SELFDESTRUCT
    for halt in [0x00, 0xf3, 0xfd, 0xfe, 0xff] {
        assert!(!named(halt), "{halt:02x}");
    }
    // POP runs on, a JUMP hands the number to another block, and an undefined opcode may do so.
    for goes_on in [0x50, 0x56, 0x0c] {
        assert!(named(goes_on), "{goes_on:02x}");
    }
}

/// If the code mentions a `JUMPDEST`, it may jump there, whatever else it says about the bytes before.
#[test]
fn a_mentioned_jumpdest_is_kept() {
    // PUSH1 data; DUP1; PUSH1 JUMPDEST; POP
    assert!(tail_is_reported(
        &[0x60, 9, 0x80, 0x60, 11, 0x50],
        &COMPUTED_JUMP
    ));
    // The same with a function pointer of solc, whose upper half is for creation code.
    let mut pointer = vec![0x60, 16, 0x80, 0x67, 0, 0, 0, 1, 0, 0, 0, 18, 0x50];
    assert!(tail_is_reported(&pointer, &COMPUTED_JUMP));
    pointer[11] = 17;
    assert!(!tail_is_reported(&pointer, &COMPUTED_JUMP));
    // PUSH1 data; DUP1; PUSH1 n; PC; ADD; POP, with the JUMPDEST at n + 5.
    let relative = |n| [0x60, 11, 0x80, 0x60, n, 0x58, 0x01, 0x50];
    assert!(tail_is_reported(&relative(8), &COMPUTED_JUMP));
    assert!(!tail_is_reported(&relative(7), &COMPUTED_JUMP));
}

/// The length of a `CODECOPY` is not an address, even if it equals that of a `JUMPDEST` in the data.
#[test]
fn an_operand_of_codecopy_is_no_jump_target() {
    // PUSH1 data; DUP1; PUSH1 length; DUP1; CALLDATASIZE; PUSH0; CODECOPY; POP
    let mut copy = vec![0x60, 13, 0x80, 0x60, 15, 0x80, 0x36, 0x5f, 0x39, 0x50];
    assert!(!tail_is_reported(&copy, &COMPUTED_JUMP));
    // The same number again, not for the copy.
    copy.extend([0x60, 18, 0x50]);
    (copy[1], copy[4]) = (16, 18);
    assert!(tail_is_reported(&copy, &COMPUTED_JUMP));
}

/// If the code copies the data, a number that it stores is no address in it.
#[test]
fn a_number_is_no_jump_target_in_data_that_is_copied() {
    // PUSH1 JUMPDEST; PUSH0; SSTORE; PUSH1 length; PUSH1 data; PUSH0; CODECOPY
    let copy = |length, data| [0x60, 15, 0x5f, 0x55, 0x60, length, 0x60, data, 0x5f, 0x39];
    assert!(!tail_is_reported(&copy(5, 13), &COMPUTED_JUMP));
    // The part that is copied ends before the JUMPDEST, or starts where code can run.
    assert!(tail_is_reported(&copy(2, 13), &COMPUTED_JUMP));
    assert!(tail_is_reported(&copy(5, 15), &COMPUTED_JUMP));
    assert!(tail_is_reported(&copy(20, 0), &COMPUTED_JUMP));
}

/// A constant can begin with the byte 0x5b, and so does a contract if solc keeps an unused `JUMPDEST`.
#[test]
fn data_may_begin_with_a_jumpdest() {
    // PUSH1 data; `uses`; a jump to an address from the calldata; JUMPDEST; CALLER; SELFDESTRUCT
    let reported = |offset: usize, uses: &[u8]| {
        let data = 2 + uses.len() + COMPUTED_JUMP.len();
        let head = [&[0x60, (data + offset) as u8], uses].concat();
        let code = [&head[..], &COMPUTED_JUMP, &[0x5b, 0x33, 0xff]].concat();
        analyze_bytecode(&code).0.symbolic.selfdestruct_count == 1
    };
    // CALLDATASIZE; SWAP1; PUSH0; CODECOPY, also with a copy of the address that POP drops.
    const COPY: [u8; 4] = [0x36, 0x90, 0x5f, 0x39];
    let and = |before: &[u8], after: &[u8]| [before, &COPY, after].concat();
    assert!(!reported(0, &COPY));
    assert!(!reported(0, &and(&[0x80], &[0x50])));
    // Something else is copied.
    assert!(reported(1, &COPY));
    // The address has another use: it stays on the stack, is stored, or is a term of a sum.
    assert!(reported(0, &[]));
    assert!(reported(0, &and(&[0x80], &[])));
    assert!(reported(0, &and(&[0x80], &[0x5f, 0x55])));
    assert!(reported(0, &and(&[0x80], &[0x36, 0x01, 0x50])));
    // It is the length or the destination of the same copy: DUP1; PUSH0; CODECOPY, and DUP1; CALLDATASIZE;
    // SWAP2; CODECOPY
    assert!(reported(0, &[0x80, 0x5f, 0x39]));
    assert!(reported(0, &[0x80, 0x36, 0x91, 0x39]));
    // The code states it a second time.
    let mut twice = and(&[], &[0x60, 0, 0x50]);
    twice[5] = (2 + twice.len() + COMPUTED_JUMP.len()) as u8;
    assert!(reported(0, &twice));
    // Also if the copy states its length, 3: a jump may go to where the copied bytes start.
    let mut sized = vec![0x60, 3, 0x90, 0x5f, 0x39, 0x60, 0, 0x50];
    assert!(!reported(0, &sized));
    sized[6] = (2 + sized.len() + COMPUTED_JUMP.len()) as u8;
    assert!(reported(0, &sized));
}

/// One constant can be the source of a copy and the target of a jump.
#[test]
fn a_jumpdest_that_is_copied_and_jumped_to_is_kept() {
    // PUSH1 8; PUSH1 3; DUP2; PUSH0; CODECOPY; JUMP
    let code = [0x60, 8, 0x60, 3, 0x81, 0x5f, 0x39, 0x56, 0x5b, 0x33, 0xff];
    assert_eq!(analyze_bytecode(&code).0.symbolic.selfdestruct_count, 1);
    // The code before it runs on into it.
    let code = [0x60, 3, 0x60, 8, 0x5f, 0x39, 0x5f, 0x50, 0x5b, 0x33, 0xff];
    assert_eq!(analyze_bytecode(&code).0.symbolic.selfdestruct_count, 1);
}

/// The IR code generator of solc often states offset and length in other blocks than the `CODECOPY`.
#[test]
fn a_length_that_fits_the_data_is_no_jump_target() {
    // PUSH1 data; DUP1; PUSH1 length; POP. Behind the tail, data goes on up to `length`.
    let code = |data, length, more: usize| {
        let head = [0x60, data, 0x80, 0x60, length, 0x50, 0x5f, 0x35, 0x56];
        let tail = [0x60, 0x00, 0x5b, 0x33, 0xff];
        [&head[..], &tail, &vec![0x00; more]].concat()
    };
    let reported = |code: &[u8]| analyze_bytecode(code).0.symbolic.selfdestruct_count == 1;
    // The JUMPDEST is at 11, and so many bytes follow the start of the data at 9.
    assert!(!reported(&code(9, 11, 6)));
    assert!(reported(&code(9, 11, 7)));
    assert!(reported(&code(8, 11, 6)));
    // How much of a truncated last PUSH2 is there cannot be told: one byte here, but maybe none or two.
    let truncated = |more| [code(9, 11, more), vec![0x61, 0x00]].concat();
    assert!(!reported(&truncated(4)));
    assert!(reported(&truncated(6)));
}

/// Two numbers fit the start of the data: the distance to the second gap, and that to the end.
#[test]
fn the_largest_length_that_fits_the_data_counts() {
    let code = |more: usize| {
        let mentions = [15, 18, 3, 20].map(|n| [0x60, n, 0x80]).concat();
        let data = [0x60, 0x00, 0x00, 0x60, 0x00, 0x5b, 0x33, 0xff]; // 15, 18; the JUMPDEST is at 20
        [&mentions[..], &COMPUTED_JUMP, &data, &vec![0x00; more]].concat()
    };
    let reported = |code: &[u8]| analyze_bytecode(code).0.symbolic.selfdestruct_count == 1;
    assert!(!reported(&code(12)));
    assert!(reported(&code(14)));
}

/// Two contracts to deploy lie behind each other. The first one ends inside a `PUSH` if its bytes are
/// read as code, so no block starts where the second one does.
#[test]
fn a_length_that_fits_data_up_to_the_middle_of_a_push_is_no_jump_target() {
    // PUSH1 first; DUP1; PUSH1 length; POP; PUSH1 second; `uses`; PUSH1 18; POP. The JUMPDEST is at 18.
    let reported = |length, second, uses: [u8; 2]| {
        let head = [0x60, 16, 0x80, 0x60, length, 0x50, 0x60, second];
        let rest = [uses[0], uses[1], 0x60, 18, 0x50, 0x5f, 0x35, 0x56];
        let data = [0x60, 0x00, 0x5b, 0x33, 0xff, 0x61]; // The PUSH2 takes two bytes of the next data.
        let code = [&head[..], &rest, &data, &[0x00; 20]].concat();
        analyze_bytecode(&code).0.symbolic.selfdestruct_count == 1
    };
    const DUP_POP: [u8; 2] = [0x80, 0x50];
    assert!(!reported(6, 22, DUP_POP));
    // The length does not lead to where the second one starts.
    assert!(reported(5, 22, DUP_POP));
    assert!(reported(7, 22, DUP_POP));
    assert!(reported(6, 23, DUP_POP));
    // Nothing can copy from 22: ISZERO and POP use it up.
    assert!(reported(6, 22, [0x15, 0x50]));
}

/// Return addresses stay on the stack like the addresses of data. A program has so many of them that some
/// number is almost always the distance to one, so they do not end data.
#[test]
fn a_return_address_does_not_end_data() {
    // PUSH1 12; PUSH1 return; PUSH1 distance; POP; PUSH1 13; a computed jump; 12: STOP;
    // 13: JUMPDEST; CALLER; SELFDESTRUCT; then the code to return to
    let reported = |back: u8, distance: u8, behind: &[u8]| {
        let head = [0x60, 12, 0x60, back, 0x60, distance, 0x50, 0x60, 13];
        let tail = [0x00, 0x5b, 0x33, 0xff];
        let code = [&head[..], &COMPUTED_JUMP, &tail, behind].concat();
        analyze_bytecode(&code).0.symbolic.selfdestruct_count == 1
    };
    assert!(reported(16, 4, &[0x5b, 0x00, 0x00, 0x00]));
    assert!(reported(17, 5, &[0x00, 0x5b, 0x00, 0x00]));
    // No block starts at 17, so it can only be an address of data.
    assert!(!reported(17, 5, &[0x60, 0x5b, 0x00, 0x00]));
}

/// Data can hold code with addresses of its own. They say nothing about the code before the data.
#[test]
fn addresses_in_data_do_not_hide_the_code_before_it() {
    let code = [
        &[0x60, 16, 0x5f, 0x55, 0x5f, 0x35, 0x56][..], // sstore(0, 16), a computed jump
        &[0x60, 0x00, 0x5b, 0x33, 0xff], // 7: a gap, 9: a selfdestruct nobody mentions
        &[0x60, 0x00, 0x00, 0x00],       // 12
        &[0x5b, 0x60, 7, 0x00],          // 16: mentions the gap
    ]
    .concat();
    assert_eq!(analyze_bytecode(&code).0.symbolic.selfdestruct_count, 1);
}

#[test]
fn without_a_computed_jump_only_static_paths_run() {
    assert!(!tail_is_reported(&[0x34, 0x50], &[0x00]));
    // JUMP and JUMPI to the JUMPDEST.
    assert!(tail_is_reported(&[0x60, 5], &[0x56]));
    assert!(tail_is_reported(&[0x34, 0x60, 6], &[0x57]));
    // An undefined opcode may get a meaning, so it does not hide what follows.
    assert!(tail_is_reported(&[0x34, 0x50], &[0x0c]));
}

/// The same tail with an event in place of the selfdestruct: `PUSH32 topic; PUSH0; PUSH0; LOG1; STOP`.
/// Whether it can run decides about the event, and not how close topic and `LOG` are.
#[test]
fn an_event_is_reported_only_if_its_log_can_run() {
    let topic: [u8; 32] = std::array::from_fn(|i| i as u8 + 1);
    let logs = |head: &[u8], end: &[u8], topics: &[[u8; 32]]| {
        let mut code = [head, end, &[0x60, 0x00]].concat();
        for topic in topics {
            code.extend([&[0x5b, 0x7f][..], topic, &[0x5f, 0x5f, 0xa1, 0x00]].concat());
        }
        let events = analyze_bytecode(&code).0.dispatch.events;
        events.into_iter().map(|e| e.topic0).collect::<Vec<_>>()
    };
    let hex = |topic: &[u8; 32]| format!("0x{}", hex::encode(topic));

    // Data that the code mentions, and code that only a computed jump leads to.
    assert!(logs(&[0x60, 6, 0x80], &COMPUTED_JUMP, &[topic]).is_empty());
    assert_eq!(
        logs(&[0x60, 0, 0x80], &COMPUTED_JUMP, &[topic]),
        [hex(&topic)]
    );
    // No jump leads there, a static one does, and an undefined opcode may continue there.
    assert!(logs(&[0x34, 0x50], &[0x00], &[topic]).is_empty());
    assert_eq!(logs(&[0x60, 5], &[0x56], &[topic]), [hex(&topic)]);
    assert_eq!(logs(&[0x34, 0x50], &[0x0c], &[topic]), [hex(&topic)]);
    // Of two events, a static jump leads to the first or to the second.
    let other = topic.map(|byte| byte ^ 0x55);
    assert_eq!(logs(&[0x60, 5], &[0x56], &[topic, other]), [hex(&topic)]);
    assert_eq!(logs(&[0x60, 43], &[0x56], &[topic, other]), [hex(&other)]);
}

/// The same event twice: in dead bytes that a static jump skips, and in a function behind them that only a
/// computed jump leads to. The copy that cannot run must not cost the event of the one that can.
#[test]
fn an_event_that_dead_bytes_repeat_is_kept() {
    let topic: [u8; 32] = std::array::from_fn(|i| i as u8 + 1);
    let log = |arity: u8| [&[0x7f][..], &topic, &[0x5f, 0x5f, 0xa0 + arity, 0x00]].concat();
    let code = |end: &[u8]| {
        // PUSH1 40; JUMP; the dead event at 3; JUMPDEST at 40; `end`; JUMPDEST; the event
        [
            &[0x60, 40, 0x56][..],
            &log(1),
            &[0x5b],
            end,
            &[0x5b],
            &log(2),
        ]
        .concat()
    };
    let events = |code: &[u8]| {
        let events = analyze_bytecode(code).0.dispatch.events;
        (events.iter().map(|e| (e.log_arity, e.pc))).collect::<Vec<_>>()
    };
    let live = code(&COMPUTED_JUMP);
    assert_eq!(live[80], 0xa2);
    assert_eq!(events(&live), [(2, 80)]);
    // Without a computed jump, neither runs.
    assert_eq!(events(&code(&[0x5f, 0x50, 0x00])), []);
}

/// Deterministic pseudo-random bytes, with enough jumps and small constants to form paths.
fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed;
    let mut next = || {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        (state >> 33) as usize
    };
    const COMMON: [u8; 9] = [0x5b, 0x56, 0x57, 0x60, 0x61, 0x00, 0x58, 0x01, 0x35];
    (0..len)
        .map(|_| match next() % 3 {
            0 => next() as u8,
            1 => (next() % len.max(1)) as u8,
            _ => COMMON[next() % COMMON.len()],
        })
        .collect()
}

/// For any bytes, the result is a part of the CFG that holds PC 0 and every static successor.
#[test]
fn runnable_blocks_are_a_closed_part_of_the_cfg() {
    let factory = builds("Factory").swap_remove(0).1;
    let truncated = (0..factory.len()).step_by(7).map(|n| factory[..n].to_vec());
    let random = (0..600).map(|seed| noise(seed, seed as usize % 200));
    for code in truncated.chain(random) {
        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        let runnable = runnable_cfg(&insns, &cfg);
        assert_eq!(runnable.blocks.contains_key(&0), !code.is_empty());
        for (pc, block) in &runnable.blocks {
            assert_eq!(cfg.blocks.get(pc), Some(block));
            for edge in &block.edges {
                assert!(runnable.blocks.contains_key(&edge.target_pc), "{code:02x?}");
            }
        }
        for pc in &cfg.valid_jumpdests {
            let runs = runnable.blocks.contains_key(pc);
            assert_eq!(runnable.valid_jumpdests.contains(pc), runs);
        }
        for pc in &cfg.dynamic_jump_blocks {
            let runs = runnable.blocks.contains_key(pc);
            assert_eq!(runnable.dynamic_jump_blocks.contains(pc), runs);
        }
    }
}

/// Code behind a table or a constant is code, also if no `PUSH` holds its address. That address may come
/// from the table or be the result of a calculation.
#[test]
fn code_behind_data_of_a_stated_length_is_kept() {
    // 0x00: CODECOPY(0, 0x20, 0x20) and a jump to 0x40. 0x20: the data. 0x40: SSTORE(0, 1).
    let contract = |jump: &str| {
        let mut code = hex::decode(format!("602060205f39{jump}")).unwrap();
        code.resize(0x20, 0xfe);
        code.extend([0x00; 0x1f]);
        code.push(0x40);
        code.extend([0x5b, 0x60, 0x01, 0x5f, 0x55, 0x00]);
        code
    };
    let writes = |code: &[u8]| {
        let (analysis, _, _) = analyze_bytecode(code);
        !analysis.symbolic.storage_slots.is_empty()
    };
    for jump in [
        "5f5156",                     // MLOAD(0)
        "603f60010156",               // 0x3f + 1
        "603f600118600118600101565f", // through XOR
        "60086102000456",             // 0x200 / 8
        "6020805f3501565f",           // 0x20 + an argument
    ] {
        assert!(writes(&contract(jump)), "{jump}");
        // A number that is the distance to the end of the code (0x46 - 0x20) states no other length.
        assert!(writes(&contract(&format!("602650{jump}"))), "{jump}");
    }
    // Without a computed jump, nothing gets there.
    assert!(!writes(&contract("00")));
    // The write is part of the data.
    let longer = |jump: &str| {
        let mut code = contract(jump);
        code[1] = 0x26;
        code
    };
    assert!(!writes(&longer("5f3556")));
}

/// Data can end in what reads as a `PUSH` and reaches into the data behind it, so no block starts there.
#[test]
fn data_that_follows_other_data_is_data() {
    // Two copies, of 0x20 bytes at 0x20 and of `length` bytes at `start`, and a jump to an argument.
    let contract = |length: u8, start: u8, number: u8| {
        let mut code = vec![0x60, 0x20, 0x60, 0x20, 0x5f, 0x39];
        code.extend([0x60, length, 0x60, start, 0x5f, 0x39, 0x60, number, 0x50]);
        code.extend(COMPUTED_JUMP);
        code.resize(0x20, 0xfe);
        code.extend([0x00; 0x1f]);
        code.push(0x61); // PUSH2, at 0x3f
        code.extend([0x00; 4]);
        code.extend([0x5b, 0x60, 0x01, 0x5f, 0x55, 0x00]); // 0x44: SSTORE(0, 1)
        code
    };
    let writes = |code: &[u8]| {
        let (analysis, _, _) = analyze_bytecode(code);
        !analysis.symbolic.storage_slots.is_empty()
    };
    assert!(!writes(&contract(0x0a, 0x40, 0)));
    // A number that names the `JUMPDEST` in it is there by chance.
    assert!(!writes(&contract(0x0a, 0x40, 0x44)));
    // The second copy ends in front of the code, or starts in the middle of it.
    assert!(writes(&contract(0x04, 0x40, 0)));
    assert!(writes(&contract(0x0a, 0x46, 0)));
}

/// Every block is entered once, however many blocks mention it.
#[test]
fn hostile_code_of_maximum_size_is_fast() {
    // JUMPDEST; PUSH2 x; PUSH2 y; JUMPI, with x and y all over the code.
    let mentions = |i: usize| {
        let [a, b] = ((i * 7919 % 3072 * 8) as u16).to_be_bytes();
        [0x5b, 0x61, a, b, 0x61, b, a, 0x57]
    };
    let shapes = [
        vec![0x5b; 24_576],
        (0..3072).flat_map(mentions).collect(),
        // JUMPDEST; PUSH2 x; PUSH2 y; STOP and a gap: many places where data could start.
        (0..3072)
            .flat_map(|i| {
                let mut m = mentions(i);
                m[7] = 0x00;
                m
            })
            .collect(),
        // PUSH2 of the last 3510 addresses and of 3510 lengths, then STOPs: each pair of addresses is a
        // possible start and end of data.
        (24_576 - 3510..24_576)
            .chain(0..3510)
            .flat_map(|n: u16| [0x61, n.to_be_bytes()[0], n.to_be_bytes()[1]])
            .chain([0x00; 3516])
            .collect(),
        noise(1, 24_576),
    ];
    assert!(shapes.iter().all(|code| code.len() == 24_576));
    for code in shapes {
        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        let start = Instant::now();
        runnable_cfg(&insns, &cfg);
        assert!(start.elapsed() < Duration::from_secs(1));
    }
}
