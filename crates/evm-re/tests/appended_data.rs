//! Data that compilers append to the code: creation code of contracts to deploy, strings, tables. It
//! must not show up in the findings, and code that is hard to get to must not be taken for it.

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::ir::{SymbolicSummary, analyze_symbolic};
use evm_re::proxy::ProxyKind;
use evm_re::{analyze_bytecode, runnable_cfg};
use std::time::{Duration, Instant};

/// `Minted(uint256)`
const MINTED: &str = "0x176b02bb2d12439ff7a20b59f402cca16c76f50508b13ef3166a600eb719354a";
/// `Bought(uint256)`
const BOUGHT: &str = "0x4e08ba899977cf7d4c2964bce71c6b9a7ef76ee5166a4c1249a1e08016e33ef1";
const MATRIX: &str = include_str!("fixtures/appended_data/matrix.txt");
const CONSTRUCTOR_ONLY: &str = include_str!("fixtures/appended_data/constructor_only.txt");

/// `(compiler and mode, runtime)` of every build of a contract in the fixtures.
fn builds(contract: &str) -> Vec<(String, Vec<u8>)> {
    let rows =
        (MATRIX.lines().chain(CONSTRUCTOR_ONLY.lines())).filter(|line| !line.starts_with('#'));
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
/// `Maker` does the same without a pointer in storage. The code from `--via-ir` compares pointers with
/// numbers and never jumps to them.
#[test]
fn a_deployed_contract_is_not_reported_for_its_factory() {
    let mut factories = builds("Factory");
    factories.retain(|(build, _)| build.ends_with("via-ir"));
    assert_eq!(factories.len(), 2);
    for (build, code) in factories.into_iter().chain(builds("Maker")) {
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

/// The static call of `Factory` is in a function that only a pointer in storage leads to. The constructor
/// stored it, so the runtime code does not say where that jump lands. It could be in the creation code.
#[test]
fn a_jump_to_a_pointer_in_storage_may_land_anywhere() {
    let mut factories = builds("Factory");
    factories.retain(|(build, _)| !build.ends_with("via-ir"));
    assert_eq!(factories.len(), 4);
    for (build, code) in factories {
        // There can be more, because the bytes of the metadata may run as well.
        let found = operations(&analyze_bytecode(&code).0.symbolic);
        let least = [0, 1, 1, 1, 1];
        assert!(
            found.iter().zip(least).all(|(&n, least)| n >= least),
            "{build}: {found:?}"
        );
    }
}

/// Nothing in the runtime code of `Crowdsale` calls the function that deploys `Token`, which has an event.
#[test]
fn a_contract_that_only_the_constructor_deploys_is_not_reported() {
    for (build, code) in builds("Crowdsale") {
        let minted = hex::decode(&MINTED[2..]).unwrap();
        assert!(code.windows(32).any(|bytes| bytes == minted), "{build}");
        let events = analyze_bytecode(&code).0.dispatch.events;
        assert_eq!(events.len(), 1, "{build}: {events:?}");
        assert_eq!(events[0].topic0, BOUGHT, "{build}");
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

/// PUSH0; JUMPDEST; JUMP: the target comes from the block before, as for a return address. Here it is 0, so
/// the jump fails.
const COMPUTED_JUMP: [u8; 3] = [0x5f, 0x5b, 0x56];

#[test]
fn a_computed_jump_does_not_land_in_copied_data() {
    // PUSH1 length; PUSH1 data; JUMPDEST; PUSH0; CODECOPY. The tail has 5 bytes and starts at 10, its
    // JUMPDEST is at 12.
    let reported = |data, length| {
        tail_is_reported(
            &[0x60, length, 0x60, data, 0x5b, 0x5f, 0x39],
            &COMPUTED_JUMP,
        )
    };
    assert!(!reported(10, 5));
    // Not mentioned, or a number that is no address of an instruction, or of one that can run.
    assert!(reported(0, 13));
    assert!(reported(11, 4));
    assert!(reported(4, 11));
    // The data ends in front of the JUMPDEST.
    assert!(!reported(10, 3));
    assert!(reported(10, 2));
    // CALLDATASIZE; PUSH1 data; ...: the code does not say where the data ends.
    assert!(tail_is_reported(
        &[0x36, 0x60, 9, 0x5b, 0x5f, 0x39],
        &COMPUTED_JUMP
    ));
    // PUSH1 length; PUSH1 data; and no copy at all.
    assert!(tail_is_reported(&[0x60, 5, 0x60, 7], &COMPUTED_JUMP));
}

/// Dead code can lie at an address that equals some other number. Vyper leaves a jump behind the `RETURN`
/// of a function, and one of them was at 0xe0, by which every dispatcher shifts the selector.
#[test]
fn a_number_that_no_copy_can_read_from_names_no_data() {
    // PUSH1 5; POP, the length of the tail. It starts behind the number, `uses`, and the computed jump.
    let named = |uses: &[u8]| {
        let data = 5 + uses.len() + COMPUTED_JUMP.len();
        let head = [&[0x60, 5, 0x50, 0x60, data as u8], uses].concat();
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
        // The source of a copy as a sum or difference, but the code does not say how far the copy goes.
        &[0x36, 0x01, 0x36, 0x90, 0x5f, 0x39],
        &[0x36, 0x90, 0x03, 0x36, 0x01, 0x36, 0x90, 0x5f, 0x39],
        // Left on the stack, but no copy follows.
        &[],
        &[0x36, 0x01],
    ] {
        assert!(!named(uses), "{uses:x?}");
    }
    // The source of a copy of 5 bytes, also through DUP and SWAP, and in the next block. In the last one, a
    // copy of 4 bytes from there or, by the lowest bit of CALLDATASIZE, one byte behind it.
    for uses in [
        &[0x60, 5, 0x90, 0x5f, 0x39][..],
        &[0x80, 0x60, 5, 0x90, 0x5f, 0x39, 0x50],
        &[0x60, 5, 0x90, 0x5b, 0x5f, 0x39],
        &[0x36, 0x60, 1, 0x16, 0x01, 0x60, 4, 0x90, 0x5f, 0x39],
    ] {
        assert!(named(uses), "{uses:x?}");
    }
}

/// An instruction that halts discards the stack, so a number that is left on it cannot reach a copy.
#[test]
fn a_number_that_is_left_when_execution_halts_names_no_data() {
    // PUSH1 5; CALLDATALOAD; PUSH1 copy; JUMPI; PUSH1 5; PUSH1 data; PUSH0; `end`; POP;
    // copy: JUMPDEST; CODECOPY; a computed jump; the data, which has 5 bytes
    let named = |end: &[u8]| {
        let copy = 12 + end.len() as u8;
        let head = [
            0x60,
            5,
            0x35,
            0x60,
            copy,
            0x57,
            0x60,
            5,
            0x60,
            copy + 5,
            0x5f,
        ];
        let copy = [0x5b, 0x39];
        let code = [&head, end, &[0x50; 1], &copy, &COMPUTED_JUMP].concat();
        let code = [&code[..], &[0x60, 0x00, 0x5b, 0x33, 0xff]].concat();
        let before = usize::from(end.ends_with(&[0xff]));
        analyze_bytecode(&code).0.symbolic.selfdestruct_count == before
    };
    // STOP, RETURN, REVERT, INVALID, SELFDESTRUCT
    for halt in [0x00, 0xf3, 0xfd, 0xfe, 0xff] {
        assert!(!named(&[0x5f, 0x5f, halt]), "{halt:02x}");
    }
    // PUSH0 or ADDRESS runs on, a JUMP hands the number to another block, and an undefined opcode may.
    assert!(named(&[0x5f]));
    assert!(named(&[0x30]));
    assert!(named(&[0x60, 15, 0x56]));
    assert!(named(&[0x5f, 0x0c]));
}

/// CODECOPY(0, data + CALLDATALOAD(0) % 5, 2): reads up to 6 bytes behind the start of the tail, which has
/// 5 bytes. `more` runs before the computed jump.
fn table_is_reported(more: &[u8]) -> bool {
    let data = (12 + more.len() + COMPUTED_JUMP.len()) as u8;
    let copy = [
        0x60, 2, 0x60, 5, 0x5f, 0x35, 0x06, 0x60, data, 0x01, 0x5f, 0x39,
    ];
    tail_is_reported(&[&copy, more].concat(), &COMPUTED_JUMP)
}

/// The bound of an index can be larger than the table. So if the code mentions a `JUMPDEST` in what looks
/// like the table, it may jump there.
#[test]
fn a_mentioned_jumpdest_is_kept() {
    // PUSH1 n; POP. The tail starts at 18, its JUMPDEST is at 20.
    assert!(table_is_reported(&[0x60, 20, 0x50]));
    assert!(!table_is_reported(&[0x60, 19, 0x50]));
    // The same with a function pointer of solc, whose upper half is for creation code.
    let pointer = |n| [0x67, 0, 0, 0, 1, 0, 0, 0, n, 0x50];
    assert!(table_is_reported(&pointer(27)));
    assert!(!table_is_reported(&pointer(26)));
    // PUSH1 n; PC; ADD; POP, with the PC at 14 and the JUMPDEST at 22.
    let relative = |n| [0x60, n, 0x58, 0x01, 0x50];
    assert!(table_is_reported(&relative(8)));
    assert!(!table_is_reported(&relative(7)));
}

/// The length of a `CODECOPY` is not an address, even if it equals that of a `JUMPDEST` in the data.
#[test]
fn an_operand_of_codecopy_is_no_jump_target() {
    // PUSH1 length; CALLDATASIZE; PUSH0; CODECOPY, with the JUMPDEST at 22
    assert!(!table_is_reported(&[0x60, 22, 0x36, 0x5f, 0x39]));
    // The same number again, not for the copy.
    let twice = [0x60, 25, 0x36, 0x5f, 0x39, 0x60, 25, 0x50];
    assert!(table_is_reported(&twice));
}

/// If the code copies the data, a number is no address in it, unless a jump may get it.
#[test]
fn a_number_is_no_jump_target_in_data_that_is_copied() {
    // PUSH1 JUMPDEST; two instructions that use it; PUSH1 length; PUSH1 data; PUSH0; CODECOPY
    let copy = |uses: [u8; 2], length, data| {
        [
            &[0x60, 15],
            &uses[..],
            &[0x60, length, 0x60, data, 0x5f, 0x39],
        ]
        .concat()
    };
    const DROP: [u8; 2] = [0x15, 0x50]; // ISZERO; POP
    assert!(!tail_is_reported(&copy(DROP, 5, 13), &COMPUTED_JUMP));
    // The part that is copied ends before the JUMPDEST, or starts where code can run.
    assert!(tail_is_reported(&copy(DROP, 2, 13), &COMPUTED_JUMP));
    assert!(tail_is_reported(&copy(DROP, 5, 15), &COMPUTED_JUMP));
    assert!(tail_is_reported(&copy(DROP, 20, 0), &COMPUTED_JUMP));
    // PUSH0 and MSTORE, SSTORE, TSTORE; then PUSH0; MLOAD, SLOAD, TLOAD; JUMP: the jump may load the number.
    for (store, load) in [(0x52, 0x51), (0x55, 0x54), (0x5d, 0x5c)] {
        let copy = copy([0x5f, store], 5, 13);
        assert!(tail_is_reported(&copy, &[0x5f, load, 0x56]));
        assert!(!tail_is_reported(&copy, &COMPUTED_JUMP));
    }
}

/// CODECOPY(0, tail, 5); `jump`, which gets the address of the `JUMPDEST` in the tail plus `off`.
fn jump_to_copied_code_is_reported(jump: impl Fn(u8) -> String, off: u8) -> bool {
    let tail = 6 + hex::decode(jump(0)).unwrap().len() as u8;
    let head = format!("600560{tail:02x}5f39{}", jump(tail + 2 + off));
    tail_is_reported(&hex::decode(head).unwrap(), &[])
}

/// A contract can copy a part of its own code and run it as well, for example to hide it from a report that
/// takes all copied bytes for data. Each of these programs selfdestructs for some call.
#[test]
fn copied_code_that_a_jump_may_land_in_is_kept() {
    type Jump = fn(u8) -> String;
    let jumps: [(&str, Jump); 10] = [
        ("PUSH1 to; PUSH0; POP; JUMP", |to| {
            format!("60{to:02x}5f5056")
        }),
        ("SWAP1", |to| format!("5f60{to:02x}905056")),
        ("ADD", |to| format!("60{:02x}60070156", to.wrapping_sub(7))),
        ("SUB", |to| format!("600760{:02x}0356", to.wrapping_add(7))),
        ("XOR", |to| format!("60{:02x}60551856", to ^ 0x55)),
        ("NOT; NOT", |to| format!("60{to:02x}191956")),
        ("SHL; SHR", |to| format!("60{to:02x}60081b60081c56")),
        ("PC; ADD", |to| {
            format!("60{:02x}580156", to.wrapping_sub(8))
        }),
        // PUSH1 to; PUSH1 11; JUMP; JUMPDEST; JUMP
        ("as a return address", |to| format!("60{to:02x}600b565b56")),
        // PUSH3 0xffff00 | to; JUMPDEST; PUSH1 0xff; AND; JUMP
        ("masked in the next block", |to| {
            format!("62ffff{to:02x}5b60ff1656")
        }),
    ];
    for (name, jump) in jumps {
        assert!(jump_to_copied_code_is_reported(jump, 0), "{name}");
        // Next to the JUMPDEST: nothing gets to the selfdestruct.
        assert!(!jump_to_copied_code_is_reported(jump, 1), "{name}");
    }
}

/// If the code does not say where a jump goes, it may go anywhere. Each of these programs selfdestructs for
/// some call, too.
#[test]
fn copied_code_is_kept_if_the_target_of_a_jump_is_unknown() {
    // The caller chooses the target.
    for (name, jump) in [
        ("CALLDATALOAD", "5f3556"),
        ("with an offset from the block before", "5f5b3556"),
        ("masked", "5f3561ffff1656"),
        ("CALLVALUE", "3456"),
        ("from the block before", "5f355b56"),
        // PUSH0; CALLDATALOAD; CALLVALUE; PUSH1 13; JUMPI; STOP; JUMPDEST; JUMP
        ("over a branch", "5f3534600d57005b56"),
        // PUSH0; CALLDATALOAD; PUSH1 13; PUSH1 15; JUMP; JUMPDEST; JUMP; JUMPDEST; JUMP
        ("over a call", "5f35600d600f565b565b56"),
        // The same with another constant below.
        ("over a call and a constant", "5f5f35600e6010565b565b56"),
        // PUSH1 11; PUSH1 13; JUMP; JUMPDEST; JUMP; JUMPDEST; PUSH0; CALLDATALOAD; SWAP1; JUMP
        ("the result of a function", "600b600d565b565b5f359056"),
        // `ARG` is PUSH0; CALLDATALOAD, and `&x` pushes the address of the JUMPDEST `x:`.
        // ARG; CALLVALUE; &x; JUMPI; POP; &end; x: JUMP; end: STOP
        (
            "on one path, and a constant on the other",
            "5f3534600f575060115b565b00",
        ),
        // ARG; &end; CALLVALUE; &x; JUMPI; POP; DUP1; x: JUMP; end: STOP
        ("the other way round", "5f3560123460105750805b565b00"),
        // ARG; &back; &end; &f; JUMP; f: POP; JUMP; back: JUMP; end: STOP
        (
            "below an argument that is a constant",
            "5f3560126014600f565b50565b565b00",
        ),
        // ARG; &end; CALLVALUE; DUP1; &x; JUMPI; STOP; x: &y; JUMPI; STOP; y: POP; JUMP; end: STOP
        (
            "behind a test that holds",
            "5f3560183480601057005b601557005b50565b00",
        ),
        // ARG; &end; &f; JUMP; f: CALLVALUE; &r; JUMPI; &r; &f; JUMP; r: JUMP; end: JUMP
        (
            "below a function that calls itself",
            "5f356019600d565b346017576017600d565b565b56",
        ),
        // ARG; &end; CALLVALUE; ISZERO; DUP1; &x; JUMPI; STOP; x: &y; JUMPI; STOP; y: POP; JUMP; end: STOP
        (
            "behind a test that holds, negated",
            "5f356019341580601157005b601657005b50565b00",
        ),
        // ARG; PUSH9 2^64; n: &y; JUMPI; STOP; y: JUMP
        (
            "behind a number with 64 zero bits",
            "5f35680100000000000000005b601757005b56",
        ),
        ("CALLDATACOPY; MLOAD", "60205f5f375f5156"),
        ("MSTORE; MLOAD", "5f355f525f5156"),
        ("MSTORE; MCOPY; MLOAD", "5f35602052602060205f5e5f5156"),
        // SSTORE(0, CALLDATALOAD(0)); JUMP(SLOAD(0))
        ("SSTORE; SLOAD", "5f355f555f5456"),
        // Nothing here says what the constructor or an earlier call stored.
        ("SLOAD", "5f5456"),
        ("TLOAD", "5f5c56"),
        // As solc unpacks a function pointer
        ("SLOAD; AND", "5f5461ffff1656"),
        ("SLOAD; SHR; AND", "60205f5460201c67ffffffffffffffff1656"),
        ("SLOAD / 256 ** 0; AND", "5f600090546101000a900461ffff1656"),
        ("SLOAD in the block before", "5f545b56"),
        // &back; SLOAD(0); JUMP; back: STOP, and the pointer lies below the return address
        ("SLOAD below a return address", "5f54600d600f565b565b56"),
    ] {
        assert!(
            jump_to_copied_code_is_reported(|_| jump.into(), 0),
            "{name}"
        );
    }
    type Jump = fn(u8) -> String;
    let jumps: [(&str, Jump); 11] = [
        ("MSTORE; MLOAD", |to| format!("60{to:02x}60205260205156")),
        ("MSTORE8; MLOAD", |to| {
            format!("5f5f5260{to:02x}601f535f5156")
        }),
        // The value to store comes from the block before.
        ("JUMPDEST; SSTORE; SLOAD", |to| {
            format!("60{to:02x}5b5f555f5456")
        }),
        ("TSTORE; TLOAD; AND", |to| {
            format!("60{to:02x}5f5d5f5c61ffff1656")
        }),
        ("ADD in the next block", |to| {
            format!("60{:02x}5b60070156", to.wrapping_sub(7))
        }),
        // The low bits of these results depend on the high bits of an operand: (2^64 * to) >> 64, ...
        ("SHR of a large number", |to| {
            format!("68{to:02x}{:016x}60401c56", 0)
        }),
        ("DIV by a large number", |to| {
            format!("6801{:016x}68{to:02x}{:016x}0456", 0, 0)
        }),
        // (2^64 + n) % 251, where 2^64 % 251 is 20
        ("MOD of a large number", |to| {
            format!("60fb6801{:016x}0656", to + 231)
        }),
        // to + (1 << 2^64)
        ("SHL by a large number", |to| {
            format!("60{to:02x}60016801{:016x}1b0156", 0)
        }),
        // to + 2 ** 2^64
        ("EXP by a large number", |to| {
            format!("60{to:02x}6801{:016x}60020a0156", 0)
        }),
        // CODECOPY(30, 21, 2); MLOAD(0); AND; JUMP; INVALID; and the table with one entry, as in Vyper
        ("from a table", |to| {
            format!("60026015601e395f5161ffff1656fe00{to:02x}")
        }),
    ];
    for (name, jump) in jumps {
        assert!(jump_to_copied_code_is_reported(jump, 0), "{name}");
    }
}

/// Vyper jumps to an address from a table in the code. The table lists all of them, so what the contract
/// keeps behind it is data, unless one of them leads there.
#[test]
fn a_jump_through_a_table_lands_only_at_its_entries() {
    let rows = include_str!("fixtures/appended_data/immutable.txt").lines();
    for (name, code) in rows.filter_map(|row| row.rsplit_once(' ')).skip(1) {
        let code = hex::decode(code).unwrap();
        // The immutable is a word that ends in JUMPDEST; CALLER; SELFDESTRUCT.
        let selfdestructs = |code: &[u8]| {
            let code = [code, &[0x00; 29], &[0x5b, 0x33, 0xff]].concat();
            analyze_bytecode(&code).0.symbolic.selfdestruct_count
        };
        assert_eq!(selfdestructs(&code), 0, "{name}");
        // The five functions have five entries.
        for entry in 1..=5 {
            let mut code = code.clone();
            let at = code.len() - 2 * entry;
            let to = (code.len() + 29) as u16;
            code[at..at + 2].copy_from_slice(&to.to_be_bytes());
            assert_eq!(
                selfdestructs(&code),
                1,
                "{name}: entry {entry} from the end"
            );
        }
    }
}

/// Solar jumps into a row of code: `JUMP(row + 5 * (selector & 15))`. Each entry jumps on, and what is copied
/// from behind the row is data, unless one of the entries, or an index, leads there.
#[test]
fn a_jump_into_a_row_of_code_lands_only_at_its_entries() {
    // PUSH0; CALLDATALOAD; `index`; PUSH1 row; ADD; JUMP, and then the row. Each entry is JUMPDEST; PUSH1 to;
    // JUMP; STOP. The copied tail selfdestructs behind its `JUMPDEST`.
    let program = |index: &str, entries: usize, to: &dyn Fn(usize, u8) -> u8| {
        let index = hex::decode(index).unwrap();
        let row = 6 + 2 + index.len() + 4;
        let stop = (row + 5 * entries) as u8;
        let tail = stop + 2;
        let mut head = vec![0x60, 5, 0x60, tail, 0x5f, 0x39, 0x5f, 0x35];
        head.extend(&index);
        head.extend([0x60, row as u8, 0x01, 0x56]);
        assert_eq!(head.len(), row);
        for entry in 0..entries {
            // The address of the `JUMPDEST` in the tail, see `tail_is_reported`.
            head.extend([0x5b, 0x60, to(entry, tail + 2), 0x56, 0x00]);
        }
        head.extend([0x5b, 0x00]);
        tail_is_reported(&head, &[])
    };
    let stop = |entries: usize, index: &str| {
        let stop = 6 + 2 + index.len() / 2 + 4 + 5 * entries;
        move |_: usize, _: u8| stop as u8
    };
    // `& 3` and `* 5`, the same with the operands swapped, and `% 4`.
    for index in ["600316600502", "60031660059002", "60049006600502"] {
        assert!(!program(index, 4, &stop(4, index)), "{index}");
        // Each entry counts.
        for bad in 0..4 {
            let stop = stop(4, index);
            let to = |entry, hidden| if entry == bad { hidden } else { stop(entry, 0) };
            assert!(program(index, 4, &to), "{index}: entry {bad}");
        }
    }
    // The size of an entry can be a power of two.
    let shifted = "60031660001b600502";
    assert!(!program(shifted, 4, &stop(4, shifted)));

    for (name, index) in [
        // The last entry lies behind the row: 7 * 5 bytes and more are in the tail.
        ("an index without a bound", "600502"),
        ("an index that is not multiplied", "63ffffffff16"),
        ("a bound that the caller chooses", "602035166005 02"),
        ("a factor that the caller chooses", "600316602035 02"),
        ("too many entries to look at", "61ffff166005 02"),
    ] {
        let index = index.replace(' ', "");
        assert!(program(&index, 4, &stop(4, &index)), "{name}");
    }
    // The row has two entries, and the third one that the index can choose is the `JUMPDEST` in the tail:
    // STOP lies at 10, the tail at 12, and its `JUMPDEST` at 14.
    let exact = |index: &str| program(index, 2, &stop(2, index));
    assert!(!exact("600116600502"));
    assert!(exact("600116600e02"));
    // No remainder is as large as its divisor.
    assert!(!exact("60019006600e02"));
    assert!(exact("60029006600e02"));
}

/// Of a target that is computed from an index, exactly the values that it can have count.
#[test]
fn all_values_of_a_computed_target_are_looked_at() {
    let every_byte: String = (1..=32).map(|byte| format!("{byte:02x}")).collect();
    let every: Vec<usize> = (0..=32).collect();
    let up_to = |last: usize| (0..=last).collect::<Vec<_>>();
    // What the code does with a word of calldata, and the values up to 300 that this can have.
    let expressions = [
        ("x & 3", "600316".to_string(), up_to(3)),
        ("x % 4", "60049006".to_string(), up_to(3)),
        ("x % 1", "60019006".to_string(), vec![0]),
        ("x % 0", "5f9006".to_string(), vec![0]),
        (
            "(x & 3) * 5",
            "600316600502".to_string(),
            vec![0, 5, 10, 15],
        ),
        (
            "((x & 3) + 1) * 5",
            "600316600101600502".to_string(),
            vec![5, 10, 15, 20],
        ),
        (
            "(x & 3) + 1 + 7",
            "600316600101600701".to_string(),
            vec![8, 9, 10, 11],
        ),
        (
            "((x & 3) + 1) << 4",
            "60031660010160041b".to_string(),
            vec![16, 32, 48, 64],
        ),
        (
            "((x & 255) * 9) & 1",
            "60ff16600902600116".to_string(),
            up_to(1),
        ),
        (
            "byte(x, 1..32)",
            format!("7f{every_byte}901a"),
            every.clone(),
        ),
        (
            "2 * byte(x, 0x0309) + 1",
            "610309901a600202600101".to_string(),
            vec![1, 7, 19],
        ),
        // As many as are looked at, and one more, so that nothing is known.
        ("x & 255", "60ff16".to_string(), up_to(255)),
        ("x & 256", "61010016".to_string(), up_to(300)),
        // The caller chooses these.
        ("x * 5", "600502".to_string(), up_to(300)),
        ("4 % x", "600406".to_string(), up_to(300)),
        ("byte(1, x)", "60011a".to_string(), up_to(300)),
        ("1 << x", "6001901b".to_string(), up_to(300)),
        ("(x & 3) + x", "6003165f3501".to_string(), up_to(300)),
    ];
    let to = 402u16;
    for (name, code, values) in expressions {
        for value in 0..=300u16 {
            // CODECOPY(0, 400, 5); PUSH0; CALLDATALOAD; `code`; PUSH2 (to - value); ADD; JUMP
            let [a, b] = (to - value).to_be_bytes();
            let code = hex::decode(&code).unwrap();
            let mut head = [&[0x60, 5, 0x61, 1, 144, 0x5f, 0x39, 0x5f, 0x35], &code[..]].concat();
            head.extend([0x61, a, b, 0x01, 0x56]);
            head.resize(400, 0x00);
            let can_be = values.contains(&usize::from(value));
            assert_eq!(tail_is_reported(&head, &[]), can_be, "{name}: {value}");
        }
    }
}

/// For few functions, Solar puts the table into a word: `JUMP(BYTE(selector % 3, word))`. The entries can also be
/// relative to an address.
#[test]
fn a_jump_through_a_word_lands_only_at_its_bytes() {
    // PUSH1 5; PUSH1 tail; PUSH0; CODECOPY; PUSH3 table; PUSH1 3; PUSH0; CALLDATALOAD; MOD; PUSH1 29;
    // ADD; BYTE; `add`; JUMP; JUMPDEST; STOP
    let program = |base: u8, table: [i8; 3]| {
        let add = if base > 0 {
            vec![0x60, base, 0x01]
        } else {
            vec![]
        };
        let stop = 6 + 4 + 9 + add.len() + 1;
        let tail = stop as u8 + 2;
        // An entry of 0 is the `STOP` in front of the tail, others are distances from the `JUMPDEST` in there.
        let to = |entry: i8| match entry {
            0 => stop as u8 - base,
            _ => (tail + 2).wrapping_add_signed(entry - 1) - base,
        };
        let head = [
            &[0x60, 5, 0x60, tail, 0x5f, 0x39][..],
            &[0x62, to(table[0]), to(table[1]), to(table[2])],
            &[0x60, 3, 0x5f, 0x35, 0x06, 0x60, 29, 0x01, 0x1a],
            &add,
            &[0x56, 0x5b, 0x00],
        ];
        assert_eq!(head.concat()[stop], 0x5b);
        tail_is_reported(&head.concat(), &[])
    };
    for base in [0, 3, 20] {
        assert!(!program(base, [0, 0, 0]), "{base}");
        for table in [[1, 0, 0], [0, 1, 0], [0, 0, 1]] {
            assert!(program(base, table), "{base}: {table:?}");
        }
        // Next to the `JUMPDEST`.
        assert!(!program(base, [2, 0, 0]), "{base}");
    }
}

/// The lookalikes that compilers write: an address in a value that is masked, and numbers that equal an
/// address in the data by chance.
#[test]
fn compiled_forms_of_jumps_do_not_land_in_copied_data() {
    // Each gets its own address.
    type Jump = fn(u8) -> String;
    let known: [(&str, Jump); 4] = [
        // PUSH1 back; PUSH0; JUMPDEST; POP; JUMP; back: JUMPDEST; STOP
        ("a return address", |at| {
            format!("60{:02x}5f5b50565b00", at + 6)
        }),
        // PUSH1 back; PUSH0; CALLDATALOAD; PUSH1 f; JUMP; f: JUMPDEST; POP; JUMP; back: JUMPDEST; STOP
        ("a return address below an argument", |at| {
            format!("60{:02x}5f3560{:02x}565b50565b00", at + 10, at + 7)
        }),
        // PUSH4 0xffff0000 | f; JUMPDEST; PUSH2 0xffff; AND; JUMP; f: JUMPDEST; STOP
        ("a masked function pointer", |at| {
            format!("63ffff00{:02x}5b61ffff16565b00", at + 11)
        }),
        // PUSH1 end; JUMPDEST; JUMP; end: JUMPDEST; STOP. Then a function that nothing calls: JUMPDEST; PUSH0;
        // CALLDATALOAD; PUSH1 back; PUSH1 f; JUMP; back: JUMPDEST; POP; POP; JUMP; f: JUMPDEST; PUSH0; SWAP1;
        // JUMP. If `f` had two results, it would return to the calldata.
        ("in a function that nothing calls", |at| {
            let (end, back, f) = (at + 4, at + 14, at + 18);
            format!("60{end:02x}5b565b005b5f3560{back:02x}60{f:02x}565b5050565b5f9056")
        }),
    ];
    for (name, jump) in known {
        assert!(!jump_to_copied_code_is_reported(|_| jump(6), 0), "{name}");
        // PUSH1 to; CALLDATASIZE; LT; POP: compared
        let compared = |to| format!("60{to:02x}361050{}", jump(11));
        assert!(!jump_to_copied_code_is_reported(compared, 0), "{name}");
    }
    // PUSH1 to; JUMPDEST; PUSH0; SSTORE: stored, and no jump loads it.
    let stored = |jump: Jump| move |to| format!("60{to:02x}5b5f55{}", jump(11));
    for (name, jump) in known {
        assert!(!jump_to_copied_code_is_reported(stored(jump), 0), "{name}");
    }
}

/// Here the caller's word lies below the target of each jump, and only paths that cannot run get to it.
#[test]
fn paths_that_cannot_run_do_not_land_in_copied_data() {
    for (name, program) in [
        // ARG; &end; CALLVALUE; DUP1; &x; JUMPI; DUP1; x: ISZERO; &y; JUMPI; JUMP; y: POP; JUMP; end: STOP
        (
            "a value is tested twice, as after a `try`",
            "5f3560193480601057805b15601657565b50565b00",
        ),
        // ARG; &end; CALLVALUE; ISZERO; DUP1; &x; JUMPI; DUP1; x: ISZERO; &y; JUMPI; JUMP; y: POP; JUMP; end: STOP
        (
            "the value is negated before both tests",
            "5f35601a341580601157805b15601757565b50565b00",
        ),
        // ARG; &end; CALLVALUE; DUP1; ISZERO; &x; JUMPI; PUSH0; SWAP1; x: &y; JUMPI; JUMP; y: POP; JUMP; end: STOP
        (
            "the first test negates it",
            "5f35601a3480156012575f905b601757565b50565b00",
        ),
        // ARG; &end; &f; JUMP; f: CALLVALUE; &r; JUMPI; &r; &f; JUMP; r: JUMP; end: STOP
        (
            "a function calls itself",
            "5f356019600d565b346017576017600d565b565b00",
        ),
    ] {
        assert!(
            !jump_to_copied_code_is_reported(|_| program.into(), 0),
            "{name}"
        );
    }
}

/// A stack that so many paths lead to that not all of them are followed. Then the target may be anything.
#[test]
fn copied_code_behind_too_many_paths_is_kept() {
    let code = |forks: usize, target: usize| {
        // PUSH2 target; PUSH1 5; PUSH2 tail; PUSH0; CODECOPY
        let start = 10;
        let tail = start + 7 * forks + forks / 2 + 1;
        let mut code = vec![0x61, (target >> 8) as u8, target as u8, 0x60, 5, 0x61];
        code.extend([(tail >> 8) as u8, tail as u8, 0x5f, 0x39]);
        for fork in 0..forks {
            // CALLVALUE; PUSH2 next; JUMPI; PUSH0; JUMPDEST
            let next = start + 7 * fork + 6;
            code.extend([0x34, 0x61, (next >> 8) as u8, next as u8, 0x57, 0x5f, 0x5b]);
        }
        code.resize(code.len() + forks / 2, 0x50); // as many POPs as if half of the forks push
        code.push(0x56);
        assert_eq!(code.len(), tail);
        code.extend([0x60, 0x00, 0x5b, 0x33, 0xff]);
        (code, tail + 2)
    };
    // The constant is the address of the JUMPDEST in the tail plus `off`.
    let reported = |forks, off| {
        let (_, jumpdest) = code(forks, 0);
        let (code, _) = code(forks, jumpdest + off);
        analyze_bytecode(&code).0.symbolic.selfdestruct_count == 1
    };
    assert!(reported(10, 0));
    assert!(!reported(10, 1));
    assert!(reported(300, 0));
    assert!(reported(300, 1));
}

/// A constant can begin with the byte 0x5b, and so does a contract if solc keeps an unused `JUMPDEST`.
#[test]
fn data_may_begin_with_a_jumpdest() {
    // PUSH1 3; POP; PUSH1 data; `uses`; a computed jump; JUMPDEST; CALLER; SELFDESTRUCT
    let reported = |offset: usize, uses: &[u8]| {
        let data = 5 + uses.len() + COMPUTED_JUMP.len();
        let head = [&[0x60, 3, 0x50, 0x60, (data + offset) as u8], uses].concat();
        let code = [&head[..], &COMPUTED_JUMP, &[0x5b, 0x33, 0xff]].concat();
        analyze_bytecode(&code).0.symbolic.selfdestruct_count == 1
    };
    // PUSH1 3; SWAP1; PUSH0; CODECOPY, also with a copy of the address that POP drops.
    const COPY: [u8; 5] = [0x60, 3, 0x90, 0x5f, 0x39];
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
    assert!(!reported(0, &twice));
    twice[6] = (5 + twice.len() + COMPUTED_JUMP.len()) as u8;
    assert!(reported(0, &twice));
    // CALLDATASIZE as the length: the 3 at the start of the code has nothing to do with the copy.
    assert!(reported(0, &[0x36, 0x90, 0x5f, 0x39]));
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

/// A number can be a length and by chance also the address of a `JUMPDEST` in the data.
#[test]
fn the_length_of_the_data_is_no_jump_target() {
    // PUSH1 length; PUSH1 data; JUMPDEST; PUSH0; CODECOPY; PUSH1 number; POP; a computed jump; the tail, which
    // starts at 13 and has its JUMPDEST at 15.
    let reported = |data, length, number| {
        let head = [
            0x60, length, 0x60, data, 0x5b, 0x5f, 0x39, 0x60, number, 0x50,
        ];
        tail_is_reported(&head, &COMPUTED_JUMP)
    };
    assert!(!reported(13, 15, 0));
    assert!(!reported(13, 5, 15));
    assert!(reported(13, 2, 15));
    assert!(reported(12, 15, 0));
}

/// Two copies start at the same address. The longer one says more about where the data ends.
#[test]
fn the_longest_copy_of_the_data_counts() {
    let reported = |lengths: [u8; 2]| {
        let copies = lengths.map(|length| [0x60, length, 0x60, 17, 0x5b, 0x5f, 0x39]);
        // The tail starts at 17, its JUMPDEST is at 19.
        tail_is_reported(&copies.concat(), &COMPUTED_JUMP)
    };
    assert!(!reported([1, 5]));
    assert!(!reported([5, 1]));
    assert!(reported([1, 2]));
}

/// PUSH1 `length`; PUSH1 0x20; a call of an internal function with one result, PUSH0; CODECOPY; `more`; a
/// computed jump; and `data` at 0x20. Returns whether the selfdestruct in the data is reported.
fn selfdestruct_in_data_copied_after_a_call(length: u8, more: &[u8], data: &[u8]) -> bool {
    let head = [0x60, length, 0x60, 0x20, 0x60, 13, 0x60, 9, 0x56];
    let function = [0x5b, 0x5f, 0x90, 0x56]; // 9: JUMPDEST; PUSH0; SWAP1; JUMP
    let copy = [0x5b, 0x39]; // 13
    let mut code = [&head[..], &function, &copy, more, &COMPUTED_JUMP].concat();
    assert!(code.len() <= 0x20);
    code.resize(0x20, 0xfe);
    code.extend(data);
    analyze_bytecode(&code).0.symbolic.selfdestruct_count == 1
}

/// The IR code generator of solc pushes the length, calls a function that allocates memory, and copies then.
/// How many results a function has is not known, so the length has to lead to the end of the code or to
/// where other data starts.
#[test]
fn data_that_is_copied_after_a_call_ends_at_an_end() {
    // The JUMPDEST is at 0x22.
    let tail = [0x60, 0x00, 0x5b, 0x33, 0xff];
    let reported = |length, data: &[&[u8]]| {
        selfdestruct_in_data_copied_after_a_call(length, &[], &data.concat())
    };
    assert!(!reported(5, &[&tail]));
    assert!(!reported(12, &[&tail, &[0x00; 7]]));
    assert!(reported(12, &[&tail, &[0x00; 6]]));
    assert!(reported(12, &[&tail, &[0x00; 8]]));
    // How much of a truncated last PUSH2 is there cannot be told: one byte here, but maybe none or two.
    assert!(!reported(12, &[&tail, &[0x00; 5], &[0x61, 0x00]]));
    assert!(reported(12, &[&tail, &[0x00; 7], &[0x61, 0x00]]));
}

/// Two contracts to deploy lie behind each other. The first one ends inside a `PUSH` if its bytes are
/// read as code, so no block starts where the second one does.
#[test]
fn data_that_is_copied_after_a_call_ends_in_the_middle_of_a_push() {
    // The PUSH2 takes two bytes of the next data, which starts at 0x26. PUSH1 `second`; `uses`
    let data = [&[0x60, 0x00, 0x5b, 0x33, 0xff, 0x61][..], &[0x00; 20]].concat();
    let reported = |length, second, uses: [u8; 2]| {
        let more = [0x60, second, uses[0], uses[1]];
        selfdestruct_in_data_copied_after_a_call(length, &more, &data)
    };
    const DUP_POP: [u8; 2] = [0x80, 0x50];
    assert!(!reported(6, 0x26, DUP_POP));
    // The length does not lead to where the second one starts.
    assert!(reported(5, 0x26, DUP_POP));
    assert!(reported(7, 0x26, DUP_POP));
    assert!(reported(6, 0x27, DUP_POP));
    // Nothing can copy from there: ISZERO and POP use it up.
    assert!(reported(6, 0x26, [0x15, 0x50]));
}

/// Return addresses stay on the stack like the addresses of data. A program has so many of them that some
/// number is almost always the distance to one, so they do not end data.
#[test]
fn a_return_address_does_not_end_data() {
    // PUSH1 `back`, and at 0x20: STOP; PUSH0; JUMPDEST; CALLER; SELFDESTRUCT; then the code to return to
    let reported = |length: u8, behind: &[u8]| {
        let data = [&[0x00, 0x5f, 0x5b, 0x33, 0xff][..], behind].concat();
        selfdestruct_in_data_copied_after_a_call(length, &[0x60, 0x20 + length], &data)
    };
    assert!(reported(5, &[0x5b, 0x00, 0x00, 0x00]));
    assert!(reported(6, &[0x00, 0x5b, 0x00, 0x00]));
    // No block starts there, so it can only be an address of data.
    assert!(!reported(6, &[0x60, 0x5b, 0x00, 0x00]));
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
    // PUSH1 length; PUSH1 data; JUMPDEST; PUSH0; CODECOPY
    let data = [0x60, 40, 0x60, 10, 0x5b, 0x5f, 0x39];
    assert!(logs(&data, &COMPUTED_JUMP, &[topic]).is_empty());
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
    assert!(!writes(&longer("5f5b56")));
}

/// Whether `runnable_cfg` keeps the last block of `code`, which writes to storage. If not, the write must not be
/// reported. If so, the symbolic pass may still find that no path leads there.
fn write_is_kept(code: &[u8]) -> bool {
    let (analysis, insns, cfg) = analyze_bytecode(code);
    let kept = runnable_cfg(&insns, &cfg);
    let kept = kept.block_containing_pc(code.len() - 1).is_some();
    assert!(kept || analysis.symbolic.storage_slots.is_empty());
    kept
}

/// `head` with the address of the data, padded to 0x20; `data`; JUMPDEST; SSTORE(0, 1). Returns whether the
/// write is kept.
fn write_behind(head: &str, data: &[u8]) -> bool {
    let mut code = hex::decode(head).unwrap();
    assert!(code.len() <= 0x20);
    code.resize(0x20, 0xfe);
    code.extend(data);
    code.extend([0x5b, 0x60, 0x01, 0x5f, 0x55, 0x00]);
    write_is_kept(&code)
}

/// The length and the address of the data can come from earlier blocks. They count for the paths on which
/// they get to the copy, and a number that is the distance to the end of the code by chance does not.
#[test]
fn code_behind_data_with_operands_from_other_blocks_is_kept() {
    // The data starts at 0x20. PUSH0; CODECOPY gets its operands from
    let copies = |length: u8| {
        [
            // PUSH1 length; PUSH1 data; JUMPDEST
            format!("60{length:02x}60205b5f39"),
            // PUSH1 length; JUMPDEST; PUSH1 data
            format!("60{length:02x}5b60205f39"),
            // PUSH1 data; JUMPDEST; PUSH1 length; SWAP1
            format!("60205b60{length:02x}905f39"),
            // a block that ends in a conditional jump over an INVALID, and through DUP
            format!("60{length:02x}6020346009575b81815f39"),
            // a block that jumps to an address which is not on top of the stack: PUSH1 8; PUSH1 data;
            // PUSH1 length; SWAP2; JUMP
            format!("6008602060{length:02x}91565b5f39"),
        ]
    };
    // The word that is copied is the address of the code behind it.
    let mut data = [0x00; 0x20];
    data[0x1f] = 0x40;
    for (short, long) in copies(0x20).iter().zip(copies(0x21)) {
        // MLOAD(0), 0x3f + 1, 0x200 / 8
        for jump in ["5f5156", "603f60010156", "60086102000456"] {
            assert!(write_behind(&format!("{short}{jump}"), &data), "{short}");
            // PUSH1 0x26; POP: a number that is the distance to the end of the code. It comes behind the
            // copy, so that the addresses in front of it stay the same.
            let number = format!("{short}602650{jump}");
            assert!(write_behind(&number, &data), "{number}");
        }
        // The write is part of the data, and nothing says that the jump goes there.
        assert!(!write_behind(&format!("{long}5f5b56"), &data), "{long}");
    }
}

/// A function that several others call copies the data of each of them.
#[test]
fn each_caller_of_a_copy_states_its_own_data() {
    // Two pairs of length and address, one for each way into JUMPDEST; PUSH0; CODECOPY.
    let written = |a: u8, b: u8| {
        // PUSH1 a; PUSH1 0x20; CALLVALUE; PUSH1 14; JUMPI; POP; POP; PUSH1 b; PUSH1 0x28; 14: ...
        let head = format!("60{a:02x}602034600e57505060{b:02x}60285b5f395f5b56");
        let data = [&[0x00; 7][..], &[0xfe], &[0x00; 8]].concat();
        write_behind(&head, &data)
    };
    assert!(written(8, 8));
    assert!(!written(8, 9));
    assert!(!written(17, 8));
}

/// The code says where data starts, but not how long it is. So it may end in front of any `JUMPDEST`, and
/// the address of the code behind it may be computed.
#[test]
fn code_behind_data_of_unknown_length_is_kept() {
    let data = [0x00; 0x20];
    for jump in [
        "5f5156",
        "603f60010156",
        "60086102000456",
        "6020805f35015650",
    ] {
        // PUSH1 4; CALLDATALOAD; PUSH1 0x20; PUSH0; CODECOPY
        let copy = format!("60043560205f39{jump}");
        assert!(write_behind(&copy, &data), "{jump}");
        // PUSH1 0x26; POP: a number that is the distance to the end of the code.
        assert!(write_behind(&format!("602650{copy}"), &data), "{jump}");
    }
    // A constant length that leaves the write in the data, for comparison.
    assert!(!write_behind("602660205f395f5b56", &data));
}

/// A copy of one entry of a table states where the last entry ends: by the bound of the index, the size of
/// an entry, and the address of the table.
#[test]
fn a_table_ends_behind_its_last_entry() {
    // PUSH1 2; `offset`; PUSH1 0x20; ADD; PUSH0; CODECOPY; a computed jump
    let head = |offset: &str| format!("6002{offset}6020015f395f5b56");
    for offset in [
        "60085f350660011b",       // CALLDATALOAD(0) % 8 << 1
        "60025f3560071602",       // (CALLDATALOAD(0) & 7) * 2
        "60075f351660011b",       // (7 & CALLDATALOAD(0)) << 1
        "60ff60085f35061660011b", // (CALLDATALOAD(0) % 8 & 0xff) << 1
    ] {
        // Eight entries of two bytes, and the write directly behind the last one or two bytes before that.
        assert!(write_behind(&head(offset), &[0x00; 16]), "{offset}");
        assert!(!write_behind(&head(offset), &[0x00; 14]), "{offset}");
    }
    // The index has no bound, or its shift is computed: then the code does not say where the table ends.
    for offset in ["5f3560011b", "60015f351b", "60075f351660ff1b"] {
        assert!(write_behind(&head(offset), &[0x00; 14]), "{offset}");
    }
    // PUSH1 0x16; POP: the distance to the end of the code. The bound of the index says more than that.
    assert!(write_behind(
        &format!("601650{}", head("60085f350660011b")),
        &[0x00; 16]
    ));
}

/// solc keeps internal functions that nothing calls, also those that deploy a contract. A computed jump may
/// lead there, so they are code, and what they say about data counts.
#[test]
fn a_function_that_nothing_mentions_states_where_data_is() {
    // CODECOPY(0, 0x20, `first`); a computed jump; JUMPDEST; CODECOPY(0, `start`, `length`); a computed jump
    let written = |start: u8, length: u8, second: &str| {
        let head = format!("600860205f395f5b565b60{length:02x}60{start:02x}5f39{second}");
        write_behind(&head, &[0x00; 0x10])
    };
    // Data at 0x20 to 0x28 and at 0x28 to 0x36, with the write at 0x30.
    assert!(!written(0x28, 0x0e, "5f5b56"));
    // The second data ends in front of the write, or does not follow the first.
    assert!(written(0x28, 0x08, "5f5b56"));
    assert!(written(0x2a, 0x0c, "5f5b56"));
}

/// The only copy can be in such a function, also behind a branch of it.
#[test]
fn a_function_that_nothing_mentions_can_state_all_data() {
    // A computed jump; JUMPDEST; `branch`; CODECOPY(0, 0x20, `length`); `rest`
    let written = |branch: &str, length: u8, rest: &str, data: &[u8]| {
        let head = format!("5f5b565b{branch}60{length:02x}60205f39{rest}");
        write_behind(&head, data)
    };
    // The write is at 0x30.
    let data = [0x00; 0x10];
    // CALLER; PUSH1 0x0e; JUMPI
    for (branch, rest) in [("", "5f5b56"), ("33600e57", "5b5f5b56")] {
        assert!(!written(branch, 0x16, rest, &data));
        assert!(written(branch, 0x10, rest, &data));
    }
    // The data has a copy of its own: JUMPDEST; CODECOPY(0, 0x28, 0x0e); STOP. Creation code counts from its
    // own start, so this says nothing about the write at 0x28.
    let creation = [0x5b, 0x60, 0x0e, 0x60, 0x28, 0x5f, 0x39, 0x00];
    assert!(written("", 0x08, "5f5b56", &creation));
    // CODECOPY(0, `start`, `length`) after the first copy. Only the earliest start counts, and what follows
    // directly on that data.
    let second = |start: u8, length: u8| format!("60{length:02x}60{start:02x}5f395f5b56");
    assert!(!written("", 0x16, &second(0x28, 0x02), &data));
    assert!(!written("", 0x08, &second(0x28, 0x0e), &data));
    assert!(written("", 0x08, &second(0x2a, 0x0c), &data));
}

/// Bytes that no jump can land at say nothing about data, whatever they read as.
#[test]
fn dead_bytes_state_no_data() {
    // A computed jump; `dead`; JUMPDEST; CODECOPY(0, 0x20, 0x16); a computed jump. The write is at 0x30.
    let written = |dead: &str| {
        let head = format!("5f5b56{dead}5b601660205f395f5b56");
        write_behind(&head, &[0x00; 0x10])
    };
    assert!(!written(""));
    // CODECOPY(0, 0x0b, 1); STOP names the start of the function behind it as data.
    assert!(!written("6001600b5f3900fe"));
    // The same behind a JUMPDEST can run. Then the function is data, and nothing states the rest.
    assert!(written("5b6001600c5f3900fe"));
}

/// The length of data that follows other data can come from the block before that of the copy, too.
#[test]
fn the_length_of_data_that_follows_can_be_in_another_block() {
    // CODECOPY(0, 0x20, 8); PUSH1 `length`; JUMPDEST; CODECOPY(0, 0x28, _); a computed jump. The write is
    // at 0x30.
    let written = |length: u8| {
        let head = format!("600860205f3960{length:02x}5b60285f395f5b56");
        // The first data ends in a POP, so no block starts at 0x28.
        let data = [&[0x00; 7][..], &[0x50], &[0x00; 8]].concat();
        write_behind(&head, &data)
    };
    assert!(!written(0x0e));
    assert!(!written(0x09));
    assert!(written(0x08));
}

/// The data in front of an embedded contract may read as instructions that run into it. If only a copy uses
/// its address, that is where the first data ends.
#[test]
fn data_ends_where_only_copied_data_starts() {
    // CODECOPY(0, `next`, 6); `more`
    let reported = |length: u8, next: u8, more: &str| {
        let more = hex::decode(format!("600660{next:02x}5f39{more}")).unwrap();
        // The JUMPDEST at 0x22 is in the first data. Its last instruction runs on to 0x28.
        let data = [0x60, 0x00, 0x5b, 0x5f, 0x50, 0x33, 0xff, 0x34, 0x5b, 0x00];
        let data = [&data[..], &[0x00; 7]].concat();
        selfdestruct_in_data_copied_after_a_call(length, &more, &data)
    };
    assert!(!reported(8, 0x28, ""));
    // The length does not lead there.
    assert!(reported(7, 0x28, ""));
    // The code mentions the `JUMPDEST` at 0x28 once more, so it may be one to return to.
    assert!(reported(8, 0x28, "602850"));
}

/// Data can end in what reads as a `PUSH` and reaches into the data behind it, so no block starts there.
#[test]
fn data_that_follows_other_data_is_data() {
    // Two copies, of 0x20 bytes at 0x20 and of `length` bytes at `start`, and a computed jump.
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
    assert!(!write_is_kept(&contract(0x0a, 0x40, 0)));
    // A number that names the `JUMPDEST` in it is there by chance.
    assert!(!write_is_kept(&contract(0x0a, 0x40, 0x44)));
    // The second copy ends in front of the code, or starts in the middle of it.
    assert!(write_is_kept(&contract(0x04, 0x40, 0)));
    assert!(write_is_kept(&contract(0x0a, 0x46, 0)));
}

/// The operand of a truncated last `PUSH` lies behind the code, and a copy may read from there.
#[test]
fn data_behind_a_truncated_push_is_no_panic() {
    // CODECOPY(0, 15, `length`); CODECOPY(0, `start`, `next`); a computed jump; up to two STOPs; and a
    // PUSH32 with one byte of its operand, which ends the code at 17 to 19 and its operand at 48 to 50
    let programs = (0..3).flat_map(|more| {
        let lengths = [0, 1, 2, 3, 4, 5, 33, 34, 35, 36, 60].into_iter();
        let starts = lengths.flat_map(|l| [16, 17, 18, 19, 20, 48, 49, 50, 51].map(|s| (l, s)));
        starts.flat_map(move |(l, s)| [0, 1, 40].map(|next| (more, l, s, next)))
    });
    for (more, length, start, next) in programs {
        let head = [0x60, length, 0x60, 15, 0x5f, 0x39];
        let second = [0x60, next, 0x60, start, 0x5f, 0x39];
        let end = [&[0x00; 3][..more], &[0x7f, 0x5b]].concat();
        analyze_bytecode(&[&head[..], &second, &COMPUTED_JUMP, &end].concat());
    }
}

/// Thousands of stacks lead to thousands of jumps each. The walk goes from the back of the code to the front, so
/// all of them would wait for their turn. It has to give up before that, and then nothing counts as data.
#[test]
fn many_jumps_with_many_stacks_are_too_many_paths() {
    // CODECOPY(0, 0x5ff0, 5); PUSH2 x; JUMP; 4000 times JUMPDEST; STOP
    // x: JUMPDEST; a jump to a return address; `forks` times PUSH2 (a JUMPDEST); CALLDATASIZE; PUSH2 u; JUMPI
    // u: JUMPDEST; the same `again` times, to t and with a POP after it. If this is 0, u is t.
    // t: JUMPDEST; `end`, and a table of the 4000 addresses behind it
    let program = |forks: u16, again: u16, end: &dyn Fn(usize) -> String| {
        let bytes = |code: String| hex::decode(code).unwrap();
        let x = 11 + 4001;
        let u = x + 11 + 8 * usize::from(forks) + 1;
        let t = if again == 0 {
            u
        } else {
            u + 1 + 9 * usize::from(again) + 1
        };
        let mut code = bytes(format!("6005615ff05f3961{x:04x}56"));
        code.extend([0x5b; 4000]);
        code.extend(bytes(format!(
            "005b61{:04x}61{:04x}565b565b",
            x + 10,
            x + 8
        )));
        for i in 0..forks {
            code.extend(bytes(format!("61{:04x}3661{u:04x}57", 11 + i)));
        }
        code.push(0x00);
        assert_eq!(code.len(), u);
        if again > 0 {
            code.push(0x5b);
            for i in 0..again {
                code.extend(bytes(format!("61{:04x}3661{t:04x}5750", 11 + i)));
            }
            code.push(0x00);
        }
        assert_eq!(code.len(), t);
        let end = bytes(end(t));
        code.push(0x5b);
        code.extend(end);
        code.extend((11..4011u16).flat_map(u16::to_be_bytes));
        assert!(code.len() <= 0x5ff0);
        code.resize(0x5ff0, 0x00);
        code.extend([0x60, 0x00, 0x5b, 0x33, 0xff]);
        code
    };
    // JUMP(entry), where the entry is any of the table.
    let jump = |table: usize| format!("6002610fa05f350660011b61{table:04x}01601e395f5156");
    let shapes = [
        program(1200, 0, &|t| jump(t + 22)),
        // Each stack is there before, but the top two values are not.
        program(300, 300, &|t| "5050".to_string() + &jump(t + 24)),
        // JUMP(11), and then on through all of the 4000.
        program(1200, 0, &|_| "600b56".to_string()),
    ];
    for code in shapes {
        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        let start = Instant::now();
        assert!(runnable_cfg(&insns, &cfg).blocks.contains_key(&0x5ff2));
        // At most 0.1 s in a release build. The first two took 3 and 6 s there without the limit, and much longer in
        // a debug build.
        assert!(start.elapsed() < Duration::from_secs(10));
    }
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
        // CALLVALUE; PUSH2 big; JUMPI; CODECOPY(0, 0x5000, 5); PUSH2 16; JUMP; 16: 4000 POPs and a CODECOPY.
        // big: 5000 times the return address 16. Each of them may be the one that the function returns to,
        // with up to 4000 results.
        [
            &hex::decode("34610fb55760056150005f39610010565b").unwrap()[..],
            &[0x50; 4000],
            &[0x39, 0x5f, 0x35, 0x56, 0x5b],
            &[0x61, 0x00, 0x10].repeat(5000),
            &COMPUTED_JUMP,
            &[0x00; 24_576 - 17 - 4000 - 5 - 15_000 - 3],
        ]
        .concat(),
        // CODECOPY(0, 0x5ff0, 5). 500 times JUMPDEST; JUMP(entry), where the entry is one of 6000 in a table
        // of 12000 bytes. Then the table and the data.
        [
            &hex::decode("6005615ff05f39").unwrap()[..],
            &hex::decode("5b60026117705f350660011b6130d401601e395f5156")
                .unwrap()
                .repeat(500),
            &[0x00; 24_576 - 7 - 500 * 22 - 14],
            &[0x60, 0x00, 0x5b, 0x33, 0xff],
            &[0x00; 9],
        ]
        .concat(),
        // CODECOPY(0, 0x5ff0, 5). 1500 times a loop that pushes its own address, and one that pops:
        // a: JUMPDEST; PUSH2 a; CALLVALUE; PUSH2 a; JUMPI; b: JUMPDEST; POP; CALLVALUE; PUSH2 b; JUMPI
        [
            hex::decode("6005615ff05f39").unwrap(),
            (0..1500)
                .flat_map(|i| {
                    let (a, b) = (7 + 16 * i, 16 + 16 * i);
                    let loops = format!("5b61{a:04x}3461{a:04x}575b503461{b:04x}57");
                    hex::decode(loops).unwrap()
                })
                .collect(),
            vec![0x00; 0x5ff0 - 7 - 1500 * 16],
            vec![0x60, 0x00, 0x5b, 0x33, 0xff],
            vec![0x00; 11],
        ]
        .concat(),
    ];
    assert!(shapes.iter().all(|code| code.len() == 24_576));
    for code in shapes {
        let insns = disassemble(&code);
        let cfg = ControlFlowGraph::build(&insns);
        // The fastest of three runs, because other work on the machine can stop one for a while.
        let runs = std::array::from_fn::<_, 3, _>(|_| {
            let start = Instant::now();
            runnable_cfg(&insns, &cfg);
            start.elapsed()
        });
        assert!(runs.into_iter().min() < Some(Duration::from_secs(1)));
    }
}
