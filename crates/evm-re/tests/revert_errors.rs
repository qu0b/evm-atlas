//! Custom-error recovery: selectors must be followed from where they are built to the `REVERT` that
//! returns them, and nothing else that looks like a selector may be reported.
//!
//! Hand-assembled programs isolate one memory or control-flow rule each. Every rejection is paired
//! with a near-identical accepted program, so a test cannot pass by recovering nothing.

mod timing;

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::ir::analyze_symbolic;
use evm_re::keccak256_hex;
use std::collections::BTreeSet;
use std::time::Duration;

const SEL: &str = "0xaabbccdd";

const ADD: u8 = 0x01;
const SUB: u8 = 0x03;
const LT: u8 = 0x10;
const GT: u8 = 0x11;
const ISZERO: u8 = 0x15;
const AND: u8 = 0x16;
const OR: u8 = 0x17;
const NOT: u8 = 0x19;
const KECCAK256: u8 = 0x20;
const CALLER: u8 = 0x33;
const CALLDATALOAD: u8 = 0x35;
const CALLDATASIZE: u8 = 0x36;
const CALLDATACOPY: u8 = 0x37;
const RETURNDATASIZE: u8 = 0x3d;
const RETURNDATACOPY: u8 = 0x3e;
const POP: u8 = 0x50;
const MLOAD: u8 = 0x51;
const MSTORE: u8 = 0x52;
const MSTORE8: u8 = 0x53;
const JUMP: u8 = 0x56;
const JUMPI: u8 = 0x57;
const JUMPDEST: u8 = 0x5b;
const MCOPY: u8 = 0x5e;
const DUP1: u8 = 0x80;
const DUP2: u8 = 0x81;
const DUP3: u8 = 0x82;
const SWAP1: u8 = 0x90;
const CALL: u8 = 0xf1;
const RETURN: u8 = 0xf3;
const STATICCALL: u8 = 0xfa;
const REVERT: u8 = 0xfd;

fn errors(code: &[u8]) -> Vec<String> {
    let insns = disassemble(code);
    let cfg = ControlFlowGraph::build(&insns);
    analyze_symbolic(&insns, &cfg).revert_selectors
}

fn selector(signature: &str) -> String {
    keccak256_hex(signature.as_bytes())[..10].to_string()
}

fn concat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// `PUSH32 0xaabbccdd000..0`.
fn left_aligned() -> Vec<u8> {
    let mut code = vec![0x7f, 0xaa, 0xbb, 0xcc, 0xdd];
    code.extend([0; 28]);
    code
}

/// `ptr = mload(0x40); mstore(ptr, SEL << 224)`, leaving `ptr` on the stack. A block before that stores the start of
/// the heap, as in solc's contracts.
fn build_error() -> Vec<u8> {
    let heap = [0x60, 0x80, 0x60, 0x40, MSTORE, JUMPDEST];
    concat(&[
        &heap,
        &[0x60, 0x40, MLOAD],
        &left_aligned(),
        &[DUP2, MSTORE],
    ])
}

/// solc's tail: `[end] -> revert(mload(0x40), end - mload(0x40))`.
const REVERT_TO_END: [u8; 8] = [0x60, 0x40, MLOAD, DUP1, 0x91, SUB, SWAP1, REVERT];

/// `[ptr] -> revert(ptr, 4)` after running `middle`, which must leave the stack as it found it.
fn build_then(middle: &[u8]) -> Vec<u8> {
    concat(&[&build_error(), middle, &[0x60, 4, SWAP1, REVERT]])
}

// ---------------------------------------------------------------------------------------------
// Compiler matrix
// ---------------------------------------------------------------------------------------------

#[test]
fn compiled_contracts_report_exactly_their_errors() {
    let string = "Error(string)";
    let panic = "Panic(uint256)";
    let custom = [
        "Unauthorized()",
        "BelowMinimum(uint256,uint256)",
        "Rejected(address,string,bytes)",
        "BadOrder((address,uint256[],bytes),uint8)",
        "Expired(uint256)",
        "Failed(bytes)",
        "Scratch()",
    ];
    let encoded = [
        "TooLow(uint256,uint256)",
        "Nested(address,bytes)",
        "Named(uint256)",
    ];
    let mut rows = 0;
    for row in include_str!("fixtures/revert_errors/matrix.txt").lines() {
        if row.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = row.split(' ').collect();
        let [contract, solc, mode, runtime] = cols[..] else {
            panic!("malformed matrix row");
        };
        let mut expected = match contract {
            "EncodedProbe" => BTreeSet::from(encoded.map(selector)),
            "ChosenProbe" => BTreeSet::from(["TooMuch(uint256)", "NotAll(uint256)"].map(selector)),
            _ => BTreeSet::from([selector(string)]),
        };
        if contract == "ErrorProbe" {
            expected.extend(custom.map(selector));
        }
        // Here the selector is the result of a function, and the helper that calls it has two callers. That their
        // code only runs after that function is not proven.
        if [contract, solc, mode] == ["EncodedProbe", "0.8.28", "via-ir"] {
            expected.remove(&selector("TooLow(uint256,uint256)"));
        }
        // Checked arithmetic and `Panic` arrived in 0.8. `ChosenProbe` computes nothing, and only code that is not
        // optimized checks the length of what it allocates then.
        let is_checked = contract != "ChosenProbe" || mode == "via-ir";
        if solc.starts_with("0.8.") && is_checked {
            expected.insert(selector(panic));
        }
        let found = errors(&hex::decode(runtime).expect("fixture hex"));
        assert_eq!(
            found,
            expected.into_iter().collect::<Vec<_>>(),
            "{contract} {solc} {mode}"
        );
        rows += 1;
    }
    assert_eq!(rows, 47);
}

// ---------------------------------------------------------------------------------------------
// Following the payload
// ---------------------------------------------------------------------------------------------

#[test]
fn length_is_the_distance_between_two_reads_of_the_free_pointer() {
    // The two `mload(0x40)` are the same pointer as long as nothing overwrites slot 0x40.
    let same = concat(&[&build_error(), &[0x60, 4, ADD], &REVERT_TO_END]);
    assert_eq!(errors(&same), [SEL]);
    // `end == ptr`: an empty revert, whatever the memory holds.
    let empty = concat(&[&build_error(), &REVERT_TO_END]);
    assert!(errors(&empty).is_empty());
    let short = concat(&[&build_error(), &[0x60, 3, ADD], &REVERT_TO_END]);
    assert!(errors(&short).is_empty());
    // The free pointer moved in between, so the revert starts at another object.
    let moved = concat(&[
        &build_error(),
        &[0x60, 4, ADD, DUP1, 0x60, 0x40, MSTORE],
        &REVERT_TO_END,
    ]);
    assert!(errors(&moved).is_empty());
}

#[test]
fn payload_is_followed_through_an_encoder_and_a_shared_tail() {
    // main: build the error; end = encoder(ptr + 4); tail: revert(ptr, end - ptr).
    // encoder(p): mstore(<address>, calldataload(0)); return p + 32.
    let program = |address: &[u8]| {
        let mut code = build_error();
        let tail = code.len() + 9;
        let encoder = tail + 1 + REVERT_TO_END.len();
        code.extend([0x60, 4, ADD, 0x60, tail as u8, SWAP1]);
        code.extend([0x60, encoder as u8, JUMP, JUMPDEST]);
        code.extend(REVERT_TO_END);
        code.extend([JUMPDEST, 0x5f, CALLDATALOAD]);
        code.extend(address);
        code.extend([MSTORE, 0x60, 32, ADD, SWAP1, JUMP]);
        code
    };
    assert_eq!(errors(&program(&[DUP2])), [SEL]);
    // `p - 4` is where the selector is.
    assert!(errors(&program(&[0x60, 4, 0x82, SUB])).is_empty());
}

#[test]
fn constants_hoisted_by_earlier_blocks_are_known() {
    // via-IR keeps 0x40 and the length on the stack across blocks.
    let program = |second_len: u8| {
        let mut code = vec![0x60, 4, 0x60, 0x40, CALLDATASIZE, 0x60, 0, JUMPI];
        // fallthrough: replace the length, then join
        code.extend([SWAP1, POP, 0x60, second_len, SWAP1]);
        code[6] = code.len() as u8;
        code.push(JUMPDEST); // [len, 0x40]
        code.push(MLOAD);
        code.extend(left_aligned());
        code.extend([DUP2, MSTORE, REVERT]);
        code
    };
    assert_eq!(errors(&program(4)), [SEL]);
    // Paths disagree on the length, so it is not a constant of the block.
    assert!(errors(&program(0)).is_empty());
}

#[test]
fn selector_may_be_right_aligned_or_shifted_by_any_amount() {
    // mstore(0, 0xaabbccdd); revert(28, 4)
    let right = [0x63, 0xaa, 0xbb, 0xcc, 0xdd, 0x5f, MSTORE, 0x60, 4];
    assert_eq!(errors(&concat(&[&right, &[0x60, 28, REVERT]])), [SEL]);
    // One byte further in front, the caller gets other four bytes.
    let code = concat(&[&right, &[0x60, 27, REVERT]]);
    assert_eq!(errors(&code), ["0x00aabbcc"]);
    // Any other offset returns only zeros, or bytes that nobody stored.
    for offset in [0, 24, 29, 32] {
        let code = concat(&[&right, &[0x60, offset, REVERT]]);
        assert!(errors(&code).is_empty(), "offset {offset}");
    }
    // solc strips trailing zero bits: 0x461bcd << 229 is Error(string).
    let shifted = [0x62, 0x46, 0x1b, 0xcd, 0x60, 0xe5, 0x1b, 0x5f, MSTORE];
    let code = concat(&[&shifted, &[0x60, 0x44, 0x5f, REVERT]]);
    assert_eq!(errors(&code), ["0x08c379a0"]);
}

#[test]
fn a_word_may_hold_the_selectors_of_a_call_and_of_an_error() {
    // if (!calldatasize()) mstore(8, 0x11223344aabbccdd); revert(at, 4)
    let program = |at: u8| {
        let packed = [0x67, 0x11, 0x22, 0x33, 0x44, 0xaa, 0xbb, 0xcc, 0xdd];
        let store = concat(&[&packed, &[0x60, 8, MSTORE]]);
        let tail = 4 + store.len() as u8;
        let start = [CALLDATASIZE, 0x60, tail, JUMPI];
        concat(&[&start, &store, &[JUMPDEST, 0x60, 4, 0x60, at, REVERT]])
    };
    assert_eq!(errors(&program(0x24)), [SEL]);
    // The caller gets four bytes, whatever lies behind them.
    let returned = [
        (0x20, "0x11223344"),
        (0x22, "0x3344aabb"),
        (0x23, "0x44aabbcc"),
    ];
    for (at, bytes) in returned {
        assert_eq!(errors(&program(at)), [bytes], "offset {at:#x}");
    }
    // Zeros, and ranges that are only written in part.
    for at in [0x1c, 0x25, 0x28, 0x48] {
        assert!(errors(&program(at)).is_empty(), "offset {at:#x}");
    }
}

#[test]
fn a_pointer_that_was_moved_to_memory_is_known_in_later_blocks() {
    // mstore(0x140, 0); then, in another block, build the error at mload(0x140), store an argument
    // at 4, and revert(0, 0x24). `between` runs in the first block.
    let program = |between: &[u8]| {
        let mut code = concat(&[&[0x5f, 0x61, 1, 0x40, MSTORE], between]);
        let next = code.len() + 5;
        code.extend([CALLDATASIZE, 0x60, next as u8, JUMPI, 0, JUMPDEST]);
        code.extend(left_aligned());
        code.extend([0x61, 1, 0x40, MLOAD, MSTORE]);
        code.extend([CALLDATASIZE, 0x60, 4, MSTORE, 0x60, 0x24, 0x5f, REVERT]);
        code
    };
    assert_eq!(errors(&program(&[])), [SEL]);
    let store = |value: u8, at: &[u8]| concat(&[&[0x60, value], at, &[MSTORE]]);
    // An adjacent write keeps the pointer.
    assert_eq!(errors(&program(&store(4, &[0x61, 1, 0x60]))), [SEL]);
    // Another value, an overlapping write, and one to an unknown address do not.
    let unknown = [0x5f, CALLDATALOAD];
    for at in [&[0x61, 1, 0x40][..], &[0x61, 1, 0x21], &unknown] {
        assert!(errors(&program(&store(4, at))).is_empty(), "{at:x?}");
    }
}

#[test]
fn only_a_contract_with_a_heap_has_a_pointer_to_it() {
    // An error in scratch memory, mstore(mload(0x40), calldatasize()), revert(0, 4).
    let program = |prologue: &[u8]| {
        let build = [&[JUMPDEST][..], &left_aligned(), &[0x5f, MSTORE]].concat();
        let write = [CALLDATASIZE, 0x60, 0x40, MLOAD, MSTORE];
        concat(&[prologue, &build, &write, &[0x60, 4, 0x5f, REVERT]])
    };
    let store = |push: &[u8]| concat(&[push, &[0x60, 0x40, MSTORE]]);
    // solc before and since 0.4.22, and via-IR with variables in memory.
    for start in [&[0x60, 0x60][..], &[0x60, 0x80], &[0x61, 1, 0x40]] {
        assert_eq!(errors(&program(&store(start))), [SEL], "{start:x?}");
    }
    // Whoever has a pointer may borrow its place for something else, as long as it is put back.
    let heap = store(&[0x60, 0x80]);
    let borrowed = concat(&[&heap, &store(&[0x5f]), &heap]);
    assert_eq!(errors(&program(&borrowed)), [SEL]);

    // Nothing is stored there, so the address is zero, and the write replaces the error.
    assert!(errors(&program(&[])).is_empty());
    assert!(errors(&program(&[0x60, 0x80, 0x60, 0x20, MSTORE])).is_empty());
    // The same for a variable that is zero, also if it was a constant before that is no start of a heap: one that
    // is too low, or a limit of old Vyper, 2**127 - 1.
    let variable = store(&[0x5f, CALLDATALOAD]);
    assert!(errors(&program(&variable)).is_empty());
    let limit = [&[0x6f, 0x7f][..], &[0xff; 15]].concat();
    for constant in [&[0x5f][..], &[0x60, 0x5f], &[0x62, 1, 0, 0], &limit] {
        let code = program(&concat(&[&store(constant), &variable]));
        assert!(errors(&code).is_empty(), "{constant:x?}");
    }

    // The heap began at 0x60 once, and what is there is not out of its reach then. A constant above 0x80 may be
    // stored after something was allocated, so it does not say that all memory in front of it is out of reach.
    let error_at = |at: u8, start: u8| {
        let build = [&[JUMPDEST][..], &left_aligned(), &[0x60, at, MSTORE]].concat();
        let write = [CALLDATASIZE, 0x60, 0x40, MLOAD, MSTORE];
        let revert = [0x60, 4, 0x60, at, REVERT];
        concat(&[&store(&[0x60, start]), &build, &write, &revert])
    };
    assert_eq!(errors(&error_at(0x60, 0x80)), [SEL]);
    assert!(errors(&error_at(0x60, 0x60)).is_empty());
    assert_eq!(errors(&error_at(0x60, 0xe0)), [SEL]);
    assert!(errors(&error_at(0x80, 0xe0)).is_empty());
}

#[test]
fn a_word_is_no_pointer_without_a_heap() {
    // at = mload(0x40); next = at + 4 + calldataload(0); an error at `at`; mstore(next, 0); revert(at, 4).
    // An unknown length leads further up from a pointer, but the sum of two words can be anything.
    let program = |prologue: &[u8]| {
        let next = [
            0x60,
            0x40,
            MLOAD,
            DUP1,
            0x60,
            4,
            ADD,
            0x5f,
            CALLDATALOAD,
            ADD,
        ];
        let build = concat(&[&left_aligned(), &[DUP3, MSTORE]]);
        let end = [0x5f, SWAP1, MSTORE, 0x60, 4, SWAP1, REVERT];
        concat(&[prologue, &[JUMPDEST], &next, &build, &end])
    };
    assert_eq!(errors(&program(&[0x60, 0x80, 0x60, 0x40, MSTORE])), [SEL]);
    assert!(errors(&program(&[])).is_empty());
}

#[test]
fn variables_in_memory_are_out_of_reach_of_computed_addresses() {
    // mstore(0x40, heap); mstore(0x140, 0); a write; then, in another block, build the error at
    // mload(0x140) and revert(0, 0x24). A second write is in between if `late`.
    let program = |prologue: &[u8], write: &[u8], late: bool| {
        let early: &[u8] = if late { &[] } else { write };
        let mut code = concat(&[prologue, &[0x5f, 0x61, 1, 0x40, MSTORE], early]);
        let next = code.len() + 5;
        code.extend([CALLDATASIZE, 0x60, next as u8, JUMPI, 0, JUMPDEST]);
        code.extend(left_aligned());
        code.extend([0x61, 1, 0x40, MLOAD, MSTORE]);
        code.extend([CALLDATASIZE, 0x60, 4, MSTORE]);
        code.extend_from_slice(if late { write } else { &[] });
        code.extend([0x60, 0x24, 0x61, 1, 0x40, MLOAD, REVERT]);
        code
    };
    // if (calldatasize() < 4), where both ways lead to the next instruction.
    let check = |at: u8| [0x60, 4, CALLDATASIZE, LT, 0x60, at + 7, JUMPI, JUMPDEST];
    let store_heap = |low: u8| [0x61, 1, low, 0x60, 0x40, MSTORE];
    let heap_at = |low: u8| concat(&[&store_heap(low), &check(6)]);
    let unknown = [0x5f, CALLDATALOAD];
    let store = concat(&[&[CALLDATASIZE], &unknown, &[MSTORE]]);
    let copy = concat(&[&[CALLDATASIZE, 0x5f], &unknown, &[CALLDATACOPY]]);
    for write in [&store, &copy] {
        assert_eq!(errors(&program(&heap_at(0x60), write, false)), [SEL]);
        // The heap begins inside or in front of the variable, or there is no heap as in Vyper.
        for low in [0x5f, 0x40, 0x20] {
            let code = program(&heap_at(low), write, false);
            assert!(errors(&code).is_empty(), "heap at 0x1{low:02x}");
        }
        assert!(errors(&program(&[], write, false)).is_empty());
        // The selector itself is in scratch memory, which the write may reach.
        assert!(errors(&program(&heap_at(0x60), write, true)).is_empty());
    }
    // The same with everything in one block: the write is behind the variable and in front of the error.
    let one_block = |prologue: &[u8]| {
        let mut code = concat(&[prologue, &[0x5f, 0x61, 1, 0x40, MSTORE], &store]);
        code.extend(left_aligned());
        code.extend([0x61, 1, 0x40, MLOAD, MSTORE]);
        code.extend([0x60, 4, 0x61, 1, 0x40, MLOAD, REVERT]);
        code
    };
    assert_eq!(errors(&one_block(&heap_at(0x60))), [SEL]);
    assert!(errors(&one_block(&heap_at(0x5f))).is_empty());
    // Old Vyper stores limits at the same address, which are too large for one.
    let limit = concat(&[
        &[0x6f, 0x7f],
        &[0xff; 15],
        &[0x60, 0x40, MSTORE],
        &check(20),
    ]);
    assert!(errors(&program(&limit, &store, false)).is_empty());
    // A function may have stored the pointer behind an array of its own, unless the contract does nothing
    // but ask for a selector then.
    let accepted: [&[u8]; 3] = [
        &[CALLDATASIZE, 0x60, 4, GT, ISZERO, 0x60, 14, JUMPI, JUMPDEST],
        &[0x60, 3, CALLDATASIZE, GT, 0x60, 13, JUMPI, JUMPDEST],
        &[CALLDATASIZE, 0x60, 3, LT, 0x60, 13, JUMPI, JUMPDEST],
    ];
    for question in accepted {
        let prologue = concat(&[&store_heap(0x60), question]);
        let found = errors(&program(&prologue, &store, false));
        assert_eq!(found, [SEL], "{question:02x?}");
    }
    let array = [CALLDATASIZE, 0x60, 0x80, MSTORE];
    let mut other_limit = heap_at(0x60);
    other_limit[7] = 5;
    let mut longer_than = heap_at(0x60);
    longer_than[9] = GT;
    let mut shorter_than = heap_at(0x60);
    shorter_than[7] = 3;
    let mut other_word = heap_at(0x60);
    other_word[8] = 0x5f;
    let mut other_slot = heap_at(0x60);
    other_slot[4] = 0x60;
    let rejected = [
        store_heap(0x60).to_vec(),
        concat(&[&store_heap(0x60), &array, &check(10)]),
        concat(&[&array, &store_heap(0x60), &check(10)]),
        concat(&[
            &[0x60, 0x80, 0x60, 0x40, MSTORE],
            &store_heap(0x60),
            &check(11),
        ]),
        concat(&[
            &store_heap(0x60),
            &[CALLDATASIZE, 0x60, 10, JUMPI, JUMPDEST],
        ]),
        concat(&[
            &store_heap(0x60),
            &[CALLDATASIZE, ISZERO, 0x60, 11, JUMPI, JUMPDEST],
        ]),
        other_limit,
        longer_than,
        shorter_than,
        other_word,
        other_slot,
    ];
    for prologue in rejected {
        let found = errors(&program(&prologue, &store, false));
        assert!(found.is_empty(), "{prologue:02x?}");
    }
    // Literal addresses reach it: a word next to it, one that overlaps, and a copy without a known end.
    let word = |low: u8| [CALLDATASIZE, 0x61, 1, low, MSTORE];
    assert_eq!(errors(&program(&heap_at(0x60), &word(0x20), false)), [SEL]);
    assert!(errors(&program(&heap_at(0x60), &word(0x21), false)).is_empty());
    let open = [CALLDATASIZE, 0x5f, 0x60, 0x80, CALLDATACOPY];
    assert!(errors(&program(&heap_at(0x60), &open, false)).is_empty());
}

#[test]
fn an_address_may_depend_on_a_comparison() {
    const TIMES: u8 = 0x02;
    const XOR: u8 = 0x18;
    const SHL: u8 = 0x1b;
    // mstore(address, 0x11223344aabbccdd); revert(0x1c, len)
    let program = |address: &[u8], len: u8| {
        let packed = [0x67, 0x11, 0x22, 0x33, 0x44, 0xaa, 0xbb, 0xcc, 0xdd];
        concat(&[&packed, address, &[MSTORE, 0x60, len, 0x60, 0x1c, REVERT]])
    };
    let both = ["0x11223344", SEL];
    let shifted = [CALLDATASIZE, ISZERO, 0x60, 2, SHL];
    assert_eq!(errors(&program(&shifted, 4)), both);
    let compared = [CALLDATASIZE, 0x5f, CALLDATALOAD, LT, 0x60, 4, TIMES];
    assert_eq!(errors(&program(&compared, 4)), both);
    let negated = [CALLDATASIZE, ISZERO, ISZERO, 0x60, 2, SHL];
    assert_eq!(errors(&program(&negated, 4)), both);
    // The other store puts no selector there, but zeros or parts of both.
    for shift in [1, 3, 5, 6] {
        let address = [CALLDATASIZE, ISZERO, 0x60, shift, SHL];
        let found = errors(&program(&address, 4));
        assert!(!found.contains(&both[0].to_string()), "shift by {shift}");
        assert!(found.contains(&SEL.to_string()), "shift by {shift}");
    }
    // Any number, and one that depends on two comparisons, of which the tracer follows one.
    let number = [CALLDATASIZE, 0x60, 2, SHL];
    assert!(errors(&program(&number, 4)).is_empty());
    let two = [&shifted[..], &shifted, &[XOR]].concat();
    assert!(errors(&program(&two, 4)).is_empty());
    // More than the selector is returned, and it is no argument of whole words.
    assert_eq!(errors(&program(&shifted, 0x24)), [SEL]);

    // revert(shl(2, iszero(calldatasize())), 4) with the word at 0.
    let mut chosen = vec![0x7f, 0x11, 0x22, 0x33, 0x44, 0xaa, 0xbb, 0xcc, 0xdd];
    chosen.extend([0; 24]);
    chosen.extend([0x5f, MSTORE, 0x60, 4]);
    chosen.extend(shifted);
    chosen.push(REVERT);
    assert_eq!(errors(&chosen), both);
    // The selector itself is chosen: mul(iszero(calldatasize()), 0xaabbccdd), else empty.
    let value = [0x63, 0xaa, 0xbb, 0xcc, 0xdd, CALLDATASIZE, ISZERO, TIMES];
    let value = concat(&[&value, &[0x5f, MSTORE, 0x60, 4, 0x60, 0x1c, REVERT]]);
    assert_eq!(errors(&value), [SEL]);
}

#[test]
fn a_comparison_keeps_its_result_after_a_branch() {
    const SHL: u8 = 0x1b;
    // let errors := 0x11223344aabbccdd; let z := iszero(calldatasize()); if (condition) { return }
    // mstore(shl(2, z), errors); revert(0x1c, 4)
    let program = |condition: &[u8]| {
        let packed = [0x67, 0x11, 0x22, 0x33, 0x44, 0xaa, 0xbb, 0xcc, 0xdd];
        let store = [0x60, 2, SHL, MSTORE];
        let fails = concat(&[&store, &[0x60, 4, 0x60, 0x1c, REVERT]]);
        let start = concat(&[&packed, &[CALLDATASIZE, ISZERO, DUP1], condition]);
        let end = (start.len() + 3 + fails.len()) as u8;
        concat(&[&start, &[0x60, end, JUMPI], &fails, &[JUMPDEST, 0]])
    };
    // Goes on if `z` is 1, or if it is 0.
    assert_eq!(errors(&program(&[ISZERO])), ["0x11223344"]);
    assert_eq!(errors(&program(&[])), [SEL]);
    // The condition is another one, so `z` is open.
    let other = [POP, 0x5f, CALLDATALOAD];
    assert_eq!(errors(&program(&other)), ["0x11223344", SEL]);
}

#[test]
fn a_branch_that_is_never_taken_reverts_with_nothing() {
    // The error is reverted behind the jump, or in front of its target.
    for condition in [0, 1] {
        let revert = [&[0x60, 4, SWAP1, REVERT][..], &[JUMPDEST]].concat();
        let error = concat(&[&build_error(), &[0x60, condition]]);
        let target = (error.len() + 3 + revert.len() - 1) as u8;
        let behind = concat(&[&error, &[0x60, target, JUMPI], &revert]);
        assert_eq!(errors(&behind).len(), usize::from(condition == 0));

        let target = (error.len() + 4) as u8;
        let at_target = concat(&[&error, &[0x60, target, JUMPI, 0x00, JUMPDEST], &revert]);
        assert_eq!(errors(&at_target).len(), usize::from(condition == 1));
    }
}

#[test]
fn arguments_of_unknown_length_follow_the_first_allocation() {
    // mstore(0x40, 0x80), so the free pointer is a known number in the next block, which builds an
    // error there and stores an argument at ptr + `offset` + calldataload(0).
    let program = |offset: u8| {
        let mut code = vec![
            0x60,
            0x80,
            0x60,
            0x40,
            MSTORE,
            CALLDATASIZE,
            0x60,
            0,
            JUMPI,
            0,
        ];
        code[7] = code.len() as u8;
        code.push(JUMPDEST);
        let address = [0x5f, CALLDATALOAD, 0x82, ADD, 0x60, offset, ADD];
        code.extend(build_then(&concat(&[&[0x5f], &address, &[MSTORE]])));
        code
    };
    assert_eq!(errors(&program(4)), [SEL]);
    assert!(errors(&program(0)).is_empty());
}

#[test]
fn forgetting_old_writes_also_forgets_the_memory_before_them() {
    // The first block stores the selector. The second one clears it, or not, and then writes
    // elsewhere until the oldest accesses are forgotten.
    let program = |writes: u8, clear: bool| {
        let mut code = left_aligned();
        code.extend([0x5f, MSTORE, CALLDATASIZE, 0x60, 0, JUMPI, 0]);
        code[37] = code.len() as u8;
        code.push(JUMPDEST);
        if clear {
            code.extend([0x5f, 0x5f, MSTORE]);
        }
        for _ in 0..writes {
            code.extend([0x5f, 0x61, 1, 0x40, MSTORE]);
        }
        code.extend([0x60, 4, 0x5f, REVERT]);
        code
    };
    for writes in [0, 40, 60] {
        assert!(errors(&program(writes, true)).is_empty(), "{writes}");
    }
    assert_eq!(errors(&program(0, false)), [SEL]);
}

/// `[ptr] -> mstore(ptr, op_or(and(mload(ptr), mask), word)); revert(ptr + offset, 36)`, as solc puts a selector
/// before arguments that are already there.
fn splice(mask: [u8; 32], word: [u8; 32], op_or: u8, offset: u8) -> Vec<u8> {
    concat(&[
        &[0x60, 0x40, MLOAD, DUP1, MLOAD, 0x7f],
        &mask,
        &[AND, 0x7f],
        &word,
        &[
            op_or, DUP2, MSTORE, 0x60, offset, ADD, 0x60, 36, SWAP1, REVERT,
        ],
    ])
}

/// `head` and then 28 times `rest`.
fn word_of(head: [u8; 4], rest: u8) -> [u8; 32] {
    let mut word = [rest; 32];
    word[..4].copy_from_slice(&head);
    word
}

#[test]
fn a_selector_may_be_put_into_a_word_that_is_not_known() {
    let sel = [0xaa, 0xbb, 0xcc, 0xdd];
    let (keep_rest, word) = (word_of([0; 4], 0xff), word_of(sel, 0));
    assert_eq!(errors(&splice(keep_rest, word, OR, 0)), [SEL]);

    // One of the four bytes keeps a bit that is not known.
    for byte in 0..4 {
        let mut head = [0; 4];
        head[byte] = 1;
        let code = splice(word_of(head, 0xff), word, OR, 0);
        assert!(errors(&code).is_empty(), "byte {byte}");
    }
    // Other operations carry or borrow into the first bytes, or were not looked at.
    for op in [ADD, SUB, AND] {
        assert!(
            errors(&splice(keep_rest, word, op, 0)).is_empty(),
            "{op:#x}"
        );
    }
    // `(0 | selector) - 1` borrows from the first bytes, and `+ 1` can carry into them.
    for (op, by) in [(ADD, &[0x60, 1][..]), (ADD, &[0x5f, NOT])] {
        let mut code = splice(keep_rest, word, OR, 0);
        let behind_or = code.len() - 9;
        code.splice(behind_or..behind_or, concat(&[by, &[op]]));
        assert!(errors(&code).is_empty(), "{by:02x?}");
    }
    // The reverted bytes start elsewhere.
    for offset in [1, 4, 28] {
        let code = splice(keep_rest, word, OR, offset);
        assert!(errors(&code).is_empty(), "offset {offset}");
    }
    // Text or a number, of which the first four bytes mean nothing.
    assert!(errors(&splice(keep_rest, word_of(sel, 0x20), OR, 0)).is_empty());
    // Nothing is put there.
    assert!(errors(&splice(keep_rest, [0; 32], OR, 0)).is_empty());
}

#[test]
fn a_hash_becomes_a_selector_where_it_is_masked() {
    // [hash, helper] jump to `mstore(0, and(hash, mask)); revert(0, 36)`.
    let program = |mask: [u8; 32]| {
        let hash = word_of([0xaa, 0xbb, 0xcc, 0xdd], 0x37);
        let start = concat(&[&[0x7f], &hash, &[0x60, 36, JUMP, JUMPDEST, 0x7f], &mask]);
        concat(&[&start, &[AND, 0x5f, MSTORE, 0x60, 36, 0x5f, REVERT]])
    };
    assert_eq!(errors(&program(word_of([0xff; 4], 0))), [SEL]);
    // All of the hash is other data than an error.
    assert!(errors(&program([0xff; 32])).is_empty());
}

#[test]
fn a_signature_in_memory_is_hashed() {
    let name = b"Named(uint256)";
    let text = |word: &[u8], at: u8| concat(&[&[0x7f], word, &[0x60, at, MSTORE]]);
    let mut first = [0; 32];
    first[..name.len()].copy_from_slice(name);
    // `between; mstore(0, and(keccak256(0x80, len), mask)); revert(0, 4)`
    let program = |text: &[u8], between: &[u8], len: &[u8]| {
        let hash = concat(&[len, &[0x60, 0x80, KECCAK256, 0x7f], &word_of([0xff; 4], 0)]);
        let tail = [AND, 0x5f, MSTORE, 0x60, 4, 0x5f, REVERT];
        concat(&[text, between, &hash, &tail])
    };
    let len = name.len() as u8;
    let known = text(&first, 0x80);
    assert_eq!(
        errors(&program(&known, &[], &[0x60, len])),
        [selector("Named(uint256)")]
    );

    // A signature that takes more than one word.
    let long = "LongerThanOneWord(uint256,uint256,address)";
    let mut words = [0; 64];
    words[..long.len()].copy_from_slice(long.as_bytes());
    let both = concat(&[&text(&words[..32], 0x80), &text(&words[32..], 0xa0)]);
    let long_len = [0x60, long.len() as u8];
    assert_eq!(errors(&program(&both, &[], &long_len)), [selector(long)]);
    // Its second word is missing.
    assert!(errors(&program(&text(&words[..32], 0x80), &[], &long_len)).is_empty());

    // The signature is the end of a word, or the part of it that is hashed is.
    let mut late = [b'x'; 32];
    late[32 - name.len()..].copy_from_slice(name);
    let late = text(&late, 0x80 - (32 - len));
    assert_eq!(
        errors(&program(&late, &[], &[0x60, len])),
        [selector("Named(uint256)")]
    );

    // One character is overwritten with an unknown one, or the byte behind the last.
    let store8 = |at: u8| [0x5f, CALLDATALOAD, 0x60, at, MSTORE8];
    assert!(errors(&program(&known, &store8(0x80 + len - 1), &[0x60, len])).is_empty());
    // The length is not known, or is longer than any signature.
    assert!(errors(&program(&known, &[], &[CALLDATASIZE])).is_empty());
    assert!(errors(&program(&known, &[], &[0x61, 0xff, 0xff])).is_empty());
    assert!(errors(&program(&known, &[], &[0x7f; 33])).is_empty());
}

/// Two callers of a function that builds an error and returns the pointer to it. The first caller runs
/// `first` on `[ptr]`, the second one always stops.
fn built_by_a_shared_function(first: &[u8]) -> Vec<u8> {
    let second = 4 + 6 + 1 + first.len() as u8;
    let function = second + 8 + 2;
    let mut code = vec![CALLDATASIZE, 0x60, second, JUMPI];
    code.extend([0x60, 10, 0x60, function, JUMP, 0x00, JUMPDEST]);
    code.extend(first);
    code.extend([JUMPDEST, 0x60, second + 6, 0x60, function, JUMP]);
    code.extend([JUMPDEST, 0x00, 0x00, 0x00, JUMPDEST]);
    code.extend(build_error());
    code.extend([SWAP1, JUMP]);
    code
}

#[test]
fn an_error_is_followed_to_every_caller() {
    let reverts = built_by_a_shared_function(&[0x60, 4, SWAP1, REVERT]);
    assert_eq!(errors(&reverts), [SEL]);
    // No caller reverts with it.
    let returns = built_by_a_shared_function(&[0x60, 4, SWAP1, RETURN]);
    assert!(errors(&returns).is_empty());
    let other_data = built_by_a_shared_function(&[0x60, 4, 0x5f, REVERT]);
    assert!(errors(&other_data).is_empty());
}

#[test]
fn arguments_may_be_encoded_before_the_selector_is_known() {
    // ptr = mload(0x40); mstore(ptr + first, calldatasize()); end = ptr + first + 32; and in the next
    // block mstore(ptr, SEL << 224); revert(ptr, end - ptr).
    let heap = [0x60, 0x80, 0x60, 0x40, MSTORE, JUMPDEST];
    let program = |start: &[u8]| {
        let start = concat(&[&heap, start]);
        let next = start.len() as u8 + 3;
        let store = concat(&[&[0x60, 0x40, MLOAD], &left_aligned(), &[DUP2, MSTORE]]);
        let tail = [DUP1, 0x91, SUB, SWAP1, REVERT];
        concat(&[&start, &[0x60, next, JUMP, JUMPDEST], &store, &tail])
    };
    let encode = |first: u8| {
        let at = [0x60, 0x40, MLOAD, 0x60, first, ADD];
        concat(&[&at, &[CALLDATASIZE, DUP2, MSTORE, 0x60, 0x20, ADD]])
    };
    assert_eq!(errors(&program(&encode(4))), [SEL]);
    // `end` may be `ptr`.
    assert!(errors(&program(&[CALLDATASIZE])).is_empty());
}

// ---------------------------------------------------------------------------------------------
// Memory that no longer holds the selector
// ---------------------------------------------------------------------------------------------

#[test]
fn overlapping_writes_drop_the_selector_and_adjacent_ones_do_not() {
    let store_at = |offset: u8, op: u8| {
        // op(ptr + offset, 0)
        build_then(&[0x5f, 0x60, offset, 0x82, ADD, op])
    };
    assert_eq!(errors(&build_then(&[])), [SEL]);
    assert_eq!(errors(&store_at(4, MSTORE)), [SEL]);
    assert!(errors(&store_at(3, MSTORE)).is_empty());
    assert!(errors(&store_at(0, MSTORE)).is_empty());
    assert_eq!(errors(&store_at(4, MSTORE8)), [SEL]);
    assert!(errors(&store_at(3, MSTORE8)).is_empty());

    for op in [CALLDATACOPY, RETURNDATACOPY, MCOPY] {
        // op(ptr + offset, 0, len)
        let copy = |offset: u8, len: &[u8]| {
            build_then(&concat(&[len, &[0x5f, 0x60, offset, 0x83, ADD, op]]))
        };
        assert_eq!(errors(&copy(4, &[CALLDATASIZE])), [SEL], "{op:#x}");
        assert!(errors(&copy(0, &[CALLDATASIZE])).is_empty(), "{op:#x}");
        assert_eq!(errors(&copy(0, &[0x5f])), [SEL], "{op:#x} of nothing");
        assert!(errors(&copy(0, &[0x60, 1])).is_empty(), "{op:#x}");
    }
}

/// An error at `ptr`, `mstore(ptr + distance + f(calldataload(4)), caller())`, and `revert(ptr, 4)`. The error survives in
/// every run if `f` cannot be less than `4 - distance`.
#[test]
fn an_index_may_be_negative() {
    let reported = |distance: u8, f: &[u8]| {
        let write = [
            &[CALLER, 0x60, 0x04, CALLDATALOAD],
            f,
            &[DUP3, ADD, 0x60, distance, ADD, MSTORE],
        ];
        let code = concat(&[
            &build_error(),
            &concat(&write),
            &[0x60, 0x04, SWAP1, REVERT],
        ]);
        errors(&code) == [SEL]
    };
    let minus_32 = [0x60, 0x20, SWAP1, SUB];
    let plus_word = concat(&[&minus_32, &[0x60, 0x24, CALLDATALOAD, ADD]]);
    // `(ptr + index) - ptr`
    let there_and_back = [DUP3, ADD, DUP3, SWAP1, SUB];

    assert!(reported(0x04, &[]));
    assert!(!reported(0x03, &[]));
    assert!(reported(0x04, &there_and_back));
    for f in [
        minus_32.to_vec(),
        plus_word,
        concat(&[&minus_32, &there_and_back]),
        concat(&[&there_and_back, &minus_32]),
    ] {
        assert!(reported(0x24, &f), "{f:02x?}");
        assert!(!reported(0x23, &f), "{f:02x?}");
    }
    // `0 - index` and `not(index)` have no lower bound, but `64 - index` is what is left of 64 bytes.
    assert!(!reported(0x7f, &[0x5f, SUB]));
    assert!(!reported(0x7f, &[NOT]));
    assert!(reported(0x04, &[0x60, 0x40, SUB]));
}

/// The same error is returned with a length that can be paid for, and with one that always runs out of gas.
#[test]
fn nobody_pays_for_an_endless_error() {
    let revert = |len: &[u8]| concat(&[&build_error(), len, &[SWAP1, REVERT]]);
    assert_eq!(errors(&revert(&[0x61, 0x10, 0x00])), [SEL]);
    let long: [&[u8]; 3] = [
        &[0x65, 0x01, 0, 0, 0, 0, 0],
        &[0x5f, NOT],
        &[0x60, 0x01, 0x5f, SUB],
    ];
    for len in long {
        assert!(errors(&revert(len)).is_empty(), "{len:02x?}");
    }
}

#[test]
fn writes_through_unrelated_pointers_may_alias() {
    // mstore(calldataload(0), 0) could hit the payload; scratch space and the free pointer cannot.
    let unknown = build_then(&[0x5f, 0x5f, CALLDATALOAD, MSTORE]);
    assert!(errors(&unknown).is_empty());
    for slot in [0x00, 0x20, 0x40, 0x60] {
        let code = build_then(&[0x5f, 0x60, slot, MSTORE]);
        assert_eq!(errors(&code), [SEL], "slot {slot:#x}");
    }
    // 0x61 + 32 reaches into the heap.
    assert!(errors(&build_then(&[0x5f, 0x60, 0x61, MSTORE])).is_empty());
    // An index added to the pointer only moves it up: `mstore(ptr + 4 + i, 0)` is past the selector
    // and `mstore(ptr + i, 0)` might not be.
    let indexed = |offset: u8| {
        let address = [0x5f, CALLDATALOAD, 0x82, ADD, 0x60, offset, ADD];
        build_then(&concat(&[&[0x5f], &address, &[MSTORE]]))
    };
    assert_eq!(errors(&indexed(4)), [SEL]);
    assert!(errors(&indexed(0)).is_empty());
}

#[test]
fn call_selectors_are_not_errors() {
    // The callee's return data overwrites the call data it was sent from.
    let call = |op: u8, out_len: u8| {
        let mut args = vec![0x60, out_len, 0x81, 0x60, 4, 0x83];
        if op == CALL {
            args.push(0x5f); // value
        }
        args.extend([0x5f, 0x5a, op, POP]);
        build_then(&args)
    };
    for op in [CALL, STATICCALL] {
        assert!(errors(&call(op, 32)).is_empty(), "{op:#x}");
        assert_eq!(errors(&call(op, 0)), [SEL], "{op:#x} without output");
    }
    // Bubbling: returndatacopy(ptr, 0, returndatasize()); revert(ptr, returndatasize()).
    let bubble = concat(&[
        &build_error(),
        &[RETURNDATASIZE, 0x5f, 0x82, RETURNDATACOPY],
        &[RETURNDATASIZE, SWAP1, REVERT],
    ]);
    assert!(errors(&bubble).is_empty());
    // An unknown length alone may be zero.
    let unknown_length = concat(&[&build_error(), &[RETURNDATASIZE, SWAP1, REVERT]]);
    assert!(errors(&unknown_length).is_empty());
    // Returned, not reverted with.
    let returned = concat(&[&build_error(), &[0x60, 4, SWAP1, RETURN]]);
    assert!(errors(&returned).is_empty());
}

// ---------------------------------------------------------------------------------------------
// Robustness
// ---------------------------------------------------------------------------------------------

#[test]
fn malformed_and_random_programs_are_deterministic_and_do_not_panic() {
    // Every opcode with a selector in flight, on otherwise empty and on deep, extreme stacks.
    let extreme = [vec![0x7f], vec![0xff; 32]].concat();
    let min_offset = [vec![0x67, 0x80], vec![0; 7]].concat();
    for op in 0..=u8::MAX {
        for filler in [&[][..], &extreme, &min_offset] {
            let mut code = build_error();
            for _ in 0..8 {
                code.extend(filler);
            }
            code.extend([op, op, ADD, SUB, OR, AND, MSTORE, MLOAD, REVERT]);
            for len in (code.len() - 11)..=code.len() {
                let _ = errors(&code[..len]);
            }
        }
    }
    let ops = [
        ADD,
        SUB,
        AND,
        OR,
        MLOAD,
        MSTORE,
        MSTORE8,
        DUP1,
        DUP2,
        SWAP1,
        POP,
        MCOPY,
        JUMP,
        JUMPI,
        JUMPDEST,
        CALL,
        CALLDATASIZE,
        REVERT,
        0x8f,
        0x9f,
        0x5f,
        0x60,
        0x63,
        0x7f,
        0x1b,
        0x19,
    ];
    let mut x = 0x2545_f491_4f6c_dd1d_u64;
    for _ in 0..300 {
        let mut code = Vec::new();
        while code.len() < 400 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            code.push(ops[(x >> 32) as usize % ops.len()]);
        }
        assert_eq!(errors(&code), errors(&code));
    }
}

#[test]
fn hostile_programs_stay_within_the_budget() {
    let limit = Duration::from_secs(4);
    let timed = |name: &str, code: &[u8]| {
        assert!(code.len() <= 24_576, "{name}");
        let (_, elapsed) = timing::timed(|| errors(code));
        assert!(elapsed < limit, "{name} took {elapsed:?}");
    };

    // Every block keeps a selector alive and forks into a long shared body full of memory traffic.
    let mut fan_in = Vec::new();
    while fan_in.len() < 8_000 {
        fan_in.extend([JUMPDEST, 0x63, 0xaa, 0xbb, 0xcc, 0xdd, CALLDATASIZE]);
        fan_in.extend([0x61, 0x1f, 0x4a, JUMPI]);
    }
    fan_in.truncate(8_008);
    fan_in.resize(8_010, POP);
    fan_in.push(JUMPDEST);
    while fan_in.len() < 24_560 {
        fan_in.extend([0x60, 0x40, MLOAD, CALLDATASIZE, ADD, DUP1, MSTORE]);
    }
    timed("fan-in", &fan_in);

    // The same with 600 hashes of 128 bytes that are known, each of which takes as long as many other instructions.
    let mut hashes = fan_in[..8_011].to_vec();
    for at in [0, 0x20, 0x40, 0x60] {
        hashes.extend([0x60, 0x01, 0x60, at, MSTORE]);
    }
    hashes.extend([0x60, 0x80, 0x5f, KECCAK256, POP].repeat(600));
    timed("hashes", &hashes);

    // A diamond chain with one selector alive: 2^n paths.
    let mut diamonds = build_error();
    while diamonds.len() < 24_560 {
        let next = diamonds.len() + 6;
        diamonds.extend([
            CALLDATASIZE,
            0x61,
            (next >> 8) as u8,
            next as u8,
            JUMPI,
            0x5b,
        ]);
        diamonds.push(JUMPDEST);
    }
    timed("diamonds", &diamonds);

    // An endless loop that allocates.
    let mut endless = vec![JUMPDEST];
    endless.extend(build_error());
    endless.extend([0x60, 0x40, MSTORE, 0x5f, JUMP]);
    timed("loop", &endless);
}
