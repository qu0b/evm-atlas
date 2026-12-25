//! Custom-error recovery: selectors must be followed from where they are built to the `REVERT` that
//! returns them, and nothing else that looks like a selector may be reported.
//!
//! Hand-assembled programs isolate one memory or control-flow rule each. Every rejection is paired
//! with a near-identical accepted program, so a test cannot pass by recovering nothing.

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::ir::analyze_symbolic;
use evm_re::keccak256_hex;
use std::collections::BTreeSet;
use std::time::{Duration, Instant};

const SEL: &str = "0xaabbccdd";

const ADD: u8 = 0x01;
const SUB: u8 = 0x03;
const AND: u8 = 0x16;
const OR: u8 = 0x17;
const KECCAK256: u8 = 0x20;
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

/// `ptr = mload(0x40); mstore(ptr, SEL << 224)`, leaving `ptr` on the stack.
fn build_error() -> Vec<u8> {
    concat(&[&[0x60, 0x40, MLOAD], &left_aligned(), &[DUP2, MSTORE]])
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
            _ => BTreeSet::from([selector(string)]),
        };
        if contract == "ErrorProbe" {
            expected.extend(custom.map(selector));
        }
        // Checked arithmetic and `Panic` arrived in 0.8.
        if solc.starts_with("0.8.") {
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
    assert_eq!(rows, 39);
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
    // Any other offset returns bytes that are not the selector.
    for offset in [0, 24, 27, 29, 32] {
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
    // The call's selector, and ranges that hold neither of the two.
    for at in [0x1c, 0x20, 0x22, 0x23, 0x25, 0x28, 0x48] {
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

/// `[ptr] -> mstore(ptr, op_or(and(mload(ptr), mask), word)); revert(ptr, 4)`, as solc puts a selector
/// before arguments that are already there.
fn splice(mask: [u8; 32], word: [u8; 32], op_or: u8, offset: u8) -> Vec<u8> {
    concat(&[
        &[0x60, 0x40, MLOAD, DUP1, MLOAD, 0x7f],
        &mask,
        &[AND, 0x7f],
        &word,
        &[
            op_or, DUP2, MSTORE, 0x60, offset, ADD, 0x60, 4, SWAP1, REVERT,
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
    // [hash, helper] jump to `mstore(0, and(hash, mask)); revert(0, 4)`.
    let program = |mask: [u8; 32]| {
        let hash = word_of([0xaa, 0xbb, 0xcc, 0xdd], 0x37);
        let start = concat(&[&[0x7f], &hash, &[0x60, 36, JUMP, JUMPDEST, 0x7f], &mask]);
        concat(&[&start, &[AND, 0x5f, MSTORE, 0x60, 4, 0x5f, REVERT]])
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
    let program = |start: &[u8]| {
        let next = start.len() as u8 + 3;
        let store = concat(&[&[0x60, 0x40, MLOAD], &left_aligned(), &[DUP2, MSTORE]]);
        let tail = [DUP1, 0x91, SUB, SWAP1, REVERT];
        concat(&[start, &[0x60, next, JUMP, JUMPDEST], &store, &tail])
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
        let started = Instant::now();
        let _ = errors(code);
        let elapsed = started.elapsed();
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
