//! Storage recovery: every access must be attributed to the slot its variable is declared at, across
//! helper functions and precomputed hashes, and nothing else may be reported.
//!
//! Hand-assembled programs isolate one rule each. Rejections are paired with a near-identical
//! accepted program, so a test cannot pass by recovering nothing.

mod timing;

use evm_re::analyze_bytecode;
use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::ir::{StorageAccessKind, SymbolicSummary, analyze_symbolic};
use evm_re::keccak256_hex;
use std::time::Duration;

const ADD: u8 = 0x01;
const MUL: u8 = 0x02;
const KECCAK256: u8 = 0x20;
const CALLER: u8 = 0x33;
const CALLDATALOAD: u8 = 0x35;
const CALLDATASIZE: u8 = 0x36;
const CALLDATACOPY: u8 = 0x37;
const CODECOPY: u8 = 0x39;
const POP: u8 = 0x50;
const MLOAD: u8 = 0x51;
const MSTORE: u8 = 0x52;
const SLOAD: u8 = 0x54;
const SSTORE: u8 = 0x55;
const JUMP: u8 = 0x56;
const JUMPI: u8 = 0x57;
const SUB: u8 = 0x03;
const EQ: u8 = 0x14;
const XOR: u8 = 0x18;
const LT: u8 = 0x10;
const GT: u8 = 0x11;
const ISZERO: u8 = 0x15;
const DIV: u8 = 0x04;
const SHR: u8 = 0x1c;
const SHL: u8 = 0x1b;
const AND: u8 = 0x16;
const OR: u8 = 0x17;
const NOT: u8 = 0x19;
const PUSH2: u8 = 0x61;
const DUP1: u8 = 0x80;
const DUP2: u8 = 0x81;
const DUP3: u8 = 0x82;
const JUMPDEST: u8 = 0x5b;
const PUSH0: u8 = 0x5f;
const PUSH1: u8 = 0x60;
const SWAP1: u8 = 0x90;
const SWAP2: u8 = 0x91;
const STOP: u8 = 0x00;
const RETURN: u8 = 0xf3;
const REVERT: u8 = 0xfd;
const INVALID: u8 = 0xfe;

const MATRIX: &str = include_str!("fixtures/storage/matrix.txt");
const NAMESPACE: &str = "0xb62e3887474a864943bf500f10890efc53525fb1b32e9a798f01952f9752a8";

fn analyze(code: &[u8]) -> SymbolicSummary {
    let insns = disassemble(code);
    let cfg = ControlFlowGraph::build(&insns);
    analyze_symbolic(&insns, &cfg)
}

/// Sorted accesses as `<slot> <r|w|rw>`, with mappings written as `map <slot> ..`.
fn storage(code: &[u8]) -> Vec<String> {
    let slots = analyze(code).storage_slots.into_iter().map(|s| {
        let access = match s.access {
            StorageAccessKind::Read => "r",
            StorageAccessKind::Write => "w",
            StorageAccessKind::ReadWrite => "rw",
        };
        let prefix = if s.is_mapping { "map " } else { "" };
        format!("{prefix}{} {access}", s.slot)
    });
    sorted(slots.collect())
}

fn sorted(mut items: Vec<String>) -> Vec<String> {
    items.sort();
    items
}

fn concat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn word(v: u8) -> [u8; 32] {
    let mut w = [0; 32];
    w[31] = v;
    w
}

fn keccak(words: &[[u8; 32]]) -> [u8; 32] {
    let digest = keccak256_hex(&words.concat());
    let bytes = hex::decode(&digest[2..]).expect("hex digest");
    bytes.try_into().expect("32 bytes")
}

fn push32(w: [u8; 32]) -> Vec<u8> {
    concat(&[&[0x7f], &w])
}

/// `mstore(0, <first>); mstore(0x20, <second>); keccak256(0, 0x40)`.
fn hash_pair(first: &[u8], second: &[u8]) -> Vec<u8> {
    let store_second = [PUSH1, 0x20, MSTORE, PUSH1, 0x40, PUSH1, 0, KECCAK256];
    concat(&[first, &[PUSH1, 0, MSTORE], second, &store_second])
}

const READ: [u8; 3] = [SLOAD, POP, STOP];

// ---------------------------------------------------------------------------------------------
// Compiler matrix
// ---------------------------------------------------------------------------------------------

#[test]
fn compiled_contracts_report_exactly_their_layout() {
    let namespaced = [
        "0x0 w".to_string(),
        format!("{NAMESPACE}02 rw"),
        format!("map {NAMESPACE}00 rw"),
        format!("map {NAMESPACE}01 r"),
    ];
    let mut rows = 0;
    for row in MATRIX.lines().filter(|row| !row.starts_with('#')) {
        let cols: Vec<&str> = row.split(' ').collect();
        let [contract, version, mode, runtime] = cols[..] else {
            panic!("malformed matrix row");
        };
        // Unoptimized via-IR merges every write into the old word, so it reads the slot first.
        let written = if mode == "via-ir" { " rw" } else { " w" };
        let expected: Vec<String> = match contract {
            "StorageProbe" => [
                "0x0 rw",
                "0x1 w",
                "map 0x2 rw",
                "map 0x3 rw",
                "map 0x4 rw",
                "0x5 r",
                "0x6 rw",
                "map 0x7 rw",
                "0x8 rw",
                "map 0x9 rw",
                "0xa rw",
                "map 0xb rw",
            ]
            .map(String::from)
            .to_vec(),
            "StringKeyProbe" => [
                "0x0 r",
                "map 0x1 rw",
                "map 0x2 w",
                "map 0x3 rw",
                "map 0x4 r",
                "map 0x5 r",
            ]
            .map(String::from)
            .to_vec(),
            "SharedTailProbe" => {
                let used =
                    |slot: &u8| format!("map {slot:#x} {}", if *slot < 6 { "rw" } else { "w" });
                [1, 2, 3, 4, 5, 6, 7, 0xa].iter().map(used).collect()
            }
            "VyperProbe" => ["0x0 rw", "0x1 w", "map 0x2 rw", "map 0x3 rw", "map 0x4 r"]
                .map(String::from)
                .to_vec(),
            "VyperRoleProbe" => ["0x0 w", "map 0x1 rw", "map 0x2 r"]
                .map(String::from)
                .to_vec(),
            // Besides the first slot of every array: the elements that the first iterations of `sum`
            // read (0x1, 0x2), and the second member of a point (0x7).
            "ArrayProbe" => [
                "0x0 rw",
                "0x1 r",
                "0x2 r",
                "0x5 w",
                "0x6 rw",
                "0x7 rw",
                "0xc rw",
                "0xe r",
                "0x10 r",
                "map 0x16 r",
                "0x17 w",
                "0x3ff r",
            ]
            .map(String::from)
            .to_vec(),
            "VyperArrayProbe" => {
                // Two variables behind an array of 10^29 items at slot 30.
                let behind = |n: u128| format!("0x{:064x}", 10u128.pow(29) + 30 + n);
                let small = [
                    "0x0 w", "0x1 rw", "0x6 r", "0x7 r", "0x11 r", "0x13 r", "0x1e w",
                ];
                let mut slots = small.map(String::from).to_vec();
                slots.push(format!("{} w", behind(0)));
                slots.push(format!("map {} rw", behind(1)));
                slots
            }
            "ConstantKeyProbe" | "VyperConstantKeyProbe" => [
                "0x0 w",
                "map 0x2 w",
                "map 0x3 w",
                "map 0x4 r",
                "map 0x5 w",
                "map 0x6 w",
            ]
            .map(String::from)
            .to_vec(),
            // The items and the mapping of a set in the first element, then the same with the elements hashed.
            "NarrowIndexProbe" => ["0x2 rw", "map 0x3 rw"].map(String::from).to_vec(),
            "NarrowLongIndexProbe" => vec!["0x1 rw".to_string()],
            "ShrinkingProbe" => vec!["0x0 rw".to_string()],
            "NamespaceProbe" => namespaced.to_vec(),
            other => panic!("unknown contract {other}"),
        };
        let code = hex::decode(runtime).expect("fixture hex");
        let label = format!("{contract} {version} {mode}");
        let expected = expected.iter().map(|e| e.replace(" w", written));
        assert_eq!(storage(&code), sorted(expected.collect()), "{label}");
        let namespaces = analyze(&code).erc7201_slots;
        if contract == "NamespaceProbe" {
            assert_eq!(namespaces, [format!("{NAMESPACE}00")], "{label}");
        } else {
            assert!(namespaces.is_empty(), "{label}");
        }
        rows += 1;
    }
    assert_eq!(rows, 110);
}

// ---------------------------------------------------------------------------------------------
// Hashed addresses
// ---------------------------------------------------------------------------------------------

#[test]
fn a_shared_helper_hashes_the_slot_of_each_caller() {
    // helper(slot, ret): hash caller() . slot, then return the storage address.
    let helper = 0x20;
    let call = |slot: u8, ret: u8| [PUSH1, ret, PUSH1, slot, PUSH1, helper, JUMP, JUMPDEST];
    let mut code = concat(&[
        &call(3, 7),
        &[SLOAD, POP],
        &call(4, 17),
        &[PUSH1, 1, SWAP1, SSTORE],
    ]);
    code.push(STOP);
    code.resize(usize::from(helper), STOP);
    code.push(JUMPDEST);
    // [ret, slot] -> mstore(0x20, slot); mstore(0, caller())
    code.extend([PUSH1, 0x20, MSTORE, CALLER, PUSH1, 0, MSTORE]);
    code.extend([PUSH1, 0x40, PUSH1, 0, KECCAK256, SWAP1, JUMP]);
    assert_eq!(storage(&code), ["map 0x3 r", "map 0x4 w"]);
}

#[test]
fn a_constant_key_is_not_a_declared_slot() {
    let unknown = [PUSH1, 4, CALLDATALOAD];
    let key = push32(keccak(&[word(1)]));
    // Solidity `m[KEY]` through a storage pointer that is not known.
    let solidity = concat(&[&hash_pair(&key, &unknown), &READ]);
    assert!(storage(&solidity).is_empty());
    // Vyper hashes the slot first, and numbers its variables.
    let vyper = concat(&[&hash_pair(&[PUSH1, 3], &unknown), &READ]);
    assert_eq!(storage(&vyper), ["map 0x3 r"]);
    // With both words known, the second one is the slot.
    let both = concat(&[&hash_pair(&key, &[PUSH1, 3]), &READ]);
    assert_eq!(storage(&both), ["map 0x3 r"]);
    let long_key = hash_pair(&[PUSH1, 3], &key);
    assert_eq!(storage(&concat(&[&long_key, &READ])), ["map 0x3 r"]);
}

/// `hash(<first> . <second>)`, used as an address.
fn read_pair(first: &[u8], second: &[u8]) -> Vec<u8> {
    concat(&[&hash_pair(first, second), &[SLOAD, POP]])
}

#[test]
fn the_other_mappings_tell_a_slot_from_a_short_constant_key() {
    let (two, one, four) = ([PUSH1, 2], [PUSH1, 1], [PUSH1, 4]);
    let ambiguous = read_pair(&two, &one);
    let slot_first = read_pair(&four, &[CALLER]);
    let key_first = read_pair(&[CALLER], &four);
    // The order may be shown before or after the hash that needs it.
    assert_eq!(
        storage(&concat(&[&ambiguous, &slot_first])),
        ["map 0x2 r", "map 0x4 r"]
    );
    assert_eq!(
        storage(&concat(&[&slot_first, &ambiguous])),
        ["map 0x2 r", "map 0x4 r"]
    );
    assert_eq!(
        storage(&concat(&[&ambiguous, &key_first])),
        ["map 0x1 r", "map 0x4 r"]
    );
    // A long constant is a key just like an unknown word.
    let long = push32(keccak(&[word(9)]));
    assert_eq!(
        storage(&concat(&[&ambiguous, &read_pair(&four, &long)])),
        ["map 0x2 r", "map 0x4 r"]
    );
    // Without any evidence it is the order of Solidity.
    assert_eq!(storage(&ambiguous), ["map 0x1 r"]);
    // With a contradiction too, because Solidity also hashes constant keys next to unknown slots. Then
    // 4 is such a key.
    let both = concat(&[&ambiguous, &slot_first, &read_pair(&[CALLER], &[PUSH1, 5])]);
    assert_eq!(storage(&both), ["map 0x1 r", "map 0x5 r"]);
}

#[test]
fn a_nested_mapping_with_constant_keys_shows_no_order() {
    // Vyper's m2[7][1] and Solidity's m1[address of m7[2]]
    let nested = read_pair(&hash_pair(&[PUSH1, 2], &[PUSH1, 7]), &[PUSH1, 1]);
    assert_eq!(storage(&nested), ["map 0x1 r"]);
    let slot_first = read_pair(&[PUSH1, 4], &[CALLER]);
    let slots = storage(&concat(&[&nested, &slot_first]));
    assert_eq!(slots, ["map 0x2 r", "map 0x4 r"]);
}

#[test]
fn a_hash_that_is_not_an_address_shows_no_order() {
    // `keccak256(abi.encode(4, msg.sender))` in Solidity
    let commitment = concat(&[&hash_pair(&[PUSH1, 4], &[CALLER]), &[POP]]);
    let ambiguous = read_pair(&[PUSH1, 2], &[PUSH1, 1]);
    assert_eq!(storage(&concat(&[&commitment, &ambiguous])), ["map 0x1 r"]);
    // Loading from it makes the difference.
    let used = read_pair(&[PUSH1, 4], &[CALLER]);
    let slots = storage(&concat(&[&used, &ambiguous]));
    assert_eq!(slots, ["map 0x2 r", "map 0x4 r"]);
}

/// `hash(<first> . <second>)` in memory at 0x80, with the instructions that push length and offset.
fn read_encoded(first: &[u8], second: &[u8], length_and_offset: &[u8]) -> Vec<u8> {
    concat(&[
        &[PUSH1, 0x80, PUSH1, 0x40, MSTORE],
        &concat(&[first, &[PUSH1, 0x80, MSTORE]]),
        &concat(&[second, &[PUSH1, 0xa0, MSTORE]]),
        length_and_offset,
        &[KECCAK256, SLOAD, POP],
    ])
}

#[test]
fn a_hash_of_encoded_data_is_no_vyper_mapping() {
    // Behind the offset 0x20, `abi.encode` puts the length of a string or an array. If that is 0, 64
    // bytes are hashed, at the pointer to free memory.
    let (offset, length) = ([PUSH1, 0x20], [PUSH1, 4, CALLDATALOAD]);
    let literals = [PUSH1, 0x40, PUSH1, 0x80];
    let not_literals: [&[u8]; 3] = [
        &[PUSH1, 0x40, PUSH1, 0x40, MLOAD],
        &[PUSH1, 0x40, PUSH1, 0x80, SWAP1, SWAP1],
        &[
            PUSH1, 0x80, PUSH1, 0x40, DUP1, SWAP2, POP, SWAP1, POP, PUSH1, 0x80,
        ],
    ];
    // Vyper pushes both, whatever the address.
    let vyper = read_encoded(&offset, &length, &literals);
    assert_eq!(storage(&vyper), ["map 0x20 r"]);
    let ambiguous = read_pair(&[PUSH1, 2], &[PUSH1, 1]);
    assert_eq!(
        storage(&concat(&[&vyper, &ambiguous])),
        ["map 0x2 r", "map 0x20 r"]
    );
    let at_zero = [
        &[PUSH1, 0x20, PUSH0, MSTORE, PUSH1, 4, CALLDATALOAD][..],
        &[PUSH1, 0x20, MSTORE, PUSH1, 0x40, PUSH0, KECCAK256, SLOAD],
    ];
    assert_eq!(storage(&concat(&at_zero)), ["map 0x20 r"]);
    for operands in not_literals {
        let encoded = read_encoded(&offset, &length, operands);
        assert!(storage(&encoded).is_empty(), "{operands:02x?}");
        // So it does not say either that `m[2]` at slot 1 is a mapping at slot 2.
        let both = concat(&[&encoded, &ambiguous]);
        assert_eq!(storage(&both), ["map 0x1 r"], "{operands:02x?}");
        // The order of Solidity needs no literals.
        let key_first = read_encoded(&length, &[PUSH1, 5], operands);
        assert_eq!(storage(&key_first), ["map 0x5 r"], "{operands:02x?}");
    }
}

#[test]
fn a_string_is_no_solidity_key_where_the_slot_comes_first() {
    // calldatacopy(0, 0, 9); mstore(9, 7); keccak256(0, 41) is a string key for slot 7 in Solidity.
    let string_key = concat(&[
        &[PUSH1, 9, PUSH1, 0, PUSH1, 0, CALLDATACOPY],
        &[PUSH1, 7, PUSH1, 9, MSTORE, PUSH1, 41, PUSH1, 0, KECCAK256],
        &[SLOAD, POP],
    ]);
    assert_eq!(storage(&string_key), ["map 0x7 r"]);
    let slot_first = read_pair(&[PUSH1, 4], &[CALLER]);
    assert_eq!(storage(&concat(&[&string_key, &slot_first])), ["map 0x4 r"]);
}

#[test]
fn a_long_constant_is_a_slot_only_in_a_namespace_of_the_code() {
    // sload(<base>); then hash 3 . (<base> + 2): Solidity's `$.map[3]` if the base is a namespace.
    let program = |base: [u8; 32]| {
        let mut slot = base;
        slot[31] += 2;
        let known = concat(&[&push32(base), &[SLOAD, POP]]);
        let code = concat(&[&known, &hash_pair(&[PUSH1, 3], &push32(slot)), &READ]);
        storage(&code)
    };
    let mut base = keccak(&[word(1)]);
    base[31] = 0;
    let hex = hex::encode(&base[..31]);
    let namespaced = [format!("0x{hex}00 r"), format!("map 0x{hex}02 r")];
    assert_eq!(program(base), namespaced);
    // Otherwise it is the key of Vyper's variable 3.
    base[31] = 1;
    assert_eq!(program(base), [format!("0x{hex}01 r"), "map 0x3 r".into()]);
}

#[test]
fn a_mapping_address_used_as_key_does_not_hide_the_slot() {
    // m5[uint256(address of m3[caller])]
    let inner = hash_pair(&[CALLER], &[PUSH1, 3]);
    let code = concat(&[&hash_pair(&inner, &[PUSH1, 5]), &READ]);
    assert_eq!(storage(&code), ["map 0x5 r"]);
    // Swapped operands are the nested access m3[caller][5].
    let nested = concat(&[
        &inner,
        &[PUSH1, 0x20, MSTORE, PUSH1, 5, PUSH1, 0, MSTORE],
        &[PUSH1, 0x40, PUSH1, 0, KECCAK256],
        &READ,
    ]);
    assert_eq!(storage(&nested), ["map 0x3 r"]);
}

#[test]
fn overwritten_scratch_memory_is_not_a_slot() {
    // [address] with a copy of unknown data between the stores and the hash.
    let program = |dst: u8| {
        concat(&[
            &[CALLER, PUSH1, 0, MSTORE, PUSH1, 5, PUSH1, 0x20, MSTORE],
            &[PUSH1, 0x20, PUSH1, 0, PUSH1, dst, CALLDATACOPY],
            &[PUSH1, 0x40, PUSH1, 0, KECCAK256],
            &READ,
        ])
    };
    assert_eq!(storage(&program(0x40)), ["map 0x5 r"]);
    assert!(storage(&program(0x3f)).is_empty());
}

#[test]
fn array_elements_and_members_stay_in_their_variable() {
    let array = [PUSH1, 7, PUSH1, 0, MSTORE, PUSH1, 0x20, PUSH1, 0, KECCAK256];
    let index = [PUSH1, 4, CALLDATALOAD];
    let element = concat(&[&array, &index, &[ADD], &READ]);
    assert_eq!(storage(&element), ["0x7 r"]);
    // Only an offset keeps an address inside its variable.
    let scaled = concat(&[&array, &index, &[MUL], &READ]);
    assert!(storage(&scaled).is_empty());
    let sum = concat(&[&array, &array, &[ADD], &READ]);
    assert!(storage(&sum).is_empty());
    // A hash that is never used as an address is not an access.
    let unused = concat(&[&array, &[POP, STOP]]);
    assert!(storage(&unused).is_empty());
}

#[test]
fn a_key_of_any_length_is_followed_by_its_slot() {
    // start = calldataload(4); end = start + <key>; mstore(end, <slot>); <between>; sload(keccak256(start, <len>))
    let with_key = |key: &[u8], slot: &[u8], between: &[u8], len: &[u8]| {
        let pointers = concat(&[&[PUSH1, 4, CALLDATALOAD, DUP1], key, &[ADD]]);
        let store = concat(&[&pointers, slot, &[DUP2, MSTORE], between]);
        concat(&[&store, len, &[DUP3, KECCAK256], &READ])
    };
    let program =
        |slot: &[u8], between: &[u8], len: &[u8]| with_key(&[CALLDATASIZE], slot, between, len);
    let slot = [PUSH1, 7];
    // end - start + 0x20
    let unknown = [DUP2, DUP2, SUB, PUSH1, 0x20, ADD];
    let short = |slot: &[u8]| storage(&with_key(&[PUSH1, 3], slot, &[], &[PUSH1, 0x23]));
    assert_eq!(storage(&program(&slot, &[], &unknown)), ["map 0x7 r"]);
    assert_eq!(short(&slot), ["map 0x7 r"]);
    // An inner mapping under the key.
    let nested = hash_pair(&[CALLER], &slot);
    assert_eq!(storage(&program(&nested, &[], &unknown)), ["map 0x7 r"]);
    // A length that has nothing to do with the end of the key. Runs hash the slot in part or not at all.
    for len in [&[CALLDATASIZE][..], &[PUSH1, 0x23]] {
        assert!(storage(&program(&slot, &[], len)).is_empty());
    }

    // Any other write may be behind the slot.
    let copy = [CALLDATASIZE, PUSH1, 0, PUSH1, 0x80, CALLDATACOPY];
    let store = [CALLER, PUSH1, 0x80, MSTORE];
    for between in [&copy[..], &store] {
        assert!(storage(&program(&slot, between, &unknown)).is_empty());
    }
    // Several whole words are `abi.encode`, less than one holds no slot, and a long constant is part
    // of a literal.
    for len in [0x1f, 0x60, 0x80] {
        assert!(storage(&program(&slot, &[], &[PUSH1, len])).is_empty());
    }
    let text = push32([b'a'; 32]);
    assert!(storage(&program(&text, &[], &unknown)).is_empty());
    // A copied string ends with a zero word, which is not slot 0 when the string alone is hashed.
    let zero = [PUSH1, 0];
    let string = [DUP2, DUP2, SUB];
    assert!(storage(&program(&zero, &[], &string)).is_empty());
    assert_eq!(storage(&program(&zero, &[], &unknown)), ["map 0x0 r"]);
    assert_eq!(short(&zero), ["map 0x0 r"]);
    let nested = hash_pair(&[CALLER], &zero);
    assert_eq!(storage(&program(&nested, &[], &unknown)), ["map 0x0 r"]);
}

#[test]
fn a_slot_lies_in_the_range_that_is_hashed() {
    // mstore(<at>, 7); sload(keccak256(0x80, <len>)), where the length is a difference of values of another block
    let program = |at: &[u8], len: &[u8]| {
        let store = concat(&[&[PUSH1, 7], at, &[MSTORE]]);
        let values = [PUSH1, 4, CALLDATALOAD, PUSH1, 36, CALLDATALOAD, JUMPDEST];
        let hash = concat(&[len, &[PUSH1, 0x80, KECCAK256], &READ]);
        storage(&concat(&[&store, &values, &hash]))
    };
    let unknown = [PUSH1, 0, CALLDATALOAD];
    assert_eq!(program(&[PUSH1, 0xa0], &[SUB]), ["map 0x7 r"]);
    assert_eq!(program(&unknown, &[SUB]), ["map 0x7 r"]);
    // The pointer to free memory is stored in front of the text that is hashed.
    assert!(program(&[PUSH1, 0x40], &[SUB]).is_empty());
    assert!(program(&[PUSH1, 0x7f], &[SUB]).is_empty());
    // Any number may be the length of something else.
    for at in [&[PUSH1, 0xa0][..], &unknown] {
        assert!(program(at, &[CALLDATASIZE]).is_empty());
        assert!(program(at, &[]).is_empty());
    }
}

/// With a word on the stack, `let start := calldataload(4), end := add(start, calldatasize()); mstore(end, <word>)`
/// leaves both.
const STORE_BEHIND_KEY: [u8; 11] = [
    PUSH1,
    4,
    CALLDATALOAD,
    SWAP1,
    DUP2,
    CALLDATASIZE,
    ADD,
    SWAP1,
    DUP2,
    MSTORE,
    JUMPDEST,
];
/// `keccak256(start, end - start + 0x20)`
const HASH_KEY_AND_WORD: [u8; 8] = [DUP2, SWAP1, SUB, PUSH1, 0x20, ADD, SWAP1, KECCAK256];

/// `count` functions that differ only in the slot, 1 and up, with which they jump to their common end:
/// `STORE_BEHIND_KEY`, and `sload(HASH_KEY_AND_WORD)`.
///
/// The dispatcher compares the selector with literals of `width` bytes by running `test`. A function is what
/// the jump behind it leads to, or what follows that jump if it `falls_through`.
fn functions_with_one_end(count: u8, width: u8, test: &[u8], falls_through: bool) -> Vec<u8> {
    let push2 = |pc: usize| [0x61, (pc >> 8) as u8, pc as u8];
    let entry = [PUSH1, 0, CALLDATALOAD, PUSH1, 0xe0, SHR];
    let function_len = 7;
    let case_len = 2 + 1 + usize::from(width) + test.len() + 4;
    let step = case_len + if falls_through { function_len } else { 0 };
    let cases_end = entry.len() + usize::from(count) * step;
    let functions = cases_end + 2;
    let end = functions
        + if falls_through {
            0
        } else {
            usize::from(count) * function_len
        };

    let function = |i: u8| concat(&[&[JUMPDEST, PUSH1, i + 1], &push2(end), &[JUMP]]);
    let mut code = entry.to_vec();
    for i in 0..count {
        let target = if falls_through {
            code.len() + step
        } else {
            functions + usize::from(i) * function_len
        };
        let literal = vec![i.wrapping_add(0xa0); usize::from(width)];
        code.extend([JUMPDEST, DUP1, 0x5f + width]);
        code.extend(concat(&[&literal, test, &push2(target), &[JUMPI]]));
        if falls_through {
            code.extend(function(i));
        }
    }
    code.extend([JUMPDEST, STOP]);
    if !falls_through {
        code.extend((0..count).flat_map(function));
    }
    assert_eq!(code.len(), end);
    let end = [
        &[JUMPDEST][..],
        &STORE_BEHIND_KEY,
        &HASH_KEY_AND_WORD,
        &READ,
    ];
    concat(&[&code, &concat(&end)])
}

#[test]
fn functions_that_share_their_end_keep_their_slots() {
    let expected = |count: u8| sorted((1..=count).map(|slot| format!("map {slot:#x} r")).collect());
    let tests: [(&[u8], bool); 5] = [
        (&[EQ], false),
        (&[EQ, ISZERO], true),
        (&[SUB], true),
        (&[XOR], true),
        (&[XOR, ISZERO], false),
    ];
    for (test, falls_through) in tests {
        for width in [3, 4] {
            let code = functions_with_one_end(12, width, test, falls_through);
            assert_eq!(storage(&code), expected(12), "{test:02x?} {width}");
        }
        // Cut off anywhere, the code is still read without a panic.
        let code = functions_with_one_end(4, 4, test, falls_through);
        for len in 0..code.len() {
            storage(&code[..len]);
        }
    }
    // Nothing but the comparison with a selector tells the functions apart, and then the joined slots are
    // unknown. They are left out, not guessed.
    for (width, test) in [(2, EQ), (5, EQ), (4, LT)] {
        let found = storage(&functions_with_one_end(12, width, &[test], false));
        let is_expected = |slot: &String| expected(12).contains(slot);
        assert!(
            found.len() < 12 && found.iter().all(is_expected),
            "{found:?}"
        );
    }
    // More functions than get a context of their own.
    let many = storage(&functions_with_one_end(200, 4, &[EQ], false));
    assert!(many.len() >= 128, "{}", many.len());
}

#[test]
fn a_loop_in_a_function_is_not_followed_any_longer() {
    // for (let i := 5; calldatasize(); i := add(i, 1)) { pop(sload(i)) }
    let body = |at: u8| {
        let turn = [JUMPDEST, DUP1, SLOAD, POP, PUSH1, 1, ADD];
        concat(&[
            &[JUMPDEST, PUSH1, 5],
            &turn,
            &[CALLDATASIZE, PUSH1, at + 3, JUMPI, STOP],
        ])
    };
    let selector = [PUSH1, 0, CALLDATALOAD, PUSH1, 0xe0, SHR];
    let dispatcher = concat(&[&selector, &[0x63, 1, 2, 3, 4, EQ, PUSH1, 16, JUMPI, STOP]]);
    assert_eq!(dispatcher.len(), 16);
    let called = concat(&[&dispatcher, &body(16)]);
    assert!(!storage(&called).is_empty());
    assert_eq!(storage(&called), storage(&body(0)));
}

#[test]
fn paths_that_store_different_slots_last_do_not_agree() {
    // `a` or `b` is stored behind the key on two paths into one block that hashes.
    let program = |a: u8, b: u8| {
        let store = &STORE_BEHIND_KEY[..10];
        let mut code = concat(&[&[CALLDATASIZE, PUSH1, 0, JUMPI, PUSH1, a], store]);
        code.extend([PUSH1, 0, JUMP]);
        let end = code.len() - 2;
        code[2] = code.len() as u8;
        code.extend(concat(&[&[JUMPDEST, PUSH1, b], store]));
        code[end] = code.len() as u8;
        concat(&[&code, &[JUMPDEST], &HASH_KEY_AND_WORD, &READ])
    };
    assert_eq!(storage(&program(7, 7)), ["map 0x7 r"]);
    // Both paths are explored on their own first, so both slots are found and nothing else.
    assert_eq!(storage(&program(7, 8)), ["map 0x7 r", "map 0x8 r"]);
}

// ---------------------------------------------------------------------------------------------
// Arrays in place
// ---------------------------------------------------------------------------------------------

const ARGUMENT: [u8; 3] = [PUSH1, 4, CALLDATALOAD];

/// `x = <number>; if (<compare>) goto ok; stop(); ok: sload(<address>)`, where `compare` leaves a
/// condition on top of `x` and `address` starts with `x`.
fn checked(number: &[u8], compare: &[u8], address: &[u8]) -> Vec<u8> {
    let mut code = concat(&[number, compare]);
    let ok = code.len() as u8 + 4;
    code.extend([PUSH1, ok, JUMPI, STOP, JUMPDEST]);
    concat(&[&code, address, &READ])
}

/// `x < 5`, with the operands in the order that compilers use.
const BELOW_5: [u8; 4] = [PUSH1, 5, DUP2, LT];
/// `<address> = 7 + x`.
const BEHIND_7: [u8; 3] = [PUSH1, 7, ADD];

#[test]
fn an_index_that_was_checked_leads_to_the_start_of_the_array() {
    let program = |compare: &[u8]| storage(&checked(&ARGUMENT, compare, &BEHIND_7));
    for accepted in [
        &BELOW_5[..],
        &[DUP1, PUSH1, 5, GT],                           // 5 > x
        &[PUSH1, 4, DUP2, GT, ISZERO],                   // !(x > 4)
        &[DUP1, PUSH1, 4, LT, ISZERO],                   // !(4 < x)
        &[PUSH1, 5, DUP2, LT, ISZERO, ISZERO],           // negated twice
        &[PUSH1, 9, SLOAD, DUP2, LT],                    // x < length of a Vyper array
        &[PUSH1, 1, PUSH1, 5, DUP1 + 2, LT, SWAP1, POP], // with another item in between
    ] {
        let slots = program(accepted);
        assert!(
            slots.contains(&"0x7 r".to_string()),
            "{accepted:x?}: {slots:?}"
        );
    }
    for rejected in [
        &[PUSH1, 1][..],                            // no check
        &[PUSH1, 5, DUP2, GT],                      // x > 5
        &[PUSH1, 5, DUP2, LT, ISZERO],              // x >= 5
        &[DUP1, PUSH1, 5, LT],                      // 5 < x
        &[PUSH1, 5, DUP2, 0x14],                    // x == 5 is no bound
        &[PUSH1, 5, CALLDATASIZE, LT],              // another number
        &[CALLDATASIZE, DUP2, LT],                  // an unknown bound
        &[PUSH1, 0, DUP2, LT],                      // never true
        &[&BELOW_5[..], &[POP, PUSH1, 1]].concat(), // the result does not decide
    ] {
        assert!(program(rejected).is_empty(), "{rejected:x?}");
    }
    // A hash may be below a bound of more than 128 bits, so that one does not rule out a pointer.
    let below = |bound: &[u8]| {
        let push = [PUSH1 + bound.len() as u8 - 1];
        program(&concat(&[&push, bound, &[DUP2, LT]]))
    };
    assert_eq!(below(&[0x7f; 16]), ["0x7 r"]);
    assert!(below(&[0x7f; 17]).is_empty());
}

#[test]
fn a_bound_from_elsewhere_is_not_the_length_of_an_array() {
    // `if (x < end) sload(7 + x)`, where `end` was pushed by the block before.
    let program = |number: &[u8]| {
        let mut code = concat(&[&[PUSH1, 9], number]);
        let check = code.len() as u8 + 3;
        code.extend([PUSH1, check, JUMP, JUMPDEST, DUP2, DUP2, LT]);
        let ok = code.len() as u8 + 4;
        code.extend([PUSH1, ok, JUMPI, STOP, JUMPDEST]);
        storage(&concat(&[&code, &BEHIND_7, &READ]))
    };
    // This may be a pointer to one of the slots before `end`, and 7 the offset of a member.
    assert!(program(&ARGUMENT).is_empty());
    assert_eq!(program(&[PUSH1, 1]), ["0x8 r"]);
}

/// What a failed check runs: `revert(0, 0)`.
const FAIL: [u8; 4] = [PUSH1, 0, DUP1, REVERT];

/// `if (x < end) sload(7 + x) else <otherwise>`, where `end` and `x` were pushed by an earlier block.
fn checked_with_shared_end(end: &[u8], number: &[u8], otherwise: &[u8]) -> Vec<u8> {
    let mut code = concat(&[end, number]);
    let check = code.len() as u8 + 3;
    code.extend([PUSH1, check, JUMP, JUMPDEST, DUP2, DUP2, LT]);
    let ok = code.len() as u8 + 3 + otherwise.len() as u8;
    code.extend([PUSH1, ok, JUMPI]);
    concat(&[&code, otherwise, &[JUMPDEST], &BEHIND_7, &READ])
}

#[test]
fn a_shared_constant_is_the_length_of_an_array_if_the_call_fails_behind_it() {
    let program = |end: &[u8], number: &[u8], otherwise: &[u8]| {
        storage(&checked_with_shared_end(end, number, otherwise))
    };
    const NINE: [u8; 2] = [PUSH1, 9];
    // The first jumps to a block that jumps to the `REVERT`, as solc does for a panic.
    let start = NINE.len() + ARGUMENT.len() + 10;
    let to = |n: usize| (start + n) as u8;
    let helper = [
        &[PUSH1, to(3), JUMP, JUMPDEST, PUSH1, to(7), JUMP, JUMPDEST],
        &FAIL[..],
    ];
    let helper = concat(&helper);
    for fails in [&helper[..], &FAIL, &[INVALID]] {
        assert_eq!(program(&NINE, &ARGUMENT, fails), ["0x7 r"], "{fails:x?}");
    }
    for goes_on in [
        &[STOP][..],
        &[PUSH1, 0, DUP1, RETURN],
        // A jump to nowhere, one that is not literal, and one that never ends.
        &[PUSH1, 0, JUMP],
        &[CALLDATASIZE, JUMP],
        &[JUMPDEST, PUSH1, to(0), JUMP],
        // Another test comes first.
        &[CALLDATASIZE, PUSH1, 0, JUMPI, PUSH1, 0, DUP1, REVERT],
    ] {
        let slots = program(&NINE, &ARGUMENT, goes_on);
        assert!(slots.is_empty(), "{goes_on:x?}: {slots:?}");
    }
    // An end that is not known proves nothing, and a number that is known is no index.
    assert!(program(&[CALLDATASIZE], &ARGUMENT, &FAIL).is_empty());
    assert_eq!(program(&NINE, &[PUSH1, 1], &FAIL), ["0x8 r"]);
}

#[test]
fn a_narrow_number_added_to_a_slot_is_an_index() {
    const MASK: [u8; 3] = [PUSH1, 0xff, AND];
    let program = |parts: &[&[u8]]| storage(&concat(&[&ARGUMENT, &concat(parts), &READ]));
    // solc checks one copy of a narrow index, and computes the address from another one.
    assert_eq!(program(&[&MASK, &BEHIND_7]), ["0x7 r"]);
    assert_eq!(program(&[&[PUSH1, 0xff, SWAP1, AND], &BEHIND_7]), ["0x7 r"]);
    let pairs = [PUSH1, 1, SHL, PUSH2, 0x01, 0xfe, AND];
    assert_eq!(program(&[&pairs, &BEHIND_7]), ["0x7 r"]);
    // The narrower of two masks and the check afterwards count.
    assert_eq!(program(&[&MASK, &[PUSH1, 7, AND], &BEHIND_7]), ["0x7 r"]);
    assert_eq!(
        storage(&checked(&concat(&[&ARGUMENT, &MASK]), &BELOW_5, &[])),
        ["0x0 r"]
    );
    // Behind a slot that is a hash.
    let base = keccak(&[word(9)]);
    let known = [PUSH1, 9, SLOAD, POP];
    let code = concat(&[&known, &ARGUMENT, &MASK, &push32(base), &[ADD], &READ]);
    assert_eq!(storage(&code), ["0x9 r"]);

    let wide = |bytes: u8| concat(&[&[PUSH1 + bytes - 1], &vec![0xff; bytes.into()], &[AND]]);
    assert_eq!(program(&[&wide(15), &BEHIND_7]), ["0x7 r"]);
    for rejected in [
        // The number alone may be any slot, or a key.
        &[&MASK[..]][..],
        // The sum may have more than 128 bits, as a hash has.
        &[&wide(16), &BEHIND_7],
        // An address, and a pointer of which the lower bits are cleared.
        &[&wide(20), &BEHIND_7],
        &[&[PUSH1, 0x1f, NOT, AND], &BEHIND_7],
        // A mask that is not known, and a bit that is set instead.
        &[&[CALLDATASIZE, AND], &BEHIND_7],
        &[&[PUSH1, 0xff, OR], &BEHIND_7],
    ] {
        let slots = program(rejected);
        assert!(slots.is_empty(), "{rejected:x?}: {slots:?}");
    }
}

#[test]
fn a_masked_loop_variable_is_not_an_index() {
    // for (p = 30; ; p++) sload(7 + (p & 0xff))
    let mut code = vec![PUSH1, 30, JUMPDEST, DUP1, PUSH1, 0xff, AND];
    code.extend(concat(&[&BEHIND_7, &[SLOAD, POP]]));
    code.extend([PUSH1, 1, ADD, PUSH1, 2, JUMP]);
    // The first turns are followed one by one. The rest did not start at slot 7.
    assert_eq!(sorted(storage(&code)), ["0x25 r", "0x26 r", "0x27 r"]);
}

#[test]
fn a_loop_variable_is_not_an_index() {
    // p = <start>; do sstore(p, 0), p++ while (p < 27); where the end is written at the check
    let program = |start: &[u8]| {
        let mut code = concat(&[
            start,
            &[JUMPDEST, PUSH1, 27, DUP2, LT, ISZERO, PUSH1, 0, JUMPI],
        ]);
        let exit = code.len() - 2;
        code.extend([PUSH1, 0, DUP2, SSTORE, PUSH1, 1, ADD]);
        code.extend([PUSH1, start.len() as u8, JUMP]);
        code[exit] = code.len() as u8;
        code.extend([JUMPDEST, STOP]);
        storage(&code)
    };
    assert_eq!(program(&[PUSH1, 7]), ["0x7 w", "0x8 w", "0x9 w"]);
    // A slot that the caller chooses is one of an array at 0, as far as the code tells.
    assert_eq!(program(&ARGUMENT), ["0x0 w"]);
}

#[test]
fn a_loop_variable_that_becomes_small_is_not_an_index() {
    // for (p = <start>; ; p++) if (p < 27) { sstore(<address of p>, 0); stop(); }
    let program = |start: &[u8], address: &[u8]| {
        let head = start.len() as u8;
        let mut code = concat(&[start, &[JUMPDEST, PUSH1, 27, DUP2, LT]]);
        let body = code.len() as u8 + 9;
        code.extend([PUSH1, body, JUMPI, PUSH1, 1, ADD, PUSH1, head, JUMP]);
        code.extend([JUMPDEST, PUSH1, 0, DUP2]);
        storage(&concat(&[&code, address, &[SSTORE, STOP]]))
    };
    assert_eq!(program(&[PUSH1, 26], &[]), ["0x1a w"]);
    assert_eq!(program(&[PUSH1, 26], &BEHIND_7), ["0x21 w"]);
    // The turns that are followed one by one do not pass the check. Later ones might, but where they
    // started was not at slot 0.
    assert!(program(&[PUSH1, 30], &[]).is_empty());
    assert!(program(&[PUSH1, 30], &BEHIND_7).is_empty());
}

#[test]
fn a_check_on_the_other_branch_proves_nothing() {
    // if (x < 5) stop(); sload(7 + x)
    let mut code = concat(&[&ARGUMENT, &BELOW_5]);
    let stop = code.len() as u8 + 3 + BEHIND_7.len() as u8 + READ.len() as u8;
    code.extend([PUSH1, stop, JUMPI]);
    code.extend(concat(&[&BEHIND_7, &READ, &[JUMPDEST, STOP]]));
    assert!(storage(&code).is_empty());
    // With the check negated, the same access is the element of an array.
    code.insert(ARGUMENT.len() + BELOW_5.len(), ISZERO);
    code[ARGUMENT.len() + BELOW_5.len() + 2] += 1;
    assert_eq!(storage(&code), ["0x7 r"]);
}

#[test]
fn only_arithmetic_that_keeps_the_bounds_leads_to_an_array() {
    let program = |address: &[u8]| storage(&checked(&ARGUMENT, &BELOW_5, address));
    // Structs of two slots, and their second member.
    assert_eq!(program(&[PUSH1, 2, MUL, PUSH1, 7, ADD]), ["0x7 r"]);
    assert_eq!(
        program(&[PUSH1, 1, SHL, PUSH1, 7, ADD, PUSH1, 1, ADD]),
        ["0x8 r"]
    );
    // Packed elements.
    assert_eq!(program(&[PUSH1, 5, SHR, PUSH1, 7, ADD]), ["0x7 r"]);
    let divided = [PUSH1, 0x20, SWAP1, DIV, PUSH1, 7, ADD];
    assert_eq!(program(&divided), ["0x7 r"]);
    // An array at slot 0, and the sum of two indices.
    assert_eq!(program(&[]), ["0x0 r"]);
    assert_eq!(program(&[DUP1, ADD, PUSH1, 7, ADD]), ["0x7 r"]);

    let negative = concat(&[&push32([0xff; 32]), &[ADD, PUSH1, 7, ADD]]);
    let not = [0x19, PUSH1, 7, ADD];
    let scaled_by_unknown = [CALLDATASIZE, MUL, PUSH1, 7, ADD];
    let divided_by_zero = [PUSH1, 0, SWAP1, DIV, PUSH1, 7, ADD];
    let shifted_out = [PUSH1, 0xff, SHL, PUSH1, 7, ADD];
    let overflow = concat(&[&[PUSH1, 1, PUSH1, 0x7f, SHL, MUL], &BEHIND_7]);
    for lost in [
        &negative[..],
        &not,
        &scaled_by_unknown,
        &divided_by_zero,
        &shifted_out,
        &overflow,
    ] {
        assert!(program(lost).is_empty(), "{lost:x?}");
    }
}

#[test]
fn a_loop_over_slots_does_not_start_at_zero() {
    // for (p = <start>; p < <end>; p += 2) sstore(p + 1, 0), as solc clears an array of structs
    let program = |start: &[u8], end: &[u8]| {
        let start = concat(&[end, start]);
        let mut code = concat(&[
            &start,
            &[JUMPDEST, DUP2, DUP2, LT, ISZERO, PUSH1, 0, JUMPI],
            &[PUSH1, 0, DUP2, PUSH1, 1, ADD, SSTORE, PUSH1, 2, ADD],
            &[PUSH1, start.len() as u8, JUMP],
        ]);
        code[start.len() + 6] = code.len() as u8;
        code.extend([JUMPDEST, STOP]);
        storage(&code)
    };
    // The first iterations are followed one by one, and the rest is known to come after them.
    let first = ["0x8 w", "0xa w", "0xc w"];
    assert_eq!(sorted(program(&[PUSH1, 7], &[PUSH1, 27])), first);
    assert_eq!(program(&[PUSH1, 7], &[CALLDATASIZE]), first);
    // Without a known start, the slot of the member would only be its offset.
    assert!(program(&ARGUMENT, &[PUSH1, 27]).is_empty());
}

// ---------------------------------------------------------------------------------------------
// Precomputed hashes
// ---------------------------------------------------------------------------------------------

/// `sload(address)` for a literal address, after reading `slot` and `m3[caller]`.
fn read_literal(slot: u8, address: [u8; 32]) -> Vec<u8> {
    let mapping = hash_pair(&[CALLER], &[PUSH1, 3]);
    let known = [PUSH1, slot, SLOAD, POP];
    concat(&[&known, &mapping, &[SLOAD, POP], &push32(address), &READ])
}

fn plus_one(mut w: [u8; 32]) -> [u8; 32] {
    w[31] = w[31].checked_add(1).expect("no carry");
    w
}

fn minus(mut w: [u8; 32], n: u8) -> [u8; 32] {
    w[31] = w[31].checked_sub(n).expect("no carry");
    w
}

#[test]
fn literal_hashes_resolve_to_the_slot_they_were_computed_from() {
    let known = ["0x9 r", "map 0x3 r"];
    let element = keccak(&[word(9)]);
    assert_eq!(storage(&read_literal(9, element)), known);
    assert_eq!(storage(&read_literal(9, plus_one(element))), known);
    // The last element is at `element - 1 + length`.
    assert_eq!(storage(&read_literal(9, minus(element, 1))), known);
    // Key 0, and a key that occurs in the code (0x40 is the hash length).
    assert_eq!(
        storage(&read_literal(9, keccak(&[word(0), word(3)]))),
        known
    );
    let member = plus_one(keccak(&[word(0x40), word(3)]));
    assert_eq!(storage(&read_literal(9, member)), known);
}

#[test]
fn a_key_behind_the_code_resolves_literal_hashes_too() {
    // m3[caller]; codecopy(0, <key>, <len>); sload(keccak256(key . 3)), with the key as data.
    let key = keccak(&[word(9)]);
    let program = |len: u8| {
        let mapping = concat(&[&hash_pair(&[CALLER], &[PUSH1, 3]), &[SLOAD, POP]]);
        let address = push32(keccak(&[key, word(3)]));
        let mut code = concat(&[&mapping, &[PUSH1, len, PUSH1, 0, PUSH1, 0, CODECOPY]]);
        let operand = code.len() - 4;
        code.extend(concat(&[&address, &READ]));
        code[operand] = code.len() as u8;
        concat(&[&code, &key])
    };
    assert_eq!(storage(&program(32)), ["map 0x3 r"]);
    // Bytes that are not loaded as a word are no literal.
    let kept = format!("0x{} r", hex::encode(keccak(&[key, word(3)])));
    assert_eq!(storage(&program(31)), [kept, "map 0x3 r".to_string()]);
}

#[test]
fn unrelated_literals_are_kept_as_they_are() {
    let raw = |w: [u8; 32]| format!("0x{} r", hex::encode(w));
    for address in [
        keccak(&[word(8)]),             // slot 8 is never accessed
        keccak(&[word(0), word(9)]),    // slot 9 is not a mapping
        keccak(&[word(0x77), word(3)]), // the key does not occur in the code
        keccak(&[word(3)]),             // slot 3 is a mapping, not an array
        minus(keccak(&[word(9)]), 2),   // too far in front of the array
    ] {
        let expected = vec!["0x9 r".to_string(), raw(address), "map 0x3 r".to_string()];
        assert_eq!(storage(&read_literal(9, address)), sorted(expected));
    }
}

#[test]
fn an_address_that_is_only_jumped_to_is_no_key() {
    let program = |other: u8| {
        let jump = [PUSH1, other, POP, PUSH1, 7, JUMP, 0xfe, JUMPDEST];
        concat(&[&jump, &read_literal(9, keccak(&[word(7), word(3)]))])
    };
    let raw = format!("0x{} r", hex::encode(keccak(&[word(7), word(3)])));
    let kept = sorted(vec!["0x9 r".into(), raw, "map 0x3 r".into()]);
    assert_eq!(storage(&program(8)), kept);
    // The same number is pushed for something else as well.
    assert_eq!(storage(&program(7)), ["0x9 r", "map 0x3 r"]);
}

#[test]
fn jumps_do_not_use_up_the_hashes_for_keys() {
    // 64 mappings times 300 addresses would be more hashes than there may be. The slots are too large to
    // be looked for among the numbers that a compiler gives.
    let mut code = Vec::new();
    for i in 1..=300 {
        let [high, low] = u16::to_be_bytes(i * 5 - 1);
        code.extend([0x61, high, low, JUMP, JUMPDEST]);
    }
    for slot in 0..64 {
        code.extend(hash_pair(&[CALLER], &[PUSH2, 0x10, slot]));
        code.extend([SLOAD, POP]);
    }
    // The last key of the last mapping.
    let key = [0xee; 32];
    code.extend(push32(key));
    code.push(POP);
    let mut last = word(63);
    last[30] = 0x10;
    code.extend(push32(keccak(&[key, last])));
    code.extend(READ);
    let mappings = (0..64).map(|slot| format!("map 0x10{slot:02x} r"));
    assert_eq!(storage(&code), mappings.collect::<Vec<_>>());
}

#[test]
fn slots_that_cannot_be_hashes_are_kept() {
    let mut far = word(4);
    far[23] = 1; // 2^64 + 4
    let below_zero = [[0xff; 28].as_slice(), &[1, 2, 3, 4]].concat();
    let text =
        hex::decode(&keccak256_hex(b"eip1967.proxy.implementation")[2..]).expect("hex digest");
    let of_proxy = minus(text.try_into().expect("32 bytes"), 1);
    for slot in [far, below_zero.try_into().expect("32 bytes"), of_proxy] {
        let raw = format!("0x{} r", hex::encode(slot));
        let expected = sorted(vec!["0x9 r".into(), raw, "map 0x3 r".into()]);
        assert_eq!(sorted(storage(&read_literal(9, slot))), expected);
    }
}

// ---------------------------------------------------------------------------------------------
// Which code counts
// ---------------------------------------------------------------------------------------------

#[test]
fn unreachable_code_counts_only_while_a_jump_is_unresolved() {
    let island = [JUMPDEST, PUSH1, 0x20, SLOAD, POP, STOP];
    let known = [PUSH1, 1, SLOAD, POP];
    // Everything reachable was explored, so the island is dead or belongs to another contract.
    let complete = concat(&[&known, &[STOP], &island]);
    assert_eq!(storage(&complete), ["0x1 r"]);
    let unresolved = concat(&[&known, &[PUSH1, 0, CALLDATALOAD, JUMP], &island]);
    assert_eq!(storage(&unresolved), ["0x1 r", "0x20 r"]);
}

#[test]
fn swap_with_an_unknown_item_moves_it_to_the_top() {
    // The caller's stack is unknown here, so `SWAP1` brings up an unknown address.
    let prefix = [PUSH1, 0, CALLDATALOAD, JUMP, JUMPDEST];
    let swapped = concat(&[&prefix, &[PUSH1, 0x20, SWAP1], &READ]);
    assert!(storage(&swapped).is_empty());
    let back = concat(&[&prefix, &[PUSH1, 0x20, SWAP1, SWAP1], &READ]);
    assert_eq!(storage(&back), ["0x20 r"]);
}

// ---------------------------------------------------------------------------------------------
// Robustness
// ---------------------------------------------------------------------------------------------

#[test]
fn malformed_and_random_programs_never_panic() {
    for op in 0..=u8::MAX {
        analyze(&[op]);
        analyze(&concat(&[&[0x5f; 7], &[op, SLOAD]]));
        let max = push32([0xff; 32]);
        analyze(&concat(&[&max, &max, &max, &[op, 0x80, SSTORE]]));
    }
    let row = MATRIX.lines().find(|row| row.starts_with("NamespaceProbe"));
    let runtime = row.and_then(|row| row.split(' ').next_back());
    let code = hex::decode(runtime.expect("fixture row")).expect("fixture hex");
    for len in (0..code.len()).step_by(3) {
        analyze_bytecode(&code[..len]);
    }
    let ops = [
        PUSH1,
        PUSH1,
        PUSH1,
        MSTORE,
        KECCAK256,
        SLOAD,
        SSTORE,
        ADD,
        SWAP1,
        0x80,
        0x91,
        JUMPDEST,
        JUMP,
        0x57,
        CALLDATACOPY,
        CALLER,
    ];
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    for _ in 0..300 {
        let program: Vec<u8> = (0..400)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                ops[(state >> 32) as usize % ops.len()]
            })
            .collect();
        analyze(&program);
    }
}

#[test]
fn hostile_literals_and_mappings_are_bounded() {
    // Hundreds of mappings times hundreds of literal keys would be 10^5 hashes.
    let mut code = Vec::new();
    for i in 0..=u8::MAX {
        code.extend(hash_pair(&[CALLER], &[0x61, 1, i]));
        code.extend([SLOAD, POP]);
        code.extend(push32(keccak(&[word(i)])));
        code.extend([SLOAD, POP]);
    }
    let (sym, elapsed) = timing::timed(|| analyze(&code));
    assert_eq!(sym.storage_slots.len(), 512);
    // Nearly all of it is spent on hashing, in a crate with an optimization level of its own.
    assert!(elapsed < Duration::from_secs(2), "took {elapsed:?}");
}
