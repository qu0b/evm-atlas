//! Structs at slots that a contract computes from hashes, as the formula of ERC-7201 does. solc does not fold it, also
//! if it is a `constant`.
//!
//! The same arithmetic on the address of an element, or on a hash of something unknown, must not lead to a variable.

use evm_re::analyze_bytecode;
use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::ir::analyze_symbolic;
use evm_re::keccak256_hex;

const ADD: u8 = 0x01;
const SUB: u8 = 0x03;
const AND: u8 = 0x16;
const NOT: u8 = 0x19;
const KECCAK256: u8 = 0x20;
const CALLDATALOAD: u8 = 0x35;
const MSTORE: u8 = 0x52;
const SLOAD: u8 = 0x54;
const PUSH1: u8 = 0x60;
const DUP1: u8 = 0x80;
const DUP2: u8 = 0x81;
const SWAP1: u8 = 0x90;
const STOP: u8 = 0x00;

const MATRIX: &str = include_str!("fixtures/computed_namespaces/matrix.txt");

type Word = [u8; 32];

fn keccak(bytes: &[u8]) -> Word {
    let digest = hex::decode(&keccak256_hex(bytes)[2..]).expect("hex digest");
    digest.try_into().expect("32 bytes")
}

fn number(n: u8) -> Word {
    let mut word = [0; 32];
    word[31] = n;
    word
}

fn minus_one(mut word: Word) -> Word {
    for byte in word.iter_mut().rev() {
        let (less, borrows) = byte.overflowing_sub(1);
        *byte = less;
        if !borrows {
            break;
        }
    }
    word
}

/// `keccak256(abi.encode(uint256(hash) - 1)) & ~bytes32(uint256(0xff))`, plus `member`
fn namespace(hash: Word, member: u8) -> Word {
    let mut slot = keccak(&minus_one(hash));
    slot[31] = member;
    slot
}

/// Sorted variables, with `map` in front of mappings.
fn variables(code: &[u8]) -> Vec<String> {
    let insns = disassemble(code);
    let cfg = ControlFlowGraph::build(&insns);
    let slots = analyze_symbolic(&insns, &cfg).storage_slots;
    let name = |is_mapping| if is_mapping { "map " } else { "" };
    let slots = slots.iter().map(|s| (name(s.is_mapping), &s.slot));
    let mut slots: Vec<String> = slots.map(|(kind, slot)| format!("{kind}{slot}")).collect();
    slots.sort();
    slots
}

fn matrix() -> impl Iterator<Item = [&'static str; 4]> {
    let rows = MATRIX.lines().filter(|row| !row.starts_with('#'));
    rows.map(|row| {
        let cols: Vec<&str> = row.split(' ').collect();
        cols.try_into().expect("four columns")
    })
}

#[test]
fn compiled_contracts_report_exactly_their_variables() {
    let plain = |slot: Word| format!("0x{}", hex::encode(slot));
    let map = |slot: Word| format!("map 0x{}", hex::encode(slot));
    let example = |member| namespace(keccak(b"example.main"), member);
    let derived = |name: &[u8], member| {
        let both = [number(7), keccak(name)].concat();
        namespace(keccak(&both), member)
    };
    let mut text = [0; 32];
    text[..12].copy_from_slice(b"encoded.main");
    let encoded = keccak(&[number(0x20), number(12), text].concat());
    let mut behind = encoded;
    behind[31] += 1;

    let mut rows = 0;
    for [contract, version, mode, runtime] in matrix() {
        let mut expected = match contract {
            "Formula" => vec![
                plain(example(0)),
                plain(example(1)),
                map(example(2)),
                plain(example(3)),
            ],
            "Derived" => vec![
                plain(derived(b"derived.main", 0)),
                map(derived(b"derived.main", 2)),
                plain(derived(b"derived.other", 1)),
                map(derived(b"derived.other", 2)),
            ],
            "Encoded" => vec![plain(encoded), map(behind)],
            "Elements" => ["0x0", "map 0x1", "map 0x2"].map(String::from).into(),
            other => panic!("unknown contract {other}"),
        };
        expected.sort();
        let code = hex::decode(runtime).expect("fixture hex");
        let code = &code[..analyze_bytecode(&code).0.exec_len];
        assert_eq!(variables(code), expected, "{contract} {version} {mode}");
        rows += 1;
    }
    assert_eq!(rows, 44);
}

/// `mstore(0, key) mstore(32, 7) sload(<formula of keccak256(0, 64)>)`
fn program(key: &[u8], formula: &[u8]) -> Vec<u8> {
    let first = [key, &[PUSH1, 0, MSTORE]].concat();
    let second = [PUSH1, 7, PUSH1, 0x20, MSTORE];
    let hash = [PUSH1, 0x40, PUSH1, 0, KECCAK256];
    [&first, &second[..], &hash, formula, &[SLOAD, STOP]].concat()
}

#[test]
fn a_number_that_is_computed_from_a_hash_is_no_element() {
    let minus: &[&[u8]] = &[&[PUSH1, 1, SWAP1, SUB], &[PUSH1, 0, NOT, ADD]];
    let mask: &[u8] = &[PUSH1, 0xff, NOT, AND];
    let constant = [PUSH1, 5];
    let unknown = [PUSH1, 4, CALLDATALOAD];
    let hash = keccak(&[number(5), number(7)].concat());

    let plain = |slot: Word| vec![format!("0x{}", hex::encode(slot))];
    for formula in minus {
        assert_eq!(
            variables(&program(&constant, formula)),
            plain(minus_one(hash))
        );
        assert!(variables(&program(&unknown, formula)).is_empty());
    }
    let mut masked = hash;
    masked[31] = 0;
    assert_eq!(variables(&program(&constant, mask)), plain(masked));
    assert!(variables(&program(&unknown, mask)).is_empty());

    // keccak256(keccak256(..)) & ~0xff, and the hash of one word at an address that is not known, as `abi.encode` leaves it
    let of_one = |mut word: Word| {
        word = keccak(&word);
        word[31] = 0;
        plain(word)
    };
    let again = [&[PUSH1, 0, MSTORE, PUSH1, 0x20, PUSH1, 0, KECCAK256], mask].concat();
    assert_eq!(variables(&program(&constant, &again)), of_one(hash));
    assert!(variables(&program(&unknown, &again)).is_empty());
    let store = [PUSH1, 4, CALLDATALOAD, PUSH1, 5, DUP2, MSTORE];
    let length = [DUP1, DUP1, PUSH1, 0x20, ADD, SUB];
    let anywhere = [&store[..], &length, &[SWAP1, KECCAK256]].concat();
    let anywhere = [&anywhere, mask, &[SLOAD, STOP]].concat();
    assert_eq!(variables(&anywhere), of_one(number(5)));

    // An element, or a member of it. With an index added first, minus one is still an element.
    let index = [PUSH1, 0x24, CALLDATALOAD, ADD];
    let before = [&index[..], &[PUSH1, 0, NOT, ADD]].concat();
    let is_element: &[&[u8]] = &[&[], &[PUSH1, 1, ADD], &index, &before];
    for formula in is_element {
        for key in [&constant[..], &unknown] {
            assert_eq!(
                variables(&program(key, formula)),
                ["map 0x7"],
                "{formula:02x?}"
            );
        }
    }
}

#[test]
fn nobody_names_a_variable_by_the_hash_of_nothing() {
    let read = |len: u8| [PUSH1, len, PUSH1, 0, KECCAK256, SLOAD, STOP];
    let store = [PUSH1, 7, PUSH1, 0, MSTORE];
    let code = |len| [&store[..], &read(len)].concat();
    assert_eq!(variables(&code(0x20)), ["0x7"]);
    assert!(variables(&code(0)).is_empty());
}

#[test]
fn contracts_that_are_cut_off_do_not_panic() {
    for [contract, version, mode, runtime] in matrix() {
        if version != "0.9.0" || mode != "optimized" {
            continue;
        }
        let code = hex::decode(runtime).expect("fixture hex");
        for len in (0..code.len()).step_by(5) {
            let report = analyze_bytecode(&code[..len]);
            assert!(report.0.exec_len <= len, "{contract} {len}");
        }
    }
}
