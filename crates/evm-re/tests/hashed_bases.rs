//! Variables of a struct at a hashed base (ERC-7201), and arrays and mappings behind such a base or inside
//! an array, must be reported exactly where they are declared.
//!
//! Every rejection is paired with a near-identical accepted program, so a test cannot pass by recovering
//! nothing.

use evm_re::analyze_bytecode;
use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::ir::{StorageAccessKind, SymbolicSummary, analyze_symbolic};

const ADD: u8 = 0x01;
const MUL: u8 = 0x02;
const LT: u8 = 0x10;
const KECCAK256: u8 = 0x20;
const CALLER: u8 = 0x33;
const CALLDATALOAD: u8 = 0x35;
const CALLDATASIZE: u8 = 0x36;
const CODECOPY: u8 = 0x39;
const POP: u8 = 0x50;
const MLOAD: u8 = 0x51;
const MSTORE: u8 = 0x52;
const SLOAD: u8 = 0x54;
const JUMPI: u8 = 0x57;
const JUMPDEST: u8 = 0x5b;
const PUSH1: u8 = 0x60;
const DUP1: u8 = 0x80;
const DUP2: u8 = 0x81;
const SWAP1: u8 = 0x90;
const SUB: u8 = 0x03;
const STOP: u8 = 0x00;
const INVALID: u8 = 0xfe;

const READ: [u8; 3] = [SLOAD, POP, STOP];
/// An ERC-7201 base. It decodes into complete instructions, unless it is preceded by a `PUSH`.
const BASE: [u8; 32] = {
    let mut base = [0xc1; 32];
    let mut i = 1;
    while i < 31 {
        base[i] = 0xc1 + (i as u8 % 9);
        i += 1;
    }
    base[31] = 0;
    base
};

const MATRIX: &str = include_str!("fixtures/hashed_bases/matrix.txt");

fn analyze(code: &[u8]) -> SymbolicSummary {
    let insns = disassemble(code);
    let cfg = ControlFlowGraph::build(&insns);
    analyze_symbolic(&insns, &cfg)
}

/// Sorted accesses as `<slot> <r|w|rw>`, with mappings written as `map <slot> ..` and slots in the
/// namespace of the fixtures as `ns+<offset>`.
fn slots(summary: &SymbolicSummary) -> Vec<String> {
    let base = "0xa4eaeac49c77630e5827f3bb24bb1f379fa994fa1c639b14dfc7e43d9e84d2";
    let slots = summary.storage_slots.iter().map(|s| {
        let access = match s.access {
            StorageAccessKind::Read => "r",
            StorageAccessKind::Write => "w",
            StorageAccessKind::ReadWrite => "rw",
        };
        let prefix = if s.is_mapping { "map " } else { "" };
        format!("{prefix}{} {access}", s.slot.replace(base, "ns+"))
    });
    let mut slots: Vec<String> = slots.collect();
    slots.sort();
    slots
}

fn storage(code: &[u8]) -> Vec<String> {
    slots(&analyze(code))
}

fn long(word: [u8; 32]) -> String {
    format!("0x{}", hex::encode(word))
}

fn at(mut word: [u8; 32], offset: u8) -> [u8; 32] {
    word[31] += offset;
    word
}

fn push32(word: [u8; 32]) -> Vec<u8> {
    [&[0x7f][..], &word].concat()
}

// ---------------------------------------------------------------------------------------------
// Compiler matrix
// ---------------------------------------------------------------------------------------------

#[test]
fn compiled_contracts_report_exactly_their_layout() {
    let mut rows = 0;
    for row in MATRIX.lines().filter(|row| !row.starts_with('#')) {
        let cols: Vec<&str> = row.split(' ').collect();
        let [contract, version, mode, runtime] = cols[..] else {
            panic!("malformed matrix row");
        };
        let storage: &[&str] = match contract {
            "NamespacedTokenProbe" => &[
                "0x0 w",
                "map ns+00 rw",
                "map ns+03 r",
                "ns+01 rw",
                "ns+02 r",
            ],
            "MappingArrayProbe" => &[
                "0x0 w",
                "map 0x1 w",
                "map 0x5 r",
                "map 0x8 w",
                "map ns+05 r",
                "ns+00 w",
                "ns+01 w",
                "ns+07 rw",
            ],
            other => panic!("unknown contract {other}"),
        };
        // Unoptimized via-IR merges every write into the old word, so it reads the slot first.
        let written = if mode == "via-ir" { " rw" } else { " w" };
        let storage: Vec<String> = storage.iter().map(|s| s.replace(" w", written)).collect();
        let label = format!("{contract} {version} {mode}");
        let code = hex::decode(runtime).expect("fixture hex");
        let summary = analyze_bytecode(&code).0.symbolic;
        assert_eq!(slots(&summary), storage, "{label}");
        assert_eq!(summary.erc7201_slots.len(), 1, "{label}");
        rows += 1;
    }
    assert_eq!(rows, 21);
}

// ---------------------------------------------------------------------------------------------
// Constants in the data
// ---------------------------------------------------------------------------------------------

/// `codecopy(0, <data> + skip, 0x20); sload(mload(0) + 2); stop`, followed by `data`.
fn read_from_data(data: &[u8], skip: u8) -> Vec<u8> {
    let mut code = vec![PUSH1, 0x20, PUSH1, 0, PUSH1, 0, CODECOPY, PUSH1, 0, MLOAD];
    code.extend([PUSH1, 2, ADD]);
    code.extend(READ);
    code[3] = code.len() as u8 + skip;
    [&code[..], data].concat()
}

#[test]
fn the_zero_at_the_end_of_a_namespace_base_is_no_padding() {
    // The sixth last byte decodes as a `PUSH32`, whose operand the disassembler fills up with zeros.
    let mut base = BASE;
    base[26] = 0x7f;
    let member = format!("{} r", long(at(base, 2)));
    let summary = analyze(&read_from_data(&base, 0));
    assert_eq!(slots(&summary), [member.as_str()]);
    assert_eq!(summary.erc7201_slots, [long(base)]);
    // In the middle of the data it was never in question.
    let twice = [base, BASE].concat();
    assert_eq!(storage(&read_from_data(&twice, 0)), [member]);
    // The last byte that is copied lies behind the known code: metadata may follow there.
    assert!(storage(&read_from_data(&base, 1)).is_empty());
    assert!(storage(&read_from_data(&base[..31], 1)).is_empty());
    assert!(storage(&read_from_data(&base[..30], 0)).is_empty());
}

// ---------------------------------------------------------------------------------------------
// Arrays at a hash
// ---------------------------------------------------------------------------------------------

/// `x = calldataload(4); require(x < 5); sload(<address>)`, where `address` starts with `x` on the stack.
fn checked(address: &[u8]) -> Vec<u8> {
    let check = [
        PUSH1,
        4,
        CALLDATALOAD,
        PUSH1,
        5,
        DUP2,
        LT,
        PUSH1,
        12,
        JUMPI,
        STOP,
        INVALID,
    ];
    [&check, &[JUMPDEST][..], address, &READ].concat()
}

/// `mstore(0, <first>); mstore(0x20, <second>); keccak256(0, 0x40)`.
fn hash_pair(first: &[u8], second: &[u8]) -> Vec<u8> {
    let store_second = [PUSH1, 0x20, MSTORE, PUSH1, 0x40, PUSH1, 0, KECCAK256];
    [first, &[PUSH1, 0, MSTORE], second, &store_second].concat()
}

/// `x` is the top of the stack. Hashes `key . <address of x>`.
fn element_as_slot(key: &[u8], address: &[u8]) -> Vec<u8> {
    let second = [address, &[PUSH1, 0x20, MSTORE]].concat();
    let hash = [PUSH1, 0, MSTORE, PUSH1, 0x40, PUSH1, 0, KECCAK256];
    [&second, key, &hash].concat()
}

#[test]
fn a_checked_index_leads_to_an_array_at_a_hash() {
    let behind = |base: [u8; 32]| [push32(base), vec![ADD]].concat();
    let slot = |base: [u8; 32]| vec![format!("{} r", long(base))];
    let base = at(BASE, 3);
    assert_eq!(storage(&checked(&behind(base))), slot(base));
    // A member of the element, an array of arrays, and the literal added in two parts.
    let member = [behind(base), vec![PUSH1, 2, ADD]].concat();
    assert_eq!(storage(&checked(&member)), slot(at(base, 2)));
    let nested = [&[0x80, PUSH1, 7, MUL][..], &behind(base), &[ADD]].concat();
    assert_eq!(storage(&checked(&nested)), slot(base));

    // An index that was not checked, or an address that is scaled, says nothing.
    let unchecked = [&[PUSH1, 4, CALLDATALOAD][..], &behind(base), &READ].concat();
    assert!(storage(&unchecked).is_empty());
    let scaled = [behind(base), vec![PUSH1, 2, MUL]].concat();
    assert!(storage(&checked(&scaled)).is_empty());
    let unknown = [behind(base), vec![CALLDATASIZE, ADD]].concat();
    assert!(storage(&checked(&unknown)).is_empty());
    let twice = [&[0x80][..], &behind(base), &[0x90], &behind(base), &[ADD]].concat();
    assert!(storage(&checked(&twice)).is_empty());
    // `x - 1` is `x` plus a word of ones, which is no address.
    assert!(storage(&checked(&behind([0xff; 32]))).is_empty());
}

#[test]
fn a_mapping_in_an_array_is_declared_where_the_array_starts() {
    let map = |key: &[u8], address: &[u8]| storage(&checked(&element_as_slot(key, address)));
    let behind_7 = [PUSH1, 7, ADD];
    let behind_base = [push32(BASE), vec![ADD]].concat();
    let at_base = [format!("map {} r", long(BASE))];
    // Also if the key is a constant, which could be the slot of a Vyper mapping otherwise.
    for key in [&[CALLER][..], &[PUSH1, 1]] {
        assert_eq!(map(key, &behind_7), ["map 0x7 r"], "{key:x?}");
        assert_eq!(map(key, &behind_base), at_base, "{key:x?}");
    }
    // An index with no slot added to it is just a number, as in `keccak256(abi.encode(sender, i))`.
    assert!(map(&[CALLER], &[]).is_empty());
    // An index is no slot in front of an unknown word either.
    let index_first = [
        &behind_7[..],
        &[PUSH1, 0, MSTORE, CALLER, PUSH1, 0x20, MSTORE],
    ]
    .concat();
    let hash = [PUSH1, 0x40, PUSH1, 0, KECCAK256];
    assert!(storage(&checked(&[&index_first, &hash[..]].concat())).is_empty());
}

#[test]
fn an_array_in_an_array_is_declared_where_the_outer_one_starts() {
    let hash = [PUSH1, 0, MSTORE, PUSH1, 0x20, PUSH1, 0, KECCAK256];
    let element = |address: &[u8]| storage(&checked(&[address, &hash].concat()));
    assert_eq!(element(&[PUSH1, 7, ADD]), ["0x7 r"]);
    assert!(element(&[]).is_empty());
}

// ---------------------------------------------------------------------------------------------
// Keys and slots
// ---------------------------------------------------------------------------------------------

#[test]
fn a_mapping_in_the_order_of_solidity_rules_out_the_order_of_vyper() {
    let read =
        |first: &[u8], second: &[u8]| [&hash_pair(first, second)[..], &[SLOAD, POP]].concat();
    let unknown = [PUSH1, 4, CALLDATALOAD];
    // `keccak256(3 . unknown)` alone is a Vyper mapping at 3.
    let constant_key = read(&[PUSH1, 3], &unknown);
    assert_eq!(storage(&constant_key), ["map 0x3 r"]);
    let solidity = [&read(&[CALLER], &[PUSH1, 8])[..], &constant_key].concat();
    assert_eq!(storage(&solidity), ["map 0x8 r"]);
    // Neither does a hash that is not used as an address, nor one that fits both orders.
    let unused = [
        &hash_pair(&[CALLER], &[PUSH1, 8])[..],
        &[POP],
        &constant_key,
    ]
    .concat();
    assert_eq!(storage(&unused), ["map 0x3 r"]);
    let both = [&read(&[PUSH1, 9], &[PUSH1, 8])[..], &constant_key].concat();
    assert_eq!(storage(&both), ["map 0x3 r", "map 0x9 r"]);
}

#[test]
fn a_string_key_can_be_followed_by_a_slot_that_is_a_hash() {
    // let start := calldataload(4), end := add(start, calldatasize()); mstore(end, <slot>)
    // In another block, where nobody knows that both are the same: sload(keccak256(start, end - start + 0x20))
    let program = |slot: [u8; 32], tail: &[u8]| {
        let key = [PUSH1, 4, CALLDATALOAD, DUP1, CALLDATASIZE, ADD];
        let store = [&key[..], &push32(slot), &[DUP2, MSTORE, JUMPDEST]].concat();
        let len = [DUP2, SWAP1, SUB, PUSH1, 0x20, ADD];
        [&store, &len[..], &[SWAP1, KECCAK256], &READ, tail].concat()
    };
    let member = at(BASE, 4);
    let expected = [format!("map {} r", long(member))];
    assert_eq!(storage(&program(member, &BASE)), expected);
    // Diamonds place structs at plain hashes, which nothing else in the code shows to be slots.
    assert_eq!(storage(&program(member, &[])), expected);
    // Other words end no key: texts, padded ones too, selectors, addresses, and small negative numbers.
    let mut padded = [0; 32];
    padded[..28].fill(b'a');
    let mut selector = [0; 32];
    selector[..4].copy_from_slice(&[0x08, 0xc3, 0x79, 0xa0]);
    let mut address = [0; 32];
    address[12..].copy_from_slice(&BASE[12..]);
    let mut negative = [0xff; 32];
    negative[31] = 0xe0;
    for word in [[b'a'; 32], padded, selector, address, negative] {
        assert!(storage(&program(word, &BASE)).is_empty(), "{word:x?}");
    }
}

// ---------------------------------------------------------------------------------------------
// Robustness
// ---------------------------------------------------------------------------------------------

#[test]
fn truncated_and_altered_contracts_never_panic() {
    let mut random = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = |below: usize| {
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        (random >> 32) as usize % below
    };
    for contract in ["NamespacedTokenProbe", "MappingArrayProbe"] {
        let mut rows = MATRIX.lines().filter(|row| row.starts_with(contract));
        let runtime = rows.find_map(|row| row.split_once("0.8.28 optimized "));
        let code = hex::decode(runtime.expect("fixture row").1).expect("fixture hex");
        for len in (0..code.len()).step_by(17) {
            analyze_bytecode(&code[..len]);
        }
        for _ in 0..60 {
            let mut altered = code.clone();
            for _ in 0..8 {
                altered[next(code.len())] = next(256) as u8;
            }
            let summary = analyze(&altered);
            assert_eq!(summary, analyze(&altered), "not deterministic");
        }
    }
}
