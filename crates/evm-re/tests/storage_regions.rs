//! Storage recovery: every access must be attributed to the slot its variable is declared at, across
//! helper functions and precomputed hashes, and nothing else may be reported.
//!
//! Hand-assembled programs isolate one rule each. Rejections are paired with a near-identical
//! accepted program, so a test cannot pass by recovering nothing.

use evm_re::analyze_bytecode;
use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::ir::{StorageAccessKind, SymbolicSummary, analyze_symbolic};
use evm_re::keccak256_hex;
use std::time::{Duration, Instant};

const ADD: u8 = 0x01;
const MUL: u8 = 0x02;
const KECCAK256: u8 = 0x20;
const CALLER: u8 = 0x33;
const CALLDATALOAD: u8 = 0x35;
const CALLDATACOPY: u8 = 0x37;
const POP: u8 = 0x50;
const MSTORE: u8 = 0x52;
const SLOAD: u8 = 0x54;
const SSTORE: u8 = 0x55;
const JUMP: u8 = 0x56;
const JUMPDEST: u8 = 0x5b;
const PUSH1: u8 = 0x60;
const SWAP1: u8 = 0x90;
const STOP: u8 = 0x00;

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
        format!("{NAMESPACE}00 rw"),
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
            "VyperProbe" => ["0x0 rw", "0x1 w", "map 0x2 rw", "map 0x3 rw", "map 0x4 r"]
                .map(String::from)
                .to_vec(),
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
    assert_eq!(rows, 23);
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

#[test]
fn literal_hashes_resolve_to_the_slot_they_were_computed_from() {
    let known = ["0x9 r", "map 0x3 r"];
    let element = keccak(&[word(9)]);
    assert_eq!(storage(&read_literal(9, element)), known);
    assert_eq!(storage(&read_literal(9, plus_one(element))), known);
    // Key 0, and a key that occurs in the code (0x40 is the hash length).
    assert_eq!(
        storage(&read_literal(9, keccak(&[word(0), word(3)]))),
        known
    );
    let member = plus_one(keccak(&[word(0x40), word(3)]));
    assert_eq!(storage(&read_literal(9, member)), known);
}

#[test]
fn unrelated_literals_are_kept_as_they_are() {
    let raw = |w: [u8; 32]| format!("0x{} r", hex::encode(w));
    for address in [
        keccak(&[word(8)]),             // slot 8 is never accessed
        keccak(&[word(0), word(9)]),    // slot 9 is not a mapping
        keccak(&[word(0x77), word(3)]), // the key does not occur in the code
        keccak(&[word(3)]),             // slot 3 is a mapping, not an array
    ] {
        let expected = vec!["0x9 r".to_string(), raw(address), "map 0x3 r".to_string()];
        assert_eq!(storage(&read_literal(9, address)), sorted(expected));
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
    let started = Instant::now();
    let slots = analyze(&code).storage_slots;
    assert_eq!(slots.len(), 512);
    let elapsed = started.elapsed();
    assert!(elapsed < Duration::from_secs(2), "took {elapsed:?}");
}
