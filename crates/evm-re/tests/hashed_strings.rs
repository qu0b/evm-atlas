//! A `string` or `bytes` key is hashed together with the slot behind it, also if that slot is 0, and a
//! string that is hashed on its own is no key. Slots that are constant hashes are reported as what they
//! were computed from.
//!
//! Every rejection is paired with a near-identical accepted program, so a test cannot pass by recovering
//! nothing.

mod timing;

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::ir::{StorageAccessKind, analyze_symbolic};
use evm_re::{analyze_bytecode, keccak256_hex};
use std::time::Duration;

const ADD: u8 = 0x01;
const SUB: u8 = 0x03;
const NOT: u8 = 0x19;
const KECCAK256: u8 = 0x20;
const CALLER: u8 = 0x33;
const CALLDATALOAD: u8 = 0x35;
const CALLDATASIZE: u8 = 0x36;
const CALLDATACOPY: u8 = 0x37;
const POP: u8 = 0x50;
const MSTORE: u8 = 0x52;
const SLOAD: u8 = 0x54;
const JUMPDEST: u8 = 0x5b;
const PUSH1: u8 = 0x60;
const PUSH32: u8 = 0x7f;
const DUP1: u8 = 0x80;
const DUP2: u8 = 0x81;
const DUP3: u8 = 0x82;
const DUP4: u8 = 0x83;
const DUP5: u8 = 0x84;
const SWAP1: u8 = 0x90;
const STOP: u8 = 0x00;

const MATRIX: &str = include_str!("fixtures/hashed_strings/matrix.txt");

/// Sorted accesses as `<slot> <r|w|rw>`, with mappings written as `map <slot> ..`.
fn storage(code: &[u8]) -> Vec<String> {
    let insns = disassemble(code);
    let cfg = ControlFlowGraph::build(&insns);
    let summary = analyze_symbolic(&insns, &cfg);
    let slots = summary.storage_slots.iter().map(|s| {
        let access = match s.access {
            StorageAccessKind::Read => "r",
            StorageAccessKind::Write => "w",
            StorageAccessKind::ReadWrite => "rw",
        };
        let prefix = if s.is_mapping { "map " } else { "" };
        format!("{prefix}{} {access}", s.slot)
    });
    let mut slots: Vec<String> = slots.collect();
    slots.sort();
    slots
}

fn concat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn word(v: u8) -> [u8; 32] {
    let mut w = [0; 32];
    w[31] = v;
    w
}

fn keccak(bytes: &[u8]) -> [u8; 32] {
    let digest = hex::decode(&keccak256_hex(bytes)[2..]).expect("hex digest");
    digest.try_into().expect("32 bytes")
}

fn pair(first: [u8; 32], second: [u8; 32]) -> [u8; 32] {
    keccak(&[first, second].concat())
}

fn push32(w: [u8; 32]) -> Vec<u8> {
    concat(&[&[PUSH32], &w])
}

fn read(slot: [u8; 32]) -> Vec<u8> {
    concat(&[&push32(slot), &[SLOAD, POP]])
}

fn raw(slot: [u8; 32]) -> String {
    format!("0x{} r", hex::encode(slot))
}

fn matrix() -> impl Iterator<Item = [&'static str; 4]> {
    let rows = MATRIX.lines().filter(|row| !row.starts_with('#'));
    rows.map(|row| {
        let cols: Vec<&str> = row.split(' ').collect();
        cols.try_into().expect("four columns")
    })
}

// ---------------------------------------------------------------------------------------------
// Compiler matrix
// ---------------------------------------------------------------------------------------------

#[test]
fn compiled_contracts_report_exactly_their_layout() {
    let fee = format!("{} w", keccak256_hex(b"evm-atlas.fee"));
    let mut rows = 0;
    for [contract, version, mode, runtime] in matrix() {
        let storage: &[&str] = match contract {
            "StringKeyProbe" => &["map 0x0 w", "map 0x1 w"],
            "StringSlotProbe" => &[],
            "ConstantHashProbe" if mode == "via-ir" => &["0x0 rw", &fee, "map 0x2 rw"],
            "ConstantHashProbe" => &["0x0 rw", &fee, "map 0x2 w"],
            other => panic!("unknown contract {other}"),
        };
        let code = hex::decode(runtime).expect("fixture hex");
        let code = &code[..analyze_bytecode(&code).0.exec_len];
        assert_eq!(self::storage(code), storage, "{contract} {version} {mode}");
        rows += 1;
    }
    assert_eq!(rows, 62);
}

// ---------------------------------------------------------------------------------------------
// Keys of any length
// ---------------------------------------------------------------------------------------------

/// Reads the slot `keccak256(start, end + n - start)`, where `word` was stored at `end`.
fn hash_from_start(word: &[u8], n: &[u8]) -> Vec<u8> {
    // start = calldataload(0); end = start + calldatasize(); mstore(end, word);
    // sload(keccak256(start, (end + n) - start))
    let head = [PUSH1, 0, CALLDATALOAD, DUP1, CALLDATASIZE, ADD];
    let store = concat(&[word, &[DUP2, MSTORE]]);
    let hash = [DUP2, SWAP1, SUB, DUP2, KECCAK256, SLOAD, STOP];
    concat(&[&head, &store, n, &[ADD], &hash])
}

#[test]
fn a_zero_right_behind_a_key_is_slot_0() {
    let zero = [PUSH1, 0];
    assert_eq!(
        storage(&hash_from_start(&zero, &[PUSH1, 0x20])),
        ["map 0x0 r"]
    );
    // The same number written as `~(~0x20)`.
    let mut not = push32([0xff; 32]);
    not[32] = !0x20;
    not.push(NOT);
    assert_eq!(storage(&hash_from_start(&zero, &not)), ["map 0x0 r"]);

    // The zero terminates the string, the range ends within it or elsewhere, or nobody knows where.
    for n in [0, 0x1f, 0x21, 0x40] {
        assert!(
            storage(&hash_from_start(&zero, &[PUSH1, n])).is_empty(),
            "{n}"
        );
    }
    let unknown = [PUSH1, 0x44, CALLDATALOAD];
    assert!(storage(&hash_from_start(&zero, &unknown)).is_empty());
}

#[test]
fn only_words_that_are_hashed_as_a_whole_are_slots() {
    let slot = [PUSH1, 7];
    for (n, expected) in [
        (0x20, &["map 0x7 r"][..]),
        (0x24, &[]),
        (0x1f, &[]),
        (0, &[]),
    ] {
        assert_eq!(
            storage(&hash_from_start(&slot, &[PUSH1, n])),
            expected,
            "{n}"
        );
    }
    // Nothing says that the range ends with the word.
    let unknown = [PUSH1, 0x44, CALLDATALOAD];
    assert!(storage(&hash_from_start(&slot, &unknown)).is_empty());
}

#[test]
fn a_slot_in_front_of_a_seed_begins_the_range() {
    // Solady's sets: mstore(4, <seed>); mstore(<at>, 7); sload(keccak256(0, <len>))
    let program = |at: u8, len: u8| {
        let seed = [0x63, 0x97, 0x86, 0x9c, 0xad, PUSH1, 4, MSTORE];
        let hash = [PUSH1, 7, PUSH1, at, MSTORE, PUSH1, len, PUSH1, 0, KECCAK256];
        storage(&concat(&[&seed, &hash, &[SLOAD, STOP]]))
    };
    assert_eq!(program(0, 0x24), ["map 0x7 r"]);
    for (at, len) in [(1, 0x24), (2, 0x33), (0x20, 0x24)] {
        assert!(program(at, len).is_empty(), "{at} {len}");
    }
}

#[test]
fn literal_addresses_are_known_in_the_next_block() {
    // calldatacopy(0, 4, 3); mstore(<at>, 7); and in the next block sload(keccak256(0, 0x23))
    let program = |at: u8| {
        let key = [PUSH1, 3, PUSH1, 4, PUSH1, 0, CALLDATACOPY];
        let store = [PUSH1, 7, PUSH1, at, MSTORE, JUMPDEST];
        let hash = [PUSH1, 0x23, PUSH1, 0, KECCAK256, SLOAD, STOP];
        storage(&concat(&[&key, &store, &hash]))
    };
    assert_eq!(program(3), ["map 0x7 r"]);
    assert!(program(2).is_empty() && program(4).is_empty());
}

#[test]
fn a_pointer_from_another_block_can_be_the_start() {
    // via-IR: let end := add(start, n); mstore(end, 7); <between>; sload(keccak256(start, <len>)) where `start`,
    // `n`, and 0x20 come from earlier blocks.
    let program = |between: &[u8], len: &[u8]| {
        let head = [PUSH1, 0x20, PUSH1, 0, CALLDATALOAD, CALLDATASIZE, JUMPDEST];
        let store = [DUP1, DUP3, ADD, PUSH1, 7, DUP2, MSTORE];
        // [0x20, start, n, end]
        let hash = [DUP4, KECCAK256, SLOAD, STOP];
        storage(&concat(&[&head, &store, between, len, &hash]))
    };
    // end - start + 0x20, where the pointer cancels out, in the block of the store or in another one
    let difference = [DUP3, DUP2, SUB, DUP5, ADD];
    assert_eq!(program(&[], &difference), ["map 0x7 r"]);
    assert_eq!(program(&[JUMPDEST], &difference), ["map 0x7 r"]);
    // The number is part of all three, so it is no key in front of the slot:
    // mstore(y + n, 7); sload(keccak256(x + n, n)) with [x, y, n] from an earlier block
    let head = [PUSH1, 0, CALLDATALOAD, CALLDATASIZE, DUP1, JUMPDEST];
    let store = [DUP1, DUP3, ADD, PUSH1, 7, SWAP1, MSTORE];
    let hash = [DUP1, DUP1, DUP5, ADD, KECCAK256, SLOAD, STOP];
    assert!(storage(&concat(&[&head, &store, &hash])).is_empty());
    // Memory changed in between, or the length is that of something else.
    let copy = [CALLDATASIZE, PUSH1, 0, PUSH1, 0x80, CALLDATACOPY];
    assert!(program(&copy, &difference).is_empty());
    let masked = [PUSH1, 0xff, PUSH1, 4, CALLDATALOAD, 0x16];
    for len in [&[CALLDATASIZE][..], &[DUP2], &[DUP1], &masked] {
        assert!(program(&[], len).is_empty(), "{len:02x?}");
        assert!(program(&[JUMPDEST], len).is_empty(), "{len:02x?}");
    }
}

#[test]
fn a_slot_that_is_hashed_alone_is_an_array() {
    // mstore(p, 7); sload(keccak256(p, (p + <n>) - p))
    let program = |n: u8| {
        let head = [PUSH1, 0, CALLDATALOAD, PUSH1, 7, DUP2, MSTORE, DUP1, DUP1];
        let hash = [PUSH1, n, ADD, SUB, SWAP1, KECCAK256, SLOAD, STOP];
        storage(&concat(&[&head, &hash]))
    };
    assert_eq!(program(0x20), ["0x7 r"]);
    for n in [0, 0x40] {
        assert!(program(n).is_empty(), "{n}");
    }
    // 31 zeros
    assert_eq!(program(0x1f), [raw(keccak(&[0; 31]))]);
}

#[test]
fn another_write_behind_the_zero_leaves_nothing_to_go_by() {
    let program = |len: u8| {
        let copy = [PUSH1, len, PUSH1, 0, PUSH1, 0x80, CALLDATACOPY];
        let word = concat(&[&[PUSH1, 0, DUP2, MSTORE], &copy]);
        let head = [PUSH1, 0, CALLDATALOAD, DUP1, CALLDATASIZE, ADD];
        let hash = [PUSH1, 0x20, ADD, DUP2, SWAP1, SUB, DUP2, KECCAK256, SLOAD];
        concat(&[&head, &word, &hash, &[STOP]])
    };
    assert!(storage(&program(1)).is_empty());
    // A jump target in between may be reached from elsewhere, with another end on the stack.
    let mut code = hash_from_start(&[PUSH1, 0], &[PUSH1, 0x20]);
    assert_eq!(storage(&code), ["map 0x0 r"]);
    code.insert(10, JUMPDEST);
    assert!(storage(&code).is_empty());
}

// ---------------------------------------------------------------------------------------------
// Constant strings
// ---------------------------------------------------------------------------------------------

/// Stores `text` at `offset`, which leaves an address, and reads the slot `keccak256(offset, len)`.
fn hash_text(text: &[u8], offset: &[u8], len: u8) -> Vec<u8> {
    let mut code = offset.to_vec();
    for (i, chunk) in text.chunks(32).enumerate() {
        let mut word = [0; 32];
        word[..chunk.len()].copy_from_slice(chunk);
        let at = [DUP2, PUSH1, 32 * i as u8, ADD, MSTORE];
        code.extend(concat(&[&push32(word), &at]));
    }
    concat(&[&code, &[PUSH1, len, SWAP1, KECCAK256, SLOAD, STOP]])
}

#[test]
fn a_slot_that_is_hashed_at_run_time_is_the_hash_of_the_string() {
    let known: &[u8] = &[PUSH1, 0x80];
    let unknown: &[u8] = &[PUSH1, 0, CALLDATALOAD];
    let short = b"evm-atlas.vault.fee";
    let long = b"evm-atlas.proxy.implementation.address";
    let len = |text: &[u8]| text.len() as u8;
    for offset in [known, unknown] {
        let program = hash_text(short, offset, len(short));
        assert_eq!(storage(&program), [raw(keccak(short))]);
        // Less than the string is another string.
        let program = hash_text(short, offset, 9);
        assert_eq!(storage(&program), [raw(keccak(&short[..9]))]);
    }
    assert_eq!(
        storage(&hash_text(long, known, len(long))),
        [raw(keccak(long))]
    );
    // Only the last word is known at an unknown offset, and only the stored words at a known one.
    assert!(storage(&hash_text(long, unknown, len(long))).is_empty());
    assert!(storage(&hash_text(short, known, 0x21)).is_empty());
    // Longer than any string that is looked at.
    assert!(storage(&hash_text(&[b'a'; 0xa0], known, 0x81)).is_empty());
}

#[test]
fn a_part_of_the_last_word_is_not_its_start() {
    // At an unknown address, sload(keccak256(address + by, 19))
    let text = b"evm-atlas.vault.fee";
    let program = |by: u8| {
        let mut code = hash_text(text, &[PUSH1, 0, CALLDATALOAD], text.len() as u8);
        let hash = code.split_off(code.len() - 3);
        assert_eq!(hash, [KECCAK256, SLOAD, STOP]);
        concat(&[&code, &[PUSH1, by, ADD], &hash])
    };
    assert_eq!(storage(&program(0)), [raw(keccak(text))]);
    for by in [1, 13, 32] {
        assert!(storage(&program(by)).is_empty(), "{by}");
    }
}

#[test]
fn a_string_that_varies_is_no_constant_slot() {
    // mstore(0x80, caller()); sload(keccak256(0x80, 0x13))
    let store = [CALLER, PUSH1, 0x80, MSTORE];
    let hash = [PUSH1, 0x13, PUSH1, 0x80, KECCAK256, SLOAD, STOP];
    assert!(storage(&concat(&[&store, &hash])).is_empty());
}

// ---------------------------------------------------------------------------------------------
// Mappings that only have constant keys
// ---------------------------------------------------------------------------------------------

#[test]
fn a_mapping_with_constant_keys_only_is_found_near_the_other_variables() {
    let program = |address: [u8; 32]| {
        concat(&[
            &[PUSH1, 1, SLOAD, POP],
            &push32([0xab; 32]),
            &[POP],
            &read(address),
        ])
    };
    let role = [0xab; 32];
    let mut member = pair(role, word(4));
    assert_eq!(storage(&program(member)), ["0x1 r", "map 0x4 r"]);
    member[31] = member[31].checked_add(2).expect("no carry");
    assert_eq!(storage(&program(member)), ["0x1 r", "map 0x4 r"]);
    // m[0][3], and m[0] occurs as a literal too.
    let nested = pair(word(3), pair(word(0), word(4)));
    let code = concat(&[&push32(pair(word(0), word(4))), &[POP], &program(nested)]);
    assert_eq!(storage(&code), ["0x1 r", "map 0x4 r"]);

    // Too far from slot 1, a key that is nowhere in the code, or a slot that is in use itself.
    for address in [
        pair(role, word(10)),
        pair([0xac; 32], word(4)),
        pair(role, word(1)),
    ] {
        let mut expected = vec!["0x1 r".to_string(), raw(address)];
        expected.sort();
        assert_eq!(storage(&program(address)), expected);
    }
}

#[test]
fn a_small_key_next_to_a_long_literal_belongs_to_a_slot_chosen_by_hand() {
    let base = [0xab; 32];
    let program = |address| concat(&[&push32(base), &[POP], &read(address)]);
    let expected = format!("map {}", raw(base));
    assert_eq!(storage(&program(pair(word(3), base))), [expected]);
    // The same words the other way around.
    assert_eq!(storage(&program(pair(base, word(3)))), ["map 0x3 r"]);
}

// ---------------------------------------------------------------------------------------------
// Hostile code
// ---------------------------------------------------------------------------------------------

#[test]
fn sums_in_hostile_code_are_bounded() {
    // Sums of thousands of values, sums that double, and a hash with an unknown end after each.
    let hash = [CALLER, CALLDATASIZE, KECCAK256, POP];
    let sum = concat(&[&[CALLDATASIZE, ADD, DUP1, DUP1, MSTORE], &hash]);
    let double = concat(&[&[DUP1, ADD, DUP1, DUP1, MSTORE], &hash]);
    let deep = [
        CALLDATASIZE,
        DUP4,
        SUB,
        DUP1,
        DUP2,
        MSTORE,
        CALLER,
        DUP2,
        KECCAK256,
    ];
    for block in [&sum[..], &double, &deep] {
        let code: Vec<u8> = block.iter().copied().cycle().take(24_576).collect();
        let (_, elapsed) = timing::timed(|| storage(&concat(&[&[CALLER], &code])));
        assert!(elapsed < Duration::from_secs(2), "took {elapsed:?}");
    }
}

#[test]
fn truncated_contracts_never_panic() {
    for [_, _, _, runtime] in matrix().step_by(9) {
        let code = hex::decode(runtime).expect("fixture hex");
        for len in (0..code.len()).step_by(7) {
            storage(&code[..len]);
        }
    }
}
