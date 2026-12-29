//! Hand-written code hashes a key and a constant in words that overlap in memory: `mstore(0x0c, seed); mstore(0, key);
//! sstore(keccak256(0x0c, 0x20), value)`. What the second store leaves of the constant names the variable.
//!
//! Every program that has such a name is next to one that must not have it, because the constant can be a key, or
//! because the caller can choose the slot of another mapping. A write without a name counts.

#[expect(dead_code, reason = "programs and constants for `execution_oracle`")]
mod oracle;

use evm_re::analyze_bytecode;
use evm_re::ir::StorageAccessKind;
use oracle::{Input, Machine, U256, keccak};

const MATRIX: &str = include_str!("fixtures/seeded_slots/matrix.txt");

const ADD: u8 = 0x01;
const LT: u8 = 0x10;
const KECCAK256: u8 = 0x20;
const CALLDATALOAD: u8 = 0x35;
const POP: u8 = 0x50;
const MSTORE: u8 = 0x52;
const SLOAD: u8 = 0x54;
const SSTORE: u8 = 0x55;
const JUMPI: u8 = 0x57;
const JUMPDEST: u8 = 0x5b;
const PUSH1: u8 = 0x60;
const PUSH32: u8 = 0x7f;
const DUP1: u8 = 0x80;
const DUP2: u8 = 0x81;
const SWAP1: u8 = 0x90;
const STOP: u8 = 0x00;
const INVALID: u8 = 0xfe;

const SEED: [u8; 4] = [0x87, 0xa2, 0x11, 0xa2];
const KEY: Word = Word::Input(0);

/// Where in memory which word is stored, in this order.
type Stores<'a> = &'a [(u8, Word<'a>)];

/// Something to store in memory.
#[derive(Clone, Copy)]
enum Word<'a> {
    Constant(&'a [u8]),
    Input(u8),
}

/// Accesses as `<slot> <r|w|rw>`, with mappings written as `map <slot> ..`, and how many writes have no place.
fn storage(code: &[u8]) -> (Vec<String>, usize) {
    let summary = analyze_bytecode(code).0.symbolic;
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
    (slots, summary.unresolved_storage_writes)
}

fn push(code: &mut Vec<u8>, constant: &[u8]) {
    let length = u8::try_from(constant.len()).unwrap();
    code.push(PUSH1 - 1 + length);
    code.extend(constant);
}

/// `mstore(at, word)` for each of `stores`.
fn stores(stores: Stores) -> Vec<u8> {
    let mut code = Vec::new();
    for &(at, word) in stores {
        match word {
            Word::Constant(constant) => push(&mut code, constant),
            Word::Input(at) => code.extend([PUSH1, at, CALLDATALOAD]),
        }
        code.extend([PUSH1, at, MSTORE]);
    }
    code
}

/// `sstore(keccak256(start, length), calldataload(0x40))` behind `stores`.
fn program(words: Stores, start: u8, length: u8) -> Vec<u8> {
    let mut code = stores(words);
    code.extend([PUSH1, 0x40, CALLDATALOAD]);
    code.extend([PUSH1, length, PUSH1, start, KECCAK256, SSTORE, STOP]);
    code
}

const fn seed_in(at: u8) -> (u8, Word<'static>) {
    (at, Word::Constant(&SEED))
}

fn named() -> (Vec<String>, usize) {
    (vec!["map 0x87a211a2 w".to_string()], 0)
}

fn unknown() -> (Vec<String>, usize) {
    (vec![], 1)
}

/// The source is `seeded.sol`.
#[test]
fn compiled_code_has_a_mapping_for_each_seed() {
    let builds = MATRIX.lines().filter(|line| !line.starts_with('#'));
    let mut count = 0;
    for (build, code) in builds.map(|line| line.split_once(' ').unwrap()) {
        let (slots, writes) = storage(&hex::decode(code).unwrap());
        let expected = [
            "0x0 rw",
            "0x1 r",
            "map 0x1f2e3d4c5b6a7988 w",
            "map 0x2 rw",
            "map 0x51ced0a1 rw",
            "map 0x7c5f4e3d00000000 rw",
            "map 0x9b7c33e5 w",
        ];
        assert_eq!(slots, expected, "{build}");
        assert_eq!(writes, 0, "{build}");
        count += 1;
    }
    assert_eq!(count, 12);
}

#[test]
fn a_seed_is_what_is_left_of_a_constant() {
    let key = (0, KEY);
    assert_eq!(
        storage(&program(&[seed_in(0x0c), key], 0x0c, 0x20)),
        named()
    );
    // Between two keys.
    let two = [(0x20, Word::Input(0x20)), seed_in(0x0c), key];
    assert_eq!(storage(&program(&two, 0x0c, 0x34)), named());
    // Behind a number and an address.
    let behind = [seed_in(0x20), (0x14, Word::Input(0x20)), key];
    assert_eq!(storage(&program(&behind, 0, 0x40)), named());

    // Behind a key that is known.
    let constant = [seed_in(0x0c), (0, Word::Constant(&[0x7a; 20]))];
    assert_eq!(storage(&program(&constant, 0x0c, 0x20)), named());

    let rejected: [(&str, Stores, u8, u8); 6] = [
        (
            "overwritten",
            &[seed_in(0x0c), key, (0x0c, KEY)],
            0x0c,
            0x20,
        ),
        (
            "its end is overwritten",
            &[seed_in(0x0c), key, (0x28, KEY)],
            0x0c,
            0x20,
        ),
        ("not hashed", &[seed_in(0x0c), key], 0x00, 0x28),
        (
            "the number of a variable",
            &[(0x0c, Word::Constant(&[5])), key],
            0x0c,
            0x20,
        ),
        (
            "an address",
            &[(0x20, Word::Constant(&[0x7a; 20])), (0x0c, KEY)],
            0x0c,
            0x34,
        ),
        ("nothing was stored", &[key], 0x0c, 0x20),
    ];
    for (name, words, start, length) in rejected {
        let (slots, writes) = storage(&program(words, start, length));
        assert!(
            !slots.iter().any(|slot| slot.contains("87a211a2")),
            "{name}: {slots:?}"
        );
        assert_eq!(writes, 1, "{name}");
    }
}

#[test]
fn a_store_to_an_unknown_place_leaves_nothing() {
    let between = |code: &[u8]| {
        let hash = program(&[], 0x0c, 0x20);
        [&stores(&[seed_in(0x0c), (0, KEY)]), code, &hash].concat()
    };
    assert_eq!(storage(&between(&[])), named());
    // mstore(calldataload(0x20), 1), and the same at 0x60.
    let unknown_place = [PUSH1, 1, PUSH1, 0x20, CALLDATALOAD, MSTORE];
    assert_eq!(storage(&between(&unknown_place)), unknown());
    assert_eq!(storage(&between(&[PUSH1, 1, PUSH1, 0x60, MSTORE])), named());
}

/// Two ways lead to the hash. Only if both have left the same, the constant is known there.
#[test]
fn ways_with_different_seeds_have_no_name() {
    let program = |other: &[u8]| {
        let first = stores(&[seed_in(0x0c), (0, KEY)]);
        let second = stores(&[(0x0c, Word::Constant(other)), (0, KEY)]);
        // if (calldataload(0x20)) goto there; first; there: is reached with `second` or with both
        let mut code = second;
        code.extend([PUSH1, 0x20, CALLDATALOAD, PUSH1, 0, JUMPI]);
        let at = code.len() - 2;
        code.extend(first);
        code[at] = u8::try_from(code.len()).unwrap();
        code.push(JUMPDEST);
        code.extend(program(&[], 0x0c, 0x20));
        code
    };
    assert_eq!(storage(&program(&SEED)), named());
    let (slots, writes) = storage(&program(&[0x38, 0x37, 0x75, 0x08]));
    // Each way may be followed on its own. Then both names are right.
    let both = ["map 0x38377508 w", "map 0x87a211a2 w"];
    assert!(writes == 1 || slots == both, "{slots:?} {writes}");
}

/// `mapping(uint256 => ..)` at slot 2, written with the key `calldataload(0)`, by code that hashes a seed in the middle of
/// the key and takes the slot from the caller.
#[test]
fn the_caller_cannot_hide_a_write_to_another_mapping_behind_a_seed() {
    // The bytes 0x0c..0x4c: a key, eight zeros, the seed, and calldataload(0x20).
    let stored = [seed_in(0x0c), (0, KEY), (0x2c, Word::Input(0x20))];
    let code = program(&stored, 0x0c, 0x40);
    let words = [[0x11; 32], U256::from(2).to_be(), U256::from(7).to_be()];
    let input = Input {
        calldata: words.concat(),
        value: U256::from(0),
        caller: U256::from(1),
        pool: vec![U256::from(0)],
        seed: 0,
    };
    let mut machine = Machine::new(&code, &input);
    while machine.step().is_none() {}
    let mut hashed = [0; 64];
    hashed[..20].fill(0x11);
    hashed[28..32].copy_from_slice(&SEED);
    hashed[63] = 2;
    let written: Vec<_> = machine.into_storage().into_keys().collect();
    let element = (false, keccak(&hashed));
    assert_eq!(written, [element], "the element of a mapping at slot 2");
    assert_eq!(storage(&code), unknown());
    // With four bytes less, the last word begins with the seed, and no variable has such a number.
    assert_eq!(storage(&program(&stored, 0x0c, 0x3c)), named());
}

/// `sload(keccak256(2 . key))` reads a mapping in the order of Vyper. The store with a seed hashes 64 bytes, and the caller
/// chooses the first 32: with 2 there, it goes to an element of that mapping.
#[test]
fn the_caller_cannot_hide_a_write_to_a_mapping_in_the_order_of_vyper() {
    let read = |words: Stores| {
        let hash = [PUSH1, 0x40, PUSH1, 0, KECCAK256, SLOAD, POP];
        [stores(words), hash.to_vec()].concat()
    };
    let seeded = program(
        &[seed_in(0x20), (0x14, Word::Input(0x20)), (0, KEY)],
        0,
        0x40,
    );
    let slot = Word::Constant(&[2]);
    let vyper = [
        read(&[(0, slot), (0x20, Word::Input(0x60))]),
        seeded.clone(),
    ]
    .concat();
    let words = [U256::from(2), U256::from(5), U256::from(7), U256::from(9)];
    let input = Input {
        calldata: words.map(|word| word.to_be()).concat(),
        value: U256::from(0),
        caller: U256::from(1),
        pool: vec![U256::from(0)],
        seed: 0,
    };
    let mut machine = Machine::new(&vyper, &input);
    while machine.step().is_none() {}
    let mut hashed = [0; 64];
    hashed[31] = 2;
    hashed[51] = 5;
    hashed[60..].copy_from_slice(&SEED);
    assert!(
        machine
            .into_storage()
            .contains_key(&(false, keccak(&hashed)))
    );
    assert_eq!(storage(&vyper), (vec!["map 0x2 r".to_string()], 1));

    // In Solidity's order, the last word is the slot, and that has the seed.
    let solidity = [read(&[(0, Word::Input(0x60)), (0x20, slot)]), seeded].concat();
    let both = ["map 0x2 r", "map 0x87a211a2 w"].map(String::from).to_vec();
    assert_eq!(storage(&solidity), (both, 0));
}

/// Both hash the 40 bytes at 0x0c. One stores behind a key, eight zeros, the first seed, and eight bytes of the caller. The
/// other reads behind 36 bytes of the caller and the second seed, and these can be the same bytes. (Found by the audit.)
#[test]
fn a_store_behind_one_seed_can_be_one_behind_another() {
    let read = |words: Stores| {
        let hash = [PUSH1, 0x28, PUSH1, 0x0c, KECCAK256, SLOAD, POP];
        [stores(words), hash.to_vec()].concat()
    };
    let other = Word::Constant(&[0xbb; 4]);
    let store = program(
        &[seed_in(0x0c), (0, KEY), (0x2c, Word::Input(0x20))],
        0x0c,
        0x28,
    );
    let at_the_end = read(&[(0x14, other), (0x10, KEY)]);
    let both = ["map 0x87a211a2 w", "map 0xbbbbbbbb rw"]
        .map(String::from)
        .to_vec();
    assert_eq!(storage(&[at_the_end, store.clone()].concat()), (both, 0));
    // In the same place, the seeds are different bytes.
    let at_the_same_place = read(&[(0x0c, other), (0, KEY), (0x2c, Word::Input(0x20))]);
    let apart = ["map 0x87a211a2 w", "map 0xbbbbbbbb r"]
        .map(String::from)
        .to_vec();
    assert_eq!(storage(&[at_the_same_place, store].concat()), (apart, 0));
}

/// `h = keccak256(..); sstore(keccak256(h), 7)` and a read of the same kind behind another seed.
#[test]
fn a_second_hash_does_not_hide_what_the_first_one_can_be() {
    let again = [PUSH1, 0, MSTORE, PUSH1, 0x20, PUSH1, 0, KECCAK256];
    let access = |words: Stores, times: usize, what: &[u8]| {
        let hash = [PUSH1, 0x28, PUSH1, 0x0c, KECCAK256];
        [&stores(words)[..], &hash, &again.repeat(times), what].concat()
    };
    let other = Word::Constant(&[0xbb; 4]);
    let at_the_end = [(0x14, other), (0x10, KEY)];
    let at_the_same_place = [(0x0c, other), (0, KEY), (0x2c, Word::Input(0x20))];
    let written = [seed_in(0x0c), (0, KEY), (0x2c, Word::Input(0x20))];
    for times in [1, 2, 3] {
        for (words, kind) in [(&at_the_end[..], "rw"), (&at_the_same_place, "r")] {
            let code = [access(words, times, READ), access(&written, times, WRITE)].concat();
            let expected = [
                "map 0x87a211a2 w".to_string(),
                format!("map 0xbbbbbbbb {kind}"),
            ];
            assert_eq!(
                storage(&[code, vec![STOP]].concat()),
                (expected.to_vec(), 0)
            );
        }
    }
}

const READ: &[u8] = &[SLOAD, POP];
const WRITE: &[u8] = &[PUSH1, 7, SWAP1, SSTORE];

/// An element of the mapping at `slot`, or of one in as many others.
fn element(slot: &[u8], hashes: usize, what: &[u8]) -> Vec<u8> {
    let hash = [PUSH1, 0x40, PUSH1, 0, KECCAK256];
    let mut code = stores(&[(0, KEY), (0x20, Word::Constant(slot))]);
    code.extend(hash);
    for _ in 1..hashes {
        code.extend([PUSH1, 0x20, MSTORE]);
        code.extend(stores(&[(0, Word::Input(0x20))]));
        code.extend(hash);
    }
    [&code, what].concat()
}

/// `mstore(0x20, seed); mstore(at, b); mstore(0, a)`, and the first 64 bytes are hashed. The bytes behind `at + 32` are
/// those of the seed, with zeros in front of it.
fn seeded_element(at: u8, what: &[u8]) -> Vec<u8> {
    let seed = (0x20, Word::Constant(&SEED));
    let words = stores(&[seed, (at, Word::Input(0x20)), (0, KEY)]);
    [&words[..], &[PUSH1, 0x40, PUSH1, 0, KECCAK256], what].concat()
}

/// How the first of two variables is accessed if it is only read, and the other one is written.
fn kind_of(name: &str, code: &[&[u8]]) -> String {
    let (found, unknown) = storage(&[&code.concat()[..], &[STOP]].concat());
    assert_eq!((found.len(), unknown), (2, 0), "{found:?}");
    let line = found
        .iter()
        .find_map(|line| line.strip_prefix("map ")?.strip_prefix(name));
    line.unwrap_or_else(|| panic!("{found:?}"))
        .trim()
        .to_string()
}

/// `keccak256(b . keccak256(a . 2))` is the element of a mapping in another one. The caller can try `a` until the inner
/// hash ends with a short seed, but not until it ends with twelve given bytes, as those of Solady are.
#[test]
fn a_short_seed_can_be_the_end_of_a_hash() {
    let (short, long) = (0x1c, 0x14);
    for (hashes, at, kind) in [
        (1, short, "r"),
        (2, short, "rw"),
        (3, short, "rw"),
        (1, long, "r"),
        (2, long, "r"),
    ] {
        let written = [&element(&[2], hashes, READ)[..], &seeded_element(at, WRITE)];
        assert_eq!(kind_of("0x2 ", &written), kind, "{hashes} {at}");
        // The same address, if the other one is written.
        let read = [&element(&[2], hashes, WRITE)[..], &seeded_element(at, READ)];
        assert_eq!(kind_of("0x87a211a2 ", &read), kind, "{hashes} {at}");
    }
}

/// Twelve bytes next to each other are known here as well, but the caller only has to find the inner hash. It has the
/// place of the last 32 hashed bytes, and what is known in front of them can be a part of the key.
#[test]
fn only_the_known_bytes_of_the_last_word_are_hard_to_find() {
    for (at, kind) in [
        (0x24, "rw"),
        (0x28, "rw"),
        (0x2b, "rw"),
        (0x2c, "r"),
        (0x30, "r"),
    ] {
        // Zeros and the seed up to `at + 0x20`, then a word, and in front of them the end of another one.
        let words = stores(&[
            (at, Word::Constant(&SEED)),
            (at + 0x20, Word::Input(0x20)),
            (at - 0x0c, KEY),
        ]);
        let hash = [PUSH1, 0x40, PUSH1, 0x20, KECCAK256];
        let seeded = |what: &[u8]| [&words[..], &hash, what].concat();
        let written = [&element(&[2], 2, READ)[..], &seeded(WRITE)];
        assert_eq!(kind_of("0x2 ", &written), kind, "{at:#x}");
        let read = [&element(&[2], 2, WRITE)[..], &seeded(READ)];
        assert_eq!(kind_of("0x87a211a2 ", &read), kind, "{at:#x}");
    }
}

/// The author can give a mapping any slot, also one that ends with a seed. Then the caller can choose the bytes in front.
#[test]
fn a_slot_that_ends_with_a_seed_is_reached_from_it() {
    let slot = |end: [u8; 4]| [&[0x11; 28][..], &end].concat();
    for (end, kind) in [(SEED, "rw"), ([0x87, 0xa2, 0x11, 0xa3], "r")] {
        let slot = slot(end);
        let name = format!("0x{} ", hex::encode(&slot));
        let written = [&element(&slot, 1, READ)[..], &seeded_element(0x1c, WRITE)];
        assert_eq!(kind_of(&name, &written), kind);
        let read = [&element(&slot, 1, WRITE)[..], &seeded_element(0x1c, READ)];
        assert_eq!(kind_of("0x87a211a2 ", &read), kind);
    }
}

/// `require(index < sload(slot)); sstore(keccak256(slot) + index, 1)` next to a store with a seed.
#[test]
fn only_the_length_of_a_list_at_a_hash_can_be_what_a_seeded_store_writes() {
    let program = |slot: &[u8; 32]| {
        let list = keccak(slot).to_be();
        let mut code = stores(&[seed_in(0x0c), (0, KEY)]);
        code.extend([
            PUSH1,
            0x40,
            CALLDATALOAD,
            PUSH1,
            0x20,
            PUSH1,
            0x0c,
            KECCAK256,
            SSTORE,
        ]);
        // The index stays on the stack: calldataload(0x20) < sload(slot), or halt.
        code.extend([PUSH1, 0x20, CALLDATALOAD]);
        push(&mut code, slot);
        code.extend([SLOAD, DUP2, LT, PUSH1, 0, JUMPI, INVALID]);
        let target = code.len() - 3;
        code[target] = u8::try_from(code.len()).unwrap();
        code.extend([JUMPDEST, PUSH32]);
        code.extend(list);
        code.extend([ADD, PUSH1, 1, SWAP1, SSTORE, STOP]);
        code
    };
    let numbered = U256::from(3).to_be();
    assert_eq!(storage(&program(&numbered)).1, 0);
    // `owner` could be stored there with a key that nobody knows, but the author of the contract.
    let hashed = keccak(b"a list").to_be();
    assert_eq!(storage(&program(&hashed)).1, 1);
}

#[test]
fn cut_code_does_not_panic() {
    for line in MATRIX.lines().filter(|line| !line.starts_with('#')).take(2) {
        let code = hex::decode(line.split_once(' ').unwrap().1).unwrap();
        for end in (0..code.len()).step_by(13) {
            analyze_bytecode(&code[..end]);
        }
    }
    // A hash whose range ends behind the last address.
    let mut code = stores(&[seed_in(0x0c), (0, KEY)]);
    code.push(PUSH32);
    code.extend([0xff; 32]);
    code.extend([PUSH1, 0x0c, KECCAK256, DUP1, SSTORE, STOP]);
    analyze_bytecode(&code);
}
