//! `string` and `bytes` keys of whole words, such as `m[abi.encode(a, b)]`, and such keys at any slot number.
//!
//! The same bytes are hashed for `keccak256(abi.encode(a, b, 5))`. Only the order of the stores differs: a
//! slot is stored last, while encoding ends with a length and the pointer to free memory. Assembly that writes three
//! words and hashes them has a literal length, while solc computes the length of a key with its slot.

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::ir::analyze_symbolic;

const MATRIX: &str = include_str!("fixtures/whole_word_keys/matrix.txt");
const PLACED: &str = "0x1234567890123456789012345678901234567890123456789012345678901234";
const PUSH1: u8 = 0x60;
const PUSH32: u8 = 0x7f;
const MSTORE: u8 = 0x52;
const ADD: u8 = 0x01;
/// `sload(keccak256(..))` of the two items on the stack
const READ: [u8; 4] = [0x20, 0x54, 0x50, 0x00];

fn analyze(code: &[u8]) -> Vec<(String, bool)> {
    let insns = disassemble(code);
    let slots = analyze_symbolic(&insns, &ControlFlowGraph::build(&insns)).storage_slots;
    slots.into_iter().map(|s| (s.slot, s.is_mapping)).collect()
}

#[test]
fn compiled_keys_are_found_and_encoded_addresses_are_not() {
    let mut rows = 0;
    for row in MATRIX.lines().filter(|row| !row.starts_with('#')) {
        let cols: Vec<&str> = row.split(' ').collect();
        let [contract, version, mode, runtime] = cols[..] else {
            panic!("malformed matrix row");
        };
        let slots = analyze(&hex::decode(runtime).expect("fixture hex"));
        let mut found: Vec<&str> = Vec::new();
        for (slot, is_mapping) in &slots {
            if *is_mapping {
                found.push(slot);
            }
        }
        let label = format!("{contract} {version} {mode}");
        match (contract, mode) {
            ("EncodedAddressProbe" | "LinkedListProbe", _) => {
                assert_eq!(slots, [("0x0".into(), false)], "{label}")
            }
            // Via-IR stores the slot in a helper that several mappings share, so it is not known to end the
            // range. The optimizer computes the hash of the literal key.
            ("WholeWordKeyProbe", "via-ir") => assert!(found.is_empty(), "{label}"),
            ("WholeWordKeyProbe", "via-ir-optimized") => assert_eq!(found, [PLACED], "{label}"),
            ("WholeWordKeyProbe", _) => assert_eq!(found, ["0x1", PLACED, "0x2", "0x3"], "{label}"),
            (other, _) => panic!("unknown contract {other}"),
        }
        rows += 1;
    }
    assert_eq!(rows, 34);
}

/// `<p> + n - <p>`, as solc computes the length of what it has written behind `p`, which is on the stack.
fn length(n: u8) -> [u8; 7] {
    [0x80, PUSH1, n, ADD, 0x81, 0x90, 0x03]
}

/// `let p := 0x80; mstore(add(p, <at>), <word>); <between>; sload(keccak256(p, <len>))`
fn hashed(at: u8, word: [u8; 32], between: &[u8], len: &[u8]) -> Vec<(String, bool)> {
    let mut code = vec![PUSH1, 0x80, PUSH32];
    code.extend(word);
    code.extend([0x81, PUSH1, at, ADD, MSTORE]);
    code.extend(between);
    code.extend(len);
    code.extend([0x90]);
    code.extend(READ);
    analyze(&code)
}

#[test]
fn a_word_is_a_slot_only_if_it_is_stored_last_and_ends_the_range() {
    let mut five = [0; 32];
    five[31] = 5;
    let long: [u8; 32] = std::array::from_fn(|i| u8::try_from(i * 7 + 1).unwrap_or(0));
    let slot = |word: [u8; 32]| vec![(format!("0x{}", hex::encode(word)), true)];
    for len in [0x60, 0x80, 0xa0] {
        let len_of = length(len);
        assert_eq!(
            hashed(len - 0x20, five, &[], &len_of),
            [("0x5".into(), true)]
        );
        assert_eq!(hashed(len - 0x20, long, &[], &len_of), slot(long));
        // Entries of a list that assembly keeps in one hash table, for example.
        for word in [five, long] {
            assert!(hashed(len - 0x20, word, &[], &[PUSH1, len]).is_empty());
        }
        for word in [five, long] {
            // In front of the last word, or behind the range.
            assert!(hashed(len - 0x40, word, &[], &len_of).is_empty());
            assert!(hashed(len, word, &[], &len_of).is_empty());
            // `abi.encode` stores a length or a pointer behind the arguments.
            let pointer = [PUSH1, 0x80, PUSH1, 0x40, MSTORE];
            assert!(hashed(len - 0x20, word, &pointer, &len_of).is_empty());
        }
    }
    // A text of whole words ends like this as well.
    assert!(hashed(0x40, [b'a'; 32], &[], &length(0x60)).is_empty());
    // Keys that are no whole words can be at any slot as well, and end where they say.
    assert_eq!(hashed(0x43, long, &[], &[PUSH1, 0x63]), slot(long));
    assert!(hashed(0x42, long, &[], &[PUSH1, 0x63]).is_empty());
    // An unknown length does not show where the range ends. A small number is still a slot, as before.
    let unknown = [0x36];
    assert!(hashed(0x40, long, &[], &unknown).is_empty());
    assert_eq!(hashed(0x40, five, &[], &unknown), [("0x5".into(), true)]);
}
