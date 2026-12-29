//! Solidity hashes the key of a mapping and then its slot, Vyper the slot and then the key. The words alone do not always
//! tell which one it was.

use evm_re::analyze_bytecode;
use evm_re::ir::SymbolicSummary;

const MATRIX: &str = include_str!("fixtures/order_of_hashes/matrix.txt");

fn symbolic(code: &[u8]) -> SymbolicSummary {
    analyze_bytecode(code).0.symbolic
}

fn rows() -> impl Iterator<Item = (&'static str, Vec<u8>)> {
    let rows = MATRIX.lines().filter(|row| !row.starts_with('#'));
    rows.map(|row| {
        let (label, runtime) = row.rsplit_once(' ').expect("label and runtime");
        (label, hex::decode(runtime).expect("hex"))
    })
}

/// `keccak256(20 . keccak256(x . 5))` is the place of `m[x][20]` for a mapping of Solidity at slot 5, and that of
/// `d[keccak256(_abi_encode(x, 5))]` for one of Vyper at slot 20. So it says nothing about the other mappings: the ones of
/// the Vyper contract were all read in Solidity's order because of it.
#[test]
fn a_key_that_is_a_hash_does_not_show_the_order() {
    let mut builds = [0, 0];
    for (label, code) in rows() {
        let (language, expected) = match label.split(' ').next() {
            Some("twin") => (0, &["0x5", "0x6"][..]),
            Some("hashed") => (1, &["0x14", "0x15", "0x16", "0x17"][..]),
            other => panic!("{other:?}"),
        };
        let summary = symbolic(&code);
        let slots = summary.storage_slots.iter();
        assert!(slots.clone().all(|slot| slot.is_mapping), "{label}");
        let slots: Vec<_> = slots.map(|slot| &slot.slot[..]).collect();
        assert_eq!(slots, expected, "{label}");
        assert_eq!(summary.unresolved_storage_writes, 0, "{label}");
        builds[language] += 1;
    }
    assert_eq!(builds, [8, 3]);
}

#[test]
fn cut_off_contracts_do_not_panic() {
    for (_, code) in rows() {
        for len in (0..code.len()).step_by(29) {
            symbolic(&code[..len]);
        }
    }
}
