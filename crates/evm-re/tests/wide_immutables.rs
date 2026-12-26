//! Immutables that fill all 32 bytes of their `PUSH32`, as hashes and short texts do. In the code of one deployment they
//! look like literals, but which side of a condition runs is up to the constructor.

use evm_re::ir::StorageAccessKind::{Read, ReadWrite};
use evm_re::selector::Mutability;
use evm_re::{analyze_bytecode, keccak256_hex};
use std::collections::BTreeSet;

const MATRIX: &str = include_str!("fixtures/wide_immutables/matrix.txt");

fn rows() -> Vec<(String, Vec<u8>)> {
    let rows = MATRIX.lines().filter(|row| !row.starts_with('#'));
    rows.map(|row| {
        let (label, runtime) = row.rsplit_once(' ').expect("malformed matrix row");
        (label.into(), hex::decode(runtime).expect("fixture hex"))
    })
    .collect()
}

#[test]
fn a_condition_on_an_immutable_hides_neither_side() {
    let variables = [
        ("0x0", false, ReadWrite), // total
        ("0x1", false, Read),      // longName, which this deployment never reads
        ("0x2", true, ReadWrite),  // used
        ("0x3", false, ReadWrite), // opened, which it never writes
    ]
    .map(|(slot, is_mapping, access)| (slot.to_string(), is_mapping, access));
    let hashes = |texts: &[&str]| -> BTreeSet<String> {
        texts.iter().map(|t| keccak256_hex(t.as_bytes())).collect()
    };
    let rows = rows();
    assert_eq!(rows.len(), 14);
    for (label, code) in rows {
        let report = analyze_bytecode(&code).0;
        // `pausedAt` is missing: whether a contract can pause is a literal, the same in every deployment.
        let storage = report.symbolic.storage_slots.into_iter();
        let storage: Vec<_> = storage.map(|s| (s.slot, s.is_mapping, s.access)).collect();
        assert_eq!(storage, variables, "{label}");
        let events = report.dispatch.events.into_iter().map(|e| e.topic0);
        let expected = hashes(&["Open(address)", "Listed(address)"]);
        assert_eq!(events.collect::<BTreeSet<_>>(), expected, "{label}");
        let mutability = |signature: &str| {
            let selector = &keccak256_hex(signature.as_bytes())[..10];
            let mut functions = report.dispatch.functions.iter();
            functions
                .find(|f| f.selector == selector)
                .unwrap()
                .mutability
        };
        assert_eq!(mutability("name()"), Mutability::View, "{label}");
        assert_eq!(
            mutability("enter(bytes32)"),
            Mutability::Nonpayable,
            "{label}"
        );
    }
}

/// A search in a list returns -1 for "not found", and the caller compares it with the same literal. An index of -1 would
/// be the slot in front of the list.
#[test]
fn a_negative_number_is_a_literal() {
    // i := <word>; if (i == <word>) stop; sload(3 + i)
    let program = |word: [u8; 32]| {
        let push = [&[0x7f][..], &word].concat();
        let compare = [&push[..], &[0x80], &push, &[0x14]].concat();
        let end = compare.len() as u8 + 8;
        let read = [0x60, end, 0x57, 0x60, 3, 0x01, 0x54, 0x00, 0x5b, 0x00];
        analyze_bytecode(&[&compare[..], &read].concat()).0
    };
    assert_eq!(program([0xff; 32]).symbolic.storage_slots.len(), 0);
    // An immutable may have another value in another deployment.
    assert_eq!(program([0xa7; 32]).symbolic.storage_slots.len(), 1);
}

#[test]
fn truncated_programs_do_not_panic() {
    let (_, code) = rows().swap_remove(4);
    for len in (0..code.len()).step_by(11) {
        analyze_bytecode(&code[..len]);
    }
}
