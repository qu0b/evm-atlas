use super::*;
use crate::verify::{ImmutableRange, VerificationTier, keccak256_hex};
use std::collections::BTreeSet;

/// solc's metadata with this digest, for the version 0.8.`patch`.
fn metadata(digest: u8, patch: u8) -> Vec<u8> {
    let mut cbor = vec![0xa2, 0x64];
    cbor.extend_from_slice(b"ipfs");
    cbor.extend_from_slice(&[0x58, 0x22, 0x12, 0x20]);
    cbor.extend_from_slice(&[digest; 32]);
    cbor.extend_from_slice(b"\x64solc\x43\x00\x08");
    cbor.extend_from_slice(&[patch, 0x00, 0x33]);
    cbor
}

/// `PUSH32 a, SLOAD, PUSH32 b, PUSH32 a, STOP`, a digest of another contract, and metadata.
fn code(a: u8, b: u8, again: u8, child: u8, tail: &[u8]) -> Vec<u8> {
    let mut code = vec![0x7f];
    code.extend_from_slice(&[a; 32]);
    code.extend_from_slice(&[0x54, 0x7f]);
    code.extend_from_slice(&[b; 32]);
    code.push(0x7f);
    code.extend_from_slice(&[again; 32]);
    code.push(0x00);
    code.extend_from_slice(&[child; 32]);
    code.push(0x00);
    code.extend_from_slice(tail);
    code
}

fn compiled() -> CompiledRuntime {
    let open = |offset, label: &str| ImmutableRange {
        offset,
        len: 32,
        label: Some(label.into()),
    };
    CompiledRuntime {
        runtime: code(0, 0, 0, 7, &metadata(1, 28)),
        open_ranges: vec![open(1, "a"), open(35, "b"), open(68, "a")],
        embedded_digests: std::iter::once(101..133).collect(),
        compiler_version: "0.8.28+commit.7893614a".into(),
        without_digest: false,
    }
}

fn catalog(codes: &[Vec<u8>]) -> AtlasStore {
    let mut store = AtlasStore::open_in_memory().unwrap();
    for code in codes {
        store
            .upsert_bytecode(code, None, None, "rpc", None)
            .unwrap();
    }
    store
}

fn sorted(codes: &[Vec<u8>]) -> Vec<String> {
    let codehashes: BTreeSet<String> = codes.iter().map(|code| keccak256_hex(code)).collect();
    codehashes.into_iter().collect()
}

#[test]
fn siblings_differ_only_where_the_source_leaves_it_open() {
    let (tail, compiled) = (metadata(1, 28), compiled());
    let target = code(3, 4, 3, 7, &tail);
    let siblings = [
        code(5, 6, 5, 7, &tail),
        code(3, 9, 3, 7, &tail),
        code(3, 4, 3, 7, &metadata(2, 28)),
        code(3, 4, 3, 8, &tail),
        // What the compiler prints, which is T0.
        compiled.runtime.clone(),
    ];
    let longer = [&code(3, 4, 3, 7, &tail)[..], &[0x00]].concat();
    let mut other_opcode = code(5, 6, 5, 7, &tail);
    other_opcode[33] = 0x55;
    let others = [
        // One immutable with two values.
        code(3, 4, 5, 7, &tail),
        code(3, 4, 3, 7, &metadata(1, 27)),
        other_opcode,
        longer,
        code(3, 4, 3, 7, &[]),
    ];
    let everything = [&siblings[..], &others, std::slice::from_ref(&target)].concat();
    let store = catalog(&everything);
    let target = keccak256_hex(&target);

    let found = find(&store, &compiled, &target, 100).unwrap();
    assert_eq!(found.codehashes, sorted(&siblings));
    assert_eq!(found.omitted, 0);

    let first = find(&store, &compiled, &target, 2).unwrap();
    assert_eq!(first.codehashes, sorted(&siblings)[..2]);
    assert_eq!(first.omitted, 3);

    // No child whose digest may differ, and no metadata at all.
    let strict = CompiledRuntime {
        embedded_digests: Vec::new(),
        without_digest: true,
        ..compiled
    };
    let found = find(&store, &strict, &target, 100).unwrap();
    let kept = [&siblings[..2], &siblings[4..]].concat();
    assert_eq!(found.codehashes, sorted(&kept));
}

/// The quick comparison may only drop what the full one refuses.
#[test]
fn every_changed_byte_is_judged_as_by_the_full_comparison() {
    let compiled = compiled();
    let free = free_bytes(&compiled).unwrap();
    let proven = |code: &[u8]| {
        let report = verify_recompiled(code, &compiled);
        report.tier.map_or(0, VerificationTier::rank) >= 3
    };
    for (i, free) in free.iter().enumerate() {
        let mut changed = compiled.runtime.clone();
        changed[i] ^= 0x01;
        // Both references to `a` have to say the same.
        for (from, to) in [(1..33, 67), (68..100, -67)] {
            if from.contains(&i) {
                changed[i.checked_add_signed(to).unwrap()] ^= 0x01;
            }
        }
        assert_eq!(proven(&changed), *free, "byte {i}");
    }
}

#[test]
fn a_damaged_catalog_is_an_error_and_not_a_missing_sibling() {
    let compiled = compiled();
    let sibling = code(5, 6, 5, 7, &metadata(1, 28));
    let store = catalog(&[sibling]);
    let other = zstd::encode_all(&compiled.runtime[..], 3).unwrap();
    store
        .conn
        .execute("UPDATE bytecodes SET bytecode_zstd = ?1", [other])
        .unwrap();
    let err = find(&store, &compiled, "0x", 100).unwrap_err();
    assert!(format!("{err:#}").contains("damaged"), "{err:#}");
}
