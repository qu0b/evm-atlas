use super::*;
use crate::verify::{ImmutableRange, VerificationTier, keccak256_hex, verify_recompiled};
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
        maybe_unused: vec![],
        names_used_files: true,
        signatures: Default::default(),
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

/// The caller has no submission yet.
fn none(_codehash: &str) -> bool {
    false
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

    let found = find(&store, std::slice::from_ref(&compiled), &target, 100, none).unwrap();
    assert_eq!(found.codehashes, sorted(&siblings));
    assert_eq!(found.omitted, 0);

    let first = find(&store, std::slice::from_ref(&compiled), &target, 2, none).unwrap();
    assert_eq!(first.codehashes, sorted(&siblings)[..2]);
    assert_eq!(first.omitted, 3);
    // Those that the caller has do not count towards the limit, so the next search goes on.
    let has = |codehash: &str| first.codehashes.iter().any(|known| known == codehash);
    let next = find(&store, std::slice::from_ref(&compiled), &target, 2, has).unwrap();
    assert_eq!(next.codehashes, sorted(&siblings)[2..4]);
    assert_eq!((next.known, next.omitted), (2, 1));

    // No child whose digest may differ, and no metadata at all.
    let strict = CompiledRuntime {
        embedded_digests: Vec::new(),
        without_digest: true,
        ..compiled
    };
    let found = find(&store, &[strict], &target, 100, none).unwrap();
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
    let err = find(&store, std::slice::from_ref(&compiled), "0x", 100, none).unwrap_err();
    assert!(format!("{err:#}").contains("damaged"), "{err:#}");
}

/// The target has the digest that the compiler prints for the embedded contract, so nothing asked yet
/// what else in the code is one. The stand-in for solc writes the digest of its input to `<digest>`.
#[cfg(unix)]
#[test]
fn siblings_with_another_embedded_digest_are_found_if_the_target_has_the_compiled_one() {
    use crate::verify::sha256_bytes;
    use std::path::Path;

    // Both look like the metadata of a child, but the source fixes the second one.
    let factory = |child: &[u8], constant: u8, tail: u8| {
        let mut child_metadata = metadata(0, 28);
        child_metadata[10..42].copy_from_slice(child);
        let parts = [&child_metadata, &[0x00][..], &metadata(constant, 28)];
        [&parts.concat()[..], &[0x00], &metadata(tail, 28)].concat()
    };
    let marker = [0xee; 32];
    let object = hex::encode(factory(&marker, 5, 1)).replace(&hex::encode(marker), "<digest>");
    let output = serde_json::json!({"contracts": {"F.sol": {"F": {
        "metadata": r#"{"compiler":{"version":"0.8.28+commit.7893614a"}}"#,
        "evm": {"deployedBytecode": {"object": object}},
    }}}})
    .to_string();
    let target = factory(&sha256_bytes(output.as_bytes()), 5, 1);
    let siblings = [factory(&[8; 32], 5, 1), factory(&[9; 32], 5, 2)];
    let others = [factory(&[8; 32], 6, 1), factory(&[9; 32], 6, 2)];

    let solc = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fake-solc.py");
    let compilers = Compilers {
        solc: Some(solc),
        vyper: None,
    };
    let submission: SubmissionBundle = serde_json::from_value(serde_json::json!({
        "schema_version": 1, "codehash": keccak256_hex(&target), "submitter": "alice",
        "license": "MIT", "language": "solidity", "compiler": "solc",
        "compiler_version": "0.8.28", "sources": {"F.sol": output},
    }))
    .unwrap();
    let search = |codes: &[Vec<u8>]| {
        let store = catalog(&[codes, std::slice::from_ref(&target)].concat());
        verify_submission_and_siblings(&submission, &target, &compilers, &store, 100, none).unwrap()
    };

    let (report, found) = search(&[&siblings[..], &others].concat());
    assert_eq!(report.tier, Some(VerificationTier::BytecodeExact));
    assert_eq!(found.codehashes, sorted(&siblings));
    // A constant that differs makes it compile again, and is still no digest.
    let (_, found) = search(&others);
    assert_eq!(found, Siblings::default());
}

/// Vyper 0.3.4 to 0.3.7 give one source several codes, and the first one that matches ends the search for
/// the target. The stand-in for Vyper chooses by the size of the environment.
#[cfg(unix)]
#[test]
fn siblings_with_the_functions_in_another_order_are_found() {
    use std::path::Path;

    let orders = [
        &[0x60, 0x01, 0x60, 0x02][..],
        &[0x60, 0x02, 0x60, 0x01, 0x00],
    ];
    let other = &[0x60, 0x03, 0x60, 0x01][..];
    let output = |version: &str, code: &[u8]| {
        serde_json::json!({
            "compiler": format!("vyper-{version}"),
            "contracts": {"src/Vault.vy": {"Vault": {
                "evm": {"deployedBytecode": {"object": format!("0x{}", hex::encode(code))}},
                // The last operand is the size of the immutables, which come behind the code.
                "ir": {"deploy": [0, {"seq": []}, 32]},
            }}},
        })
    };
    let vyper = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fake-vyper.py");
    let compilers = Compilers {
        solc: None,
        vyper: Some(vyper),
    };
    let deployed = |code: &[u8], limit: u8| [code, &[limit; 32]].concat();
    let everything: Vec<Vec<u8>> = [orders[0], orders[1], other]
        .iter()
        .flat_map(|code| [deployed(code, 7), deployed(code, 8)])
        .collect();
    for (version, first, both) in [("0.3.7", 0, true), ("0.3.7", 1, true), ("0.3.10", 0, false)] {
        let outputs = orders.map(|code| output(version, code));
        let target = deployed(orders[first], 7);
        let submission: SubmissionBundle = serde_json::from_value(serde_json::json!({
            "schema_version": 1, "codehash": keccak256_hex(&target), "submitter": "alice",
            "license": "MIT", "language": "vyper", "compiler": "vyper",
            "compiler_version": version,
            "sources": {"src/Vault.vy": serde_json::json!(outputs).to_string()},
        }))
        .unwrap();
        let store = catalog(&everything);
        let (report, found) =
            verify_submission_and_siblings(&submission, &target, &compilers, &store, 100, none)
                .unwrap();
        assert_eq!(report.tier, Some(VerificationTier::BytecodeExecMatch));
        let mut siblings = vec![deployed(orders[first], 8)];
        if both {
            siblings.extend([
                deployed(orders[1 - first], 7),
                deployed(orders[1 - first], 8),
            ]);
        }
        assert_eq!(found.codehashes, sorted(&siblings), "{version} {first}");
        assert_eq!((found.known, found.omitted), (0, 0));
    }
}
