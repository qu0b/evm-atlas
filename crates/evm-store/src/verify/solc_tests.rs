//! `tests/fixtures/solc/*.json` are unmodified outputs of real compilers for the source they
//! contain, so these tests need no compiler.

use super::*;
use crate::verify::{
    HostFault, NotChecked, VerificationTier, check_declared_ranges, verify_recompiled,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;

const FIXTURES: &[&str] = &[
    include_str!("../../tests/fixtures/solc/legacy-0.4.26.json"),
    include_str!("../../tests/fixtures/solc/legacy-0.6.12.json"),
    include_str!("../../tests/fixtures/solc/legacy-0.8.28.json"),
    include_str!("../../tests/fixtures/solc/ssa-cfg-0.8.39.json"),
    include_str!("../../tests/fixtures/solc/viair-0.8.28.json"),
];
const FILE: &str = "src/Vault.sol";

/// What the report leaves open if the code matches, and no digest confirms the text of the sources.
const OTHER_TEXT: [NotChecked; 2] = [NotChecked::Constructor, NotChecked::NamesAndComments];

/// `Vault` has a constant that looks like metadata and contains the address of its owner.
const CONSTANT: &str = include_str!("../../tests/fixtures/solc/constant-0.8.28.json");

fn fixtures() -> impl Iterator<Item = Value> {
    FIXTURES.iter().map(|f| serde_json::from_str(f).unwrap())
}

fn bundle(fixture: &Value, contract: &str) -> SubmissionBundle {
    SubmissionBundle {
        schema_version: 1,
        codehash: String::new(),
        submitter: "alice".into(),
        license: "MIT".into(),
        language: "solidity".into(),
        compiler: "solc".into(),
        compiler_version: fixture["compiler_version"].as_str().unwrap().into(),
        evm_version: None,
        optimizer_runs: None,
        via_ir: false,
        sources: BTreeMap::from([(FILE.into(), fixture["source"].as_str().unwrap().into())]),
        contract_name: Some(contract.into()),
        compiler_settings: fixture["settings"].as_object().cloned(),
        immutable_ranges: vec![],
        compiled_runtime_hex: String::new(),
        pass_name: None,
        model: None,
    }
}

fn compiled(fixture: &Value, contract: &str) -> CompiledRuntime {
    read_solc_output(
        &bundle(fixture, contract),
        &fixture["output"],
        Part::Runtime,
    )
    .unwrap()
}

fn runtime(hex: &Value) -> Vec<u8> {
    hex::decode(hex.as_str().unwrap()).unwrap()
}

#[test]
fn one_of_two_fields_says_that_the_code_comes_from_yul() {
    let fixture = fixtures().next().unwrap();
    let with = |settings: Option<Value>, via_ir| SubmissionBundle {
        compiler_settings: settings.map(|settings| settings.as_object().unwrap().clone()),
        via_ir,
        ..bundle(&fixture, "Vault")
    };
    assert!(with(None, true).is_via_ir() && with(Some(json!({"viaIR": true})), false).is_via_ir());
    for settings in [None, Some(json!({})), Some(json!({"viaIR": false}))] {
        assert!(!with(settings, false).is_via_ir());
    }
}

/// What the metadata says about the functions, next to what the code has.
#[test]
fn the_compiler_says_how_the_functions_are_called() {
    for fixture in fixtures() {
        let compiled = compiled(&fixture, "Vault");
        let (analysis, _, _) = evm_re::analyze_bytecode(&compiled.runtime);
        let mut selectors: Vec<String> = analysis
            .dispatch
            .functions
            .into_iter()
            .map(|function| function.selector)
            .collect();
        selectors.sort();
        assert!(!selectors.is_empty());
        let named: Vec<&String> = compiled.signatures.keys().collect();
        assert_eq!(named, selectors.iter().collect::<Vec<_>>());
    }
    let input = |kind: &str| json!({"type": kind, "name": "x"});
    let pair = json!({"type": "tuple", "components": [input("uint256"), input("bool")]});
    let nested = json!({"type": "tuple[2][]", "components": [pair, input("bytes")]});
    let abi = json!([
        {"type": "constructor", "inputs": [input("uint256")]},
        {"type": "event", "name": "Paid", "inputs": [input("address")]},
        {"type": "function", "name": "f", "inputs": [input("address"), nested, input("uint8[3]")]},
        {"type": "function", "name": "none", "inputs": []},
        // Of a library, which hashes a text that no ABI has.
        {"type": "function", "name": "add", "inputs": [input("Set.Data storage")]},
        {"type": "function", "inputs": []},
        {"type": "function", "name": "g", "inputs": [{"type": "tuple"}]},
        {"type": "function", "name": "h"},
        7,
    ]);
    let signatures = signatures(&abi);
    let names: BTreeSet<&str> = signatures.values().map(String::as_str).collect();
    let expected = ["f(address,((uint256,bool),bytes)[2][],uint8[3])", "none()"];
    assert_eq!(names, BTreeSet::from(expected));
    for (selector, signature) in &signatures {
        assert_eq!(selector[..], keccak256_hex(signature.as_bytes())[..10]);
    }
    for nothing in [json!(null), json!({}), json!("f()"), json!([])] {
        assert!(super::signatures(&nothing).is_empty());
    }
}

/// `compiled` with the digests that code compiled from other white space confirms.
fn confirm(compiled: CompiledRuntime, changed: &[u8]) -> CompiledRuntime {
    let changed = CompiledRuntime {
        runtime: changed.to_vec(),
        ..compiled.clone()
    };
    let candidates = digest_candidates(&compiled, changed.runtime.len());
    with_digests(compiled, &changed, candidates)
}

/// `code` with other bytes in the `ranges`.
fn invert(code: &[u8], ranges: &[Range<usize>]) -> Vec<u8> {
    let mut code = code.to_vec();
    for i in ranges.iter().cloned().flatten() {
        code[i] ^= 0xff;
    }
    code
}

/// What deployment does: write one value per name into every position left open.
fn deploy(compiled: &CompiledRuntime) -> (Vec<u8>, BTreeMap<String, String>) {
    let mut runtime = compiled.runtime.clone();
    let mut values = BTreeMap::new();
    for r in &compiled.open_ranges {
        let label = r.label.clone().unwrap();
        let next = 0x11 * (values.len() as u8 + 1);
        let value = values
            .entry(label)
            .or_insert_with(|| format!("0x{}", hex::encode(vec![next; r.len])));
        runtime[r.offset..r.offset + r.len].copy_from_slice(&hex::decode(&value[2..]).unwrap());
    }
    (runtime, values)
}

#[test]
fn deployed_contracts_match_and_their_values_are_reported() {
    for fixture in fixtures() {
        let version = fixture["compiler_version"].as_str().unwrap();
        let via_ir = fixture["settings"]["viaIR"] == true;
        for (contract, names) in [
            ("Vault", if version == "0.4.26" { 1 } else { 3 }),
            // The IR pipeline adds the guard only to libraries that need it.
            ("Doubler", if via_ir { 0 } else { 1 }),
            ("Factory", 0),
            ("Child", 0),
        ] {
            let compiled = compiled(&fixture, contract);
            assert!(compiled.compiler_version.starts_with(version));
            let (target, values) = deploy(&compiled);
            assert_eq!(values.len(), names, "{version} {contract}");

            let report = verify_recompiled(&target, &compiled);
            let expected = if names == 0 {
                VerificationTier::BytecodeExact
            } else {
                VerificationTier::BytecodeExecMatch
            };
            assert_eq!(report.tier, Some(expected), "{version} {contract}");
            assert_eq!(report.immutable_values, values);
            assert_eq!(report.source_digests, BTreeMap::new());
            assert_eq!(report.not_checked, [NotChecked::Constructor]);
            assert_eq!(
                report.recompiled_with.as_deref(),
                Some(compiled.compiler_version.as_str())
            );
        }
    }
}

#[test]
fn every_byte_the_compiler_fixes_must_match() {
    for fixture in fixtures() {
        let compiled = compiled(&fixture, "Vault");
        let (target, _) = deploy(&compiled);
        let digest = digest_at_end(&compiled).unwrap();
        let metadata = parse_metadata(&target).unwrap().offset;
        assert!(digest.start > metadata);
        let open = |i: usize| {
            digest.contains(&i)
                || compiled
                    .open_ranges
                    .iter()
                    .any(|r| (r.offset..r.offset + r.len).contains(&i))
        };
        for i in (0..target.len()).filter(|i| !open(*i)) {
            let mut other = target.clone();
            other[i] ^= 1;
            let report = verify_recompiled(&other, &compiled);
            let tier = report.tier;
            assert!(
                !matches!(
                    tier,
                    Some(VerificationTier::BytecodeExact | VerificationTier::BytecodeExecMatch)
                ),
                "byte {i}: {tier:?}"
            );
            // The report only blames the compiler if the code itself is the same.
            let says_code_matches = report.reason.contains("matches up to its metadata");
            assert_eq!(says_code_matches, i >= metadata, "byte {i}");
        }
    }
}

/// Whether the text of the sources is the one that the contract was compiled from. The code is the same
/// for any names and comments, so only its digest can tell.
#[test]
fn only_the_digest_confirms_names_and_comments() {
    for fixture in fixtures() {
        // `Vault` has immutables, so T1 is the best it can get, and `Child` has none.
        for contract in ["Vault", "Child"] {
            let compiled = compiled(&fixture, contract);
            let (target, values) = deploy(&compiled);
            let digest = digest_at_end(&compiled).unwrap();
            let flipped = |i: usize| {
                let mut code = target.clone();
                code[i] ^= 1;
                code
            };
            let same = verify_recompiled(&target, &compiled);
            assert_eq!(same.not_checked, [NotChecked::Constructor], "{contract}");
            assert!(!same.reason.contains("except for"), "{}", same.reason);

            // Each byte of it counts.
            for i in digest.clone() {
                let other = verify_recompiled(&flipped(i), &compiled);
                assert_eq!(other.tier, Some(VerificationTier::BytecodeExecMatch));
                assert_eq!(other.not_checked, OTHER_TEXT, "{contract} {i}");
                let except = "bytecode match except for the source digest in the metadata";
                assert!(other.reason.starts_with(except), "{}", other.reason);
            }

            // The same code from a compiler that was told to write no digest, or no metadata at all.
            let end = parse_metadata(&target).unwrap().offset;
            let version = b"\xa1\x64solc\x43\x00\x08\x1c\x00\x0a";
            for (metadata, without_digest) in [(&version[..], false), (&[][..], true)] {
                let cut = |code: &[u8]| [&code[..end], metadata].concat();
                let compiled = CompiledRuntime {
                    runtime: cut(&compiled.runtime),
                    without_digest,
                    ..compiled.clone()
                };
                let report = verify_recompiled(&cut(&target), &compiled);
                let best = if values.is_empty() {
                    VerificationTier::BytecodeExact
                } else {
                    VerificationTier::BytecodeExecMatch
                };
                assert_eq!(report.tier, Some(best), "{contract}");
                assert_eq!(report.not_checked, OTHER_TEXT, "{contract}");
            }

            // Anybody can copy a digest into other code.
            let copied = verify_recompiled(&flipped(end - 1), &compiled);
            assert_eq!(copied.tier, Some(VerificationTier::CandidateCompiled));
            let unknown = [
                NotChecked::Constructor,
                NotChecked::Functions,
                NotChecked::NamesAndComments,
            ];
            assert_eq!(copied.not_checked, unknown, "{contract}");
        }
    }
}

#[test]
fn an_immutable_has_one_value() {
    for fixture in fixtures().skip(1) {
        let compiled = compiled(&fixture, "Vault");
        let (mut target, _) = deploy(&compiled);
        let last = compiled
            .open_ranges
            .iter()
            .rfind(|r| r.label.as_deref().unwrap().starts_with("immutable"))
            .unwrap();
        target[last.offset + last.len - 1] ^= 1;
        let report = verify_recompiled(&target, &compiled);
        assert_ne!(report.tier, Some(VerificationTier::BytecodeExecMatch));
        assert!(
            report.reason.contains("conflicting values"),
            "{}",
            report.reason
        );
        assert!(report.immutable_values.is_empty());
    }
}

#[test]
fn a_factory_matches_despite_the_source_digest_of_its_child() {
    for fixture in fixtures() {
        let compiled = compiled(&fixture, "Factory");
        let changed = runtime(&fixture["other_comment_factory"]);
        let compiled = confirm(compiled, &changed);
        assert_eq!(compiled.embedded_digests.len(), 1);
        let end = digest_at_end(&compiled).unwrap();
        // The changed source only told where the digest is. The target can have any.
        let third = invert(&changed, &compiled.embedded_digests);
        for target in [changed, third] {
            let report = verify_recompiled(&target, &compiled);
            assert_eq!(report.tier, Some(VerificationTier::BytecodeExecMatch));
            assert_eq!(report.not_checked, OTHER_TEXT);
            assert!(report.masked_bytes > 0 && report.masked_bytes <= 34);
            assert!(report.reason.contains("embedded metadata digest bytes"));

            // Code can read them, so nobody has to guess what they are.
            let digests = [&compiled.embedded_digests[0], &end];
            let values =
                digests.map(|r| (r.start, format!("0x{}", hex::encode(&target[r.clone()]))));
            assert_eq!(report.source_digests, BTreeMap::from(values));

            // Only the digest is free, not the rest of the child or of its metadata.
            let child = &find_all_metadata(&target)[0];
            let digest = &compiled.embedded_digests[0];
            for i in [
                child.offset - 1,
                child.offset,
                child.offset + 1,
                digest.start - 1,
                digest.end,
            ] {
                let mut other = target.clone();
                other[i] ^= 1;
                let report = verify_recompiled(&other, &compiled);
                assert_ne!(report.tier, Some(VerificationTier::BytecodeExecMatch));
            }
        }
    }
}

#[test]
fn a_constant_that_looks_like_metadata_must_match() {
    let fixture: Value = serde_json::from_str(CONSTANT).unwrap();
    let compiled = compiled(&fixture, "Vault");
    let candidates = digest_candidates(&compiled, compiled.runtime.len());
    assert_eq!(candidates.len(), 2, "the child and the constant");

    let compiled = confirm(compiled, &runtime(&fixture["with_newline"]));
    assert_eq!(compiled.embedded_digests.len(), 1);
    let child = compiled.embedded_digests.clone();
    let constant: Vec<_> = candidates
        .into_iter()
        .filter(|range| !child.contains(range))
        .collect();

    let same_owner = invert(&compiled.runtime, &child);
    let report = verify_recompiled(&same_owner, &compiled);
    assert_eq!(report.tier, Some(VerificationTier::BytecodeExecMatch));
    for other_owner in [
        runtime(&fixture["other_owner"]),
        invert(&compiled.runtime, &constant),
        invert(&same_owner, &constant),
    ] {
        let report = verify_recompiled(&other_owner, &compiled);
        assert_eq!(report.tier, Some(VerificationTier::CandidateCompiled));
    }
}

#[test]
fn a_digest_is_confirmed_by_most_of_its_bytes() {
    let fixture = fixtures().last().unwrap();
    let compiled = compiled(&fixture, "Factory");
    let digest = digest_candidates(&compiled, compiled.runtime.len()).remove(0);
    let confirmed = |changed: Range<usize>| {
        let changed = invert(&compiled.runtime, &[changed]);
        confirm(compiled.clone(), &changed).embedded_digests
    };
    assert_eq!(confirmed(0..0), []);
    // A real digest next to it that reaches into the constant.
    assert_eq!(confirmed(digest.start..digest.start + 16), []);
    assert_eq!(
        confirmed(digest.start + 2..digest.end),
        vec![digest.clone()]
    );

    let mut longer = invert(&compiled.runtime, std::slice::from_ref(&digest));
    longer.push(0);
    assert_eq!(confirm(compiled, &longer).embedded_digests, []);
}

/// CBOR metadata of `entries`, each a key and an encoded value, with its length at the end.
fn metadata(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut cbor = vec![0xa0 + entries.len() as u8];
    for (key, value) in entries {
        cbor.push(0x60 + key.len() as u8);
        cbor.extend_from_slice(key.as_bytes());
        cbor.extend_from_slice(value);
    }
    cbor.extend_from_slice(&(cbor.len() as u16).to_be_bytes());
    cbor
}

#[test]
fn a_digest_has_the_form_that_solc_writes() {
    let code = [0x60, 0x80, 0x60, 0x40, 0x52, 0xfe];
    let range = |entries: &[(&str, &[u8])]| {
        let code = [&code[..], &metadata(entries)].concat();
        digest_range(&code, &parse_metadata(&code).unwrap()).map(|range| code[range].to_vec())
    };
    let hash: Vec<u8> = (0x40..0x60).collect();
    let ipfs = [&[0x58, 0x22, 0x12, 0x20][..], &hash].concat();
    let swarm = [&[0x58, 0x20][..], &hash].concat();
    let release = [0x43, 0, 8, 28];
    let yes = [0xf5];
    for entries in [
        &[("ipfs", &ipfs[..]), ("solc", &release)][..],
        &[("bzzr1", &swarm), ("solc", &release)],
        &[("ipfs", &ipfs), ("experimental", &yes), ("solc", &release)],
        &[("bzzr0", &swarm)],
    ] {
        assert_eq!(range(entries), Some(hash.clone()), "{entries:?}");
    }

    let long = [&[0x59, 0x03, 0x00][..], &[0x5b; 0x300]].concat();
    let not_sha256 = [&[0x58, 0x22, 0x5b, 0x5b][..], &hash].concat();
    for entries in [
        &[("solc", &release[..])][..],
        &[("ipfs", &long), ("solc", &release)],
        &[("bzzr1", &long), ("solc", &release)],
        &[("ipfs", &swarm), ("solc", &release)],
        &[("ipfs", &not_sha256), ("solc", &release)],
        &[("bzzr1", &ipfs), ("solc", &release)],
        &[("bzzr1", &swarm), ("ipfs", &ipfs), ("solc", &release)],
    ] {
        assert_eq!(range(entries), None, "{entries:?}");
    }
}

#[test]
fn at_the_end_only_the_digest_is_free() {
    let text = |text: &str| [&[0x78, text.len() as u8][..], text.as_bytes()].concat();
    let ipfs = [&[0x58, 0x22, 0x12, 0x20][..], &[0x11; 32]].concat();
    let swarm = [&[0x58, 0x20][..], &[0x11; 32]].concat();
    let hidden = [&[0x59, 0x03, 0x00][..], &[0x5b; 0x300]].concat();
    let hidden_version = text(&format!("0.8.28-{}", "x".repeat(93)));
    let nightly = text("0.8.28-nightly.2024.10.9+commit.00000000");
    let mut behind_vyper = metadata(&[("vyper", &[0x83, 0, 4, 0])]);
    behind_vyper.extend_from_slice(&[0x5b; 2000]);
    let tails = [
        Vec::new(),
        behind_vyper,
        metadata(&[("ipfs", &hidden)]),
        metadata(&[("solc", &hidden)]),
        metadata(&[("ipfs", &ipfs), ("solc", &hidden_version)]),
        metadata(&[("ipfs", &ipfs), ("solc", &nightly)]),
        metadata(&[("ipfs", &ipfs), ("solc", &[0x43, 0x5b, 0x5b, 0x5b])]),
        metadata(&[
            ("ipfs", &ipfs),
            ("more", &hidden),
            ("solc", &[0x43, 0, 8, 28]),
        ]),
        metadata(&[("bzzr1", &swarm), ("solc", &[0x43, 0, 8, 28])]),
    ];
    for fixture in fixtures() {
        let compiled = compiled(&fixture, "Child");
        let report = |target: &[u8]| {
            let report = verify_recompiled(target, &compiled);
            (report.tier, report.reason)
        };
        let digest = digest_at_end(&compiled).unwrap();
        let (tier, reason) = report(&invert(&compiled.runtime, &[digest]));
        assert_eq!(tier, Some(VerificationTier::BytecodeExecMatch));
        assert!(reason.contains("except for the source digest"), "{reason}");

        let end = parse_metadata(&compiled.runtime).unwrap().offset;
        for tail in &tails {
            let (tier, reason) = report(&[&compiled.runtime[..end], tail].concat());
            assert_eq!(tier, Some(VerificationTier::CandidateCompiled), "{tail:x?}");
            assert!(reason.contains("exact compiler version"), "{reason}");
        }
    }
}

#[test]
fn a_report_names_the_compiler_of_the_target_if_it_is_another() {
    let digest = [&[0x58, 0x22, 0x12, 0x20][..], &[0x11; 32]].concat();
    let text = |text: &str| [&[0x78, text.len() as u8][..], text.as_bytes()].concat();
    let fixture = fixtures().find(|f| f["compiler_version"] == "0.8.28");
    let compiled = compiled(&fixture.unwrap(), "Child");
    let end = parse_metadata(&compiled.runtime).unwrap().offset;
    for (version, named) in [
        (vec![0x43, 0, 8, 30], Some("solc 0.8.30")),
        // The same version with other settings, and text that is not a version number.
        (vec![0x43, 0, 8, 28], None),
        (text("0.8.30-\u{1b}[31m a terminal obeys this"), None),
        (b"\x680.8\x1b[31m".to_vec(), None),
        (text("0.8.30000000000000000000000000"), None),
    ] {
        let tail = metadata(&[("bzzr1", &digest), ("solc", &version)]);
        let reason = |code: &[u8]| {
            let report = verify_recompiled(&[code, &tail].concat(), &compiled);
            assert_eq!(report.tier, Some(VerificationTier::CandidateCompiled));
            report.reason
        };
        // Another version can also change the code, or only its length.
        let mut changed = compiled.runtime[..end].to_vec();
        changed[1] ^= 0x40;
        let longer = [&compiled.runtime[..end], &[0x5b; 40]].concat();
        for (code, same_code) in [
            (&compiled.runtime[..end], true),
            (&changed, false),
            (&longer, false),
        ] {
            let reason = reason(code);
            assert_eq!(reason.contains("matches up to its metadata"), same_code);
            assert_eq!(
                reason.split_once("the target names ").map(|(_, name)| name),
                named,
                "{reason}"
            );
        }
    }

    // A prerelease of solc writes its whole version, so this is the release.
    let nightly = CompiledRuntime {
        compiler_version: "0.8.30-nightly.2025.4.9+commit.0c3888ab".into(),
        ..compiled.clone()
    };
    let tail = metadata(&[("ipfs", &digest), ("solc", &[0x43, 0, 8, 30])]);
    let report = verify_recompiled(&[&compiled.runtime[..end], &tail].concat(), &nightly);
    assert!(report.reason.ends_with("; the target names solc 0.8.30"));
}

#[test]
fn other_code_with_the_same_metadata_may_lack_an_unused_file() {
    for fixture in fixtures() {
        let compiled = compiled(&fixture, "Child");
        let hint = |target: &[u8], compiled: &CompiledRuntime| {
            let report = verify_recompiled(target, compiled);
            assert!(report.tier < Some(VerificationTier::BytecodeExecMatch));
            report.reason.contains("a file that no other one imports")
        };
        let end = parse_metadata(&compiled.runtime).unwrap().offset;
        let (code, tail) = compiled.runtime.split_at(end);
        let longer = [code, &[0x5b; 801]].concat();
        let mut changed = code.to_vec();
        changed[0] ^= 1;
        for other in [&longer, &changed, &code[..end - 1].to_vec()] {
            assert!(hint(&[other, tail].concat(), &compiled));
        }

        // Each byte of the metadata says that the source, a setting, or the compiler is another one.
        for i in 0..tail.len() {
            let mut tail = tail.to_vec();
            tail[i] ^= 1;
            assert!(!hint(&[&longer, &tail[..]].concat(), &compiled), "byte {i}");
        }
        assert!(!hint(&longer, &compiled));
        assert!(!hint(&[&longer, tail, &[0]].concat(), &compiled));

        // Metadata without a digest is the same for all sources.
        let mut plain = compiled.clone();
        plain.runtime = [code, &metadata(&[("solc", &[0x43, 0, 8, 28])])].concat();
        let target = [&longer, &plain.runtime[end..]].concat();
        assert!(!hint(&target, &plain));
        plain = compiled.clone();
        plain.without_digest = true;
        assert!(!hint(&[&longer, tail].concat(), &plain));
    }
}

#[test]
fn without_metadata_the_whole_code_must_match() {
    let fixture: Value = serde_json::from_str(CONSTANT).unwrap();
    let mut b = bundle(&fixture, "Vault");
    for (metadata, without_digest) in [
        (json!({"appendCBOR": false}), true),
        (json!({"appendCBOR": true}), false),
        (json!({"bytecodeHash": "none"}), false),
    ] {
        let settings = b.compiler_settings.as_mut().unwrap();
        settings.insert("metadata".into(), metadata);
        let compiled = read_solc_output(&b, &fixture["output"], Part::Runtime).unwrap();
        assert_eq!(compiled.without_digest, without_digest);

        // Without metadata, what looks like it is the end of the contract's data.
        let mut target = compiled.runtime.clone();
        let end = parse_metadata(&target).unwrap().offset;
        target[end + 20] ^= 1;
        let report = verify_recompiled(&target, &compiled);
        let is_match = report.tier == Some(VerificationTier::BytecodeExecMatch);
        assert_eq!(is_match, !without_digest);
    }
}

#[test]
fn bundle_settings_reach_the_compiler_or_are_refused() {
    let fixture = fixtures().last().unwrap();
    let input = build_solc_standard_json(&bundle(&fixture, "Vault")).unwrap();
    assert_eq!(input["settings"]["viaIR"], true);
    assert_eq!(input["settings"]["optimizer"]["runs"], 200);

    let with = |settings: Value| {
        let mut b = bundle(&fixture, "Vault");
        b.compiler_settings = settings.as_object().cloned();
        build_solc_standard_json(&b)
    };
    let input = with(json!({
        "remappings": ["@lib/=lib/"],
        "libraries": {"A.sol": {"L": "0x00"}},
        "outputSelection": {"*": {"*": ["ir"]}},
        "compilationTarget": {"A.sol": "A"},
    }))
    .unwrap();
    assert_eq!(input["settings"]["remappings"][0], "@lib/=lib/");
    assert!(input["settings"].get("compilationTarget").is_none());
    let selected = input["settings"]["outputSelection"]["*"]["Vault"]
        .as_array()
        .unwrap();
    assert!(!selected.contains(&json!("ir")));

    let experimental = json!({"experimental": true, "viaIR": true, "viaSSACFG": true});
    let input = with(experimental.clone()).unwrap();
    for (key, value) in experimental.as_object().unwrap() {
        assert_eq!(&input["settings"][key], value);
    }
    // `experimental` also permits other input languages, but a bundle cannot choose one.
    assert_eq!(input["language"], "Solidity");

    for key in ["modelChecker", "stopAfter", "eofVersion", "viassacfg"] {
        let err = with(json!({"experimental": true, key: {"engine": "all"}})).unwrap_err();
        assert!(err.to_string().contains(key), "{err}");
    }

    let mut other = bundle(&fixture, "Vault");
    other.language = "Yul".into();
    let err = build_solc_standard_json(&other).unwrap_err().to_string();
    assert!(err.contains("only supports language"), "{err}");
    let mut empty = bundle(&fixture, "Vault");
    empty.sources.clear();
    let err = build_solc_standard_json(&empty).unwrap_err().to_string();
    assert!(err.contains("empty `sources`"), "{err}");

    let both = |change: &dyn Fn(&mut SubmissionBundle)| {
        let mut b = bundle(&fixture, "Vault");
        change(&mut b);
        build_solc_standard_json(&b).unwrap_err().to_string()
    };
    for err in [
        both(&|b| b.optimizer_runs = Some(200)),
        both(&|b| b.evm_version = Some("paris".into())),
        both(&|b| b.via_ir = true),
    ] {
        assert!(err.contains("set one or the other"), "{err}");
    }

    // A bundle without `compiler_settings` has a field for each of the usual ones.
    let mut short = bundle(&fixture, "Vault");
    short.compiler_settings = None;
    let settings = |b: &SubmissionBundle| Value::Object(solc_settings(b).unwrap());
    assert_eq!(settings(&short), json!({"optimizer": {"enabled": false}}));
    short.via_ir = true;
    short.optimizer_runs = Some(1);
    short.evm_version = Some("paris".into());
    let expected = json!({
        "viaIR": true, "optimizer": {"enabled": true, "runs": 1}, "evmVersion": "paris",
    });
    assert_eq!(settings(&short), expected);
}

/// The others only cost time, and can fail where the submitted one compiles.
#[test]
fn only_the_submitted_contract_is_compiled() {
    let fixture = fixtures().last().unwrap();
    let selected = |version: &str, contract: Option<&str>| {
        let mut b = bundle(&fixture, "");
        b.compiler_version = version.into();
        b.contract_name = contract.map(Into::into);
        let input = build_solc_standard_json(&b).unwrap();
        let files = input["settings"]["outputSelection"].as_object().unwrap();
        // Any file, or a second contract of this name would not be noticed.
        assert_eq!(files.keys().collect::<Vec<_>>(), ["*"]);
        let contracts: Vec<String> = files["*"].as_object().unwrap().keys().cloned().collect();
        contracts.join(",")
    };
    for version in [
        "0.8.4",
        "v0.8.28+commit.7893614a",
        "0.8.38+commit.a2b44354.solar.0.3.0-dev",
        "0.10.0",
        "1.0.0",
    ] {
        for contract in [
            "Vault",
            ":Vault",
            "src/Vault.sol:Vault",
            "https://a/b.sol:Vault",
        ] {
            assert_eq!(selected(version, Some(contract)), "Vault", "{version}");
        }
        assert_eq!(selected(version, None), "*");
    }
    // These print nothing if a name is asked for, or fail for some contracts.
    for version in [
        "0.4.11",
        "0.5.8",
        "0.5.9",
        "0.7.1",
        "0.8.3",
        "0.8.4-nightly.2021.4.8+commit.1a2b3c4d",
    ] {
        assert_eq!(selected(version, Some("Vault")), "*", "{version}");
    }
}

#[test]
fn libraries_can_have_the_form_of_a_metadata_file() {
    let fixture = fixtures().last().unwrap();
    let libraries = |given: Value| {
        let mut b = bundle(&fixture, "Vault");
        b.compiler_settings = json!({ "libraries": given }).as_object().cloned();
        build_solc_standard_json(&b).unwrap()["settings"]["libraries"].clone()
    };
    // As 0.8.28 and 0.4.26 write them. A URL as the file name has colons of its own.
    assert_eq!(
        libraries(json!({"a.sol:L": "0x01", "a.sol:M": "0x02", "https://b.c/d.sol:L": "0x03"})),
        json!({"a.sol": {"L": "0x01", "M": "0x02"}, "https://b.c/d.sol": {"L": "0x03"}})
    );
    assert_eq!(libraries(json!({"L": "0x01"})), json!({"": {"L": "0x01"}}));
    // Anything else is for solc to judge.
    for unchanged in [
        json!({}),
        json!({"a.sol": {"L": "0x01"}}),
        json!({"a.sol": {"L": "0x01"}, "a.sol:M": "0x02"}),
        json!({"a.sol:L": 1}),
        json!(["a.sol:L"]),
        json!("a.sol:L"),
        json!(null),
    ] {
        assert_eq!(libraries(unchanged.clone()), unchanged);
    }
}

#[test]
fn source_paths_stay_in_the_bundle() {
    let fixture = fixtures().last().unwrap();
    let with = |path: &str| {
        let mut b = bundle(&fixture, "Vault");
        b.sources = BTreeMap::from([(path.to_string(), "contract A {}".to_string())]);
        build_solc_standard_json(&b)
    };
    for path in [
        "A.sol",
        "home/alice/A.sol",
        "@lib/v1..2/A.sol",
        "./A.sol",
        "https://example.com/A.sol",
        "project:/A.sol",
        "a:b/A.sol",
        "file/A.sol",
    ] {
        assert!(with(path).is_ok(), "{path}");
    }
    for path in [
        "",
        " ",
        "/home/A.sol",
        "../A.sol",
        "src/../../A.sol",
        "C:\\A.sol",
        "C:/A.sol",
        "file:///srv/A.sol",
        "FILE:/srv/A.sol",
        "A\0.sol",
        "A\n.sol",
        "A\u{1b}[2J.sol",
        "A\u{9b}2J.sol",
    ] {
        let err = with(path).unwrap_err().to_string();
        assert!(err.contains("use a relative path"), "{path:?}: {err}");
    }
    assert!(with(&"a".repeat(MAX_NAME_LEN)).is_ok());
    let err = with(&"a".repeat(MAX_NAME_LEN + 1)).unwrap_err().to_string();
    assert!(err.contains("1025 bytes, and at most 1024"), "{err}");
}

/// Each call of a library needs six bytes of source, and each reference keeps the name.
#[test]
fn a_long_library_name_is_not_copied_for_each_reference() {
    let fixture = fixtures().last().unwrap();
    let read = |len: usize| {
        let mut output = fixture["output"].clone();
        let vault = &mut output["contracts"][FILE]["Vault"]["evm"]["deployedBytecode"];
        let by_name = vault["linkReferences"][FILE].as_object_mut().unwrap();
        let references = std::mem::take(by_name).into_iter().next().unwrap().1;
        assert!(!references.as_array().unwrap().is_empty());
        by_name.insert("L".repeat(len), references);
        read_solc_output(&bundle(&fixture, "Vault"), &output, Part::Runtime)
    };
    let ranges = read(MAX_NAME_LEN).unwrap().open_ranges;
    let label = format!("library_{FILE}:{}", "L".repeat(MAX_NAME_LEN));
    assert!(ranges.iter().any(|r| r.label.as_ref() == Some(&label)));
    let err = read(MAX_NAME_LEN + 1).unwrap_err().to_string();
    assert!(err.contains("a name of 1025 bytes"), "{err}");
}

/// Code can hold metadata within metadata, and the search keeps all of it: 100 bytes for each byte.
#[test]
fn digests_are_not_searched_in_code_that_cannot_match() {
    let vault = compiled(&serde_json::from_str(CONSTANT).unwrap(), "Vault");
    let len = vault.runtime.len();
    assert!(!digest_candidates(&vault, len).is_empty());
    for other in [0, len - 1, len + 1] {
        assert!(digest_candidates(&vault, other).is_empty());
    }
}

/// As many ranges as fit into a bundle, next to the references of code of 128 KiB. Comparing each
/// with each takes hours.
#[test]
fn declared_ranges_are_checked_without_comparing_them_with_each_reference() {
    let range = |offset, len| ImmutableRange {
        offset,
        len,
        label: None,
    };
    let compiled = CompiledRuntime {
        runtime: vec![0; 128 << 10],
        open_ranges: (0..2000).map(|i| range(i * 60, 20)).collect(),
        ..compiled(&fixtures().last().unwrap(), "Vault")
    };
    let mut declared = vec![range(1999 * 60, 20); 700_000];
    let started = Instant::now();
    check_declared_ranges(&declared, &compiled).unwrap();
    let taken = started.elapsed();
    assert!(taken < std::time::Duration::from_secs(20), "{taken:?}");

    // Two references without a gap are free as a whole, and the last range counts, too.
    let next_to_each_other = CompiledRuntime {
        open_ranges: vec![range(0, 20), range(20, 20)],
        ..compiled.clone()
    };
    assert!(check_declared_ranges(&[range(10, 20)], &next_to_each_other).is_ok());
    declared.push(range(1999 * 60, 21));
    assert!(check_declared_ranges(&declared, &compiled).is_err());

    // Numbers that no compiler prints are an error of the output, not a panic.
    let impossible = CompiledRuntime {
        open_ranges: vec![range(usize::MAX, 20)],
        ..compiled
    };
    let err = check_declared_ranges(&[range(0, 1)], &impossible).unwrap_err();
    assert!(err.to_string().contains("out of bounds"), "{err}");
}

#[test]
fn output_that_does_not_belong_to_the_bundle_is_refused() {
    let fixture = fixtures().last().unwrap();
    let read = |change: &dyn Fn(&mut SubmissionBundle, &mut Value)| {
        let (mut b, mut output) = (bundle(&fixture, "Vault"), fixture["output"].clone());
        change(&mut b, &mut output);
        read_solc_output(&b, &output, Part::Runtime).map_err(|e| e.to_string())
    };
    assert!(read(&|_, _| {}).is_ok());
    assert!(read(&|b, _| b.contract_name = Some(format!("{FILE}:Vault"))).is_ok());
    assert!(read(&|b, _| b.contract_name = Some("Other.sol:Vault".into())).is_err());
    let misspelled = read(&|b, output| {
        b.contract_name = Some("Vualt".into());
        // What solc prints if it was only asked for that one.
        output.as_object_mut().unwrap().remove("contracts");
    });
    assert!(misspelled.unwrap_err().contains("Vualt"));
    assert!(
        read(&|b, _| b.contract_name = None)
            .unwrap_err()
            .contains("src/Vault.sol:Child")
    );
    let err = read(&|_, out| out["sources"]["Hidden.sol"] = json!({"id": 9})).unwrap_err();
    assert!(err.contains("Hidden.sol"), "{err}");
    assert!(read(&|_, out| out["errors"] = json!([{"severity": "warning"}])).is_ok());
    assert!(read(&|_, out| out["errors"] = json!([{"severity": "error"}])).is_err());

    for (claimed, ok) in [
        ("v0.8.28", true),
        ("0.8.28+commit.7893614a.Linux.g++", true),
        ("0.8.27", false),
        ("0.8.2", false),
        ("0.8.28-nightly.2024.10.9", false),
        ("", false),
    ] {
        let result = read(&|b, _| b.compiler_version = claimed.into());
        assert_eq!(result.is_ok(), ok, "{claimed:?}");
    }
    let nightly = json!({"compiler": {"version": "0.8.28-nightly.2024.10.9+commit.00000000"}});
    assert!(
        read(&|_, out| {
            out["contracts"][FILE]["Vault"]["metadata"] = json!(nightly.to_string());
        })
        .is_err()
    );
}

#[test]
fn a_contract_is_found_in_a_file_with_a_colon_in_its_name() {
    let fixture = fixtures().last().unwrap();
    let file = "https://example.org/Vault.sol";
    let read = |outer: &str, prefix: &str, contract: &str| {
        let mut submission = bundle(&fixture, contract);
        let (_, source) = submission.sources.pop_first().unwrap();
        submission.sources.insert(file.into(), source);
        let by_name = fixture["output"]["contracts"]["src/Vault.sol"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(name, artifact)| (format!("{prefix}{name}"), artifact.clone()))
            .collect::<serde_json::Map<_, _>>();
        read_solc_output(
            &submission,
            &json!({ "contracts": { outer: by_name } }),
            Part::Runtime,
        )
    };
    let expected = compiled(&fixture, "Vault").runtime;
    // As solc 0.4.23 and later write it, and as 0.4.18 does.
    for (outer, prefix) in [(file, ""), ("https", "//example.org/Vault.sol:")] {
        for contract in ["Vault", "https://example.org/Vault.sol:Vault"] {
            assert_eq!(read(outer, prefix, contract).unwrap().runtime, expected);
        }
        for contract in ["Other", "https:Vault", "//example.org/Vault.sol:Vault"] {
            assert!(read(outer, prefix, contract).is_err(), "{contract}");
        }
    }
}

#[test]
fn malformed_output_is_an_error_and_never_a_panic() {
    let fixture = fixtures().last().unwrap();
    let b = bundle(&fixture, "Vault");
    for output in [json!(null), json!([]), json!({"contracts": 1})] {
        assert!(read_solc_output(&b, &output, Part::Runtime).is_err());
    }
    let junk = [
        json!(null),
        json!(-1),
        json!("0xzz"),
        json!([{}]),
        json!({"a": [{"start": u64::MAX, "length": u64::MAX}]}),
        json!({"a": {"b": [{"start": u64::MAX / 2, "length": 1}]}}),
    ];
    for field in ["object", "linkReferences", "immutableReferences"] {
        for value in &junk {
            let mut output = fixture["output"].clone();
            output["contracts"][FILE]["Vault"]["evm"]["deployedBytecode"][field] = value.clone();
            if let Ok(compiled) = read_solc_output(&b, &output, Part::Runtime) {
                let _ = verify_recompiled(&[0x60, 0x80, 0x00], &compiled);
                let _ = verify_recompiled(&compiled.runtime.clone(), &compiled);
            }
        }
    }
}

#[test]
fn a_directory_provides_the_compiler_for_each_version() {
    let root = std::env::temp_dir().join(format!("evm_atlas_solc_dir_{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let of_vvm = format!("vyper-0.3.7{}", std::env::consts::EXE_SUFFIX);
    for file in [
        "solc-0.8.1/solc-0.8.1",
        "0.8.2/solc-0.8.2",
        "solc-0.8.3",
        "solc-..",
        "solc-0.5.3-nightly.2018.12.20",
        "v0.4.1b4/vyper",
        &of_vvm,
    ] {
        fs::create_dir_all(root.join(file).parent().unwrap()).unwrap();
        fs::write(root.join(file), "").unwrap();
    }
    for (version, file) in [
        ("v0.8.1+commit.df193b15", "solc-0.8.1/solc-0.8.1"),
        ("0.8.2", "0.8.2/solc-0.8.2"),
        ("0.8.3", "solc-0.8.3"),
        (
            "0.5.3-nightly.2018.12.20+commit.245ec29c",
            "solc-0.5.3-nightly.2018.12.20",
        ),
    ] {
        assert_eq!(
            resolve_compiler(&root, "solc", version).unwrap(),
            root.join(file)
        );
    }
    assert_eq!(
        resolve_compiler(&root, "vyper", "0.4.1b4+commit.4507d2a6").unwrap(),
        root.join("v0.4.1b4/vyper")
    );
    assert_eq!(
        resolve_compiler(&root, "vyper", "0.3.7+commit.6020b8bb").unwrap(),
        root.join(&of_vvm)
    );
    let error = |version| {
        let err = resolve_compiler(&root, "solc", version).unwrap_err();
        // An invalid version is the fault of the submission, a missing compiler is not.
        let message = format!("{err:#}");
        assert_eq!(
            err.is::<HostFault>(),
            message.contains("no solc"),
            "{message}"
        );
        message
    };
    // Another build of a release is not a substitute for it.
    for version in ["0.8.4", "0.5.3", "0.8.3-nightly.2021.3.1", "0.8.3-.."] {
        assert!(error(version).contains("no solc"), "{version:?}");
    }
    for version in [
        "..",
        "",
        "0.8",
        "0.8.",
        "0..3",
        "0.8.3/../../x",
        "0.8.3-a/../x",
        "0.8.3\\x",
        "0.8.3\0",
        "0.8.x",
        "0.x.3",
        "x.8.3",
        "nightly",
    ] {
        assert!(error(version).contains("invalid"), "{version:?}");
    }
    assert_eq!(
        resolve_compiler(Path::new("solc"), "solc", "").unwrap(),
        Path::new("solc")
    );
    // Compilers run in another directory, where a relative path would name another file.
    let relative = Path::new("bin/solc");
    assert_eq!(
        resolve_compiler(relative, "solc", "").unwrap(),
        std::env::current_dir().unwrap().join(relative)
    );
    let _ = fs::remove_dir_all(&root);
}

#[cfg(unix)]
mod with_fake_compiler {
    use super::*;
    use crate::verify::compiler::Limits;
    use crate::verify::{
        Compilers, MAX_UNUSED_NAMES_LEN, keccak256_hex, verify_project,
        verify_submission_with_compiler,
    };
    use std::path::PathBuf;
    use std::time::Duration;

    fn fake_solc() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fake-solc.py")
    }

    fn with_solc() -> Compilers {
        Compilers {
            solc: Some(fake_solc()),
            vyper: None,
        }
    }

    #[test]
    fn solc_runs_in_an_empty_directory_and_cannot_hang() {
        let input = |content: &str| {
            serde_json::to_vec(&json!({"sources": {"a": {"content": content}}})).unwrap()
        };
        let long = "x".repeat(1 << 20);
        let output =
            run_standard_json("solc", &fake_solc(), input(&long), COMPILER_LIMITS, |_| {}).unwrap();
        assert_eq!(output.len(), long.len() + 1);

        let err = run_standard_json(
            "solc",
            &fake_solc(),
            input("hang"),
            Limits {
                time: Duration::from_secs(1),
                ..COMPILER_LIMITS
            },
            |_| {},
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("did not finish"), "{err:#}");
        assert!(err.is::<HostFault>());

        // A compiler that stops without reading its input: the message is its own.
        let err = run_standard_json(
            "solc",
            Path::new("false"),
            input(&long),
            COMPILER_LIMITS,
            |_| {},
        )
        .unwrap_err();
        assert!(err.to_string().contains("solc exited with"), "{err}");
    }

    fn run(content: &str, limits: Limits) -> Result<String, String> {
        let input = json!({"sources": {"a": {"content": content}}}).to_string();
        run_standard_json("solc", &fake_solc(), input.into(), limits, |_| {})
            .map(|output| String::from_utf8(output).unwrap())
            .map_err(|err| err.to_string())
    }

    /// A slow machine must not cost anyone their submission, and an endless compilation must end.
    #[test]
    fn only_cpu_time_counts_against_a_submission() {
        let limits = Limits {
            cpu: Duration::from_secs(1),
            time: Duration::from_secs(120),
            ..COMPILER_LIMITS
        };
        let err = run_standard_json("solc", &fake_solc(), compute_forever(), limits, |_| {});
        let err = err.unwrap_err();
        assert_eq!(err.to_string(), "solc used more than 1 seconds of CPU time");
        assert!(!err.is::<HostFault>());

        // The same compilation, but the machine is too busy to get to that limit.
        let limits = Limits {
            time: Duration::from_secs(1),
            ..COMPILER_LIMITS
        };
        let err = run_standard_json("solc", &fake_solc(), compute_forever(), limits, |_| {});
        assert!(err.unwrap_err().is::<HostFault>());
    }

    fn compute_forever() -> Vec<u8> {
        json!({"sources": {"a": {"content": "compute without end"}}})
            .to_string()
            .into()
    }

    #[test]
    fn a_compiler_that_prints_too_much_is_stopped() {
        let limits = |output_bytes| Limits {
            output_bytes,
            ..COMPILER_LIMITS
        };
        let err = run("print without end", limits(1 << 20)).unwrap_err();
        assert_eq!(err, "solc printed more than 1048576 bytes");

        // Four bytes with the line break.
        assert_eq!(run("abc", limits(4)).unwrap(), "abc\n");
        assert!(run("abc", limits(3)).unwrap_err().contains("more than 3"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_compiler_cannot_take_all_memory() {
        let limits = Limits {
            memory_kib: 1 << 20,
            ..COMPILER_LIMITS
        };
        let err = run("allocate MiB:2048", limits).unwrap_err();
        assert!(err.contains("MemoryError"), "{err}");
        // The same amount is fine with the limit for real compilations.
        let output = run("allocate MiB:2048", COMPILER_LIMITS).unwrap();
        assert_eq!(output, "2147483648\n");
    }

    #[test]
    fn long_messages_of_a_compiler_are_cut() {
        // More than a pipe holds: the compiler must not wait for a reader.
        let err = run("fail with message of length:1000000", COMPILER_LIMITS).unwrap_err();
        assert!(err.contains("solc exited with"), "{err}");
        assert!(err.contains("éé") && err.ends_with(" [...]"), "{err}");
        assert!(err.len() < 5000, "{}", err.len());
        let err = run("fail with message of length:3", COMPILER_LIMITS).unwrap_err();
        assert!(err.ends_with(": ééé"), "{err}");

        let error = |len| [json!({"severity": "error", "message": "é".repeat(len)})];
        let err = check_errors("solc", &error(1_000_000)).unwrap_err();
        assert!(err.to_string().len() < 5000);
        let err = check_errors("solc", &error(3)).unwrap_err();
        assert_eq!(err.to_string(), "solc compilation failed: ééé");
    }

    #[test]
    fn a_compiler_that_works_in_a_child_process_is_stopped_with_it() {
        let file = std::env::temp_dir().join(format!("evm-atlas-child-{}", std::process::id()));
        let content = format!("hang in child:{}", file.display());
        let input = serde_json::to_vec(&json!({"sources": {"a": {"content": content}}})).unwrap();
        // On a busy machine the child may not have started after the first limit.
        let child = [1, 4, 16, 50].into_iter().find_map(|seconds| {
            let limit = Limits {
                time: Duration::from_secs(seconds),
                ..COMPILER_LIMITS
            };
            let err = run_standard_json("solc", &fake_solc(), input.clone(), limit, |_| {});
            assert!(format!("{:#}", err.unwrap_err()).contains("did not finish"));
            let id = fs::read_to_string(&file).ok()?;
            id.ends_with('\n').then_some(id)
        });
        let _ = fs::remove_file(&file);
        let running = std::process::Command::new("sh")
            .args(["-c", "kill -0 \"$0\" 2>&1", child.unwrap().trim()])
            .output()
            .unwrap();
        assert!(!running.status.success(), "the child is still running");
    }

    #[test]
    fn digests_are_found_by_compiling_twice() {
        let fixture: Value = serde_json::from_str(CONSTANT).unwrap();
        let compiled = confirm(
            compiled(&fixture, "Vault"),
            &runtime(&fixture["with_newline"]),
        );
        let child = &compiled.embedded_digests[0];
        // The stand-in writes the digest of its input there.
        let output = fixture["output"].to_string();
        let output = output.replace(&hex::encode(&compiled.runtime[child.clone()]), "<digest>");
        assert!(output.contains("<digest>"));
        let mut b = bundle(&fixture, "Vault");
        b.sources = BTreeMap::from([(FILE.into(), output)]);

        let mut tier = |target: &[u8]| {
            b.codehash = keccak256_hex(target);
            let report = verify_submission_with_compiler(&b, target, &with_solc()).unwrap();
            (report.tier, report.reason)
        };
        let (matching, reason) = tier(&compiled.runtime);
        assert_eq!(matching, Some(VerificationTier::BytecodeExecMatch));
        assert!(reason.contains("32 embedded metadata digest bytes"));
        let (other_owner, _) = tier(&runtime(&fixture["other_owner"]));
        assert_eq!(other_owner, Some(VerificationTier::CandidateCompiled));
    }

    /// Until 0.4.13, a file that the contract does not use can be in its digest. It is better to publish the
    /// others without a proof of the text than nothing.
    #[test]
    fn a_digest_does_not_need_a_file_that_nobody_may_publish() {
        let fixture = fixtures().last().unwrap();
        let exact = compiled(&fixture, "Vault").runtime;
        let digest = hex::encode(&exact[digest_at_end(&compiled(&fixture, "Vault")).unwrap()]);
        let output = fixture["output"].to_string().replace("0.8.28", "0.4.13");
        let licensed = |output: &str, license: Option<&str>| {
            let mut output: Value = serde_json::from_str(output).unwrap();
            if let Some(license) = license {
                output["license"] = json!(format!("SPDX-License-Identifier: {license}"));
            }
            output.to_string()
        };
        // The stand-in prints the content of the first file, so without that one the digest is another.
        let first = "src/A.sol";
        let without_first = output.replace(&digest, &"ab".repeat(32));
        let project = |license_of_first: Option<&str>, license: Option<&str>| {
            let mut b = bundle(&fixture, "Vault");
            b.compiler_version = "0.4.13".into();
            b.codehash = keccak256_hex(&exact);
            b.sources = BTreeMap::from([
                (first.into(), licensed(&output, license_of_first)),
                (FILE.into(), licensed(&without_first, license)),
            ]);
            b
        };
        let verify = |b: &SubmissionBundle| {
            let (used, report) = verify_project(b, &exact, &with_solc())?;
            anyhow::Ok((Vec::from_iter(used.sources.into_keys()), report.tier))
        };
        let (exact_match, same_code) = (
            Some(VerificationTier::BytecodeExact),
            Some(VerificationTier::BytecodeExecMatch),
        );
        let all = vec![first.to_string(), FILE.to_string()];
        assert_eq!(verify(&project(None, None)).unwrap(), (all, exact_match));
        let gpl = project(Some("GPL-3.0"), None);
        assert_eq!(verify(&gpl).unwrap(), (vec![FILE.to_string()], same_code));
        // The contract needs this one, whatever the digest covers.
        let error = verify(&project(Some("GPL-3.0"), Some("GPL-2.0")))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("GPL-2.0") && !error.contains("GPL-3.0"),
            "{error}"
        );
        // A bundle is published as it is handed in.
        let refused = verify_submission_with_compiler(&gpl, &exact, &with_solc());
        assert!(refused.unwrap_err().to_string().contains("GPL-3.0"));
    }

    /// The stand-in prints the content of the first file, by name.
    #[test]
    fn files_that_the_contract_does_not_use_are_found() {
        let fixture = fixtures().last().unwrap();
        let (target, _) = deploy(&compiled(&fixture, "Vault"));
        let output = fixture["output"].to_string();
        let verify = |version: &str, files: &[(&str, &str)]| {
            let mut b = bundle(&fixture, "Vault");
            b.compiler_version = version.into();
            let sources = files.iter().map(|(name, content)| {
                // The metadata has the version, too.
                let content = content.replace("0.8.28", version);
                (name.to_string(), content)
            });
            b.sources = sources.collect();
            b.codehash = keccak256_hex(&target);
            let report = verify_submission_with_compiler(&b, &target, &with_solc()).unwrap();
            assert_eq!(report.tier, Some(VerificationTier::BytecodeExecMatch));
            let published = b.without(&report.unused_files).published().unwrap();
            let published: SubmissionBundle = serde_json::from_slice(&published).unwrap();
            let kept: Vec<String> = published.sources.into_keys().collect();
            (
                report.unused_files.join(" "),
                report.not_checked,
                kept.join(" "),
            )
        };
        let constructor = NotChecked::Constructor;
        let vault = (FILE, output.as_str());
        let (decoy, other) = ("src/Vault2.sol", "src/a/Vault.sol");
        for version in ["0.8.28", "0.4.13", "0.4.14"] {
            assert_eq!(
                verify(version, &[vault]),
                (String::new(), vec![constructor], FILE.into()),
                "{version}"
            );
            let files = [vault, (decoy, "contract Vault {}"), (other, "")];
            assert_eq!(
                verify(version, &files),
                (format!("{decoy} {other}"), vec![constructor], FILE.into()),
                "{version}"
            );
        }

        // Since 0.4.14, the metadata names the files that the contract uses. Before, it names all.
        let naming = output.replace(
            &format!("\\\"{FILE}\\\":{{"),
            &format!("\\\"{decoy}\\\":{{}},\\\"{FILE}\\\":{{"),
        );
        assert_ne!(naming, output);
        let files = [(FILE, naming.as_str()), (decoy, "contract Vault {}")];
        let all = format!("{FILE} {decoy}");
        assert_eq!(
            verify("0.8.28", &files),
            (String::new(), vec![constructor], all)
        );
        assert_eq!(
            verify("0.4.13", &files),
            (decoy.into(), vec![constructor], FILE.into())
        );

        // The digest of old versions covers all files, and the published ones match exactly.
        let mut b = bundle(&fixture, "Vault");
        b.sources = BTreeMap::from([
            (FILE.into(), output.clone()),
            (decoy.into(), "contract Vault {}".into()),
        ]);
        let exact = compiled(&fixture, "Vault").runtime;
        b.codehash = keccak256_hex(&exact);
        let report = verify_submission_with_compiler(&b, &exact, &with_solc()).unwrap();
        assert_eq!(report.tier, Some(VerificationTier::BytecodeExact));
        assert_eq!(report.unused_files, [decoy]);

        // Without another file, the digest at the end can be the right one. The report is about what is
        // published.
        let digest = digest_at_end(&compiled(&fixture, "Vault")).unwrap();
        let digest = hex::encode(&exact[digest]);
        let other_digest = output.replace(&digest, &"ab".repeat(32));
        assert_ne!(other_digest, output);
        b.sources = BTreeMap::from([
            ("src/A.sol".into(), other_digest),
            (FILE.into(), output.clone()),
        ]);
        let report = verify_submission_with_compiler(&b, &exact, &with_solc()).unwrap();
        assert_eq!(report.tier, Some(VerificationTier::BytecodeExact));
        assert_eq!(
            (report.unused_files, report.source_digests.len()),
            (vec!["src/A.sol".into()], 0)
        );

        // A result with their names waits for those of earlier bundles.
        for (files, accepted) in [
            (MAX_UNUSED_NAMES_LEN / 1000, true),
            (MAX_UNUSED_NAMES_LEN / 1000 + 1, false),
        ] {
            let names = (0..files).map(|i| (format!("src/Z{i:0>995}"), String::new()));
            b.sources = names.chain([(FILE.to_string(), output.clone())]).collect();
            let result = verify_submission_with_compiler(&b, &exact, &with_solc());
            let result = result.map(|report| report.unused_files.len());
            let refused = format!(
                "the contract does not use {files} files of the submission; leave them out"
            );
            let expected = if accepted { Ok(files) } else { Err(refused) };
            assert_eq!(result.map_err(|err| err.to_string()), expected);
        }

        // Until 0.4.13, nobody says which files the contract uses, but this compiler prints nothing
        // without the first one. So the other two are tried on their own.
        let first = "src/A.sol";
        let files = [
            (first, output.as_str()),
            (decoy, ""),
            (FILE, "{}"),
            (other, ""),
        ];
        let used = format!("{first} {FILE}");
        assert_eq!(
            verify("0.4.13", &files),
            (format!("{decoy} {other}"), vec![constructor], used.clone())
        );

        // One of them can need another one, whose name comes first.
        let needs = format!("import {decoy}");
        let files = [
            (first, output.as_str()),
            (decoy, ""),
            (FILE, "{}"),
            (other, needs.as_str()),
        ];
        assert_eq!(
            verify("0.4.13", &files),
            (format!("{decoy} {other}"), vec![constructor], used.clone())
        );

        // After one file less gave a better result, another one must not take it away again.
        let same_digest = output.as_str();
        let other_digest = output.replace(&digest, &"ab".repeat(32));
        let files = [
            ("src/0.sol", other_digest.as_str()),
            (first, same_digest),
            ("src/B.sol", other_digest.as_str()),
            (FILE, "{}"),
        ];
        assert_eq!(
            verify("0.4.13", &files),
            ("src/0.sol src/B.sol".into(), vec![constructor], used)
        );

        // Its digest covers every file that was given, so one that nothing uses can be a part of it.
        // Without that file the text would no longer be confirmed.
        let version = |content: &str| content.replace("0.8.28", "0.4.13");
        let (same_digest, other_digest) = (version(same_digest), version(&other_digest));
        b.compiler_version = "0.4.13".into();
        b.sources = BTreeMap::from([(first.into(), same_digest), (FILE.into(), other_digest)]);
        for target in [&exact, &target] {
            b.codehash = keccak256_hex(target);
            let report = verify_submission_with_compiler(&b, target, &with_solc()).unwrap();
            assert_eq!(report.unused_files, [""; 0]);
            assert_eq!(report.not_checked, [constructor]);
        }

        // Without this file there is code as well, but another one. So it is not imported, and only a
        // digest can tell that it belongs to the contract.
        let other_code = output.replace("\"6080", "\"6081");
        assert_ne!(other_code, output);
        let other_digest = output.replace(&digest, &"ab".repeat(32));
        for (content, unknown) in [
            (&output, vec![constructor]),
            (
                &other_digest,
                vec![constructor, NotChecked::NamesAndComments, NotChecked::Files],
            ),
        ] {
            let files = [(first, content.as_str()), (FILE, other_code.as_str())];
            let all = format!("{first} {FILE}");
            assert_eq!(verify("0.4.13", &files), (String::new(), unknown, all));
        }

        // Since 0.4.14: without this file, the compiler prints nothing or other code. The metadata does
        // not name it, so it stays, and the report says so.
        for vault in ["{}", other_code.as_str()] {
            let files = [(first, output.as_str()), (FILE, vault)];
            let unknown = vec![constructor, NotChecked::Files];
            let all = format!("{first} {FILE}");
            assert_eq!(verify("0.8.28", &files), (String::new(), unknown, all));
        }
    }

    #[test]
    fn a_submitter_cannot_unlock_bytes_the_source_fixes() {
        let fixture = fixtures().last().unwrap();
        let compiled = compiled(&fixture, "Vault");
        let (target, _) = deploy(&compiled);
        let mut b = bundle(&fixture, "Vault");
        b.sources = BTreeMap::from([(FILE.into(), fixture["output"].to_string())]);
        b.codehash = keccak256_hex(&target);
        // Copying the target must not matter once the sources are compiled.
        b.compiled_runtime_hex = hex::encode(&target);

        b.immutable_ranges = vec![compiled.open_ranges[0].clone()];
        let report = verify_submission_with_compiler(&b, &target, &with_solc()).unwrap();
        assert_eq!(report.tier, Some(VerificationTier::BytecodeExecMatch));

        for (offset, len) in [
            (0, 20),
            (compiled.open_ranges[0].offset, 33),
            (usize::MAX, 1),
        ] {
            b.immutable_ranges = vec![ImmutableRange {
                offset,
                len,
                label: None,
            }];
            let err = verify_submission_with_compiler(&b, &target, &with_solc()).unwrap_err();
            assert!(err.to_string().contains("not an immutable"), "{err}");
        }
    }
}
