//! `tests/fixtures/solc/combined-*.json` are unmodified outputs of real compilers for the source they
//! contain, so these tests need no compiler. 0.3.6 is a JavaScript build, called with
//! `scripts/dev/solc-from-soljson.cjs`.

use super::*;
use crate::verify::CompiledRuntime;
use crate::verify::solc::{digest_candidates, with_digests};
use crate::verify::{ImmutableRange, VerificationReport, VerificationTier, verify_recompiled};

const FIXTURES: &[&str] = &[
    include_str!("../../tests/fixtures/solc/combined-0.4.4.json"),
    include_str!("../../tests/fixtures/solc/combined-0.4.8.json"),
    include_str!("../../tests/fixtures/solc/combined-0.4.10.json"),
    include_str!("../../tests/fixtures/solc/combined-0.3.6.json"),
];
const FILE: &str = "src/Vault.sol";

fn fixtures() -> impl Iterator<Item = Value> {
    FIXTURES.iter().map(|f| serde_json::from_str(f).unwrap())
}

fn bundle(fixture: &Value, contract: &str) -> SubmissionBundle {
    serde_json::from_value(json!({
        "schema_version": 1,
        "codehash": "",
        "submitter": "alice",
        "license": "MIT",
        "language": "solidity",
        "compiler": "solc",
        "compiler_version": fixture["compiler_version"],
        "sources": { FILE: fixture["source"] },
        "contract_name": contract,
        "compiler_settings": fixture["settings"],
    }))
    .unwrap()
}

fn read(fixture: &Value, contract: &str) -> Result<CompiledRuntime> {
    read_output(
        &bundle(fixture, contract),
        fixture["output"].to_string().as_bytes(),
        Part::Runtime,
    )
}

/// Write the address `0x11..` for the first library, `0x22..` for the second.
fn deploy(compiled: &CompiledRuntime) -> Vec<u8> {
    let mut runtime = compiled.runtime.clone();
    for r in &compiled.open_ranges {
        let first = r.label.as_deref().unwrap().ends_with(":Doubler");
        runtime[r.offset..r.offset + r.len].fill(if first { 0x11 } else { 0x22 });
    }
    runtime
}

fn is_bytecode_match(report: &VerificationReport) -> bool {
    matches!(
        report.tier,
        Some(VerificationTier::BytecodeExact | VerificationTier::BytecodeExecMatch)
    )
}

#[test]
fn versions_without_standard_json_are_recognized() {
    for version in [
        "0.4.10",
        "v0.4.4+commit.4633f3de",
        "0.3.6",
        "0.4.9-nightly.2017.1.1",
    ] {
        assert!(lacks_standard_json(version), "{version}");
    }
    for version in [
        "0.4.11", "0.4.26", "0.5.0", "0.8.4", "0.10.1", "1.0.0", "0.4", "0.4.x", "",
    ] {
        assert!(!lacks_standard_json(version), "{version}");
    }
}

#[test]
fn contracts_match_with_the_addresses_of_their_libraries() {
    for fixture in fixtures() {
        for contract in ["Child", "Doubler", "Factory"] {
            let compiled = read(&fixture, contract).unwrap();
            assert_eq!(compiled.open_ranges, []);
            let report = verify_recompiled(&compiled.runtime, &compiled);
            assert_eq!(report.tier, Some(VerificationTier::BytecodeExact));
        }

        let compiled = read(&fixture, "Vault").unwrap();
        assert_eq!(compiled.open_ranges.len(), 3);
        let mut target = deploy(&compiled);
        let report = verify_recompiled(&target, &compiled);
        assert_eq!(report.tier, Some(VerificationTier::BytecodeExecMatch));
        assert_eq!(
            report.immutable_values,
            BTreeMap::from([
                (
                    format!("library_{FILE}:Doubler"),
                    format!("0x{}", "11".repeat(20))
                ),
                (
                    format!("library_{FILE}:Halver"),
                    format!("0x{}", "22".repeat(20))
                ),
            ])
        );

        // One library has one address.
        let last: &ImmutableRange = compiled
            .open_ranges
            .iter()
            .rfind(|r| r.label.as_deref().unwrap().ends_with(":Doubler"))
            .unwrap();
        target[last.offset] ^= 1;
        let report = verify_recompiled(&target, &compiled);
        assert!(!is_bytecode_match(&report));
        assert!(report.reason.contains("conflicting values"));
    }
}

#[test]
fn every_byte_the_compiler_fixes_must_match() {
    for fixture in fixtures() {
        let compiled = read(&fixture, "Vault").unwrap();
        let target = deploy(&compiled);
        // Before 0.4.7 there is no digest, so there all of the code counts.
        let end = match evm_re::metadata::parse_metadata(&target) {
            Some(metadata) => metadata.offset,
            None => target.len(),
        };
        assert_eq!(end == target.len(), compiled.without_digest);
        assert_eq!(
            compiled.without_digest,
            ["0.3.6", "0.4.4"].contains(&fixture["compiler_version"].as_str().unwrap())
        );
        let open = |i: usize| {
            compiled
                .open_ranges
                .iter()
                .any(|r| (r.offset..r.offset + r.len).contains(&i))
        };
        for i in (0..end).filter(|i| !open(*i)) {
            let mut other = target.clone();
            other[i] ^= 1;
            assert!(
                !is_bytecode_match(&verify_recompiled(&other, &compiled)),
                "byte {i}"
            );
        }
    }
}

#[test]
fn a_factory_matches_despite_the_source_digest_of_its_child() {
    for fixture in fixtures() {
        let compiled = read(&fixture, "Factory").unwrap();
        let other = hex::decode(fixture["other_comment_factory"].as_str().unwrap()).unwrap();
        // Without digests, a comment changes nothing.
        assert_eq!(other == compiled.runtime, compiled.without_digest);
        let changed = CompiledRuntime {
            runtime: other.clone(),
            ..compiled.clone()
        };
        let candidates = digest_candidates(&compiled, other.len());
        let compiled = with_digests(compiled, &changed, candidates);
        let digests = usize::from(!compiled.without_digest);
        assert_eq!(compiled.embedded_digests.len(), digests);
        assert!(is_bytecode_match(&verify_recompiled(&other, &compiled)));
    }
}

#[test]
fn settings_become_options_or_are_refused() {
    let fixture = fixtures().next().unwrap();
    let options = |settings: Value| {
        let mut b = bundle(&fixture, "Vault");
        b.compiler_settings = settings.as_object().cloned();
        options(&b, Part::Runtime).map(|options| options[2..].join(" "))
    };
    for (settings, expected) in [
        (json!({}), ""),
        (json!({"optimizer": {"enabled": true}}), "--optimize"),
        (
            json!({"optimizer": {"enabled": true, "runs": 1}}),
            "--optimize --optimize-runs 1",
        ),
        (json!({"optimizer": {"enabled": false, "runs": 200}}), ""),
        (
            json!({"libraries": {}, "remappings": [], "viaIR": false, "evmVersion": null}),
            "",
        ),
    ] {
        assert_eq!(options(settings).unwrap(), expected);
    }
    for settings in [
        json!({"evmVersion": "byzantium"}),
        json!({"viaIR": true}),
        json!({"remappings": ["a=b"]}),
        json!({"libraries": {"a.sol": {"A": "0x00"}}}),
        json!({"metadata": {"bytecodeHash": "none"}}),
        json!({"optimizer": true}),
        // Another setting with the keys of this one.
        json!({"debug": {"enabled": true}}),
        json!({"optimizer": {"enabled": "true"}}),
        json!({"optimizer": {"enabled": 1, "runs": 200}}),
        json!({"optimizer": {"enabled": true, "details": {"yul": true}}}),
        json!({"optimizer": {"enabled": true, "runs": "1 --add-std"}}),
        json!({"optimizer": {"enabled": true, "runs": -1}}),
        json!({"modelChecker": {}}),
    ] {
        assert!(options(settings.clone()).is_err(), "{settings}");
    }
}

#[test]
fn output_that_does_not_belong_to_the_bundle_is_refused() {
    let fixture = fixtures().nth(1).unwrap();
    let error = |change: &dyn Fn(&mut Value)| {
        let mut fixture = fixture.clone();
        change(&mut fixture);
        read(&fixture, "Vault").unwrap_err().to_string()
    };
    for (key, value, expected) in [
        // Another file was read from the disk.
        (
            "sourceList",
            json!(["<stdin>", "/tmp/a.sol"]),
            "only one is in the submission",
        ),
        ("sourceList", json!([]), "only one is in the submission"),
        ("version", json!("0.4.9+commit.364da425"), "does not match"),
        ("contracts", json!({}), "there is no Vault with code"),
        ("contracts", json!(1), "failed to parse"),
        ("sourceList", json!(null), "failed to parse"),
    ] {
        let err = error(&|f: &mut Value| f["output"][key] = value.clone());
        assert!(err.contains(expected), "{key}: {err}");
    }

    let name = "__Doubler_______________________________";
    for object in [
        "zz".to_string(),
        "600".into(),
        "_".into(),
        "60__".into(),
        format!("6{name}0"),
        format!("60{}", &name[1..]),
        // Everything behind the first character could be code.
        format!("60_{}", "0".repeat(39)),
        // The placeholder would end inside a character.
        format!("60{}é", &name[1..].replacen('D', "_D", 1)[..39]),
        format!("60{}", "é".repeat(20)),
    ] {
        let err = error(&|f: &mut Value| {
            f["output"]["contracts"]["Vault"]["bin-runtime"] = json!(object);
        });
        assert!(!err.is_empty(), "{object}");
    }
}

#[cfg(unix)]
#[test]
fn a_submission_is_compiled_from_stdin() {
    use crate::verify::{
        Compilers, compile_submission_with_solc, keccak256_hex, verify_submission_with_compiler,
    };

    let solc = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fake-solc.py");
    for fixture in fixtures() {
        let compiled = read(&fixture, "Vault").unwrap();
        let target = deploy(&compiled);
        let mut b = bundle(&fixture, &format!("{FILE}:Vault"));
        // The stand-in prints what it reads.
        b.sources = BTreeMap::from([(FILE.into(), fixture["output"].to_string())]);
        b.codehash = keccak256_hex(&target);
        let compilers = Compilers {
            solc: Some(solc.clone()),
            vyper: None,
        };
        let report = verify_submission_with_compiler(&b, &target, &compilers).unwrap();
        assert_eq!(report.tier, Some(VerificationTier::BytecodeExecMatch));

        b.sources.insert("Other.sol".into(), String::new());
        let err = compile_submission_with_solc(&b, &solc, &[]).unwrap_err();
        assert!(
            err.to_string().contains("exactly one source file: join"),
            "{err}"
        );
        b.sources = BTreeMap::from([("../Vault.sol".into(), String::new())]);
        let err = compile_submission_with_solc(&b, &solc, &[]).unwrap_err();
        assert!(err.to_string().contains("invalid source path"), "{err}");
    }
}
