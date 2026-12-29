//! `tests/fixtures/vyper/*.json` are unmodified outputs of real compilers for the source they
//! contain, so these tests need no compiler.

use super::*;
use crate::verify::{VerificationReport, VerificationTier, verify_recompiled};

const FIXTURES: &[&str] = &[
    include_str!("../../tests/fixtures/vyper/0.2.16.json"),
    include_str!("../../tests/fixtures/vyper/0.3.1.json"),
    include_str!("../../tests/fixtures/vyper/0.3.7.json"),
    include_str!("../../tests/fixtures/vyper/0.3.10.json"),
    // A beta with the settings and the code generator that are new in 0.5.
    include_str!("../../tests/fixtures/vyper/0.5.0b3.json"),
    include_str!("../../tests/fixtures/vyper/0.4.3.json"),
];
const FILE: &str = "src/Vault.vy";
/// `address`, `uint256` and `String[40]`, which is a length and two words of text.
const IMMUTABLES_LEN: usize = 5 * 32;

fn fixtures() -> impl Iterator<Item = Value> {
    FIXTURES.iter().map(|f| serde_json::from_str(f).unwrap())
}

/// Fixtures of versions that have immutables.
fn fixtures_with_immutables() -> impl Iterator<Item = Value> {
    fixtures().skip(1)
}

fn bundle(fixture: &Value) -> SubmissionBundle {
    SubmissionBundle {
        schema_version: 1,
        codehash: String::new(),
        submitter: "alice".into(),
        license: "MIT".into(),
        language: "vyper".into(),
        compiler: "vyper".into(),
        compiler_version: fixture["compiler_version"].as_str().unwrap().into(),
        evm_version: None,
        optimizer_runs: None,
        via_ir: false,
        sources: serde_json::from_value(fixture["sources"].clone()).unwrap(),
        contract_name: Some(format!("{FILE}:Vault")),
        compiler_settings: fixture["settings"].as_object().cloned(),
        immutable_ranges: vec![],
        compiled_runtime_hex: String::new(),
        pass_name: None,
        model: None,
    }
}

fn read(bundle: &SubmissionBundle, output: &Value) -> Result<CompiledRuntime> {
    read_vyper_output(bundle, output.to_string().as_bytes(), Part::Runtime)
}

fn compiled(fixture: &Value) -> CompiledRuntime {
    read(&bundle(fixture), &fixture["output"]).unwrap()
}

/// What the constructor does: append the values, here words of 0x11.., 0x22.. and so on.
fn deploy(fixture: &Value) -> Vec<u8> {
    let object =
        &fixture["output"]["contracts"][FILE]["Vault"]["evm"]["deployedBytecode"]["object"];
    let mut code = hex::decode(&object.as_str().unwrap()[2..]).unwrap();
    for word in 1..=IMMUTABLES_LEN / 32 {
        code.extend([0x11 * word as u8; 32]);
    }
    code
}

fn is_bytecode_match(report: &VerificationReport) -> bool {
    matches!(
        report.tier,
        Some(VerificationTier::BytecodeExact | VerificationTier::BytecodeExecMatch)
    )
}

#[test]
fn a_report_names_the_compiler_of_the_target_if_it_is_another() {
    // Only 0.3.5 to 0.3.9 write their version into the deployed code.
    let fixture = fixtures().find(|f| f["compiler_version"] == "0.3.7");
    let fixture = fixture.unwrap();
    let mut target = deploy(&fixture);
    let name = target
        .windows(9)
        .rposition(|w| w == b"\x65vyper\x83\x00\x03");
    target[name.unwrap() + 9] = 9;
    for (version, named) in [
        ("0.3.7+commit.6020b8bb", true),
        ("0.3.8b1", true),
        // A prerelease only writes these three numbers, too.
        ("0.3.9b1", false),
        ("0.3.9", false),
    ] {
        let compiled = CompiledRuntime {
            compiler_version: version.into(),
            ..compiled(&fixture)
        };
        let reason = verify_recompiled(&target, &compiled).reason;
        let hint = reason.ends_with("; the target names vyper 0.3.9");
        assert_eq!(hint, named, "{version}: {reason}");
    }
}

#[test]
fn deployed_contracts_match_and_their_immutables_are_reported() {
    for fixture in fixtures_with_immutables() {
        let compiled = compiled(&fixture);
        let report = verify_recompiled(&deploy(&fixture), &compiled);
        assert_eq!(report.tier, Some(VerificationTier::BytecodeExecMatch));
        assert_eq!(report.masked_bytes, IMMUTABLES_LEN);
        assert_eq!(report.immutable_values.len(), 5);
        for word in 1..=5usize {
            assert_eq!(
                report.immutable_values[&format!("immutable_{}", (word - 1) * 32)],
                format!("0x{}", format!("{word}{word}").repeat(32))
            );
        }
        assert_eq!(
            report.recompiled_with.as_deref(),
            fixture["compiler_version"].as_str()
        );
    }

    // Without immutables the deployed code is the compiled code.
    let fixture = fixtures().next().unwrap();
    let compiled = compiled(&fixture);
    let report = verify_recompiled(&compiled.runtime.clone(), &compiled);
    assert_eq!(report.tier, Some(VerificationTier::BytecodeExact));
}

#[test]
fn only_the_end_of_ir_text_tells_the_size_of_the_immutables() {
    let fixture = fixtures_with_immutables().next().unwrap();
    assert_eq!(fixture["compiler_version"], "0.3.1");
    let real = &fixture["output"]["contracts"][FILE]["Vault"]["ir"];
    let real = real.as_str().unwrap();
    assert_eq!(immutables_in_text(real), Some(IMMUTABLES_LEN as u64));
    let end = "[return, 512, [add, 160, _lllsz]]";
    assert!(real.ends_with(&format!("{end}]]]")));

    for other in [
        // How a contract without immutables ends, one with the statement in its source, and one where
        // it is not the last of the constructor.
        "[seq,\n  [return, 0, [lll, 0, [seq, [revert, 0, 0]]]]]".to_string(),
        format!("[seq, [return, 0, [lll, 0, [seq, [mload, 0 <{end}]]]>]]]]"),
        format!("[seq, [return, 0, [lll, 0, [seq, /* {end}]]] */ [stop]]]]]"),
        format!("[seq, [with, _lllsz, [lll, 0, [stop]], [seq, {end}, [stop]]]]"),
        format!("[seq, {end}]"),
        "[return, 512, [add, -160, _lllsz]]]]]".into(),
        "[return, 512, [add, 160, 160, _lllsz]]]]]".into(),
        "[return, [add, 160, _lllsz]]]]]".into(),
        "[return, 0, [stop], [add, 160, _lllsz]]]]]".into(),
        "[return, 512, _lllsz]]]]".into(),
        "[return, 512, [add, 99999999999999999999, _lllsz]]]]]".into(),
        String::new(),
    ] {
        assert_eq!(immutables_in_text(&other), None, "{other}");
    }
    // Text anywhere below the root is the name of an instruction.
    let nested = json!({ "seq": ["pass", real] }).to_string();
    let node: IrNode<true> = serde_json::from_str(&nested).unwrap();
    assert_eq!(node.immutables_len, None);
}

#[test]
fn every_byte_the_compiler_fixes_must_match() {
    for fixture in fixtures_with_immutables() {
        let compiled = compiled(&fixture);
        let target = deploy(&fixture);
        // Includes the compiler version that 0.3.4 to 0.3.9 write behind the code.
        for i in 0..target.len() - IMMUTABLES_LEN {
            let mut other = target.clone();
            other[i] ^= 1;
            assert!(!is_bytecode_match(&verify_recompiled(&other, &compiled)));
        }
        // More or less data than the immutables take.
        for len in [1, 32, IMMUTABLES_LEN] {
            let shorter = &target[..target.len() - len];
            assert!(!is_bytecode_match(&verify_recompiled(shorter, &compiled)));
            let longer = [target.as_slice(), &vec![0x11; len]].concat();
            assert!(!is_bytecode_match(&verify_recompiled(&longer, &compiled)));
        }
    }
}

#[test]
fn a_constant_that_looks_like_a_source_digest_must_match() {
    // `Bytes` constants can hold anything, also what solc would write behind a contract.
    let with_constant = |digest: u8| {
        let mut code = hex::decode("60006000fd").unwrap();
        code.extend(hex::decode("a2646970667358221220").unwrap());
        code.extend([digest; 32]);
        code.extend(hex::decode("64736f6c634300081c0033").unwrap());
        code
    };
    let mut compiled = CompiledRuntime {
        embedded_digests: vec![],
        runtime: with_constant(0xaa),
        open_ranges: vec![],
        compiler_version: "0.4.3".into(),
        without_digest: true,
        maybe_unused: vec![],
        names_used_files: false,
        signatures: BTreeMap::new(),
    };
    let report = verify_recompiled(&with_constant(0xbb), &compiled);
    assert!(!is_bytecode_match(&report), "{}", report.reason);
    compiled.without_digest = false;
    let report = verify_recompiled(&with_constant(0xbb), &compiled);
    assert!(is_bytecode_match(&report), "{}", report.reason);
}

#[test]
fn the_compiler_input_is_the_one_the_fixtures_were_made_with() {
    for fixture in fixtures() {
        assert_eq!(
            build_vyper_standard_json(&bundle(&fixture)).unwrap(),
            fixture["input"]
        );
    }
}

#[test]
fn bundle_settings_reach_the_compiler_or_are_refused() {
    let fixture = fixtures().last().unwrap();
    let with = |change: &dyn Fn(&mut SubmissionBundle)| {
        let mut b = bundle(&fixture);
        change(&mut b);
        build_vyper_standard_json(&b).map(|input| input["settings"].clone())
    };
    let settings = with(&|b| {
        b.compiler_settings = json!({
            "evmVersion": "cancun",
            "search_paths": ["lib", "."],
            "libraries": {},
            "outputSelection": {"*": ["*"]},
        })
        .as_object()
        .cloned();
    })
    .unwrap();
    assert_eq!(settings["evmVersion"], "cancun");
    assert_eq!(settings["search_paths"], json!(["lib", "."]));
    assert!(settings.get("libraries").is_none());
    assert_eq!(
        settings["outputSelection"],
        fixture["input"]["settings"]["outputSelection"]
    );

    let settings = with(&|b| {
        b.compiler_settings = None;
        b.evm_version = Some("paris".into());
    })
    .unwrap();
    assert_eq!(settings["evmVersion"], "paris");

    type Change = fn(&mut SubmissionBundle);
    let refused: [(Change, &str); 5] = [
        (
            |b| b.compiler_settings = json!({"remappings": []}).as_object().cloned(),
            "remappings",
        ),
        (|b| b.evm_version = Some("paris".into()), "evm_version"),
        (|b| b.optimizer_runs = Some(200), "optimizer_runs"),
        (|b| b.via_ir = true, "via_ir"),
        (
            |b| {
                b.sources.insert("../x.vy".into(), String::new());
            },
            "invalid source path",
        ),
    ];
    for (change, message) in refused {
        let err = with(&change).unwrap_err().to_string();
        assert!(err.contains(message), "{err}");
    }
}

#[test]
fn json_interfaces_have_the_form_that_the_version_reads() {
    let abi = json!([{"type": "function", "name": "f", "inputs": [], "outputs": []}]);
    let input = |version: &str, file: &str, content: &str| {
        let mut b = bundle(&fixtures().last().unwrap());
        b.compiler_version = version.into();
        b.sources = BTreeMap::from([(FILE.into(), String::new()), (file.into(), content.into())]);
        build_vyper_standard_json(&b)
    };
    let file = "interfaces/Token.json";
    // The ABI alone, or a build artifact with more in it.
    for content in [&abi, &json!({"contractName": "Token", "abi": abi})] {
        let content = content.to_string();
        for version in ["0.2.4", "v0.3.10+commit.91361694"] {
            let input = input(version, file, &content).unwrap();
            assert_eq!(input["interfaces"], json!({ file: { "abi": abi } }));
            assert!(input["sources"].get(file).is_none());
        }
        let input = input("0.4.3", file, &content).unwrap();
        assert_eq!(input["sources"][file], json!({ "content": content }));
        assert!(input.get("interfaces").is_none());
    }
    // A Vyper file is still passed on as it is.
    let vyper = input("0.3.10", "interfaces/Token.vy", "x").unwrap();
    assert_eq!(
        vyper["interfaces"],
        json!({ "interfaces/Token.vy": { "content": "x" } })
    );
    let nested = "[".repeat(100_000);
    for content in [
        "",
        "{",
        "{}",
        "null",
        "7",
        "\"abi\"",
        "{\"abi\": {}}",
        &nested,
    ] {
        let err = input("0.3.10", file, content).unwrap_err();
        assert!(err.to_string().contains("Token.json"), "{err}");
    }
}

#[test]
fn the_values_of_all_json_interfaces_are_limited_together() {
    // `[0,0,...]` has as many values that are charged as separators.
    let abi = |values: usize| format!("[0{}]", ",0".repeat(values - 1));
    let input = |version: &str, sizes: &[usize]| {
        let mut b = bundle(&fixtures().last().unwrap());
        b.compiler_version = version.into();
        b.sources = BTreeMap::from([(FILE.into(), String::new())]);
        let files = sizes.iter().enumerate();
        b.sources
            .extend(files.map(|(i, &size)| (format!("interfaces/{i}.json"), abi(size))));
        build_vyper_standard_json(&b)
    };
    let half = MAX_JSON_VALUES / 2;
    for sizes in [&[MAX_JSON_VALUES][..], &[half, half]] {
        input("0.3.10", sizes).unwrap();
    }
    for sizes in [&[MAX_JSON_VALUES + 1][..], &[half, half, 1]] {
        let err = input("0.3.10", sizes).unwrap_err().to_string();
        assert!(err.contains("JSON values"), "{err}");
        // Only text for this version, which the compiler reads within its own limits.
        input("0.4.3", sizes).unwrap();
    }
}

#[test]
fn the_compiler_input_is_ascii_json() {
    let value = json!({"é": "# © Curve \u{1f680} \\ \" \n"});
    let json = ascii_json(&value);
    assert!(json.is_ascii());
    assert_eq!(serde_json::from_slice::<Value>(&json).unwrap(), value);
}

#[test]
fn the_contract_is_found_by_file_and_name() {
    let mut b = bundle(&fixtures().last().unwrap());
    b.sources.insert("other/Vault.vy".into(), String::new());
    b.sources.insert("Pool.v2.vy".into(), String::new());
    let mut find = |name: Option<&str>| {
        b.contract_name = name.map(Into::into);
        target_file(&b).map(str::to_string).ok()
    };
    assert_eq!(find(Some("src/Vault.vy:Vault")).as_deref(), Some(FILE));
    assert_eq!(find(Some("fees")).as_deref(), Some("src/fees.vy"));
    assert_eq!(find(Some("Pool.v2")).as_deref(), Some("Pool.v2.vy"));
    for ambiguous_or_missing in [
        None,
        Some("Vault"),
        Some("src/Vault.vy:Pool"),
        Some("IOracle"),
        Some("Pool"),
        Some(""),
    ] {
        assert_eq!(find(ambiguous_or_missing), None, "{ambiguous_or_missing:?}");
    }
    b.sources.retain(|file, _| file == FILE);
    b.contract_name = None;
    assert_eq!(target_file(&b).unwrap(), FILE);
}

#[test]
fn output_that_does_not_belong_to_the_bundle_is_refused() {
    let fixture = fixtures().last().unwrap();
    let read_changed = |change: &dyn Fn(&mut SubmissionBundle, &mut Value)| {
        let (mut b, mut output) = (bundle(&fixture), fixture["output"].clone());
        change(&mut b, &mut output);
        read(&b, &output).map_err(|e| e.to_string())
    };
    assert!(read_changed(&|_, _| {}).is_ok());
    assert!(read_changed(&|_, out| out["errors"] = json!([{"severity": "warning"}])).is_ok());
    let err = read_changed(&|_, out| {
        *out =
            json!({"compiler": "vyper-0.4.3", "errors": [{"severity": "error", "message": "no"}]});
    });
    assert_eq!(err.unwrap_err(), "vyper compilation failed: no");

    for (claimed, ok) in [
        ("0.4.3+commit.bff19ea2", true),
        ("v0.4.3", true),
        ("0.4.2", false),
        ("0.4.3rc1", false),
        ("", false),
    ] {
        let result = read_changed(&|b, _| b.compiler_version = claimed.into());
        assert_eq!(result.is_ok(), ok, "{claimed:?}");
    }
    assert!(read_changed(&|_, out| out["compiler"] = json!(null)).is_err());
    // Vyper writes its prereleases in another way than Sourcify and the names of its binaries.
    for (claimed, ok) in [
        ("0.1.0-beta.17+commit.0671b7b", true),
        ("0.1.0b17", true),
        ("0.1.0-beta.16+commit.5e4a94a", false),
        ("0.1.0", false),
    ] {
        let result = read_changed(&|b, out| {
            b.compiler_version = claimed.into();
            out["compiler"] = json!("vyper-0.1.0beta17");
        });
        assert_eq!(result.is_ok(), ok, "{claimed:?}");
    }

    let err = read_changed(&|_, out| {
        let contract = out["contracts"][FILE].take();
        out["contracts"] = json!({"src/fees.vy": contract});
    });
    assert!(err.unwrap_err().contains("not the submitted contract"));
    let err = read_changed(&|_, out| {
        out["contracts"]["src/fees.vy"] = out["contracts"][FILE].clone();
    });
    assert!(err.unwrap_err().contains("exactly one contract"));
    let err = read_changed(&|_, out| {
        out["contracts"][FILE]["Vault"]["evm"]["deployedBytecode"]["object"] = json!("0x");
    });
    assert!(err.unwrap_err().contains("empty"));
}

#[test]
fn the_size_of_the_immutables_is_read_from_the_deploy_node_only() {
    let len = |ir: Value| {
        serde_json::from_str::<IrNode<true>>(&ir.to_string())
            .unwrap()
            .immutables_len
    };
    let deploy = json!({"deploy": [320, {"seq": [{"deploy": [0, {}, 7]}]}, 64]});
    assert_eq!(len(deploy.clone()), Some(64));
    assert_eq!(len(json!({"seq": ["pass", 1, deploy.clone()]})), Some(64));
    // Internal functions of the constructor follow the node.
    assert_eq!(
        len(json!({"seq": [deploy.clone(), {"seq": []}, null]})),
        Some(64)
    );
    for other in [
        json!(null),
        json!("[seq,\n  [deploy, 0, [], 64]]"),
        json!([deploy.clone()]),
        json!({"if": [deploy.clone()]}),
        json!({"seq": [{"seq": [deploy.clone()]}]}),
        json!({"deploy": []}),
        json!({"deploy": [64, "x"]}),
        json!({"deploy": [0, {}, -1]}),
        json!({"deploy": [0, {}, 1.5]}),
    ] {
        assert_eq!(len(other.clone()), None, "{other}");
    }
}

#[test]
fn the_size_of_the_immutables_is_the_end_of_the_code_layout() {
    let fixture = fixtures().find(|f| f["compiler_version"] == "0.5.0b3");
    let fixture = fixture.unwrap();
    let len = |layout: Value| {
        let mut output = fixture["output"].clone();
        let code = compiled(&fixture).runtime.len() - IMMUTABLES_LEN;
        output["contracts"][FILE]["Vault"]["layout"] = layout;
        read(&bundle(&fixture), &output).map(|c| c.runtime.len() - code)
    };
    let at = |offset: u64, length: u64| json!({"offset": offset, "length": length, "type": "x"});
    for (layout, expected) in [
        // Modules are nested, and any of them can have the last one. Names do not matter.
        (json!({"a": at(32, 96), "b": at(0, 32)}), 128),
        (json!({"a": at(0, 32), "m": {"n": {"b": at(32, 64)}}}), 96),
        (json!({"offset": at(0, 32), "length": at(32, 32)}), 64),
        (json!({"m": {}}), 0),
        (json!({}), 0),
    ] {
        let layout = json!({"code_layout": layout, "storage_layout": {"a": {"slot": 1u64 << 40}}});
        assert_eq!(len(layout.clone()).unwrap(), expected, "{layout}");
    }
    // Without immutables there is no such key.
    assert_eq!(len(json!({"storage_layout": {}})).unwrap(), 0);

    for layout in [
        json!({"a": at(0, MAX_IMMUTABLES_LEN + 1)}),
        json!({"a": at(u64::MAX, 32)}),
        json!({"a": {"offset": 0, "length": -1}}),
        json!([]),
    ] {
        assert!(len(json!({"code_layout": layout})).is_err(), "{layout}");
    }
}

#[test]
fn malformed_output_is_an_error_and_never_a_panic() {
    let fixture = fixtures().last().unwrap();
    let b = bundle(&fixture);
    for output in [
        "",
        "null",
        "[]",
        "{",
        r#"{"contracts": 1}"#,
        r#"{"compiler": "vyper-0.4.3"}"#,
    ] {
        assert!(
            read_vyper_output(&b, output.as_bytes(), Part::Runtime).is_err(),
            "{output}"
        );
    }
    let mut output = fixture["output"].clone();
    for size in [MAX_IMMUTABLES_LEN + 1, u64::MAX] {
        output["contracts"][FILE]["Vault"]["ir"] = json!({"deploy": [0, {}, size]});
        assert!(
            read(&b, &output)
                .unwrap_err()
                .to_string()
                .contains("immutables")
        );
    }
    output["contracts"][FILE]["Vault"]["ir"] = json!({"deploy": [0, {}, 33]});
    let ranges = read(&b, &output).unwrap().open_ranges;
    assert_eq!(ranges.iter().map(|r| r.len).collect::<Vec<_>>(), [32, 1]);
    for object in [json!(null), json!(1), json!("0x123"), json!("zz")] {
        output["contracts"][FILE]["Vault"]["evm"]["deployedBytecode"]["object"] = object;
        assert!(read(&b, &output).is_err());
    }

    // Deeper than what a `Value` can hold, and than the stack if it were read recursively.
    let depth = 200_000;
    let ir = format!(
        r#"{{"seq": [{{"if": {}{}}}, {{"deploy": [0, {{"seq": {}{}}}, 32]}}]}}"#,
        "[".repeat(depth),
        "]".repeat(depth),
        "[".repeat(depth),
        "]".repeat(depth)
    );
    let ir: IrNode<true> = serde_json::from_str(&ir).unwrap();
    assert_eq!(ir.immutables_len, Some(32));
}

#[cfg(unix)]
mod with_fake_compiler {
    use super::*;
    use crate::verify::{
        Compilers, HostFault, MAX_FILES_TRIED, NotChecked, keccak256_hex, leave_out_unused_files,
        never_named, recompile, verify_project, verify_submission_with_compiler,
    };
    use std::path::PathBuf;
    use std::time::Duration;

    fn with_vyper() -> Compilers {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fake-vyper.py");
        Compilers {
            solc: None,
            vyper: Some(path),
        }
    }

    /// A bundle whose "source" is what the stand-in compiler prints, for the deployed fixture.
    fn printing(fixture: &Value, output: &Value) -> (SubmissionBundle, Vec<u8>) {
        let target = deploy(fixture);
        let mut b = bundle(fixture);
        b.sources = BTreeMap::from([(FILE.into(), output.to_string())]);
        b.codehash = keccak256_hex(&target);
        // Copying the target must not matter once the sources are compiled.
        b.compiled_runtime_hex = hex::encode(&target);
        (b, target)
    }

    /// The output with two bytes of the code exchanged, as if functions had another order.
    fn reordered(output: &Value) -> Value {
        let mut output = output.clone();
        let object = &mut output["contracts"][FILE]["Vault"]["evm"]["deployedBytecode"]["object"];
        let mut code = object.as_str().unwrap().to_string();
        let end = code.split_off(code.len() - 4);
        *object = json!(format!("{code}{}{}", &end[2..], &end[..2]));
        output
    }

    #[test]
    fn a_submission_is_compiled_and_its_ranges_are_checked() {
        for fixture in fixtures_with_immutables() {
            let (mut b, target) = printing(&fixture, &fixture["output"]);
            // The stand-in stops at anything but ASCII.
            b.sources.insert("src/Other.vy".into(), "# ©".into());
            let report = verify_submission_with_compiler(&b, &target, &with_vyper()).unwrap();
            assert_eq!(report.tier, Some(VerificationTier::BytecodeExecMatch));

            let code_len = target.len() - IMMUTABLES_LEN;
            for (offset, len, ok) in [
                (code_len, 32, true),
                (target.len() - 32, 32, true),
                // Code, data the target does not have, and sizes no immutable has.
                (code_len - 1, 32, false),
                (0, 1, false),
                (target.len() - 31, 32, false),
                (usize::MAX, 32, false),
                (code_len, 0, false),
                (code_len, 33, false),
            ] {
                let label = None;
                b.immutable_ranges = vec![ImmutableRange { offset, len, label }];
                match verify_submission_with_compiler(&b, &target, &with_vyper()) {
                    Ok(report) => {
                        assert!(ok, "{offset} {len}");
                        assert_eq!(report.tier, Some(VerificationTier::BytecodeExecMatch));
                    }
                    Err(err) => {
                        assert!(!ok, "{offset} {len}: {err}");
                        assert!(err.to_string().contains("immutable range at offset"));
                    }
                }
            }
        }

        // A version that has no immutables: there is nothing behind its code.
        let fixture = fixtures().next().unwrap();
        let (mut b, target) = printing(&fixture, &fixture["output"]);
        b.immutable_ranges = vec![ImmutableRange {
            offset: target.len() - IMMUTABLES_LEN,
            len: 32,
            label: None,
        }];
        assert!(verify_submission_with_compiler(&b, &target, &with_vyper()).is_err());
    }

    /// Vyper does not say which files a contract imports. The stand-in never needs another one.
    #[test]
    fn files_that_the_contract_does_not_use_are_found() {
        for fixture in fixtures_with_immutables() {
            let (mut b, target) = printing(&fixture, &fixture["output"]);
            b.sources.insert("Vault.vy".into(), "# no owner".into());
            let report = verify_submission_with_compiler(&b, &target, &with_vyper()).unwrap();
            assert!(is_bytecode_match(&report));
            assert_eq!(report.unused_files, ["Vault.vy"]);
            // Vyper writes no digest of the source, so a comment in the one that is left can be false.
            let unknown = [NotChecked::Constructor, NotChecked::NamesAndComments];
            assert_eq!(report.not_checked, unknown);
        }
    }

    /// A false file must not hide behind one that the contract imports.
    #[test]
    fn each_file_that_the_contract_does_not_import_is_found() {
        let imports = ["interfaces/A.vy", "interfaces/B.vy", "interfaces/C.vy"];
        for fixture in fixtures_with_immutables() {
            let mut output = fixture["output"].clone();
            output["imports"] = json!(imports);
            let (mut b, target) = printing(&fixture, &output);
            let add = |b: &mut SubmissionBundle, names: &[&str]| {
                let files = names.iter().map(|name| (name.to_string(), String::new()));
                b.sources.extend(files);
            };
            let unknown = [NotChecked::Constructor, NotChecked::NamesAndComments];
            add(&mut b, &imports);
            let report = verify_submission_with_compiler(&b, &target, &with_vyper()).unwrap();
            assert!(is_bytecode_match(&report));
            // All of them are needed, so nobody has to doubt one.
            assert_eq!(report.unused_files, [""; 0]);
            assert_eq!(report.not_checked, unknown);

            let decoys = ["Vault.vy", "interfaces/B2.vy", "z/Vault.vy"];
            add(&mut b, &decoys);
            let report = verify_submission_with_compiler(&b, &target, &with_vyper()).unwrap();
            assert!(is_bytecode_match(&report));
            assert_eq!(report.unused_files, decoys);
            assert_eq!(report.not_checked, unknown);

            // It ends if that takes too long, and then the report has the doubt.
            let compile = |b: &SubmissionBundle| recompile(b, &target, &with_vyper());
            let compiled = compile(&b).unwrap();
            let all = (compiled.clone(), verify_recompiled(&target, &compiled));
            let none = Duration::ZERO;
            let result = leave_out_unused_files(&b, &target, all.clone(), true, compile, none);
            let (_, report) = result.unwrap();
            assert!(is_bytecode_match(&report));
            // The text has the word `Vault`, so only this one cannot be imported.
            assert_eq!(report.unused_files, ["interfaces/B2.vy"]);
            assert_eq!(report.not_checked.last(), Some(&NotChecked::Files));

            // That the machine cannot compile it does not mean that the contract needs a file.
            let killed = |_: &SubmissionBundle| Err(anyhow::anyhow!("killed").context(HostFault));
            let result = leave_out_unused_files(&b, &target, all, true, killed, Duration::MAX);
            assert!(result.unwrap_err().is::<HostFault>());
        }
    }

    /// Only what is published needs a license that allows it.
    #[test]
    fn a_project_can_have_files_with_another_license() {
        let fixture = fixtures().last().unwrap();
        let mut output = fixture["output"].clone();
        output["imports"] = json!(["lib.vy"]);
        let (mut b, target) = printing(&fixture, &output);
        let gpl = "# SPDX-License-Identifier: GPL-3.0\n";
        b.sources.insert("Other.vy".into(), gpl.into());
        b.sources.insert("lib.vy".into(), String::new());
        let (used, report) = verify_project(&b, &target, &with_vyper()).unwrap();
        assert!(is_bytecode_match(&report));
        assert_eq!(Vec::from_iter(used.sources.keys()), ["lib.vy", FILE]);
        // A bundle is published as it is handed in, so nothing changes for one.
        let refused = |result: anyhow::Result<VerificationReport>, file: &str| {
            let error = result.unwrap_err().to_string();
            assert!(
                error.starts_with(&format!("source {file:?} says")),
                "{error}"
            );
        };
        refused(
            verify_submission_with_compiler(&b, &target, &with_vyper()),
            "Other.vy",
        );

        // The contract imports this one. The other one is still none of its files.
        b.sources.insert("lib.vy".into(), gpl.into());
        let project = |b: &SubmissionBundle, target: &[u8]| {
            verify_project(b, target, &with_vyper()).map(|(_, report)| report)
        };
        refused(project(&b, &target), "lib.vy");

        // If the code is another one, that is what to say, and not which license some file has. Only that
        // of the contract is certain to be in the way.
        let other = [0];
        b.codehash = keccak256_hex(&other);
        let report = project(&b, &other).unwrap();
        assert!(report.reason.contains("bytecode mismatch"), "{report:?}");
        output["comment"] = json!("SPDX-License-Identifier: GPL-3.0");
        b.sources.insert(FILE.into(), output.to_string());
        refused(project(&b, &other), FILE);
    }

    #[test]
    fn an_import_has_the_name_of_its_file() {
        let (mut b, _) = printing(&fixtures().last().unwrap(), &json!({}));
        let texts = [
            (FILE, "from interfaces import A\nimport lib.b_1 as B, x.C\n"),
            ("interfaces/A.vyi", "# see D.vy"),
            ("lib/b_1.vy", "import \"./my-token.t.sol\";"),
            // Every word has to be there, and in a file that is needed itself.
            ("my-token.t.sol", "E é"),
            ("my-token.y.sol", "F"),
            ("D.vy", ""),
            ("a.vyi", ""),
            ("b.vy", ""),
            ("é.vy", ""),
            ("deep/er/E.json", "[]"),
            ("F.vy", "G"),
            ("G.vy", "F"),
            ("-.vy", ""),
            ("", ""),
        ];
        let sources = texts.map(|(file, text)| (file.to_string(), text.to_string()));
        b.sources = BTreeMap::from(sources);
        let others = b.sources.keys().filter(|file| *file != FILE).cloned();
        let others = Vec::from_iter(others);
        let never = [
            "",
            "-.vy",
            "F.vy",
            "G.vy",
            "a.vyi",
            "b.vy",
            "my-token.y.sol",
        ];
        assert_eq!(never_named(&b, &others), never);
        assert_eq!(never_named(&b, &[]), [""; 0]);

        // A bundle has room for this many files, and each of them could lead to the next one.
        let chain = (0..200_000).map(|i| (format!("f{i}.vy"), format!("f{}", i + 1)));
        b.sources = chain
            .chain([(FILE.to_string(), "f0".to_string())])
            .collect();
        b.sources.insert("unused.vy".into(), String::new());
        let others = Vec::from_iter(b.sources.keys().filter(|file| *file != FILE).cloned());
        assert_eq!(never_named(&b, &others), ["unused.vy"]);
    }

    #[test]
    fn only_so_many_files_are_left_out_one_at_a_time() {
        let fixture = fixtures().last().unwrap();
        let mut output = fixture["output"].clone();
        output["imports"] = json!(["lib.vy"]);
        for (files, named, is_known) in [
            (MAX_FILES_TRIED, true, true),
            (MAX_FILES_TRIED + 1, true, false),
            // No import can lead to these, so they are left out all at once.
            (MAX_FILES_TRIED + 1, false, true),
            (1000, false, true),
        ] {
            let unused = Vec::from_iter((1..files).map(|i| format!("z/unused_{i:03}.vy")));
            // A comment that has their names, or none.
            output["comment"] = if named { json!(unused) } else { json!("") };
            let (mut b, target) = printing(&fixture, &output);
            let names = unused.iter().cloned().chain(["lib.vy".to_string()]);
            b.sources.extend(names.map(|name| (name, String::new())));
            let report = verify_submission_with_compiler(&b, &target, &with_vyper()).unwrap();
            assert!(is_bytecode_match(&report));
            let found = if is_known { unused } else { Vec::new() };
            assert_eq!(report.unused_files, found, "{files}");
            let doubt = report.not_checked.contains(&NotChecked::Files);
            assert_eq!(doubt, !is_known, "{files}");
        }
    }

    #[test]
    fn a_compiler_without_fixed_order_is_run_until_it_gives_the_target() {
        let verify = |fixture: &Value, orders: Vec<Value>| {
            let (b, target) = printing(fixture, &orders.into());
            verify_submission_with_compiler(&b, &target, &with_vyper()).unwrap()
        };
        let old = fixtures().nth(2).unwrap();
        assert_eq!(old["compiler_version"], "0.3.7");
        let (right, wrong) = (&old["output"], &reordered(&old["output"]));
        for tries in [1, 3, ORDER_ATTEMPTS] {
            let mut orders = vec![wrong.clone(); tries - 1];
            orders.push(right.clone());
            assert!(is_bytecode_match(&verify(&old, orders)), "{tries}");
        }
        // Not found: the result is that of the first run.
        let mut orders = vec![wrong.clone(); ORDER_ATTEMPTS];
        orders.push(right.clone());
        let report = verify(&old, orders);
        assert_eq!(report.tier, Some(VerificationTier::CandidateCompiled));

        // Later versions have one result, so there is no second try.
        let new = fixtures().nth(3).unwrap();
        let orders = vec![reordered(&new["output"]), new["output"].clone()];
        assert!(!is_bytecode_match(&verify(&new, orders)));
    }

    #[test]
    fn all_attempts_share_the_time_of_one_submission() {
        let old = fixtures().nth(2).unwrap();
        let orders = json!([old["output"], "hang"]);
        let (b, _) = printing(&old, &orders);
        // The extra time for a busy machine is only for the first attempt.
        let limits = Limits {
            cpu: Duration::from_secs(4),
            time: Duration::from_secs(60),
            ..COMPILER_LIMITS
        };
        let vyper = with_vyper().vyper.unwrap();
        let first = read(&b, &old["output"]).unwrap();
        std::thread::scope(|scope| {
            // The first attempt uses up most of the time, or all of it.
            for used in [3, 4].map(Duration::from_secs) {
                let (b, vyper, first) = (&b, &vyper, &first);
                scope.spawn(move || {
                    let started = Instant::now();
                    let result = compile_within(limits, b, vyper, Part::Runtime, |_| {
                        std::thread::sleep(used);
                        false
                    });
                    assert_eq!(&result.unwrap(), first);
                    // An attempt with a limit of its own would end here at the earliest.
                    assert!(started.elapsed() < used + limits.cpu);
                });
            }
        });

        // Without any result there is nothing to fall back to.
        let (b, _) = printing(&old, &json!("hang"));
        let limits = Limits {
            cpu: Duration::from_secs(1),
            time: Duration::from_secs(3),
            ..limits
        };
        let started = Instant::now();
        let err = compile_within(limits, &b, &vyper, Part::Runtime, |_| true).unwrap_err();
        assert!(started.elapsed() > Duration::from_secs(2));
        assert!(format!("{err:#}").contains("did not finish"), "{err:#}");
    }

    #[test]
    fn each_language_needs_its_own_compiler() {
        let fixture = fixtures().last().unwrap();
        let (mut b, target) = printing(&fixture, &fixture["output"]);
        let only_solc = Compilers {
            solc: Some(PathBuf::from("solc")),
            vyper: None,
        };
        // Never fall back to the bytecode of the submitter.
        let err = verify_submission_with_compiler(&b, &target, &only_solc).unwrap_err();
        assert!(format!("{err:#}").contains("--vyper"), "{err:#}");
        assert!(err.is::<HostFault>());
        b.language = "solidity".into();
        let err = verify_submission_with_compiler(&b, &target, &with_vyper()).unwrap_err();
        assert!(format!("{err:#}").contains("--solc"), "{err:#}");
        assert!(err.is::<HostFault>());

        // No option and no machine helps here, so the submission is refused.
        for language in ["fe", "yul", "", "solidity ", "Vyper\n"] {
            b.language = language.into();
            for compilers in [&only_solc, &with_vyper()] {
                let err = verify_submission_with_compiler(&b, &target, compilers).unwrap_err();
                assert!(format!("{err:#}").contains("is not supported"), "{err:#}");
                assert!(!err.is::<HostFault>(), "{language:?}");
            }
        }
    }
}
