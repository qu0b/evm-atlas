//! Bodies of functions that only return something, or always fail.
//!
//! `fixtures/emitted_bodies/matrix.txt` holds runtimes compiled from the sources next to it.

use evm_re::emit::{emit_solidity_skeleton, emit_solidity_skeleton_with_code};
use evm_re::selector::Mutability;
use evm_re::{ContractAnalysis, analyze_bytecode, keccak256_hex};
use std::collections::BTreeMap;

const MATRIX: &str = include_str!("fixtures/emitted_bodies/matrix.txt");

/// Signature, and body in every build whose results have known types and whose mapping was found.
const RETURNERS: &[(&str, &str)] = &[
    ("owner()", "return slot_0;"),
    ("paused()", "return slot_0_byte_20;"),
    ("nonce()", "return slot_0_byte_21;"),
    ("name()", "return slot_1;"),
    ("balanceOf(address)", "return mapping_slot_2[arg0];"),
    (
        "allowance(address,address)",
        "return mapping_slot_3[arg0][arg1];",
    ),
    (
        "info(uint256)",
        "return (mapping_slot_4[arg0].word_0, mapping_slot_4[arg0].word_0_byte_20, \
         mapping_slot_4[arg0].word_1, mapping_slot_4[arg0].word_2);",
    ),
    ("isOperator(address)", "return mapping_slot_5[arg0];"),
    ("uri(uint256)", "return mapping_slot_6[arg0];"),
    (
        "wide(uint256)",
        "result0 = mapping_slot_7[arg0].word_0; result1 = mapping_slot_7[arg0].word_1; \
         result2 = mapping_slot_7[arg0].word_2; result3 = mapping_slot_7[arg0].word_3; \
         result4 = mapping_slot_7[arg0].word_3_byte_16; result5 = mapping_slot_7[arg0].word_4;",
    ),
    ("decimals()", "return 18;"),
    (
        "large()",
        "return 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff;",
    ),
    ("truth()", "return true;"),
    (
        "token()",
        "return 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2;",
    ),
    ("magic()", "return 0x150b7a02;"),
    (
        "label()",
        r#"return "a \"quoted\" \\ label that is longer than one word";"#,
    ),
    ("pair()", "return (slot_0, slot_8);"),
    ("mine()", "return mapping_slot_2[msg.sender];"),
    ("ownerBalance()", "return mapping_slot_2[slot_0];"),
    ("isUnset()", "return slot_8 == 0;"),
    ("isLive()", "return !slot_0_byte_20;"),
    ("hasOwner()", "return slot_0 != address(0);"),
    ("same(uint256,uint64)", "return arg1;"),
    ("disabled(address)", r#"revert("disabled");"#),
    ("never()", "revert();"),
];

const OTHERS: &[&str] = &[
    "set(address,uint256,string)",
    "counted()",
    "logged()",
    "asked(address)",
    "sum()",
    "low()",
    "flipped()",
    "either()",
    "onlyOwner()",
    "atLeastOne(uint256)",
    "element(uint256)",
    "shortName()",
    "longName()",
    "named()",
    "control()",
    "mustBePaid(uint256)",
];

fn rows(contract: &str) -> Vec<(&'static str, Vec<u8>)> {
    (MATRIX.lines().filter(|line| !line.starts_with('#')))
        .map(|line| line.split('|').collect::<Vec<_>>())
        .filter(|fields| fields[0] == contract)
        .map(|fields| (fields[1], hex::decode(fields[2]).expect("hex runtime")))
        .collect()
}

fn selector(signature: &str) -> String {
    keccak256_hex(signature.as_bytes())[..10].to_string()
}

fn names<'a>(signatures: impl Iterator<Item = &'a str>) -> BTreeMap<String, Vec<String>> {
    signatures
        .map(|signature| (selector(signature), vec![signature.to_string()]))
        .collect()
}

fn skeleton(code: &[u8], analysis: &ContractAnalysis, signatures: &[&str]) -> String {
    let names = names(signatures.iter().copied());
    emit_solidity_skeleton_with_code(code, analysis, &names, &BTreeMap::new())
}

/// Declaration and body of the function with `selector`.
fn function(skeleton: &str, selector: &str) -> (String, String) {
    let comment = format!("/* selector={selector} ");
    let line = skeleton.lines().find(|line| line.contains(&comment));
    let (before, after) = line.expect(selector).split_once(" { /* ").unwrap();
    let (_, body) = after.split_once(" */").unwrap();
    let body = body.strip_suffix('}').unwrap().trim();
    (before.trim().to_string(), body.to_string())
}

#[test]
fn functions_that_only_return_something_get_a_body() {
    let signatures: Vec<&str> = RETURNERS.iter().map(|(signature, _)| *signature).collect();
    let (mut builds, mut bodies) = (0, 0);
    for (compiler, code) in rows("Returners") {
        builds += 1;
        let skeleton = skeleton(&code, &analyze_bytecode(&code).0, &signatures);
        for (signature, expected) in RETURNERS {
            let (declaration, body) = function(&skeleton, &selector(signature));
            let is_typed = declaration.contains(" returns (") || expected.starts_with("revert");
            let is_found = (expected.split(['[', ' ']))
                .filter(|word| word.starts_with("mapping_slot_"))
                .all(|mapping| skeleton.contains(&format!(" internal {mapping};")));
            let expected = if is_typed && is_found { expected } else { "" };
            assert_eq!(body, expected, "{compiler}: {declaration}");
            bodies += usize::from(!body.is_empty());
            // Names are only given where the body needs them.
            assert_eq!(declaration.contains("arg0"), body.contains("arg"), "{body}");
            assert_eq!(
                declaration.contains("result0"),
                body.contains("result0"),
                "{body}"
            );
        }
    }
    assert_eq!(builds, 12);
    assert!(bodies >= 252, "{bodies}");
}

#[test]
fn functions_that_do_more_keep_an_empty_body() {
    let rows = rows("Others");
    assert_eq!(rows.len(), 12);
    for (compiler, code) in rows {
        let skeleton = skeleton(&code, &analyze_bytecode(&code).0, OTHERS);
        for signature in OTHERS {
            let (declaration, body) = function(&skeleton, &selector(signature));
            assert_eq!(body, "", "{compiler}: {declaration}");
        }
    }
}

/// Without its signature, a call that lacks the arguments fails, which says nothing about the function.
#[test]
fn unknown_signatures_only_get_bodies_without_arguments() {
    for (compiler, code) in rows("Returners") {
        let skeleton = skeleton(&code, &analyze_bytecode(&code).0, &[]);
        assert!(!skeleton.contains("arg0"), "{compiler}");
        assert!(!skeleton.contains("revert("), "{compiler}");
        let body = |signature| function(&skeleton, &selector(signature)).1;
        assert_eq!(body("owner()"), "return slot_0;", "{compiler}");
        assert_eq!(body("balanceOf(address)"), "", "{compiler}");
        assert_eq!(body("same(uint256,uint64)"), "", "{compiler}");
    }
}

/// Each selector stands for many signatures. With one that has too few parameters, every call that seems
/// well-formed fails, although the calls that are made do not.
#[test]
fn signatures_with_too_few_parameters_get_no_body() {
    let wrong = [
        ("same(uint256,uint64)", "wrong()"),
        ("same(uint256,uint64)", "wrong(uint256)"),
        ("balanceOf(address)", "wrong()"),
        ("allowance(address,address)", "wrong(address)"),
    ];
    let mut old = 0;
    for (compiler, code) in rows("Returners") {
        let analysis = analyze_bytecode(&code).0;
        for (signature, chosen) in wrong {
            let names = BTreeMap::from([(selector(signature), vec![chosen.to_string()])]);
            let skeleton =
                emit_solidity_skeleton_with_code(&code, &analysis, &names, &BTreeMap::new());
            let (declaration, body) = function(&skeleton, &selector(signature));
            assert!(declaration.contains("wrong("), "{declaration}");
            assert_eq!(body, "", "{compiler}: {declaration}");
        }
        // What fails for any data still has a body.
        let names = BTreeMap::from([(selector("never()"), vec!["never()".to_string()])]);
        let skeleton = emit_solidity_skeleton_with_code(&code, &analysis, &names, &BTreeMap::new());
        old += usize::from(function(&skeleton, &selector("never()")).1 == "revert();");
    }
    assert!(old >= 6, "{old}");
}

/// A body that reads the state does not compile in a function that is declared `pure`.
#[test]
fn pure_functions_do_not_read_the_state() {
    let signatures = ["owner()", "mine()", "label()"];
    for (compiler, code) in rows("Returners") {
        let mut analysis = analyze_bytecode(&code).0;
        for function in &mut analysis.dispatch.functions {
            function.mutability = Mutability::Pure;
        }
        let skeleton = skeleton(&code, &analysis, &signatures);
        let body = |signature| function(&skeleton, &selector(signature)).1;
        assert_eq!(body("owner()"), "", "{compiler}");
        assert_eq!(body("mine()"), "", "{compiler}");
        assert!(body("label()").starts_with("return \"a "), "{compiler}");
    }
}

#[test]
fn without_code_there_are_no_bodies() {
    let (_, code) = rows("Returners").remove(0);
    let names = names(RETURNERS.iter().map(|(signature, _)| *signature));
    let skeleton = emit_solidity_skeleton(&analyze_bytecode(&code).0, &names, &BTreeMap::new());
    assert!(!skeleton.contains("return "), "{skeleton}");
}

#[test]
fn broken_code_does_not_panic() {
    let signatures: Vec<&str> = RETURNERS.iter().map(|(signature, _)| *signature).collect();
    for (_, code) in [rows("Returners").remove(4), rows("Returners").remove(11)] {
        // The analysis is that of the whole code, so that functions start in the part that is missing.
        let analysis = analyze_bytecode(&code).0;
        for len in (0..code.len()).step_by(613) {
            skeleton(&code[..len], &analysis, &signatures);
        }
        for at in (0..code.len()).step_by(509) {
            let mut code = code.clone();
            code[at] ^= 0x5b;
            skeleton(&code, &analysis, &signatures);
        }
    }
}
