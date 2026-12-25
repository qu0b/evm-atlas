//! Bodies of functions that only return something or fail, and may choose what by conditions.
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
    "element(uint256)",
    "shortName()",
    "longName()",
    "named()",
    "control()",
];

/// Functions of `Others` that choose what to do, and their bodies.
const CHOOSERS: &[(&str, &str)] = &[
    (
        "either()",
        "if (!slot_0_byte_20) { return 0; } return slot_4;",
    ),
    (
        "onlyOwner()",
        "require(msg.sender == slot_0); return slot_4;",
    ),
    (
        "atLeastOne(uint256)",
        "if (arg0 == 0) { return 1; } return arg0;",
    ),
    (
        "mustBePaid(uint256)",
        r#"require(arg0 == 1, "price"); return 1;"#,
    ),
];

/// Signature, bodies that say the same, and the number of builds that have at least to give one. The others
/// lack a type or a mapping.
const CONDITIONS: &[(&str, &[&str], usize)] = &[
    (
        "supportsInterface(bytes4)",
        &["return arg0 == 0x01ffc9a7 || arg0 == 0x80ac58cd || arg0 == 0x5b5e139f;"],
        12,
    ),
    (
        "ownerOf(uint256)",
        &[
            r#"require(mapping_slot_4[arg0] != address(0), "no such token"); return mapping_slot_4[arg0];"#,
        ],
        10,
    ),
    (
        "balanceOf(address)",
        &["require(arg0 != address(0)); return mapping_slot_3[arg0];"],
        11,
    ),
    (
        "isOwner(address)",
        &["return arg0 == slot_0;", "return slot_0 == arg0;"],
        11,
    ),
    (
        "isOther(address)",
        &["return arg0 != slot_0;", "return slot_0 != arg0;"],
        11,
    ),
    (
        "smaller()",
        &["if (slot_1 < slot_2) { return slot_1; } return slot_2;"],
        12,
    ),
    ("atMost(uint256)", &["return slot_2 >= arg0;"], 12),
    ("above(uint64)", &["return slot_0_byte_21 < arg0;"], 11),
    ("isNegative()", &["return int256(slot_7) < 0;"], 12),
    ("isBelow(int256)", &["return arg0 < int256(slot_7);"], 12),
    (
        "isRoot(bytes32)",
        &[
            "return bytes32(slot_8) == arg0;",
            "return uint256(arg0) == slot_8;",
        ],
        12,
    ),
    (
        "hasStarted()",
        &["return block.timestamp >= slot_1 && !slot_0_byte_20;"],
        11,
    ),
    (
        "isAllowed(address)",
        &["return mapping_slot_6[arg0] || arg0 == slot_0 || mapping_slot_3[arg0] > 100;"],
        11,
    ),
    (
        "isUsable(address)",
        &[
            "if (!mapping_slot_6[arg0]) { return arg0 == slot_0 && !slot_0_byte_20; } \
           return !slot_0_byte_20;",
        ],
        11,
    ),
    ("sameFlag(bool)", &["return arg0 == slot_0_byte_20;"], 11),
    (
        "twoFlags()",
        &[
            "return slot_0_byte_20 == slot_9_byte_1;",
            "return slot_9_byte_1 == slot_0_byte_20;",
        ],
        11,
    ),
    (
        "isTrue(bool)",
        &["return arg0 == true && slot_0_byte_20 == true;"],
        11,
    ),
    (
        "phaseIs(uint8)",
        &["return arg0 == slot_9;", "return slot_9 == arg0;"],
        12,
    ),
    (
        "phaseName()",
        &[
            "if (slot_9 == 0) { return 10; } if (slot_9 == 1) { return 20; } \
           require(slot_9 < 5, \"ended\"); return 30;",
        ],
        7,
    ),
    (
        "state(uint256)",
        &[
            "if (!mapping_slot_5[arg0].word_0_byte_28) { return (address(0), 0, false); } \
           return (mapping_slot_5[arg0].word_0, mapping_slot_5[arg0].word_1, true);",
        ],
        11,
    ),
    // Assigning results does not leave the function, so the second way needs an `else`.
    (
        "details(uint256)",
        &[
            "if (mapping_slot_5[arg0].word_0 == address(0)) { result0 = slot_0; result1 = 0; \
           result2 = 1; result3 = 2; result4 = 3; result5 = false; } else { \
           result0 = mapping_slot_5[arg0].word_0; result1 = mapping_slot_5[arg0].word_0_byte_20; \
           result2 = mapping_slot_5[arg0].word_1; result3 = 4; result4 = 5; result5 = true; }",
        ],
        7,
    ),
    ("asked(bool)", &["if (arg0) { return 7; } return 8;"], 9),
    // Both ways do the same.
    ("same(uint256)", &["return 3;"], 7),
];

/// What depends on something that a body cannot say, or does more on one of its ways.
const LOOKALIKES: &[&str] = &[
    "isOdd()",
    "isFar()",
    "isOrigin()",
    "hasFunds(address)",
    "isLucky()",
    "hasGas()",
    "writes(uint256)",
    "calls(address)",
    "halfKnown(uint256)",
    "counts(uint256)",
    "manyWays(uint256)",
    "sizeOf()",
    "unpadded(uint256)",
    "dirty(uint256)",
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

#[test]
fn functions_that_choose_get_a_body_with_conditions() {
    let signatures: Vec<&str> = CHOOSERS.iter().map(|(signature, _)| *signature).collect();
    let mut bodies = 0;
    for (compiler, code) in rows("Others") {
        let skeleton = skeleton(&code, &analyze_bytecode(&code).0, &signatures);
        for (signature, expected) in CHOOSERS {
            let (_, body) = function(&skeleton, &selector(signature));
            assert!(body.is_empty() || body == *expected, "{compiler}: {body}");
            bodies += usize::from(!body.is_empty());
        }
    }
    assert!(bodies >= 40, "{bodies}");

    let rows = rows("Conditions");
    assert_eq!(rows.len(), 12);
    let signatures: Vec<&str> = CONDITIONS.iter().map(|row| row.0).collect();
    let skeletons = rows.iter().map(|(compiler, code)| {
        let skeleton = skeleton(code, &analyze_bytecode(code).0, &signatures);
        (*compiler, skeleton)
    });
    let skeletons: Vec<_> = skeletons.collect();
    for (signature, forms, expected) in CONDITIONS {
        let mut found = 0;
        for (compiler, skeleton) in &skeletons {
            let (_, body) = function(skeleton, &selector(signature));
            let is_right = forms.contains(&body.as_str());
            assert!(
                body.is_empty() || is_right,
                "{compiler} {signature}: {body}"
            );
            found += usize::from(is_right);
        }
        assert!(found >= *expected, "{signature}: {found}");
    }
}

#[test]
fn conditions_that_a_body_cannot_say_give_none() {
    let rows = rows("Lookalikes");
    assert_eq!(rows.len(), 12);
    let mut controls = 0;
    let signatures = [LOOKALIKES, &["padded(uint256)"]].concat();
    for (compiler, code) in rows {
        let skeleton = skeleton(&code, &analyze_bytecode(&code).0, &signatures);
        for signature in LOOKALIKES {
            let (declaration, body) = function(&skeleton, &selector(signature));
            assert!(declaration.contains(" returns ("), "{declaration}");
            assert_eq!(body, "", "{compiler}: {declaration}");
        }
        let (_, body) = function(&skeleton, &selector("padded(uint256)"));
        controls += usize::from(body == r#"require(arg0 != 1, "no"); return slot_1;"#);
    }
    assert!(controls >= 9, "{controls}");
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

/// Emits skeletons for parts of the runtime number `build` of `contract`, and for it with wrong bytes.
fn break_code(contract: &str, signatures: &[&str], build: usize) {
    let (_, code) = rows(contract).remove(build);
    // The analysis is that of the whole code, so that functions start in the part that is missing.
    let analysis = analyze_bytecode(&code).0;
    for len in (0..code.len()).step_by(613) {
        skeleton(&code[..len], &analysis, signatures);
    }
    for at in (0..code.len()).step_by(509) {
        let mut code = code.clone();
        code[at] ^= 0x5b;
        skeleton(&code, &analysis, signatures);
    }
}

#[test]
fn broken_code_does_not_panic() {
    let returners: Vec<&str> = RETURNERS.iter().map(|(signature, _)| *signature).collect();
    let conditions: Vec<&str> = CONDITIONS.iter().map(|row| row.0).collect();
    let (returners, conditions) = (&returners[..], &conditions[..]);
    std::thread::scope(|scope| {
        for build in [4, 11] {
            scope.spawn(move || break_code("Returners", returners, build));
            scope.spawn(move || break_code("Conditions", conditions, build));
        }
    });
}
