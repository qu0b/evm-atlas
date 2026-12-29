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
    "low()",
    "shortName()",
    "longName()",
    "named()",
    "control()",
];

/// Functions of `Others` that compute or choose what to return, and their bodies.
const CHOOSERS: &[(&str, &[&str])] = &[
    (
        "sum()",
        &[
            "unchecked { return slot_4 + slot_0_byte_21; }",
            "unchecked { return slot_0_byte_21 + slot_4; }",
            // solc checks this since 0.8.0.
            "return slot_4 + slot_0_byte_21;",
            "return slot_0_byte_21 + slot_4;",
        ],
    ),
    ("flipped()", &["return slot_4 ^ 1;"]),
    (
        "element(uint256)",
        &[
            "unchecked { if (arg0 >= _load(5)) { assembly { invalid() } } \
             return _load(arg0 + uint256(keccak256(abi.encode(5)))); }",
            "unchecked { if (arg0 >= _load(5)) { assembly { invalid() } } \
             return _load(uint256(keccak256(abi.encode(5))) + arg0); }",
            "unchecked { if (arg0 >= _load(5)) { _panic(0x32); } \
             return _load(arg0 + uint256(keccak256(abi.encode(5)))); }",
            "unchecked { if (arg0 >= _load(5)) { _panic(0x32); } \
             return _load(uint256(keccak256(abi.encode(5))) + arg0); }",
        ],
    ),
    (
        "either()",
        &["if (!slot_0_byte_20) { return 0; } return slot_4;"],
    ),
    (
        "onlyOwner()",
        &["require(msg.sender == slot_0); return slot_4;"],
    ),
    (
        "atLeastOne(uint256)",
        &["if (arg0 == 0) { return 1; } return arg0;"],
    ),
    (
        "mustBePaid(uint256)",
        &[r#"require(arg0 == 1, "price"); return 1;"#],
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
            "if (mapping_slot_5[arg0].word_0 == address(0)) { \
             bytes memory words = abi.encode(slot_0, 0, 1, 2, 3, 0); \
             assembly { return(add(words, 32), mload(words)) } } \
             bytes memory words = abi.encode(mapping_slot_5[arg0].word_0, \
             mapping_slot_5[arg0].word_0_byte_20, mapping_slot_5[arg0].word_1, 4, 5, 1); \
             assembly { return(add(words, 32), mload(words)) }",
        ],
        7,
    ),
    ("asked(bool)", &["if (arg0) { return 7; } return 8;"], 9),
    // Both ways do the same.
    ("same(uint256)", &["return 3;"], 7),
];

/// What depends on something that a body cannot say, or does more on one of its ways.
const LOOKALIKES: &[&str] = &[
    "hasGas()",
    "halfKnown(uint256)",
    "counts(uint256)",
    "manyWays(uint256)",
    "sizeOf()",
    "unpadded(uint256)",
    "dirty(uint256)",
];

/// Bodies in builds where the analysis does not find the variable, or not its type. They read the same slots by
/// their numbers.
const BY_NUMBER: &[(&str, &str)] = &[
    ("above(uint64)", "return uint64(_load(0) >> 168) < arg0;"),
    (
        "balanceOf(address)",
        "require(arg0 != address(0)); return _load(uint256(keccak256(abi.encode(arg0, 3))));",
    ),
    (
        "either()",
        "if (uint8(_load(0) >> 160) == 0) { return 0; } return slot_1;",
    ),
    ("sum()", "return _load(4) + uint64(_load(0) >> 168);"),
    ("flipped()", "return _load(4) ^ 1;"),
    (
        "hasStarted()",
        "return block.timestamp >= slot_1 && uint8(_load(0) >> 160) == 0;",
    ),
    (
        "isAllowed(address)",
        "return uint8(_load(uint256(keccak256(abi.encode(arg0, 6))))) != 0 || uint160(arg0) == uint160(_load(0)) || _load(uint256(keccak256(abi.encode(arg0, 3)))) > 100;",
    ),
    (
        "isOther(address)",
        "return uint160(arg0) != uint160(_load(0));",
    ),
    (
        "isOwner(address)",
        "return uint160(arg0) == uint160(_load(0));",
    ),
    (
        "isTrue(bool)",
        "return arg0 == true && (uint8(_load(0) >> 160) != 0) == true;",
    ),
    (
        "isUsable(address)",
        "if (uint8(_load(uint256(keccak256(abi.encode(arg0, 6))))) == 0) { return uint160(arg0) == uint160(_load(0)) && uint8(_load(0) >> 160) == 0; } return uint8(_load(0) >> 160) == 0;",
    ),
    (
        "onlyOwner()",
        "require(uint160(msg.sender) == uint160(_load(0))); return slot_1;",
    ),
    (
        "ownerOf(uint256)",
        r#"require(uint160(_load(uint256(keccak256(abi.encode(arg0, 4))))) != 0, "no such token"); return address(uint160(_load(uint256(keccak256(abi.encode(arg0, 4))))));"#,
    ),
    (
        "sameFlag(bool)",
        "return arg0 == (uint8(_load(0) >> 160) != 0);",
    ),
    (
        "state(uint256)",
        "if (uint8(_load(uint256(keccak256(abi.encode(arg0, 5)))) >> 224) == 0) { return (address(0), 0, false); } return (address(uint160(_load(uint256(keccak256(abi.encode(arg0, 5)))))), _load(uint256(keccak256(abi.encode(arg0, 5))) + 1), true);",
    ),
    (
        "twoFlags()",
        "return (uint8(_load(0) >> 160) != 0) == slot_9_byte_1;",
    ),
    (
        "either()",
        "if (uint8(_load(0) >> 160) == 0) { return 0; } return _load(4);",
    ),
    (
        "onlyOwner()",
        "require(uint160(msg.sender) == uint160(_load(0))); return _load(4);",
    ),
    (
        "wide(uint256)",
        "result0 = _load(uint256(keccak256(abi.encode(arg0, 7)))); result1 = _load(uint256(keccak256(abi.encode(arg0, 7))) + 1); result2 = _load(uint256(keccak256(abi.encode(arg0, 7))) + 2); result3 = uint128(_load(uint256(keccak256(abi.encode(arg0, 7))) + 3)); result4 = uint128(_load(uint256(keccak256(abi.encode(arg0, 7))) + 3) >> 128); result5 = address(uint160(_load(uint256(keccak256(abi.encode(arg0, 7))) + 4)));",
    ),
    (
        "details(uint256)",
        "if (uint160(_load(uint256(keccak256(abi.encode(arg0, 5))))) == 0) { \
         bytes memory words = abi.encode(uint160(_load(0)), 0, 1, 2, 3, 0); \
         assembly { return(add(words, 32), mload(words)) } } \
         bytes memory words = abi.encode(uint160(_load(uint256(keccak256(abi.encode(arg0, 5))))), \
         uint64(_load(uint256(keccak256(abi.encode(arg0, 5)))) >> 160), \
         _load(uint256(keccak256(abi.encode(arg0, 5))) + 1), 4, 5, 1); \
         assembly { return(add(words, 32), mload(words)) }",
    ),
];

/// Whether `body` is what [`BY_NUMBER`] has for `signature`.
fn is_by_number(signature: &str, body: &str) -> bool {
    (BY_NUMBER.iter()).any(|row| row.0 == signature && row.1 == body)
}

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

/// Declaration and body of the function with `selector`. A type that only an ERC knows is left out: it changes no body.
fn function(skeleton: &str, selector: &str) -> (String, String) {
    let comment = format!("/* selector={selector} ");
    let line = skeleton.lines().find(|line| line.contains(&comment));
    let (mut before, after) = line.expect(selector).split_once(" { /* ").unwrap();
    let (notes, body) = after.split_once(" */").unwrap();
    if notes.contains(" returns=ERC-") {
        before = before.split_once(" returns (").unwrap().0;
    }
    let body = body.strip_suffix('}').unwrap().trim();
    (before.trim().to_string(), body.to_string())
}

/// The body of a function, with `return` where it returns a constant without having a type for it.
fn typed_body(skeleton: &str, signature: &str) -> String {
    let (declaration, body) = function(skeleton, &selector(signature));
    let is_typed = declaration.contains(" returns (");
    // `INVALID` can only be written in `assembly` as well, and it returns nothing.
    let returned = body.replace("assembly { invalid() }", "");
    assert!(!is_typed || !returned.contains("assembly"), "{body}");
    (body.replace("assembly { mstore(0, ", "return ")).replace(") return(0, 32) }", ";")
}

/// What `body`, which returns several values, looks like if the types of some are not known.
fn without_types(body: &str) -> String {
    let values = match body.strip_prefix("return (") {
        Some(values) => values.strip_suffix(");").unwrap().to_string(),
        None => (body.split_terminator(';').enumerate())
            .map(|(i, assigned)| {
                assigned
                    .trim()
                    .strip_prefix(&format!("result{i} = "))
                    .unwrap()
            })
            .collect::<Vec<_>>()
            .join(", "),
    };
    format!(
        "bytes memory words = abi.encode({values}); assembly {{ return(add(words, 32), mload(words)) }}"
    )
}

#[test]
fn functions_that_only_return_something_get_a_body() {
    let signatures: Vec<&str> = RETURNERS.iter().map(|(signature, _)| *signature).collect();
    let (mut builds, mut bodies, mut words, mut several) = (0, 0, 0, 0);
    for (compiler, code) in rows("Returners") {
        builds += 1;
        let skeleton = skeleton(&code, &analyze_bytecode(&code).0, &signatures);
        for (signature, expected) in RETURNERS {
            let (declaration, body) = function(&skeleton, &selector(signature));
            let is_typed = declaration.contains(" returns (") || expected.starts_with("revert");
            let is_found = (expected.split(['[', ' ']))
                .filter(|word| word.starts_with("mapping_slot_"))
                .all(|mapping| skeleton.contains(&format!(" internal {mapping};")));
            if !is_typed && is_found && body.starts_with("bytes memory words") {
                assert_eq!(body, without_types(expected), "{compiler}");
                several += 1;
                continue;
            }
            if !is_typed && is_found && body.contains("assembly") {
                // Nothing shows the type of this word, so none is declared.
                let word = body.strip_suffix("assembly { mstore(0, word) return(0, 32) }");
                let word = word.and_then(|body| body.trim().strip_prefix("uint256 word = "));
                let is_constant = body.starts_with("assembly { mstore(0, ");
                assert!(word.is_some() || is_constant, "{compiler}: {body}");
                words += 1;
                continue;
            }
            let is_by_number = body.contains("_load(") && is_by_number(signature, &body);
            assert!(!is_by_number || !is_found, "{compiler}: {body}");
            let expected = match is_typed && is_found {
                true => *expected,
                false if is_by_number => body.as_str(),
                false => "",
            };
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
    assert!(bodies >= 259, "{bodies}");
    assert!(words >= 1 && several >= 1, "{words} {several}");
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

/// Some of the functions of `Others` and `Lookalikes` write, emit, or call something before they return.
#[test]
fn functions_with_effects_have_them_in_their_body() {
    let counted = ["slot_4 = slot_4 + 1; ", "slot_0_byte_21"];
    let plain = ["_store(4, _load(4) + 1); ", "uint64(_load(0) >> 168)"];
    let logged = ["_log1(abi.encode(1), 0x", "7"];
    let writes = ["if (arg0 > 5) { slot_1 = arg0; ", "slot_2"];
    let raw = ["if (arg0 > 5) { _store(1, arg0); ", "_load(2)"];
    let asked = [r#"(bool sent0, ) = arg0.call(""); "#, "7"];
    // The other contract may change `slot_2`, so it is only read behind the call.
    let calls = [r#"(bool sent0, ) = arg0.call(""); "#, "return slot_2;"];
    let raw_calls = [r#"(bool sent0, ) = arg0.call(""); "#, "_load(2)"];
    let mut builds = 0;
    for (contract, signature, texts) in [
        ("Others", "asked(address)", &[asked][..]),
        ("Lookalikes", "calls(address)", &[calls, raw_calls]),
        ("Others", "counted()", &[counted, plain]),
        ("Others", "logged()", &[logged]),
        ("Lookalikes", "writes(uint256)", &[writes, raw]),
    ] {
        for (compiler, code) in rows(contract) {
            let skeleton = skeleton(&code, &analyze_bytecode(&code).0, &[signature]);
            let (_, body) = function(&skeleton, &selector(signature));
            let has = |[first, second]: &[&str; 2]| {
                let rest = body.split_once(first).map(|(_, rest)| rest);
                rest.is_some_and(|rest| rest.contains(second))
            };
            // solc 0.4 sends 32 zeros for `a.call("")`, which are no arguments of any function.
            if compiler.contains("0.4.") && signature.ends_with("(address)") {
                assert_eq!(body, "", "{compiler} {signature}");
                continue;
            }
            assert!(texts.iter().any(has), "{compiler} {signature}: {body}");
            builds += 1;
        }
    }
    assert_eq!(builds, 56);
}

#[test]
fn functions_that_choose_get_a_body_with_conditions() {
    let signatures: Vec<&str> = CHOOSERS.iter().map(|(signature, _)| *signature).collect();
    let mut bodies = 0;
    for (compiler, code) in rows("Others") {
        let skeleton = skeleton(&code, &analyze_bytecode(&code).0, &signatures);
        for (signature, forms) in CHOOSERS {
            let body = typed_body(&skeleton, signature);
            let is_right = forms.contains(&body.as_str()) || is_by_number(signature, &body);
            assert!(body.is_empty() || is_right, "{compiler}: {body}");
            bodies += usize::from(!body.is_empty());
        }
    }
    assert!(bodies >= 64, "{bodies}");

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
            let body = typed_body(skeleton, signature);
            let is_right = forms.contains(&body.as_str()) || is_by_number(signature, &body);
            assert!(
                body.is_empty() || is_right,
                "{compiler} {signature}: {body}"
            );
            found += usize::from(is_right);
        }
        assert!(found >= *expected, "{signature}: {found}");
    }
}

/// Functions of `Words`, and all bodies that they may have. The first ones are for a declared type.
const WORDS: &[(&str, &[&str])] = &[
    (
        "decimals()",
        &["return 18;", "assembly { mstore(0, 18) return(0, 32) }"],
    ),
    (
        "token()",
        &[
            "return 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2;",
            "assembly { mstore(0, \
             0x000000000000000000000000c02aaa39b223fe8d0a0e5c4f27ead9083c756cc2) return(0, 32) }",
        ],
    ),
    (
        "role()",
        &[
            "return 0;",
            "return 0x0000000000000000000000000000000000000000000000000000000000000000;",
            "assembly { mstore(0, 0) return(0, 32) }",
        ],
    ),
    (
        "tag()",
        &[
            "return 0x150b7a02;",
            "assembly { mstore(0, \
             0x150b7a0200000000000000000000000000000000000000000000000000000000) return(0, 32) }",
        ],
    ),
    // It returns a `uint256`, and the variable is a `uint64`, so the variable does not show the type.
    (
        "widened()",
        &[
            "return slot_1;",
            "uint256 word = slot_1; assembly { mstore(0, word) return(0, 32) }",
        ],
    ),
    (
        "both()",
        &[
            "if (slot_1_byte_28) { return (1, 2); } return (3, 4);",
            "if (!slot_1_byte_28) { return (3, 4); } return (1, 2);",
            "if (slot_1_byte_28) { bytes memory words = abi.encode(1, 2); \
             assembly { return(add(words, 32), mload(words)) } } \
             bytes memory words = abi.encode(3, 4); \
             assembly { return(add(words, 32), mload(words)) }",
            "if (!slot_1_byte_28) { bytes memory words = abi.encode(3, 4); \
             assembly { return(add(words, 32), mload(words)) } } \
             bytes memory words = abi.encode(1, 2); \
             assembly { return(add(words, 32), mload(words)) }",
        ],
    ),
    // Three words that are the encoding of a text as well.
    ("text()", &[r#"return "no";"#]),
    ("odd()", &["return slot_0 % 7;"]),
    // A part of a word, and no result on one of two ways.
    ("part()", &[""]),
    ("lengths(uint256)", &[""]),
];

#[test]
fn a_word_of_unknown_type_is_returned_without_one() {
    let signatures: Vec<&str> = WORDS.iter().map(|row| row.0).collect();
    let rows = rows("Words");
    assert_eq!(rows.len(), 12);
    let (mut untyped, mut bodies) = (0, 0);
    for (compiler, code) in rows {
        let skeleton = skeleton(&code, &analyze_bytecode(&code).0, &signatures);
        for (signature, forms) in WORDS {
            let (declaration, body) = function(&skeleton, &selector(signature));
            assert!(forms.contains(&body.as_str()), "{compiler}: {body}");
            let is_typed = declaration.contains(" returns (");
            if !body.is_empty() {
                assert_eq!(is_typed, !body.contains("assembly"), "{compiler}: {body}");
                untyped += usize::from(!is_typed);
                bodies += 1;
            }
        }
    }
    // A type that becomes known changes how a body is written, and never whether there is one.
    assert_eq!(bodies, 96);
    assert!(untyped >= 10, "{untyped}");
}

/// Functions of `Failing`, and all bodies that they may have.
const FAILING: &[(&str, &[&str])] = &[
    (
        "onlyOwner()",
        &[
            "if (msg.sender != slot_0) { revert Unauthorized(); } return slot_1;",
            "if (slot_0 != msg.sender) { revert Unauthorized(); } return slot_1;",
        ],
    ),
    (
        "holderOf(uint256)",
        &[
            "if (mapping_slot_2[arg0] == address(0)) { revert NotFound(arg0); } \
           return mapping_slot_2[arg0];",
        ],
    ),
    (
        "details(address)",
        &[
            "if (arg0 == slot_0) { revert Refused(arg0, slot_0_byte_21, 0x12345678, slot_0_byte_20); } \
           return slot_1;",
            "if (slot_0 == arg0) { revert Refused(arg0, slot_0_byte_21, 0x12345678, slot_0_byte_20); } \
           return slot_1;",
        ],
    ),
    ("closed(uint256)", &["revert Unauthorized();"]),
    (
        "never(uint256)",
        &["if (arg0 == 7) { revert Unauthorized(); } revert NotFound(arg0);"],
    ),
    (
        "check(address)",
        &[
            "if (arg0 != slot_0) { revert Unauthorized(); } return;",
            "if (slot_0 != arg0) { revert Unauthorized(); } return;",
        ],
    ),
    (
        "triple(uint256)",
        &["if (arg0 < slot_1) { revert NotFound(arg0 ^ 3); } return slot_1;"],
    ),
    ("nothing()", &["return;"]),
];

/// Errors with a text, and data that is shorter, longer, or not what solc writes for the type.
const OTHER_FAILURES: &[&str] = &[
    "reason()",
    "cutOff(uint256)",
    "tooLong(uint256)",
    "dirty(uint256)",
];

const REVERTS: &str = "assembly { revert(add(data, 32), mload(data)) }";

/// The errors are given, because this is not about finding them.
#[test]
fn custom_errors_are_reverted_with_their_arguments() {
    let errors = [
        "Unauthorized()",
        "NotFound(uint256)",
        "Refused(address,uint64,bytes4,bool)",
        "Reason(string)",
        "Holder(address)",
    ];
    let functions = FAILING.iter().map(|row| row.0);
    let signatures: Vec<&str> = (functions.chain(errors))
        .chain(OTHER_FAILURES.iter().copied())
        .chain(["unlisted(uint256)"])
        .collect();
    let rows = rows("Failing");
    assert_eq!(rows.len(), 6);
    let mut found = 0;
    for (compiler, code) in rows {
        let mut analysis = analyze_bytecode(&code).0;
        let given = errors.iter().chain(&["Unlisted(uint256)"]);
        analysis.symbolic.revert_selectors = given.map(|error| selector(error)).collect();
        let with_errors = skeleton(&code, &analysis, &signatures);
        for (signature, forms) in FAILING {
            let (_, body) = function(&with_errors, &selector(signature));
            let is_right = forms.contains(&body.as_str());
            assert!(body.is_empty() || is_right, "{compiler}: {body}");
            found += usize::from(is_right);
        }
        for signature in OTHER_FAILURES {
            let (_, body) = function(&with_errors, &selector(signature));
            assert_eq!(body, "", "{compiler} {signature}");
        }
        // An error that is not declared cannot be named, but its data is known.
        let (_, unlisted) = function(&with_errors, &selector("unlisted(uint256)"));
        let error = selector("Unlisted(uint256)");
        let fails = format!("bytes memory data = abi.encodeWithSelector({error}, arg0); {REVERTS}");
        assert!(unlisted.contains(&fails), "{compiler}: {unlisted}");
        analysis.symbolic.revert_selectors.clear();
        let without = skeleton(&code, &analysis, &signatures);
        for (signature, forms) in FAILING.iter().filter(|row| row.0 != "nothing()") {
            let [(_, named), (_, body)] =
                [&with_errors, &without].map(|text| function(text, &selector(signature)));
            assert_eq!(body.is_empty(), named.is_empty(), "{compiler}: {body}");
            if body.is_empty() {
                continue;
            }
            let error = errors.iter().find(|error| {
                let (name, _) = error.split_once('(').unwrap();
                forms[0].contains(&format!("revert {name}("))
            });
            let error = error.unwrap_or_else(|| panic!("{signature}"));
            let fails = match error.ends_with("()") {
                true => format!(
                    "assembly {{ mstore(0, shl(224, {})) revert(0, 4) }}",
                    selector(error)
                ),
                false => format!("bytes memory data = abi.encodeWithSignature(\"{error}\", "),
            };
            assert!(body.contains(&fails), "{compiler}: {body}");
        }
    }
    assert!(found >= 40, "{found}");
}

#[test]
fn conditions_that_a_body_cannot_say_give_none() {
    let rows = rows("Lookalikes");
    assert_eq!(rows.len(), 12);
    let mut controls = 0;
    let others = ["isOrigin()", "hasFunds(address)", "isLucky()"];
    let signatures = [
        LOOKALIKES,
        &["padded(uint256)", "isFar()", "isOdd()"],
        &others,
    ]
    .concat();
    for (compiler, code) in rows {
        let skeleton = skeleton(&code, &analyze_bytecode(&code).0, &signatures);
        for signature in LOOKALIKES {
            let (declaration, body) = function(&skeleton, &selector(signature));
            assert!(declaration.contains(" returns ("), "{declaration}");
            assert_eq!(body, "", "{compiler}: {declaration}");
        }
        // What the chain says about a word can be said.
        let [is_origin, has_funds, is_lucky] =
            others.map(|signature| function(&skeleton, &selector(signature)).1);
        assert_eq!(is_origin, "return tx.origin == slot_0;", "{compiler}");
        assert_eq!(has_funds, "return arg0.balance > 5;", "{compiler}");
        let is_known = is_lucky.contains("blockhash(block.number - 1)");
        assert!(is_known, "{compiler}: {is_lucky}");
        // The optimizer looks at the lowest bit instead, which a body cannot say.
        let (_, body) = function(&skeleton, &selector("isOdd()"));
        assert!(
            ["", "return (slot_1 % 2) == 1;"].contains(&body.as_str()),
            "{compiler}: {body}"
        );
        let (_, body) = function(&skeleton, &selector("isFar()"));
        assert_eq!(body, "return slot_2 < (slot_1 ^ 3);", "{compiler}");
        let (_, body) = function(&skeleton, &selector("padded(uint256)"));
        controls += usize::from(body == r#"require(arg0 != 1, "no"); return slot_1;"#);
    }
    assert!(controls >= 9, "{controls}");
}

/// Without its name, a function has the parameters that the code shows. That gives the same body or none: if a call
/// always fails, the code may want other parameters.
#[test]
fn without_a_name_a_body_is_the_same_or_missing() {
    let signatures: Vec<&str> = RETURNERS.iter().map(|(signature, _)| *signature).collect();
    let (mut with, mut without) = (0, 0);
    for (compiler, code) in rows("Returners") {
        let analysis = analyze_bytecode(&code).0;
        let named = skeleton(&code, &analysis, &signatures);
        let unnamed = skeleton(&code, &analysis, &[]);
        for signature in &signatures {
            let [named, unnamed] =
                [&named, &unnamed].map(|skeleton| function(skeleton, &selector(signature)));
            with += usize::from(!named.1.is_empty());
            without += usize::from(!unnamed.1.is_empty());
            assert!(
                unnamed.1.is_empty() || unnamed.1 == named.1,
                "{compiler} {signature}: {} {}",
                unnamed.0,
                unnamed.1
            );
            let only_fails = ["disabled(address)", "never()"].contains(signature);
            assert!(
                !only_fails || unnamed.1.is_empty(),
                "{compiler} {signature}"
            );
        }
        let owner = function(&unnamed, &selector("owner()"));
        assert_eq!(owner.1, "return slot_0;", "{compiler}");
    }
    assert!(with > 0 && without * 10 >= with * 8, "{without} of {with}");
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
    let words: Vec<&str> = WORDS.iter().map(|row| row.0).collect();
    let failing: Vec<&str> = (FAILING.iter().map(|row| row.0))
        .chain(["NotFound(uint256)", "Holder(address)", "Reason(string)"])
        .collect();
    let (words, failing) = (&words[..], &failing[..]);
    std::thread::scope(|scope| {
        for build in [4, 11] {
            scope.spawn(move || break_code("Returners", returners, build));
            scope.spawn(move || break_code("Conditions", conditions, build));
        }
        for build in [0, 5] {
            scope.spawn(move || break_code("Failing", failing, build));
            scope.spawn(move || break_code("Words", words, build));
        }
    });
}
