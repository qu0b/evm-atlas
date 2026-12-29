//! A body has to say what a function does for every call that the ABI allows, also if its author adds a number close to
//! 2^100 to the place or the length of an argument. The engine does not tell numbers from there on apart.
//!
//! `fixtures/hidden_numbers/matrix.txt` holds runtimes compiled from the source next to it. Each condition in them was
//! met by a call in go-ethereum's `evm`, and those of the `plain` functions were not.

use evm_re::emit::emit_solidity_skeleton_with_code;
use evm_re::{analyze_bytecode, keccak256_hex};
use std::collections::BTreeMap;

const MATRIX: &str = include_str!("fixtures/hidden_numbers/matrix.txt");

/// Functions that do something else for some places or lengths.
const HIDDEN: &[&str] = &[
    "above(bytes)",
    "aboveSigned(bytes)",
    "equal(bytes)",
    "inFront(bytes)",
    "negative(bytes)",
    "quotient(bytes)",
    "masked(bytes)",
    "long(bytes)",
    "large(bytes)",
    "cut()",
];

/// The same with sums that stay far away from the other number. An empty body above has to come from the condition.
const TWINS: &[(&str, &str)] = &[
    ("plainAbove(bytes)", "return 2;"),
    ("plainLong(bytes)", "return 2;"),
    ("plainLarge(bytes)", "return 2;"),
    ("plainText()", "return slot_0;"),
];

fn selector(signature: &str) -> String {
    keccak256_hex(signature.as_bytes())[..10].to_string()
}

fn builds() -> impl Iterator<Item = (&'static str, Vec<u8>)> {
    let lines = MATRIX.lines().filter(|line| !line.starts_with('#'));
    lines.map(|line| {
        let (build, code) = line.split_once('|').unwrap().1.split_once('|').unwrap();
        (build, hex::decode(code).unwrap())
    })
}

/// The skeleton of a contract with the function that writes the text in storage, and these ones.
fn skeleton(code: &[u8]) -> String {
    let signatures = (HIDDEN.iter().copied())
        .chain(TWINS.iter().map(|(signature, _)| *signature))
        .chain(["store(string)", "f(bytes)"]);
    let names: BTreeMap<String, Vec<String>> = signatures
        .map(|signature| (selector(signature), vec![signature.to_string()]))
        .collect();
    let analysis = analyze_bytecode(code).0;
    emit_solidity_skeleton_with_code(code, &analysis, &names, &BTreeMap::new())
}

fn body<'a>(skeleton: &'a str, signature: &str) -> &'a str {
    let selector = selector(signature);
    let line = skeleton.lines().find(|line| line.contains(&selector));
    let (_, body) = line.expect(signature).split_once("*/").unwrap();
    body.trim_end().strip_suffix('}').unwrap().trim()
}

#[test]
fn sums_that_reach_numbers_which_are_cut_off_are_not_compared() {
    let mut wrong = Vec::new();
    let mut count = 0;
    for (build, code) in builds() {
        let skeleton = skeleton(&code);
        for signature in HIDDEN {
            let body = body(&skeleton, signature);
            if !body.is_empty() {
                wrong.push(format!("{build}: {signature} has the body {body}"));
            }
        }
        for (signature, expected) in TWINS {
            let body = body(&skeleton, signature);
            // Without a type, the word is returned as it is.
            if body != *expected && body != "assembly { mstore(0, 2) return(0, 32) }" {
                wrong.push(format!("{build}: {signature} has the body {body}"));
            }
        }
        count += 1;
    }
    assert!(wrong.is_empty(), "{}\n{}", wrong.len(), wrong.join("\n"));
    assert_eq!(count, 6);
}

/// Each round adds a half and a quarter of the last number. The bounds of a quotient were computed from those of all
/// quotients in it, which took twice as long with each round of 9 bytes, so 40 of them would never have ended.
#[test]
fn quotients_of_quotients_take_no_time() {
    for rounds in [1, 14, 60, 1500] {
        let round = "80 6001 1c 90 6002 1c 01 6005 01";
        let code = format!(
            "5f 35 60e0 1c 63{} 14 6011 57 5f 5f fd 5b 6004 35 {} 69ffffffffffffffffffff 10 5f 52 6020 5f f3",
            &selector("f(bytes)")[2..],
            vec![round; rounds].join(" ")
        );
        let code = hex::decode(code.replace(' ', "")).unwrap();
        assert_eq!(code[0x11], 0x5b, "the function starts here");
        let skeleton = skeleton(&code);
        assert!(skeleton.contains("function f(bytes"), "{skeleton}");
    }
}

/// Damaged code must not crash the engine. One build of each pipeline is enough for that.
#[test]
fn damaged_code_is_no_problem() {
    for (_, code) in builds().step_by(5) {
        for end in (0..code.len()).step_by(211) {
            skeleton(&code[..end]);
        }
        for at in (0..code.len()).step_by(307) {
            let mut code = code.clone();
            code[at] ^= 0x15;
            skeleton(&code);
        }
    }
}
