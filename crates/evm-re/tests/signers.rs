//! Bodies of functions that ask who has signed a hash. The contract at address 1 says it, and nothing for a wrong
//! signature. solc clears the word for the answer first, so `ecrecover(..)` is zero then.
//!
//! `fixtures/signers/matrix.txt` holds runtimes compiled from the source next to it. The bodies were compiled and compared
//! with such runtimes in go-ethereum's `evm`, with right and wrong signatures.

use evm_re::emit::emit_solidity_skeleton_with_code;
use evm_re::{analyze_bytecode, keccak256_hex};
use std::collections::BTreeMap;

const MATRIX: &str = include_str!("fixtures/signers/matrix.txt");
const SIGNATURES: [&str; 6] = [
    "signer(bytes32,uint8,bytes32,bytes32)",
    "isSigner(bytes32,uint8,bytes32,bytes32,address)",
    "use(bytes32,uint8,bytes32,bytes32)",
    "own(bytes32,uint8,bytes32,bytes32)",
    "wide(bytes32,uint256,bytes32,bytes32)",
    "left(bytes32,uint8,bytes32,bytes32)",
];

/// The body of each function in the skeleton of `code`, by its name.
fn bodies(code: &[u8]) -> BTreeMap<&'static str, String> {
    let selector = |signature: &str| keccak256_hex(signature.as_bytes())[..10].to_string();
    let names = SIGNATURES.iter().map(|&s| (selector(s), vec![s.into()]));
    let names: BTreeMap<String, Vec<String>> = names.collect();
    let analysis = analyze_bytecode(code).0;
    let text = emit_solidity_skeleton_with_code(code, &analysis, &names, &BTreeMap::new());
    let body = |signature: &&'static str| {
        let line = text.lines().find(|l| l.contains(&selector(signature)))?;
        let body = line.split_once("*/")?.1.trim().strip_suffix('}')?;
        Some((signature.split('(').next()?, body.trim().to_string()))
    };
    SIGNATURES.iter().filter_map(body).collect()
}

fn builds() -> Vec<(&'static str, Vec<u8>)> {
    let rows = MATRIX.lines().filter(|line| !line.starts_with('#'));
    rows.map(|row| {
        let (build, code) = row.split_once('|').unwrap();
        (build, hex::decode(code).unwrap())
    })
    .collect()
}

#[test]
fn who_has_signed_is_written_as_in_the_source() {
    let builds = builds();
    assert_eq!(builds.len(), 6);
    let signer = "ecrecover(arg0, arg1, arg2, arg3)";
    let expected = [
        ("signer", format!("return {signer};")),
        ("isSigner", format!("return {signer} == arg4;")),
        (
            "use",
            format!("require({signer} != address(0)); mapping_slot_0[{signer}] = 1;"),
        ),
        ("own", format!("require({signer} == slot_1); slot_2 = 7;")),
        // A `v` that can be more than a byte, and a word for the answer that is not zero before.
        ("wide", String::new()),
        ("left", String::new()),
    ];
    for (build, code) in builds {
        assert_eq!(bodies(&code), BTreeMap::from(expected.clone()), "{build}");
    }
}

#[test]
fn damaged_code_does_not_panic() {
    let (_, code) = &builds()[5];
    for len in (0..code.len()).step_by(41) {
        bodies(&code[..len]);
    }
    for at in (0..code.len()).step_by(43) {
        let mut code = code.clone();
        code[at] ^= 0x01;
        bodies(&code);
    }
}
