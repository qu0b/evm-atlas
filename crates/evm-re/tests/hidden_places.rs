//! Functions that do something else if the data of an argument lies at an unusual place have no body. The ABI lets
//! callers choose the place, so a body that only holds for the usual one is wrong.
//!
//! `fixtures/hidden_places/matrix.txt` holds runtimes compiled from the source next to it.

use evm_re::emit::emit_solidity_skeleton_with_code;
use evm_re::{analyze_bytecode, keccak256_hex};
use std::collections::BTreeMap;

const MATRIX: &str = include_str!("fixtures/hidden_places/matrix.txt");

const HIDDEN: &[&str] = &[
    "strict(bytes,bytes)",
    "moved(uint256[])",
    "far(bytes)",
    "uneven(bytes)",
    "low(bytes)",
    "lower(bytes)",
    "shared(bytes,bytes)",
    "added(bytes,bytes,uint256)",
    "inside((uint256,bytes))",
];

/// The same parameters without the condition. An empty body above has to come from the condition.
const TWINS: &[&str] = &[
    "plain(bytes,bytes)",
    "plainList(uint256[])",
    "plainOrder((uint256,bytes))",
    "plainMemory(bytes,string)",
];

#[test]
fn what_happens_with_data_at_another_place_is_not_left_out() {
    let mut names: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for signature in HIDDEN.iter().chain(TWINS) {
        let selector = keccak256_hex(signature.as_bytes())[..10].to_string();
        names.insert(selector, vec![signature.to_string()]);
    }
    let mut wrong = Vec::new();
    for line in MATRIX.lines().filter(|line| !line.starts_with('#')) {
        let (build, code) = line.split_once('|').unwrap();
        let code = hex::decode(code).unwrap();
        let analysis = analyze_bytecode(&code).0;
        let none = BTreeMap::new();
        let skeleton = emit_solidity_skeleton_with_code(&code, &analysis, &names, &none);
        let without_names = emit_solidity_skeleton_with_code(&code, &analysis, &none, &none);
        let has_body = |skeleton: &str, signature: &str| {
            let selector = keccak256_hex(signature.as_bytes())[..10].to_string();
            let line = skeleton.lines().find(|line| line.contains(&selector));
            let (_, body) = line.unwrap().split_once("*/").unwrap();
            !body.trim().trim_end_matches('}').trim().is_empty()
        };
        // The second one has the parameters that the code shows.
        for skeleton in [&skeleton, &without_names] {
            let hidden = HIDDEN
                .iter()
                .filter(|signature| has_body(skeleton, signature));
            wrong.extend(hidden.map(|signature| format!("{build}: {signature} has a body")));
        }
        let twins = TWINS
            .iter()
            .filter(|signature| !has_body(&skeleton, signature));
        wrong.extend(twins.map(|signature| format!("{build}: {signature} has none")));
        // The code does not show the types in a list or a struct that nothing reads.
        for signature in ["plain(bytes,bytes)", "plainMemory(bytes,string)"] {
            assert!(has_body(&without_names, signature), "{build}: {signature}");
        }
    }
    assert!(wrong.is_empty(), "{}\n{}", wrong.len(), wrong.join("\n"));
}
