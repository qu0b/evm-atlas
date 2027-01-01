//! Functions that do something else at sizes which nobody tries have no body: joint conditions on several
//! lengths, the size of the calldata, long texts in storage, and the sizes of what other contracts return.
//!
//! `fixtures/hidden_sizes/matrix.txt` holds runtimes compiled from the source next to it.

use evm_re::emit::emit_solidity_skeleton_with_code;
use evm_re::{analyze_bytecode, keccak256_hex};
use std::collections::BTreeMap;

const MATRIX: &str = include_str!("fixtures/hidden_sizes/matrix.txt");

/// Without a body, or with one that says when they do something else.
const HIDDEN: &[&str] = &[
    "three(bytes,bytes,bytes)",
    "both(bytes,bytes)",
    "wrapped(bytes)",
    "sized(uint256)",
    "limited(uint256)",
    "uri()",
    "cut()",
    "answers(address,address)",
    "more(address)",
];

/// The same without the condition. An empty body above has to come from the condition.
const TWINS: &[&str] = &[
    "threeTwin(bytes,bytes,bytes)",
    "sizedTwin(uint256)",
    "uriTwin()",
    "answersTwin(address,address)",
    "moreTwin(address)",
];

#[test]
fn what_happens_at_another_size_is_not_left_out() {
    let mut wrong = Vec::new();
    for line in MATRIX.lines().filter(|line| !line.starts_with('#')) {
        let (build, code) = line.split_once('|').unwrap();
        let code = hex::decode(code).unwrap();
        let mut names: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for signature in HIDDEN.iter().chain(TWINS) {
            let selector = keccak256_hex(signature.as_bytes())[..10].to_string();
            names.insert(selector, vec![signature.to_string()]);
        }
        let analysis = analyze_bytecode(&code).0;
        let none = BTreeMap::new();
        let skeleton = emit_solidity_skeleton_with_code(&code, &analysis, &names, &none);
        let without_names = emit_solidity_skeleton_with_code(&code, &analysis, &none, &none);
        let body_in = |skeleton: &str, signature: &str| {
            let selector = keccak256_hex(signature.as_bytes())[..10].to_string();
            let line = skeleton.lines().find(|line| line.contains(&selector));
            let (_, body) = line.unwrap().split_once("*/").unwrap();
            body.trim().trim_end_matches('}').trim().to_string()
        };
        for signature in HIDDEN {
            // The second one has the parameters that the code shows.
            for skeleton in [&skeleton, &without_names] {
                let body = body_in(skeleton, signature);
                if !body.is_empty() {
                    wrong.push(format!("{build}: {signature} {body}"));
                }
            }
        }
        for signature in TWINS {
            for skeleton in [&skeleton, &without_names] {
                assert!(
                    !body_in(skeleton, signature).is_empty(),
                    "{build}: {signature}"
                );
            }
        }
    }
    assert!(wrong.is_empty(), "{}\n{}", wrong.len(), wrong.join("\n"));
}
