//! Bodies of the functions of a library. Its code runs with the value that its caller got, and refuses none.

use evm_re::emit::emit_solidity_skeleton_with_code;
use evm_re::{analyze_bytecode, keccak256_hex};
use std::collections::BTreeMap;

const MATRIX: &str = include_str!("fixtures/library_bodies/matrix.txt");

/// Functions that do something with `msg.value`, each with one that does the same with an argument.
const TWINS: [(&str, &str); 5] = [
    ("paid()", "given(uint256)"),
    ("isPaid()", "isGiven(uint256)"),
    ("needsPay(uint256)", "needsMore(uint256)"),
    ("half(uint256)", "halfOf(uint256,uint256)"),
    ("keep(uint256)", "put(uint256,uint256)"),
];

#[test]
fn what_a_library_does_with_the_value_of_its_caller_is_not_left_out() {
    let signatures = TWINS.iter().flat_map(|(value, argument)| [value, argument]);
    let selector = |signature: &str| keccak256_hex(signature.as_bytes())[..10].to_string();
    let names = signatures.map(|name| (selector(name), vec![name.to_string()]));
    let names: BTreeMap<String, Vec<String>> = names.collect();
    let builds = MATRIX.lines().filter(|line| !line.starts_with('#'));
    let mut count = 0;
    for (build, code) in builds.map(|line| line.split_once('|').expect("build|runtime")) {
        let code = hex::decode(code).expect("hex runtime");
        let analysis = analyze_bytecode(&code).0;
        let skeleton = emit_solidity_skeleton_with_code(&code, &analysis, &names, &BTreeMap::new());
        let body = |signature: &str| {
            let selector = format!("selector={} ", selector(signature));
            let line = skeleton.lines().find(|line| line.contains(&selector));
            let (_, body) = line.expect(signature).split_once("*/").expect("a comment");
            body.trim().trim_end_matches('}').trim()
        };
        for (value, argument) in TWINS {
            assert_eq!(body(value), "", "{build} {value}");
            assert_ne!(body(argument), "", "{build} {argument}");
        }
        count += 1;
    }
    assert_eq!(count, 9);
}
