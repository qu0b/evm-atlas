//! What a function does for a long text in storage, or for a large answer of another contract, may show only behind a
//! size at which something else turns: `if (length > 1000) { if (length > 2000) .. }`. Such a function has no body.
//!
//! `fixtures/hidden_turns/matrix.txt` holds runtimes compiled from the source next to it. Each condition in them was met
//! by a call in go-ethereum's `evm`, and the functions without one did the same for all sizes that were tried.

use evm_re::emit::emit_solidity_skeleton_with_code;
use evm_re::{analyze_bytecode, keccak256_hex};
use std::collections::BTreeMap;

const MATRIX: &str = include_str!("fixtures/hidden_turns/matrix.txt");

const HIDDEN: &[&str] = &[
    "nested()",
    "later()",
    "rest()",
    "wrapped()",
    "exclusive()",
    "masked()",
    "half()",
    "steps()",
    "wrappedAnswer(address)",
    "exclusiveAnswer(address)",
    "maskedAnswer(address)",
    "laterAnswer(address)",
    "restAnswer(address)",
    "coveredAnswer(address)",
    "twoAnswers(address,address)",
];

/// The same without a condition, or with one that nothing meets, and what is in their bodies.
const TWINS: &[(&str, &str)] = &[
    ("plain()", "return slot_0;"),
    ("endless()", "return slot_0;"),
    ("plainAnswer(address)", "return answer0;"),
    ("endlessAnswer(address)", "return answer0;"),
    ("plainAnswers(address,address)", "answer1"),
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

/// The bodies of all functions, by signature.
fn bodies(code: &[u8]) -> BTreeMap<&'static str, String> {
    let signatures = || (HIDDEN.iter().copied()).chain(TWINS.iter().map(|(name, _)| *name));
    let names: BTreeMap<String, Vec<String>> = signatures()
        .chain(["store(string)"])
        .map(|signature| (selector(signature), vec![signature.to_string()]))
        .collect();
    let analysis = analyze_bytecode(code).0;
    let skeleton = emit_solidity_skeleton_with_code(code, &analysis, &names, &BTreeMap::new());
    let body = |signature: &'static str| {
        let selector = selector(signature);
        let line = skeleton.lines().find(|line| line.contains(&selector))?;
        let (_, body) = line.split_once("*/")?;
        let body = body.trim_end().strip_suffix('}')?.trim().to_string();
        Some((signature, body))
    };
    signatures().filter_map(body).collect()
}

#[test]
fn what_happens_behind_a_turning_point_is_not_left_out() {
    let mut wrong = Vec::new();
    let mut count = 0;
    for (build, code) in builds() {
        let bodies = bodies(&code);
        for signature in HIDDEN {
            if !bodies[signature].is_empty() {
                wrong.push(format!("{build}: {signature} {}", bodies[signature]));
            }
        }
        for (signature, part) in TWINS {
            if !bodies[signature].contains(part) {
                wrong.push(format!("{build}: {signature} has {:?}", bodies[signature]));
            }
        }
        count += 1;
    }
    assert!(wrong.is_empty(), "{}\n{}", wrong.len(), wrong.join("\n"));
    assert_eq!(count, 6);
}

/// Damaged code must not crash the engine. One build of each pipeline is enough for that.
#[test]
fn damaged_code_is_no_problem() {
    for (_, code) in builds().step_by(5) {
        for end in (0..code.len()).step_by(307) {
            bodies(&code[..end]);
        }
        for at in (0..code.len()).step_by(409) {
            let mut code = code.clone();
            code[at] ^= 0x15;
            bodies(&code);
        }
    }
}
