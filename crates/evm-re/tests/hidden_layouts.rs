//! A body has to say what a function does for every call that the ABI allows, however it is encoded: arguments may
//! share their data or come in any order, and old decoders take values with bits that their type does not have.
//!
//! `fixtures/hidden_layouts/matrix.txt` holds runtimes compiled from the sources next to it. Each condition in them
//! was met by a call in go-ethereum's `evm`.

use evm_re::emit::emit_solidity_skeleton_with_code;
use evm_re::{analyze_bytecode, keccak256_hex};
use std::collections::BTreeMap;

const MATRIX: &str = include_str!("fixtures/hidden_layouts/matrix.txt");

/// Functions with a condition on where the data lies, how long it is, or how long the call is.
const HIDDEN: &[&str] = &[
    "shorter(bytes,bytes)",
    "exact(bytes,bytes)",
    "last(bytes,bytes,bytes)",
    "wrapped(bytes)",
    "shortened(bytes)",
    "loadedFrom(bytes)",
    "storedAt(bytes)",
    "storedByte(bytes)",
    "counted(bytes)",
    "written(bytes)",
    "listed(uint256[])",
    "kept(bytes)",
    "fixedPlace(bytes)",
    "fixedCopy(bytes)",
    "largerHead(bytes)",
    "moreRoom(bytes)",
    "insideTheHead(bytes)",
];

/// The same parameters without the condition. An empty body above has to come from the condition.
const TWINS: &[&str] = &[
    "plain(bytes)",
    "plainTwo(bytes,bytes)",
    "plainThree(bytes,bytes,bytes)",
    "plainList(uint256[])",
    "plainReason(bytes)",
    "plainChecks(bytes)",
];

/// Functions that look at bits that the type of an argument does not have. A decoder that refuses such calls makes
/// the condition one that is never met.
const BITS: &[&str] = &[
    "ofAddress(address)",
    "ofBool(bool)",
    "ofBytes4(bytes4)",
    "ofNumber(uint8)",
    "ofSigned(int16)",
    "ofElement(address[2])",
    "ofSlot(address,uint256)",
];

const PLAIN_BITS: &[&str] = &[
    "plainAddress(address)",
    "plainBool(bool)",
    "plainBytes4(bytes4)",
    "plainNumber(uint8)",
    "plainSigned(int16)",
    "plainKey(address,uint256)",
    "plainElement(address[2])",
];

fn selector(signature: &str) -> String {
    keccak256_hex(signature.as_bytes())[..10].to_string()
}

/// The runtimes of `contract`, each with what built it.
fn builds(contract: &str) -> impl Iterator<Item = (&'static str, Vec<u8>)> {
    let lines = MATRIX.lines().filter(|line| !line.starts_with('#'));
    lines.filter_map(move |line| {
        let (name, rest) = line.split_once('|')?;
        let (build, code) = rest.split_once('|')?;
        (name == contract).then(|| (build, hex::decode(code).unwrap()))
    })
}

/// The bodies of the functions with these signatures.
fn bodies(code: &[u8], signatures: &[&str]) -> Vec<String> {
    let names = (signatures.iter())
        .map(|signature| (selector(signature), vec![signature.to_string()]))
        .collect();
    bodies_with(&names, code, signatures)
}

fn bodies_with(
    names: &BTreeMap<String, Vec<String>>,
    code: &[u8],
    signatures: &[&str],
) -> Vec<String> {
    let analysis = analyze_bytecode(code).0;
    let skeleton = emit_solidity_skeleton_with_code(code, &analysis, names, &BTreeMap::new());
    let body = |signature: &&str| {
        let selector = selector(signature);
        let line = skeleton.lines().find(|line| line.contains(&selector));
        let (_, body) = line.expect(signature).split_once("*/").unwrap();
        let body = body.trim_end().strip_suffix('}').unwrap();
        body.trim().to_string()
    };
    signatures.iter().map(body).collect()
}

#[test]
fn what_other_encodings_lead_to_is_not_left_out() {
    let mut wrong = Vec::new();
    let mut count = 0;
    for (build, code) in builds("Hidden") {
        for (signature, body) in HIDDEN.iter().zip(bodies(&code, HIDDEN)) {
            if !body.is_empty() {
                wrong.push(format!("{build}: {signature} has the body {body}"));
            }
        }
        // Nor with the parameters that the code shows.
        for (signature, body) in (HIDDEN.iter()).zip(bodies_with(&BTreeMap::new(), &code, HIDDEN)) {
            if !body.is_empty() {
                wrong.push(format!(
                    "{build}: {signature} has the body {body} without a name"
                ));
            }
        }
        // The code does not show what is in a list that nothing reads.
        let shown = (TWINS.iter()).zip(bodies_with(&BTreeMap::new(), &code, TWINS));
        for (signature, body) in shown.filter(|(signature, _)| !signature.contains('[')) {
            if body.is_empty() {
                wrong.push(format!("{build}: {signature} has none without a name"));
            }
        }
        for (signature, body) in TWINS.iter().zip(bodies(&code, TWINS)) {
            if body.is_empty() {
                wrong.push(format!("{build}: {signature} has none"));
            }
        }
        count += 1;
    }
    assert!(wrong.is_empty(), "{}\n{}", wrong.len(), wrong.join("\n"));
    assert_eq!(count, 5);
}

#[test]
fn what_unused_bits_lead_to_is_not_left_out() {
    let mut wrong = Vec::new();
    let mut count = 0;
    for (build, code) in builds("Bits") {
        // This release refuses them, except in a list in the calldata, whose elements are checked where they are read.
        let is_checked = |signature: &str| build.contains("0.8.") && !signature.contains('[');
        for (signature, body) in BITS.iter().zip(bodies(&code, BITS)) {
            if !is_checked(signature) && !body.is_empty() {
                wrong.push(format!("{build}: {signature} has the body {body}"));
            }
        }
        for (signature, body) in PLAIN_BITS.iter().zip(bodies(&code, PLAIN_BITS)) {
            if body.is_empty() {
                wrong.push(format!("{build}: {signature} has none"));
            }
        }
        count += 1;
    }
    assert!(wrong.is_empty(), "{}\n{}", wrong.len(), wrong.join("\n"));
    assert_eq!(count, 6);
}

/// Damaged code must not crash the engine.
#[test]
fn damaged_code_is_no_problem() {
    for contract in ["Hidden", "Bits"] {
        for (_, code) in builds(contract) {
            for end in (0..code.len()).step_by(211) {
                bodies_of_damaged(&code[..end]);
            }
            for at in (0..code.len()).step_by(307) {
                let mut code = code.clone();
                code[at] ^= 0x15;
                bodies_of_damaged(&code);
            }
        }
    }
}

fn bodies_of_damaged(code: &[u8]) {
    let signatures = HIDDEN.iter().chain(TWINS).chain(BITS).chain(PLAIN_BITS);
    let names = signatures.map(|signature| (selector(signature), vec![signature.to_string()]));
    let analysis = analyze_bytecode(code).0;
    emit_solidity_skeleton_with_code(code, &analysis, &names.collect(), &BTreeMap::new());
}
