//! Bodies of functions from Vyper, which read slots by their numbers: Vyper hashes the slot of a mapping
//! before the key, and returns words from storage without cleaning them.
//!
//! `fixtures/vyper_bodies/matrix.txt` holds runtimes compiled from `mappings.vy` next to it.

use evm_re::{analyze_bytecode, emit::emit_solidity_skeleton_with_code, keccak256_hex};
use std::collections::BTreeMap;

const MATRIX: &str = include_str!("fixtures/vyper_bodies/matrix.txt");

/// Signature and body. `load(..)` is `_load(..)` of `keccak256` of the encoded words, and `hash(..)` that
/// hash.
const EXPECTED: &[(&str, &str)] = &[
    ("balanceOf(address)", "return load(1, arg0);"),
    (
        "allowance(address,address)",
        "return load(hash(2, arg0), arg1);",
    ),
    (
        "votes(uint256,address)",
        "return load(hash(3, arg0), arg1);",
    ),
    // The keys of `allowance`, but the other way round.
    (
        "swapped(address,address)",
        "return load(hash(2, arg1), arg0);",
    ),
    ("mine()", "return load(1, msg.sender);"),
    // Solidity would clean these before it returns them.
    ("is_minter(address)", "raw load(4, arg0)"),
    ("boss(uint256)", "raw load(5, arg0)"),
    ("is_live()", "raw _load(7)"),
    (
        "pair(address)",
        "bytes memory words = abi.encode(_load(0), load(1, arg0)); \
         assembly { return(add(words, 32), mload(words)) }",
    ),
    (
        "funds(address)",
        "require(uint160(arg0) != _load(0)); return load(1, arg0);",
    ),
    // The key is loaded from the same mapping.
    (
        "twice(uint256,address)",
        "return load(hash(3, load(hash(3, arg0), arg1)), arg1);",
    ),
    (
        "approve(address,uint256)",
        "_store(hash(hash(2, msg.sender), arg0), arg1);",
    ),
    // A flag takes a whole word.
    (
        "set_minter(address,bool,uint256)",
        "_store(hash(4, arg0), uint256(arg1 ? 1 : 0)); _store(hash(5, arg2), uint160(arg0));",
    ),
];

/// Members of a struct, which releases before 0.2.16 keep behind another hash.
const MEMBERS: &[(&str, [&str; 2])] = &[
    (
        "has_joined(address)",
        [
            "return load(6, arg0) != 0;",
            "return load(hash(6, arg0)) != 0;",
        ],
    ),
    (
        "users(address)",
        [
            "bytes memory words = abi.encode(load(6, arg0), _load(hash(6, arg0) + 1)); \
             assembly { return(add(words, 32), mload(words)) }",
            "bytes memory words = abi.encode(load(hash(6, arg0)), _load(hash(hash(6, arg0)) + 1)); \
             assembly { return(add(words, 32), mload(words)) }",
        ],
    ),
];

/// `body` with the names that this file uses for hashes written out.
fn written_out(body: &str) -> String {
    let body = match body.strip_prefix("raw ") {
        Some(word) => {
            format!("uint256 word = {word}; assembly {{ mstore(0, word) return(0, 32) }}")
        }
        None => body.to_string(),
    };
    let mut out = String::new();
    // For each open bracket, how many more are closed with it.
    let mut open = Vec::new();
    let mut rest = body.as_str();
    while let Some(first) = rest.chars().next() {
        let starts = [
            ("_load(", "_load(", 0),
            ("mload(", "mload(", 0),
            ("load(", "_load(uint256(keccak256(abi.encode(", 3),
            ("hash(", "uint256(keccak256(abi.encode(", 2),
        ];
        if let Some((name, text, more)) = starts.iter().find(|start| rest.starts_with(start.0)) {
            out.push_str(text);
            open.push(*more);
            rest = &rest[name.len()..];
            continue;
        }
        out.push(first);
        match first {
            '(' => open.push(0),
            ')' => out.push_str(&")".repeat(open.pop().unwrap())),
            _ => {}
        }
        rest = &rest[first.len_utf8()..];
    }
    out
}

fn rows() -> impl Iterator<Item = (&'static str, Vec<u8>)> {
    (MATRIX.lines().filter(|line| !line.starts_with('#'))).map(|line| {
        let (compiler, runtime) = line.split_once('|').expect("compiler|runtime");
        (compiler, hex::decode(runtime).expect("hex runtime"))
    })
}

/// The skeleton if the function with the selector of `.0` is taken to have the signature `.1`.
fn skeleton(code: &[u8], signatures: &[(&str, &str)]) -> String {
    let names = (signatures.iter()).map(|(function, chosen)| {
        let selector = keccak256_hex(function.as_bytes())[..10].to_string();
        (selector, vec![chosen.to_string()])
    });
    let analysis = analyze_bytecode(code).0;
    emit_solidity_skeleton_with_code(code, &analysis, &names.collect(), &BTreeMap::new())
}

fn all_signatures() -> Vec<(&'static str, &'static str)> {
    let signatures = (EXPECTED.iter().map(|row| row.0)).chain(MEMBERS.iter().map(|row| row.0));
    (signatures.chain(["no_half(address)"]))
        .map(|name| (name, name))
        .collect()
}

fn body(skeleton: &str, name: &str) -> String {
    let start = format!("    function {name}(");
    let line = skeleton.lines().find(|line| line.starts_with(&start));
    let (_, body) = line.expect(name).split_once(" */").unwrap();
    body.strip_suffix('}').unwrap().trim().to_string()
}

#[test]
fn elements_are_read_from_the_slot_that_vyper_uses() {
    let mut count = 0;
    for (compiler, code) in rows() {
        let skeleton = skeleton(&code, &all_signatures());
        let body = |signature: &str| body(&skeleton, signature.split('(').next().unwrap());
        for (signature, expected) in EXPECTED {
            assert_eq!(body(signature), written_out(expected), "{compiler}");
        }
        let is_old = ["0.2.4", "0.2.8", "0.2.12"]
            .iter()
            .any(|version| compiler.ends_with(version));
        // Only some releases check the half in a way that shows its type.
        let half = ["return load(1, arg0) / 2;", "raw load(1, arg0) / 2"].map(written_out);
        let body_of_half = body("no_half(address)");
        assert!(half.contains(&body_of_half), "{compiler}: {body_of_half}");
        for (signature, forms) in MEMBERS {
            let expected = forms[usize::from(is_old)];
            assert_eq!(body(signature), written_out(expected), "{compiler}");
        }
        // The function that the bodies need is there once.
        assert_eq!(skeleton.matches(" function _load(").count(), 1);
        count += 1;
    }
    assert_eq!(count, 10);
}

/// With too few or other parameters, every call that seems well-formed fails or reads another element.
#[test]
fn wrong_signatures_get_no_wrong_body() {
    for (compiler, code) in rows() {
        let too_few = [
            ("balanceOf(address)", "balance()"),
            ("allowance(address,address)", "allowed(address)"),
            ("votes(uint256,address)", "voted(uint256)"),
            ("users(address)", "user()"),
        ];
        let skeleton = skeleton(&code, &too_few);
        for (_, chosen) in too_few {
            let name = chosen.split('(').next().unwrap();
            assert_eq!(body(&skeleton, name), "", "{compiler} {chosen}");
        }
    }
}

#[test]
fn only_bodies_that_read_slots_bring_the_function_for_it() {
    for (compiler, code) in rows() {
        let skeleton = skeleton(&code, &[("mine()", "_load()"), ("is_live()", "is_live()")]);
        // The name is taken, so the function has another one.
        assert!(body(&skeleton, "_load").contains("__load("), "{compiler}");
        assert_eq!(
            skeleton.matches(" function __load(uint256 slot)").count(),
            1
        );
    }
    // PUSH1 1, PUSH0, MSTORE, PUSH1 32, PUSH0, RETURN behind a dispatcher, which reads nothing.
    let code = hex::decode("5f3560e01c63123456781461001057005b60015f5260205ff3").unwrap();
    let skeleton = skeleton(&code, &[]);
    assert!(skeleton.contains("mstore(0, 1)"), "{skeleton}");
    assert!(!skeleton.contains("_load("), "{skeleton}");
}

#[test]
fn broken_code_does_not_panic() {
    let signatures = all_signatures();
    for (number, (_, code)) in rows().enumerate() {
        for end in (number..code.len()).step_by(397) {
            skeleton(&code[..end], &signatures);
        }
        for at in (number..code.len()).step_by(211) {
            let mut code = code.clone();
            code[at] = code[at].wrapping_mul(31).wrapping_add(0x55);
            skeleton(&code, &signatures);
        }
    }
}
