//! `throw` in solc before 0.4.10 is a jump to address 2 or 0, where no `JUMPDEST` is. For a caller, that is the same as
//! `INVALID`: all gas is lost, nothing is returned, and nothing that the call did stays.
//!
//! `fixtures/old_throw/matrix.txt` holds runtimes compiled from the source next to it. The bodies below were compiled and
//! compared with these runtimes in go-ethereum's `evm`.

use evm_re::emit::emit_solidity_skeleton_with_code;
use evm_re::{analyze_bytecode, keccak256_hex};
use std::collections::BTreeMap;

const MATRIX: &str = include_str!("fixtures/old_throw/matrix.txt");
const FAILS: &str = "{ assembly { invalid() } }";

/// The body of each function in the skeleton of `code`.
fn bodies(code: &[u8], signatures: &[&str]) -> BTreeMap<String, String> {
    let selector = |signature: &str| keccak256_hex(signature.as_bytes())[..10].to_string();
    let names = signatures.iter().map(|&s| (selector(s), vec![s.into()]));
    let names: BTreeMap<String, Vec<String>> = names.collect();
    let analysis = analyze_bytecode(code).0;
    let text = emit_solidity_skeleton_with_code(code, &analysis, &names, &BTreeMap::new());
    let body = |signature: &&str| {
        let line = text.lines().find(|l| l.contains(&selector(signature)))?;
        let body = line.split_once("*/")?.1.trim().strip_suffix('}')?;
        Some((signature.to_string(), body.trim().to_string()))
    };
    signatures.iter().filter_map(body).collect()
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
fn a_function_with_throw_has_a_body() {
    let signatures = [
        "take(uint256)",
        "own(address)",
        "fail()",
        "get(uint256)",
        "plain()",
    ];
    let builds = builds();
    assert_eq!(builds.len(), 8);
    for (build, code) in builds {
        let bodies = bodies(&code, &signatures);
        let body = |signature: &str| bodies[signature].as_str();
        assert_eq!(
            body("take(uint256)"),
            format!(
                "unchecked {{ if (mapping_slot_1[msg.sender] < arg0) {FAILS} \
                 mapping_slot_1[msg.sender] = mapping_slot_1[msg.sender] - arg0; slot_0 = slot_0 - arg0; }}"
            ),
            "{build}"
        );
        let own = ["slot_2 != msg.sender", "msg.sender != slot_2"]
            .map(|condition| format!("if ({condition}) {FAILS} slot_2 = arg0;"));
        assert!(
            own.iter().any(|own| own == body("own(address)")),
            "{build}: {}",
            body("own(address)")
        );
        assert_eq!(body("fail()"), "assembly { invalid() }", "{build}");
        let get = format!("if (arg0 == 7) {FAILS} if (arg0 == 8) {{ return 1; }} return slot_0;");
        assert_eq!(body("get(uint256)"), get, "{build}");
        assert_eq!(body("plain()"), "return slot_0;", "{build}");
    }
}

/// If the target could be a `JUMPDEST`, nothing is known. Here it is the last byte of a `PUSH2` with the value `0x005b`.
#[test]
fn a_jump_to_a_byte_that_looks_like_a_jumpdest_has_no_body() {
    // selector(f()) on the stack, then: if (slot 0) jump to `target`, and otherwise stop
    let selector = &keccak256_hex(b"f()")[2..10];
    let code = |target: u8, last: &str| {
        let head = format!("5f3560e01c63{selector}14600f57005b5f5460{target:02x}5700");
        hex::decode(head + last).unwrap()
    };
    let start = code(0, "").len() as u8;
    let f = |code: &[u8]| bodies(code, &["f()"]).remove("f()").unwrap_or_default();
    // Behind the end, and to a `STOP`: both fail.
    for target in [0xff, start - 1] {
        let body = f(&code(target, "61005b00"));
        assert!(body.contains("invalid()"), "{target}: {body}");
    }
    assert_eq!(f(&code(start + 2, "61005b00")), "");
}

#[test]
fn damaged_code_does_not_panic() {
    let (_, code) = &builds()[1];
    for len in (0..code.len()).step_by(7) {
        bodies(&code[..len], &["take(uint256)", "get(uint256)"]);
    }
    for at in (0..code.len()).step_by(11) {
        let mut code = code.clone();
        code[at] ^= 0x56 ^ 0x5b;
        bodies(&code, &["take(uint256)", "get(uint256)"]);
    }
}
