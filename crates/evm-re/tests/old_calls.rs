//! How releases of solc before 0.4.21 call other contracts. They keep back what the call itself costs, because before
//! EIP-150 a call for more gas than there is failed: `gas - 50` up to 0.4.10 and `gas - 710` from then on, and 34,000 more
//! for a value and an account that may be a new one. Up to 0.4.6 they also copy memory with a call of the contract at
//! address 4.
//!
//! `fixtures/old_calls/matrix.txt` holds runtimes compiled from the source next to it. The bodies below were compiled and
//! run against these runtimes.

use evm_re::emit::emit_solidity_skeleton_with_code;
use evm_re::{analyze_bytecode, keccak256_hex};
use std::collections::BTreeMap;
use std::sync::LazyLock;

const MATRIX: &str = include_str!("fixtures/old_calls/matrix.txt");
const SIGNATURES: [&str; 6] = [
    "ask(uint256)",
    "tell(address,uint256)",
    "pay(uint256)",
    "limited(uint256)",
    "name()",
    "titles(uint256)",
];

/// The body of each function in the skeleton of `code`.
fn bodies(code: &[u8]) -> BTreeMap<&'static str, String> {
    let selector = |signature: &str| keccak256_hex(signature.as_bytes())[..10].to_string();
    let names = SIGNATURES.iter().map(|&s| (selector(s), vec![s.into()]));
    let names: BTreeMap<String, Vec<String>> = names.collect();
    let analysis = analyze_bytecode(code).0;
    let text = emit_solidity_skeleton_with_code(code, &analysis, &names, &BTreeMap::new());
    let body = |signature: &&'static str| {
        let line = text.lines().find(|l| l.contains(&selector(signature)))?;
        let body = line.split_once("*/")?.1.trim().strip_suffix('}')?;
        Some((*signature, body.trim().to_string()))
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

static BODIES: LazyLock<Vec<(&str, BTreeMap<&str, String>)>> = LazyLock::new(|| {
    let builds = builds().into_iter();
    builds.map(|(build, code)| (build, bodies(&code))).collect()
});

/// The same source has the same body, whatever its compiler keeps back and however it copies memory.
#[test]
fn a_function_that_sends_all_gas_has_a_body() {
    assert_eq!(BODIES.len(), 9);
    let call = "slot_0.call(abi.encodeWithSelector(0x03b6eb88, arg0, arg1))";
    let fails = "{ assembly { invalid() } }";
    for (build, bodies) in BODIES.iter() {
        // `throw` was `INVALID` where the source does not say more than that a call fails.
        let tell = match build.split(' ').nth(1).unwrap() {
            "0.4.4" | "0.4.6" | "0.4.11" => format!(
                "if (slot_0.code.length == 0) {fails} (bool sent0, ) = {call}; \
                 if (!sent0) {fails} slot_1 = arg1;"
            ),
            _ => "_callContractManySilently(slot_0, 0, abi.encodeWithSelector(0x03b6eb88, arg0, arg1), 0); \
                  slot_1 = arg1;"
                .to_string(),
        };
        assert_eq!(bodies["tell(address,uint256)"], tell, "{build}");
        assert_eq!(
            bodies["pay(uint256)"],
            "(bool sent0, ) = msg.sender.call{value: arg0}(\"\"); return sent0;",
            "{build}"
        );
        assert_eq!(bodies["name()"], "return slot_2;", "{build}");
        assert_eq!(
            bodies["titles(uint256)"], "return mapping_slot_3[arg0];",
            "{build}"
        );
    }
}

/// How much gas a call gets is seen if the source says it, and so is an answer that is too short for these releases, which
/// do not look at its size.
#[test]
fn what_a_body_cannot_say_has_none() {
    for (build, bodies) in BODIES.iter() {
        for signature in ["limited(uint256)", "ask(uint256)"] {
            assert_eq!(bodies[signature], "", "{build} {signature}");
        }
    }
}

/// Another amount than what a call costs is a choice of the source as well.
#[test]
fn code_that_is_nearly_the_same_has_no_body() {
    let mut seen = 0;
    for (build, code) in builds()
        .iter()
        .filter(|(build, _)| build.contains("optimized"))
    {
        let code = hex::encode(code);
        // PUSH2 GAS SUB CALL with 34050 up to 0.4.10, and with 34710 up to 0.4.20
        for kept in [34_050, 34_710] {
            let call = |kept: u32| format!("61{kept:04x}5a03f1");
            if !code.contains(&call(kept)) {
                continue;
            }
            for other in [kept - 1, kept + 1, 1_000] {
                let changed = hex::decode(code.replace(&call(kept), &call(other))).unwrap();
                assert_eq!(bodies(&changed)["pay(uint256)"], "", "{build} {other}");
                seen += 1;
            }
        }
    }
    assert_eq!(seen, 12);
}

/// The copy only happens with enough gas. Here that is so for texts of up to 7,680 bytes, and nothing shorter shows it.
#[test]
fn a_copy_without_the_gas_for_long_texts_is_none() {
    // DIV 3 MUL 15 ADD CALL, and with 2 for each word and 255 for the call.
    let (from, to) = ("04600302600f01f1", "0460020260ff01f1");
    let copies = |code: &str| code.contains(from);
    let builds = builds()
        .into_iter()
        .map(|(build, code)| (build, hex::encode(code)));
    let builds: Vec<_> = builds.filter(|(_, code)| copies(code)).collect();
    assert_eq!(builds.len(), 4);
    for (build, code) in builds {
        let bodies = bodies(&hex::decode(code.replace(from, to)).unwrap());
        for signature in ["name()", "titles(uint256)"] {
            assert_eq!(bodies[signature], "", "{build} {signature}");
        }
        assert_ne!(bodies["pay(uint256)"], "", "{build}");
    }
}

#[test]
fn damaged_code_does_not_panic() {
    let (build, code) = &builds()[1];
    assert_eq!(*build, "solc 0.4.4 optimized");
    for len in (0..code.len()).step_by(53) {
        bodies(&code[..len]);
    }
    for at in (0..code.len()).step_by(59) {
        let mut code = code.clone();
        code[at] ^= 0x04;
        bodies(&code);
    }
}
