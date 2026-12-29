//! Bodies of functions that ask a contract whose answer is optional.
//!
//! Some tokens return a flag from `transfer`, and some return nothing. Code for both, like SafeERC20, looks at how many
//! bytes came back. It is followed for each kind of answer: nothing, less than a word, and a word or more. The bodies
//! were compiled and run against the runtimes in `fixtures/optional`, with answers of 0 to 4096 bytes, contracts that
//! fail, and flags that are neither zero nor one: the same output, failure, storage, events, and requests.

use evm_re::emit::emit_solidity_skeleton_with_code;
use evm_re::{analyze_bytecode, keccak256_hex};
use std::collections::BTreeMap;

const OPTIONAL: &str = include_str!("fixtures/optional/optional.txt");
const WORDS: &str = include_str!("fixtures/optional/words.txt");

fn selector(signature: &str) -> String {
    keccak256_hex(signature.as_bytes())[..10].to_string()
}

/// The builds in a fixture, as the name of the settings and the runtime.
fn builds(matrix: &'static str) -> Vec<(&'static str, Vec<u8>)> {
    let rows = matrix.lines().filter(|line| !line.starts_with('#'));
    rows.map(|row| {
        let (build, code) = row.split_once('|').unwrap();
        (build, hex::decode(code).unwrap())
    })
    .collect()
}

/// The bodies of the functions with these signatures.
fn bodies(code: &[u8], signatures: &[&str]) -> BTreeMap<String, String> {
    let names = signatures
        .iter()
        .map(|&s| (selector(s), vec![s.to_string()]));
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

const TRANSFER: &str = "(bool sent0, bytes memory data0) = \
                        slot_0.call(abi.encodeWithSelector(0xa9059cbb, arg0, arg1));";
const PASSED_ON: &str = "if (!sent0) { require(data0.length != 0, \"call failed\"); \
                         assembly { returndatacopy(0, 0, returndatasize()) revert(0, returndatasize()) } }";

/// What `require(abi.decode(data, (bool)), reason)` is. The decoder of solc 0.8 refuses numbers that are no flag.
fn flag(build: &str, reason: &str) -> String {
    let is_checked = build.starts_with("solc 0.8");
    let check = if is_checked {
        "require(abi.decode(data0, (uint256)) < 2); "
    } else {
        ""
    };
    format!(
        "require(data0.length >= 32); {check}require(abi.decode(data0, (uint256)) != 0, \"{reason}\");"
    )
}

#[test]
fn an_answer_that_may_be_missing_has_a_body() {
    let builds = builds(OPTIONAL);
    assert_eq!(builds.len(), 9);
    let signatures = [
        "pay(address,uint256)",
        "payAndCount(address,uint256)",
        "payLater(address,uint256)",
        "payShort(address,uint256)",
    ];
    for (build, code) in builds {
        let bodies = bodies(&code, &signatures);
        let has_code = "require(slot_0.code.length != 0, \"call to non-contract\");";
        let not_done = flag(build, "not done");
        let pay =
            format!("{has_code} {TRANSFER} {PASSED_ON} if (data0.length != 0) {{ {not_done} }}");
        assert_eq!(bodies["pay(address,uint256)"], pay, "{build}");
        // What comes before and behind the call is in the same order as in the code.
        let topic = "0x737c69225d647e5994eab1a6c301bf6d9232beb2759ae1e27a8966b4732bc489";
        let count = format!(
            "mapping_slot_2[arg0] = arg1; {pay} slot_1 = arg1; _log2(abi.encode(arg1), {topic}, uint160(arg0));"
        );
        assert_eq!(bodies["payAndCount(address,uint256)"], count, "{build}");
        let short = flag(build, "TRANSFER_FAILED");
        let short = format!(
            "{TRANSFER} require(sent0, \"TRANSFER_FAILED\"); if (data0.length != 0) {{ {short} }}"
        );
        assert_eq!(bodies["payShort(address,uint256)"], short, "{build}");
        // The other contract could have changed the variable, and the code looks at the address that it has called.
        let later = format!(
            "address before0 = slot_0; {TRANSFER} {PASSED_ON} if (data0.length == 0) {{ \
             require(before0.code.length != 0, \"no contract\"); }} else {{ {not_done} }}"
        );
        assert_eq!(bodies["payLater(address,uint256)"], later, "{build}");
    }
}

/// Assembly often asks for one word, which is not written if there is none.
#[test]
fn a_word_that_may_be_missing_has_a_body() {
    let signatures = [
        "send(address,uint256)",
        "pay(address,uint256)",
        "early(address)",
        "failed(address)",
    ];
    let builds = builds(WORDS);
    assert_eq!(builds.len(), 6);
    for (build, code) in builds {
        let bodies = bodies(&code, &signatures);
        // As Solmate's `safeTransfer`.
        let send = format!(
            "{TRANSFER} if (data0.length == 0) {{ require(sent0, \"TRANSFER_FAILED\"); }} else {{ \
             require(data0.length >= 32, \"TRANSFER_FAILED\"); \
             require(sent0 && abi.decode(data0, (uint256)) == 1, \"TRANSFER_FAILED\"); }} slot_1 = arg1;"
        );
        assert_eq!(bodies["send(address,uint256)"], send, "{build}");
        // As OpenZeppelin's SafeERC20 since 5.1.
        let fails = "{ bytes memory data = abi.encodeWithSelector(0xb05e40a9, before0); \
                     assembly { revert(add(data, 32), mload(data)) } }";
        let pay = format!(
            "address before0 = slot_0; {TRANSFER} if (!sent0) {{ assembly {{ \
             returndatacopy(0, 0, returndatasize()) revert(0, returndatasize()) }} }} \
             if (data0.length == 0) {{ if (before0.code.length == 0) {fails} }} \
             else {{ if (data0.length < 32) {fails} if (abi.decode(data0, (uint256)) != 1) {fails} }}"
        );
        assert_eq!(bodies["pay(address,uint256)"], pay, "{build}");
        // The size was read before the call.
        let early = r#"(bool sent0, ) = arg0.call(""); require(sent0); slot_1 = 1;"#;
        assert_eq!(bodies["early(address)"], early, "{build}");
        // The word can also be the first one of a failure.
        let failed =
            r#"(bool sent0, bytes memory data0) = arg0.call(""); if (sent0) { return 0; }"#;
        let failed = format!(
            "{failed} if (data0.length < 32) {{ return 0; }} return abi.decode(data0, (uint256));"
        );
        assert_eq!(bodies["failed(address)"], failed, "{build}");
        for (signature, body) in self::bodies(
            &code,
            &[
                "old(address)",
                "part(address)",
                "size(address)",
                "exact(address)",
                "second(address)",
            ],
        ) {
            assert_eq!(body, "", "{signature} in {build}");
        }
    }
}

/// Code that looks at more than whether there is a whole word has no body, and nothing is said that is only right for
/// some answers.
#[test]
fn code_that_uses_the_size_in_another_way_has_no_body() {
    let signatures = [
        "size(address)",
        "second(address)",
        "exact(address)",
        "limit(address)",
        "atLeast(address)",
        "keep(address)",
        "passOn(address)",
        "hashIt(address)",
    ];
    for (build, code) in builds(OPTIONAL) {
        for (signature, body) in bodies(&code, &signatures) {
            assert_eq!(body, "", "{signature} in {build}");
        }
    }
}

#[test]
fn damaged_code_does_not_panic() {
    let signatures = ["payAndCount(address,uint256)", "tryPay(address,uint256)"];
    let (_, code) = &builds(OPTIONAL)[7];
    for len in (0..code.len()).step_by(61) {
        bodies(&code[..len], &signatures);
    }
    for at in (0..code.len()).step_by(67) {
        let mut code = code.clone();
        code[at] ^= 0x3d ^ 0x51;
        bodies(&code, &signatures);
    }
}
