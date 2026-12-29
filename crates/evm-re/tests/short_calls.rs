//! Calls of one to three bytes, which are too short for a selector but not empty.
//!
//! Contracts take commands of one byte in their `fallback` to save gas. Such a call succeeds only with the right byte,
//! so a call with zeros says nothing about it. The report must not deny that other calls are accepted.

use evm_re::analyze_bytecode;
use evm_re::emit::emit_solidity_skeleton_with_code;
use std::collections::BTreeMap;

/// Hex and `@name` (pushes the address of a label) and `name:` (a `JUMPDEST`).
fn asm(source: &str) -> Vec<u8> {
    let mut code = Vec::new();
    let mut labels = BTreeMap::new();
    let mut uses = Vec::new();
    for token in source.split_whitespace() {
        if let Some(name) = token.strip_prefix('@') {
            uses.push((code.len() + 1, name));
            code.extend([0x61, 0, 0]);
        } else if let Some(name) = token.strip_suffix(':') {
            labels.insert(name, code.len() as u16);
            code.push(0x5b);
        } else {
            code.extend(hex::decode(token).expect("hex token"));
        }
    }
    for (at, name) in uses {
        code[at..at + 2].copy_from_slice(&labels[name].to_be_bytes());
    }
    code
}

/// A contract with the function `selector`, which refuses a value. All other calls get to `other`. If the dispatcher
/// `asks` for the size, all calls that are too short do as well.
fn contract(selector: &str, asks: bool, other: &str) -> Vec<u8> {
    let size = if asks { "6004 36 10 @other 57" } else { "" };
    asm(&format!(
        "{size} 5f35 60e0 1c 63{selector} 14 @f 57 @other 56 f: 34 15 @k 57 5f5ffd k: 6001 5f 52 6020 5f f3 \
         other: {other}"
    ))
}

/// Whether the report admits other calls than those of functions, and the `fallback` and `receive` of the skeleton.
fn others(code: &[u8]) -> (bool, Vec<String>) {
    let analysis = analyze_bytecode(code).0;
    let names = BTreeMap::new();
    let skeleton = emit_solidity_skeleton_with_code(code, &analysis, &names, &names);
    let lines = skeleton.lines().map(str::trim);
    let lines = lines.filter(|line| line.starts_with("fallback(") || line.starts_with("receive("));
    let heads = lines.map(|line| line.split(" {").next().unwrap_or(line).to_string());
    (analysis.dispatch.has_fallback_or_receive, heads.collect())
}

/// Writes the sender to slot 0 if the word on the stack is not zero, and fails otherwise.
const THEN_WRITE: &str = "15 @no 57 33 5f 55 00 no: 5f5ffd";
/// The same, but never with a value.
const THEN_WRITE_UNPAID: &str = "15 @no 57 34 @no 57 33 5f 55 00 no: 5f5ffd";

#[test]
fn a_command_of_one_to_three_bytes_is_some_other_call() {
    for (what, condition) in [
        (
            "one byte, and it is 7",
            "36 6001 14 5f35 60f8 1c 6007 14 16",
        ),
        ("the byte first", "5f35 60f8 1c 6007 14 36 6001 14 16"),
        ("by BYTE", "5f35 5f 1a 6007 14 36 6001 14 16"),
        ("any byte but zero", "36 6001 14 5f35 15 15 16"),
        ("two bytes", "36 6002 14 5f35 60f0 1c 610903 14 16"),
        ("three bytes", "36 6003 14 5f35 60e8 1c 62010203 14 16"),
        ("more than 200", "36 6001 14 60c8 5f35 60f8 1c 11 16"),
    ] {
        for asks in [true, false] {
            let found =
                |then: &str| others(&contract("11223344", asks, &format!("{condition} {then}")));
            let payable = vec!["fallback() external payable".to_string()];
            assert_eq!(found(THEN_WRITE), (true, payable), "{what}, asks {asks}");
            let unpaid = vec!["fallback() external".to_string()];
            assert_eq!(
                found(THEN_WRITE_UNPAID),
                (true, unpaid),
                "{what}, asks {asks}"
            );
        }
    }
}

/// A condition that no such call meets changes nothing, if it is about the selector as a whole. A test of the first two
/// bytes is not taken back, so it counts as one that a call may pass.
#[test]
fn what_no_short_call_can_be_is_denied() {
    for (what, condition) in [
        // What is behind the calldata reads as zero.
        (
            "the last byte of three",
            "36 6003 14 5f35 60e0 1c 6301020304 14 16",
        ),
        (
            "a selector that is too long",
            "6004 36 10 5f35 60e0 1c 63aabbccdd 14 16",
        ),
        (
            "two bounds without a number between them that ends with zeros",
            "6004 36 10 63aabbcc01 5f35 60e0 1c 11 16 63aabbccff 5f35 60e0 1c 10 16",
        ),
        ("nothing at all", "5f"),
    ] {
        for asks in [true, false] {
            let found = others(&contract(
                "11223344",
                asks,
                &format!("{condition} {THEN_WRITE}"),
            ));
            assert_eq!(found, (false, vec![]), "{what}, asks {asks}");
        }
    }
}

/// Without a question for the size, the three bytes `11 22 33` call the function `11223300`. That is no other call.
#[test]
fn a_function_whose_selector_ends_with_zeros_is_no_other_call() {
    for selector in ["11223300", "11220000", "11000000", "11223344"] {
        let found = others(&contract(selector, false, "5f5ffd"));
        assert_eq!(found, (false, vec![]), "{selector}");
    }
    // `receive` is still told from it.
    for selector in ["11223300", "11223344"] {
        let receives = "36 @no 57 33 5f 55 00 no: 5f5ffd";
        let found = others(&contract(selector, false, receives));
        assert_eq!(
            found,
            (true, vec!["receive() external payable".to_string()]),
            "{selector}"
        );
    }
}
