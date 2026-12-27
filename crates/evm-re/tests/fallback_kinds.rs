//! Skeletons declare `receive` and `fallback` as the code treats calls that match no function.
//!
//! `fixtures/fallback_kinds/matrix.txt` holds runtimes compiled from the sources next to it.

use evm_re::{analyze_bytecode, emit::emit_solidity_skeleton_with_code};
use std::collections::BTreeMap;

const MATRIX: &str = include_str!("fixtures/fallback_kinds/matrix.txt");

const RECEIVE: &str = "receive() external payable";
const PAYABLE: &str = "fallback() external payable";
const UNPAID: &str = "fallback() external";

/// Contract, compiler, and runtime.
fn rows() -> impl Iterator<Item = (&'static str, &'static str, Vec<u8>)> {
    (MATRIX.lines().filter(|line| !line.starts_with('#'))).map(|line| {
        let fields: Vec<&str> = line.split('|').collect();
        let [contract, compiler, runtime] = fields[..] else {
            panic!("malformed row: {line:.80}");
        };
        let runtime = hex::decode(runtime).expect("hex runtime");
        (contract, compiler, runtime)
    })
}

fn declared(code: &[u8]) -> Vec<String> {
    let analysis = analyze_bytecode(code).0;
    let names = BTreeMap::new();
    let skeleton = emit_solidity_skeleton_with_code(code, &analysis, &names, &names);
    (skeleton.lines().map(str::trim))
        .filter(|line| line.starts_with("receive()") || line.starts_with("fallback()"))
        .map(|line| line.split(" {").next().unwrap().to_string())
        .collect()
}

fn declared_hex(code: &str) -> Vec<String> {
    declared(&hex::decode(code).unwrap())
}

#[test]
fn declares_what_accepts_unmatched_calls() {
    let mut count = 0;
    for (contract, compiler, code) in rows() {
        let expected: &[&str] = match contract {
            "OnlyReceive" | "EmptyReceive" | "NoFunctions" => &[RECEIVE],
            "OnlyFallback" | "OldPayable" | "OnlyWithValue" => &[PAYABLE],
            "Unpaid" | "OldUnpaid" => &[UNPAID],
            "Both" => &[RECEIVE, UNPAID],
            // `Shared` runs the same function for both, but only one is reached without data.
            "Proxy" | "Shared" | "OldBranch" => &[RECEIVE, PAYABLE],
            // Fallbacks that test the size of the calldata. A fallback for calls without data is a
            // `receive`, whatever the source calls it.
            "OnlyWithoutData" | "OldOnlyWithoutData" => &[RECEIVE],
            "OnlyShortData" => &[PAYABLE],
            "ReceiveAndShortData" => &[RECEIVE, PAYABLE],
            "TwoBytes" | "OldTwoBytes" => &[UNPAID],
            // The same code takes calls without data and with two bytes, so none of it is a `receive`.
            "OneToThreeBytes" | "NoneOrTwoBytes" => &[PAYABLE],
            // Nothing, or something that always reverts.
            "Neither" | "OldNone" | "Refuses" | "RefusesLate" | "RefusesBoth" => &[],
            _ => panic!("no expectation for {contract}"),
        };
        assert_eq!(declared(&code), expected, "{contract}, {compiler}");
        count += 1;
    }
    assert_eq!(count, 220);
}

#[test]
fn a_selector_table_is_not_a_test_for_missing_data() {
    // Vyper picks a bucket by `msg.sig`, which is zero without data. Both buckets lead to a STOP:
    // sig = calldataload(0) >> 224; if sig { stop } else { stop }
    assert_eq!(declared_hex("5f3560e01c600957005b00"), [PAYABLE]);
    // The same with CALLDATASIZE instead of the selector does tell them apart.
    assert_eq!(declared_hex("36600557005b00"), [RECEIVE, PAYABLE]);
}

#[test]
fn a_value_check_that_short_calls_skip_does_not_make_the_fallback_unpaid() {
    // Some Vyper releases check the value only after the test for four bytes:
    // if calldatasize < 4 { stop } if callvalue { revert } stop
    assert_eq!(
        declared_hex("60043610600c5734600e57005b005b5f5ffd"),
        [PAYABLE]
    );
    // if callvalue { revert } if calldatasize < 4 { stop } stop
    assert_eq!(
        declared_hex("34600e5760043610600c57005b005b5f5ffd"),
        [UNPAID]
    );
}

#[test]
fn calls_without_data_that_must_not_send_value_are_no_receive() {
    // if calldatasize { revert } if callvalue { revert } stop
    assert_eq!(declared_hex("3660095734600957005b5f5ffd"), [UNPAID]);
}

#[test]
fn a_call_without_data_that_alone_may_send_value_is_for_receive() {
    // if calldatasize & 1 { revert } if calldatasize { if callvalue { revert } } stop
    // A call with two bytes runs all that one without data does, and more.
    let checked = "36600116600d57366011575b005b5f5ffd5b34600d57600b56";
    assert_eq!(declared_hex(checked), [RECEIVE, UNPAID]);
    // Without the check of the value, both do the same.
    let unchecked = checked.replace("34600d57", "");
    assert_eq!(declared_hex(&unchecked), [PAYABLE]);
}

#[test]
fn a_selector_that_the_code_singles_out_is_not_an_unknown_one() {
    // if callvalue { revert } if msg.sig == X { revert } if calldatasize < 4 { revert } stop
    // X is where the search for an unknown selector starts.
    let code = "346023575f3563ffffffff60e01b16639e3779b960e01b1460235760043610602357005b5f5ffd";
    assert_eq!(declared_hex(code), [UNPAID]);
}

#[test]
fn code_that_takes_too_long_to_follow_keeps_a_payable_fallback() {
    // Any number of PUSH0 and POP, then: if callvalue { revert } stop
    let program = |pairs: usize| {
        let revert = (2 * pairs + 6) as u16;
        let mut code = [0x5f, 0x50].repeat(pairs);
        code.extend([0x34, 0x61]);
        code.extend(revert.to_be_bytes());
        code.extend([0x57, 0x00, 0x5b, 0x5f, 0x5f, 0xfd]);
        code
    };
    assert_eq!(declared(&program(100)), [UNPAID]);
    // Three of the five calls fit into one budget.
    assert_eq!(declared(&program(7_000)), [UNPAID]);
    assert_eq!(declared(&program(10_000)), [PAYABLE]);
}

#[test]
fn a_call_of_two_bytes_that_takes_too_long_to_follow_is_not_denied() {
    // if calldatasize == 2 { any number of PUSH0 and POP; stop } revert
    let program = |pairs: usize| {
        let mut code = vec![
            0x36, 0x60, 0x02, 0x14, 0x60, 0x0a, 0x57, 0x5f, 0x5f, 0xfd, 0x5b,
        ];
        code.extend([0x5f, 0x50].repeat(pairs));
        code.push(0x00);
        code
    };
    assert_eq!(declared(&program(100)), [PAYABLE]);
    assert_eq!(declared(&program(30_000)), [PAYABLE]);
    // Only the call of two bytes gets there, and it is refused as well.
    let mut refused = program(100);
    *refused.last_mut().unwrap() = 0xfe;
    assert_eq!(declared(&refused), [""; 0]);
}

#[test]
fn a_selector_without_a_name_needs_a_fallback() {
    // mstore(0, msg.sig) if keccak256(0, 32) == H { sstore(0, caller) stop } revert
    let hashed = format!(
        "5f3560e01c5f5260205f207f{}14603357 5f5ffd 5b335f5500",
        "a7".repeat(32)
    );
    assert_eq!(declared_hex(&hashed.replace(' ', "")), [PAYABLE]);
    // The same behind a test that no selector passes: msg.sig < 0.
    let nobody = "5f3560e01c5f901060 0e57 5f5ffd 5b335f5500".replace(' ', "");
    assert_eq!(declared_hex(&nobody), [""; 0]);
}

#[test]
fn truncated_code_does_not_panic() {
    for (_, _, code) in rows().step_by(7) {
        for end in 0..code.len() {
            declared(&code[..end]);
        }
    }
}
