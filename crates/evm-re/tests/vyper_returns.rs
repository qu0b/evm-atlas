//! Return types of code from Vyper, which returns words without cleaning them.
//!
//! `fixtures/vyper_returns/matrix.txt` holds runtimes compiled from `types.vy` next to it.

use evm_re::emit::{emit_solidity_skeleton_with_code, return_types};
use evm_re::{analyze_bytecode, keccak256_hex};
use std::collections::BTreeMap;

const MATRIX: &str = include_str!("fixtures/vyper_returns/matrix.txt");

/// Functions of `types.vy` and what is found out about their results. `None` if nothing is claimed.
const EXPECTED: &[(&str, Option<&str>)] = &[
    ("owner()", Some("address")),
    ("is_open()", Some("bool")),
    ("total()", Some("uint256")),
    ("small()", Some("int128")),
    ("root()", Some("uint256")),
    ("balances(address)", Some("uint256")),
    ("allowed(address,address)", Some("bool")),
    ("label()", Some("string")),
    ("sender()", Some("address")),
    ("is_owner(address)", Some("bool")),
    ("plus(uint256)", Some("uint256")),
    ("less(int128)", Some("int128")),
    ("pair()", Some("address,uint256")),
    ("version()", Some("string")),
    ("transfer(address)", Some("bool")),
    ("count()", Some("uint256")),
    // One is only compared with the sender, and the other one is only called.
    ("admin()", Some("address")),
    ("gate()", Some("address")),
    ("ask_gate()", Some("bool")),
    // From an internal function that is called twice.
    ("pick(uint256,uint256)", Some("address")),
    // The same while an array is kept, which old releases save and restore in loops.
    ("pick_and_save(uint256)", Some("address")),
    ("set_owner(address)", Some("")),
    // A constant can have any type, and so can a variable that is only read.
    ("no_constant()", Some("?")),
    ("no_true()", Some("?")),
    ("no_writes()", Some("?")),
    // Making a value wider leaves no trace.
    ("no_sign()", Some("?")),
    ("no_bool(bool)", Some("?")),
    // A struct with a text in it is not a text.
    ("no_text()", None),
];

fn rows() -> impl Iterator<Item = (&'static str, Vec<u8>)> {
    (MATRIX.lines().filter(|line| !line.starts_with('#'))).map(|line| {
        let (compiler, runtime) = line.split_once('|').expect("compiler|runtime");
        (compiler, hex::decode(runtime).expect("hex runtime"))
    })
}

fn types(code: &[u8]) -> BTreeMap<String, String> {
    let found = return_types(code, &analyze_bytecode(code).0);
    (found.into_iter())
        .map(|(selector, types)| (selector, types.join(",")))
        .collect()
}

#[test]
fn types_follow_from_what_is_written_and_checked() {
    let mut wrong = Vec::new();
    let mut count = 0;
    for (compiler, code) in rows() {
        let found = types(&code);
        // Before 0.3.0, nothing checks what a call returned.
        let is_checked = !compiler.contains(" 0.2.");
        let outputs = [
            ("amount()", Some(if is_checked { "uint256" } else { "?" })),
            ("found()", Some(if is_checked { "address" } else { "?" })),
        ];
        for (signature, expected) in EXPECTED.iter().chain(&outputs) {
            let actual = found.get(&keccak256_hex(signature.as_bytes())[..10]);
            if actual.map(String::as_str) != *expected {
                wrong.push(format!(
                    "{compiler}: {signature} is {actual:?}, not {expected:?}"
                ));
            }
            count += 1;
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert_eq!(count, 15 * (EXPECTED.len() + 2));
}

fn types_hex(code: &str) -> Vec<String> {
    types(&hex::decode(code.replace(' ', "")).unwrap())
        .into_values()
        .collect()
}

/// A contract as Vyper 0.3.10 builds it with a single function, which runs `body` from PC 22 on. Every
/// failure jumps to the start of the last seven bytes, `fail`.
fn contract(body: &str) -> String {
    let body = body.replace(' ', "");
    let fail = 22 + body.replace("fail", "..").len() / 2;
    assert!(fail < 256);
    let body = body.replace("fail", &format!("{fail:02x}"));
    format!("5f3560e01c 6312345678 8118 60{fail:02x} 57 60043610 60{fail:02x} 57 {body} 5b5f5ffd")
}

#[test]
fn only_a_check_that_can_fail_shows_a_type() {
    // The argument is written to slot 0, and slot 0 is returned.
    let stored = |check: &str| {
        types_hex(&contract(&format!(
            "600435 {check} 5f55 5f54 604052 60206040f3"
        )))
    };
    assert_eq!(stored(""), ["uint256"]);
    assert_eq!(stored("80 60a01c 60fail 57"), ["address"]);
    assert_eq!(stored("80 60011c 60fail 57"), ["bool"]);
    assert_eq!(stored("80 60081c 60fail 57"), ["uint8"]);
    assert_eq!(stored("80 60201b 60fail 57"), ["bytes4"]);
    assert_eq!(stored("80 600f0b 81 18 60fail 57"), ["int128"]);
    // The size is computed and thrown away, both sides go on, and no type has 9 bits.
    assert_eq!(stored("80 60a01c 50"), ["uint256"]);
    let goes_on = format!("80 60a01c 60{:02x} 57 5b", 21 + 3 + 7);
    assert_eq!(stored(&goes_on), ["uint256"]);
    assert_eq!(stored("80 60091c 60fail 57"), ["uint256"]);
    // `x < 2` is only how releases before 0.2.5 check a flag.
    assert_eq!(stored("6002 81 10 15 60fail 57"), ["uint256"]);
    // Compared with 5 as a number with a sign, which is no check of its size.
    assert_eq!(stored("80 6005 12 50"), ["?"]);
}

#[test]
fn words_from_different_places_have_the_wider_type() {
    // Slot 0 gets the sender on one path, and what `other` leaves on the stack on another one.
    let stored = |other: &str| {
        types_hex(&contract(&format!(
            "33 5f55 {other} 5f55 5f54 604052 60206040f3"
        )))
    };
    assert_eq!(stored("30"), ["address"]);
    assert_eq!(stored("5f"), ["address"]);
    assert_eq!(stored("42"), ["uint256"]);
    // A flag is no address, and no literal of 32 bytes is one.
    assert_eq!(stored("3415"), ["?"]);
    assert_eq!(stored("5f19"), ["?"]);
    // From slot 1, of which only a literal is known.
    assert_eq!(stored("6001 6001 55 6001 54"), ["?"]);
}

#[test]
fn a_flag_is_no_larger_than_one() {
    let stored = |literal: &str| {
        types_hex(&contract(&format!(
            "3415 5f55 60{literal} 5f55 5f54 604052 60206040f3"
        )))
    };
    assert_eq!(stored("01"), ["bool"]);
    assert_eq!(stored("02"), ["?"]);
}

#[test]
fn elements_of_an_array_from_a_call_are_not_checked() {
    // Calls the sender and returns `len` bytes of what it returned.
    let returned = |len: &str| {
        types_hex(&contract(&format!(
            "60{len} 6040 5f 5f 33 5a fa 50 60{len} 6040 f3"
        )))
    };
    assert_eq!(returned("20"), ["uint256"]);
    assert_eq!(returned("40"), ["?,?"]);
}

#[test]
fn a_function_with_effects_that_always_returns_one_reports_success() {
    let one = "6001 604052 60206040f3";
    assert_eq!(types_hex(&contract(&format!("5f5f a0 {one}"))), ["bool"]);
    assert_eq!(types_hex(&contract(one)), ["?"]);
    let two = "6002 604052 60206040f3";
    assert_eq!(types_hex(&contract(&format!("5f5f a0 {two}"))), ["?"]);
}

#[test]
fn a_length_in_whole_words_is_that_of_a_text() {
    // Returns the offset 32, a length from slot 0, and data of the size that `size` makes of it.
    let returned = |size: &str| {
        types_hex(&contract(&format!(
            "6020 604052 5f54 80 606052 {size} 6040 01 6040f3"
        )))
    };
    assert_eq!(returned("601f 01 601f19 16"), ["string"]);
    // Elements of an array: the length times 32.
    assert!(returned("60051b").is_empty());
    assert!(returned("6020 02").is_empty());
}

#[test]
fn code_from_others_is_not_judged_by_the_rules_of_vyper() {
    // The same function behind `DUP1 PUSH4 EQ PUSH1 JUMPI`, as people write dispatchers by hand.
    let body = "600435 5f55 5f54 604052 60206040f3";
    assert_eq!(types_hex(&contract(body)), ["uint256"]);
    let by_hand = format!("5f3560e01c 80 6312345678 14 6012 57 5f5ffd 5b {body}");
    assert!(types_hex(&by_hand).is_empty());
}

#[test]
fn broken_code_does_not_panic() {
    for (number, (_, code)) in rows().enumerate() {
        for end in (number..code.len()).step_by(397) {
            types(&code[..end]);
        }
        for at in (number..code.len()).step_by(211) {
            let mut code = code.clone();
            code[at] = code[at].wrapping_mul(31).wrapping_add(0x55);
            types(&code);
        }
    }
}

#[test]
fn variables_that_depend_on_each_other_get_one_type() {
    // 80 slots, each of which is written from the next 6, around in a circle. `first` goes to slot 0.
    let circle = |first: &str| {
        let copies: String = (0..80u8)
            .flat_map(|slot| (1..=6).map(move |by| (slot, (slot + by) % 80)))
            .map(|(slot, from)| format!("60{from:02x}54 60{slot:02x}55"))
            .collect();
        let body = format!("{copies} {first} 602854 604052 60206040f3");
        let fail = 24 + body.replace(' ', "").len() / 2;
        types_hex(&format!(
            "5f3560e01c 6312345678 8118 61{fail:04x} 57 60043610 61{fail:04x} 57 {body} 5b5f5ffd"
        ))
    };
    assert_eq!(circle(""), ["?"]);
    assert_eq!(circle("335f55"), ["address"]);
    assert_eq!(circle("335f55 426005 55"), ["uint256"]);
    assert_eq!(circle("335f55 3415600555"), ["?"]);
}

/// Vyper hashes the slot before the key and Solidity the key before the slot, so the element that a
/// Solidity body names is in another slot than the one that the code reads.
#[test]
fn bodies_do_not_read_the_mappings_of_vyper() {
    let signatures = ["total()", "balances(address)"];
    let names: BTreeMap<String, Vec<String>> = (signatures.iter())
        .map(|name| {
            let selector = keccak256_hex(name.as_bytes())[..10].to_string();
            (selector, vec![name.to_string()])
        })
        .collect();
    let mut declared = 0;
    for (compiler, code) in rows() {
        let analysis = analyze_bytecode(&code).0;
        let skeleton = emit_solidity_skeleton_with_code(&code, &analysis, &names, &BTreeMap::new());
        let line = |name: &str| {
            let start = format!("    function {name}(");
            let line = skeleton.lines().find(|line| line.starts_with(&start));
            line.expect(name).to_string()
        };
        assert!(
            line("total").contains("return slot_"),
            "{compiler}: {skeleton}"
        );
        let balances = line("balances");
        assert!(
            !balances.contains("mapping_slot_"),
            "{compiler}: {balances}"
        );
        assert!(balances.contains("return _load("), "{compiler}: {balances}");
        declared += usize::from(skeleton.contains(" internal mapping_slot_"));
    }
    assert!(declared >= 8, "{declared}");
}
