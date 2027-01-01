//! One jump for two checks: `if or(callvalue(), xor(selector, 0xdeadbeef)) { revert(0, 0) }`.
//!
//! A zero `OR` shows that both operands are zero, and a nonzero `AND` that both are nonzero. Code written by hand
//! saves a jump that way. What each program does was checked with calls in an EVM, with and without a value.

use evm_re::analyze_bytecode;
use evm_re::selector::Mutability::{self, Nonpayable, Payable, View};
use std::collections::BTreeMap;

const X: &str = "0xdeadbeef";
const Y: &str = "0xcafebabe";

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

/// The functions of a report with their labels, and whether other calls are accepted.
fn report(source: &str) -> (Vec<(String, Mutability)>, bool) {
    let dispatch = analyze_bytecode(&asm(source)).0.dispatch;
    let functions = dispatch.functions.into_iter();
    let functions = functions.map(|f| (f.selector.to_string(), f.mutability));
    (functions.collect(), dispatch.has_fallback_or_receive)
}

/// A contract that refuses a call if `guard` leaves a word that is not zero, and writes to storage otherwise.
fn writes_unless(guard: &str) -> (Vec<(String, Mutability)>, bool) {
    report(&format!("{guard} @no 57 6001 5f 55 00 no: 5f 5f fd"))
}

/// The same guard in front of a function that writes and one that reads.
fn two_functions_behind(guard: &str) -> (Vec<(String, Mutability)>, bool) {
    report(&format!(
        "{guard} @no 57 5f35 60e0 1c 80 63deadbeef 14 @x 57 63cafebabe 14 @y 57 5f 5f fd \
         x: 6001 5f 55 00 y: 5f 54 5f 52 6020 5f f3 no: 5f 5f fd"
    ))
}

fn only(label: Mutability) -> (Vec<(String, Mutability)>, bool) {
    (vec![(X.to_string(), label)], false)
}

fn both(x: Mutability, y: Mutability) -> (Vec<(String, Mutability)>, bool) {
    (vec![(Y.to_string(), y), (X.to_string(), x)], false)
}

const NO_FUNCTION: (Vec<(String, Mutability)>, bool) = (Vec::new(), true);

/// Words that are zero exactly for the selector `0xdeadbeef`.
const OTHER_SELECTOR: [&str; 4] = [
    "5f35 60e0 1c 63deadbeef 18",       // selector ^ X
    "5f35 60e0 1c 63deadbeef 14 15",    // iszero(selector == X)
    "63deadbeef 5f35 60e0 1c 03",       // selector - X
    "5f 5f35 60e0 1c 63deadbeef 18 11", // selector ^ X > 0
];
/// Words that are zero exactly for calls without a value.
const ANY_VALUE: [&str; 5] = [
    "34",            // msg.value
    "5f 34 11",      // msg.value > 0
    "34 5f 10",      // 0 < msg.value
    "6001 34 10 15", // !(msg.value < 1)
    "34 6001 11 15", // !(1 > msg.value)
];

#[test]
fn a_jump_on_the_value_and_the_selector_shows_both() {
    for other in OTHER_SELECTOR {
        for value in ANY_VALUE {
            for guard in [
                format!("{other} {value} 17"),
                format!("{value} {other} 17"),
                // `if and(selector == X, iszero(callvalue()))`, with the jump turned around.
                format!("{other} 15 {value} 15 16 15"),
                format!("{value} 15 {other} 15 16 15"),
            ] {
                assert_eq!(writes_unless(&guard), only(Nonpayable), "{guard}");
            }
        }
    }
}

#[test]
fn a_function_that_needs_a_value_is_payable() {
    for other in OTHER_SELECTOR {
        for value in ANY_VALUE {
            for guard in [
                format!("{other} {value} 15 17"),
                format!("{value} 15 {other} 17"),
                format!("{other} 15 {value} 16 15"),
            ] {
                // The last form tests only one bit of the value, but whoever sends 1 wei gets through.
                assert_eq!(writes_unless(&guard), only(Payable), "{guard}");
            }
        }
    }
}

#[test]
fn a_guard_that_refuses_only_if_both_checks_fail_shows_neither() {
    for other in OTHER_SELECTOR {
        for value in ANY_VALUE {
            for guard in [
                format!("{other} 15 15 {value} 15 15 16"),
                format!("{value} 15 15 {other} 15 15 16"),
            ] {
                assert_eq!(writes_unless(&guard), NO_FUNCTION, "{guard}");
            }
        }
    }
}

#[test]
fn three_checks_in_one_jump_show_all_three() {
    let short = "6004 36 10";
    for other in OTHER_SELECTOR {
        for value in ANY_VALUE {
            for [a, b, c] in [
                [short, value, other],
                [short, other, value],
                [value, short, other],
                [value, other, short],
                [other, short, value],
                [other, value, short],
            ] {
                for guard in [format!("{a} {b} 17 {c} 17"), format!("{a} {b} {c} 17 17")] {
                    assert_eq!(writes_unless(&guard), only(Nonpayable), "{guard}");
                }
            }
        }
    }
}

#[test]
fn an_operand_that_nobody_knows_takes_nothing_away_from_a_zero_or() {
    let some_caller = "33 6007 14";
    for (guard, expected) in [
        (
            format!("5f35 60e0 1c 63deadbeef 18 34 17 {some_caller} 17"),
            only(Nonpayable),
        ),
        (
            format!("{some_caller} 5f35 60e0 1c 63deadbeef 18 34 17 17"),
            only(Nonpayable),
        ),
        // Refuses that caller only, so every other call is accepted.
        (
            format!("5f35 60e0 1c 63deadbeef 18 34 17 {some_caller} 16"),
            NO_FUNCTION,
        ),
    ] {
        assert_eq!(writes_unless(&guard), expected, "{guard}");
    }
}

#[test]
fn a_guard_in_front_of_all_functions_may_ask_for_more_than_the_value() {
    let no_selector = "5f35 15"; // the first word of the calldata is zero
    for value in ANY_VALUE.into_iter().chain(["59 34 11", "3d 34 11"]) {
        for guard in [
            value.to_string(),
            format!("{no_selector} {value} 17"),
            format!("{value} {no_selector} 17"),
        ] {
            assert_eq!(
                two_functions_behind(&guard),
                both(Nonpayable, View),
                "{guard}"
            );
        }
        for guard in [
            format!("{value} 15"),
            format!("{no_selector} {value} 15 17"),
            format!("{value} 15 {no_selector} 17"),
        ] {
            assert_eq!(
                two_functions_behind(&guard),
                both(Payable, Payable),
                "{guard}"
            );
        }
    }
}

/// `msg.value | (msg.value & x)` is zero only without a value, and `msg.value & x` alone also for some values.
#[test]
fn a_check_of_a_part_of_the_value_does_not_hide_the_check_of_all_of_it() {
    let some = "33"; // msg.sender
    for value in ANY_VALUE {
        for part in [
            format!("{value} {some} 16"),
            format!("{some} {value} 16"),
            format!("{value} {some} 16 {some} 16"),
        ] {
            for guard in [
                format!("{value} {part} 17"),
                format!("{part} {value} 17"),
                format!("{part} {value} 17 {part} 17"),
                // `if iszero(and(iszero(value), iszero(value & x)))`
                format!("{value} 15 {part} 15 16 15"),
                format!("{part} 15 {value} 15 16 15"),
            ] {
                let found = two_functions_behind(&guard);
                assert_eq!(found, both(Nonpayable, View), "{guard}");
            }
            // Without the check of all of it, some callers can send a value.
            for guard in [part.clone(), format!("{part} {part} 17")] {
                let found = two_functions_behind(&guard);
                assert_eq!(found, both(Payable, Payable), "{guard}");
            }
        }
    }
}

/// `if iszero(or(xor(selector, X), callvalue())) { x() }`, then the next function, which takes a value.
#[test]
fn a_function_that_refuses_a_value_in_its_comparison_says_nothing_about_the_next() {
    for test in ["80 63deadbeef 18 34 17 15", "80 63deadbeef 14 34 15 16"] {
        let source = format!(
            "5f35 60e0 1c {test} @x 57 63cafebabe 14 @y 57 5f 5f fd x: 6001 5f 55 00 y: 5f 54 5f 52 6020 5f f3"
        );
        assert_eq!(report(&source), both(Nonpayable, Payable), "{test}");
    }
}
