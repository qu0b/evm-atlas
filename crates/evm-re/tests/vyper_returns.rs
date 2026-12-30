//! Return types of code from Vyper, which returns words without cleaning them.
//!
//! `fixtures/vyper_returns/matrix.txt` holds runtimes compiled from `types.vy` next to it, and `conversions.txt`
//! those of `conversions.vy`. `chosen.txt` has those of `chosen.vy`.

use evm_re::emit::return_types;
use evm_re::{analyze_bytecode, keccak256_hex};
use std::collections::BTreeMap;

const MATRIX: &str = include_str!("fixtures/vyper_returns/matrix.txt");
const CONVERSIONS: &str = include_str!("fixtures/vyper_returns/conversions.txt");
const CHOSEN: &str = include_str!("fixtures/vyper_returns/chosen.txt");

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

fn rows(matrix: &'static str) -> impl Iterator<Item = (&'static str, Vec<u8>)> {
    (matrix.lines().filter(|line| !line.starts_with('#'))).map(|line| {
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
    for (compiler, code) in rows(MATRIX) {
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

/// Functions of `conversions.vy`, the type in the source with `uint256` for all that take a whole word, and
/// whether code from the older one of the two code generators shows it.
const CONVERTED: &[(&str, &str, bool)] = &[
    ("small()", "int128", true),
    ("other()", "int128", true),
    ("total()", "uint256", true),
    ("given()", "int128", true),
    ("who()", "address", true),
    // A word is stored as it is, and also what it is converted to.
    ("whole()", "uint256", true),
    ("moment()", "int128", true),
    ("raw()", "uint256", true),
    ("raw_cut()", "int128", true),
    ("late()", "uint256", true),
    ("late_cut()", "int128", true),
    ("answer()", "uint256", true),
    ("answer_cut()", "int128", true),
    ("added()", "uint256", true),
    ("added_cut()", "int128", true),
    // The argument has a default value. 0.2.4 leaves the copy that it has checked on the stack then.
    ("last()", "address", true),
    ("last_value()", "uint256", true),
    ("negative()", "int128", true),
    ("minus()", "int128", true),
    ("minus_sum()", "int128", true),
    ("now_as_int()", "int128", true),
    ("hash_as_address()", "address", true),
    ("no_now()", "uint256", true),
    ("no_now_after()", "uint256", true),
    ("no_pair()", "uint256,int128", true),
    ("no_other_pair()", "int128,uint256", true),
    ("no_hash()", "uint256", true),
    ("no_difference(uint256)", "uint256", true),
    ("no_product(uint256)", "uint256", true),
    ("no_triple(uint256)", "uint256", true),
    ("no_time_of_int()", "uint256", true),
    // The source compares these with 2**160.
    ("bounded()", "uint256", true),
    ("no_limit()", "uint256", true),
    // `(a + b) % 2**64` is also how `unsafe_add` of two `uint64` looks.
    ("part()", "uint256", false),
    ("no_rest()", "uint256", false),
    // The compiler knows that the counter of a loop fits, so there is no check.
    ("counter()", "int128", false),
    // Since 0.3.4. Whether a check with a sign is one of the argument itself is not known.
    ("wide()", "uint256", false),
    ("wide_cut()", "int128", true),
    // `a ^ b` of two addresses that were checked is no comparison.
    ("mixed()", "uint256", false),
    ("short()", "uint64", true),
    ("deadline()", "uint64", true),
    ("wrapped()", "uint64", false),
    ("two_conversions()", "uint64", true),
    ("twice()", "int128", true),
    ("no_minus()", "uint256", true),
];

/// What the code shows is not the type in the source here.
const EXCEPTIONS: &[(&str, &str, &str)] = &[
    // Before 0.3.0, nothing checks what a call returned.
    ("vyper 0.2.4", "answer()", "?"),
    ("vyper 0.2.8", "answer()", "?"),
    ("vyper 0.2.16", "answer()", "?"),
    // This release returns the hash as it is.
    ("vyper 0.2.4", "hash_as_address()", "uint256"),
    // The same code as for an argument of type `int128`.
    ("vyper 0.4.3 Venom", "wide()", "int128"),
];

#[test]
fn only_what_a_conversion_results_in_has_its_type() {
    let mut wrong = Vec::new();
    let (mut missing, mut known_with_venom) = (0, 0);
    for (compiler, code) in rows(CONVERSIONS) {
        let found = types(&code);
        for &(signature, declared, is_shown) in CONVERTED {
            let Some(actual) = found.get(&keccak256_hex(signature.as_bytes())[..10]) else {
                missing += 1;
                continue;
            };
            let exception = (EXCEPTIONS.iter())
                .find(|(release, function, _)| (*release, *function) == (compiler, signature));
            let is_right = match exception {
                Some((_, _, shown)) => actual == shown,
                // Venom keeps a variable and what it is converted to in one word, so less is known.
                None if compiler.contains("Venom") => {
                    known_with_venom += usize::from(actual == declared);
                    let words = actual.split(',').zip(declared.split(','));
                    words
                        .into_iter()
                        .all(|(actual, declared)| [declared, "?"].contains(&actual))
                }
                None => actual == if is_shown { declared } else { "?" },
            };
            if !is_right {
                wrong.push(format!(
                    "{compiler}: {signature} is {actual}, not {declared}"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    // Five releases do not have the last nine functions.
    assert_eq!(missing, 5 * 9);
    assert!(known_with_venom >= 30, "{known_with_venom}");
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

/// Functions of `chosen.vy` and what is found out about their results.
const FROM_ONE_OF_TWO: &[(&str, &str)] = &[
    ("lower(uint256)", "uint256"),
    ("upper()", "uint256"),
    ("higher()", "int128"),
    ("smaller()", "uint8"),
    ("three()", "uint256"),
    // The larger one of an `int128` and zero as `uint256`, which only takes a check that it is not negative.
    ("no_sign()", "?"),
    // `a ^ b` of the source, a word that is none of the two, and a factor that is no flag.
    ("no_mixture()", "?"),
    ("no_choice(uint256)", "?"),
    ("no_product(uint256)", "?"),
    ("no_constants(uint256)", "?"),
];

/// Functions of `chosen.vy` whose results are copied in memory, which is not followed.
const COPIED: &[(&str, &str)] = &[
    ("made_pair(uint256)", "address,uint256"),
    ("pair_of(address)", "address,uint256"),
    ("wide_of(address)", "address,address,uint256,int128,bool"),
];

#[test]
fn the_smaller_and_the_larger_of_two_words_have_their_type() {
    let mut wrong = Vec::new();
    let mut builds = 0;
    for (compiler, code) in rows(CHOSEN) {
        builds += 1;
        let found = types(&code);
        for &(signature, expected) in FROM_ONE_OF_TWO.iter().chain(COPIED) {
            let actual = found.get(&keccak256_hex(signature.as_bytes())[..10]);
            let is_copied = COPIED.iter().any(|&(copied, _)| copied == signature);
            let is_right = actual.is_some_and(|actual| match is_copied {
                // Nothing is known, but nothing is wrong either.
                true => (actual.split(',').zip(expected.split(',')))
                    .all(|(actual, expected)| [expected, "?"].contains(&actual)),
                false => actual == expected,
            });
            if !is_right {
                wrong.push(format!(
                    "{compiler}: {signature} is {actual:?}, not {expected}"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert_eq!(builds, 7);
}

#[test]
fn only_one_of_the_two_words_itself_completes_a_choice() {
    // Slot 0 gets a checked `int128` and slot 1 what `second` leaves. Returns `x ^ (slot 0 ^ slot 1) * factor`, where
    // `x` is slot 1 if `other` is empty.
    let checked = |at: &str| format!("60{at} 35 80 600f0b 81 18 60fail 57");
    let returned = |second: &str, factor: &str, other: &str| {
        let first = checked("04");
        types_hex(&contract(&format!(
            "{first} 5f55 {second} 600155 5f54 600154 80 82 18 {factor} 02 {other} 18 604052 60206040f3"
        )))
    };
    let (number, is_smaller) = (checked("24"), "81 83 12");
    assert_eq!(returned(&number, is_smaller, ""), ["int128"]);
    // The flag is below the other factor.
    assert_eq!(returned(&number, "81 83 12 90", ""), ["int128"]);
    // Ether is no flag, slot 2 is none of the two words, and an address is no number.
    assert_eq!(returned(&number, "34", ""), ["?"]);
    assert_eq!(returned(&number, is_smaller, "600254"), ["?"]);
    assert_eq!(returned("33", is_smaller, ""), ["?"]);
    // One times the difference, or the difference itself, leads to slot 0, but the compiler does not write that.
    assert_eq!(returned(&number, "6001", ""), ["?"]);
    let first = checked("04");
    let without = format!("{first} 5f55 {number} 600155 5f54 600154 80 82 18 18");
    assert_eq!(
        types_hex(&contract(&format!("{without} 604052 60206040f3"))),
        ["?"]
    );
}

#[test]
fn only_a_word_that_is_called_itself_is_an_address() {
    // Calls the word on the stack.
    let call = "5f 5f 5f 5f 84 5a fa 50";
    let first = "50 5f54 604052 60206040f3";
    assert_eq!(
        types_hex(&contract(&format!("5f54 {call} {first}"))),
        ["address"]
    );
    // Slot 0 or slot 1, by the ether that was sent, so both are called.
    let either = "34 601f 57 5f54 6023 56 5b 600154 5b";
    assert_eq!(
        types_hex(&contract(&format!("{either} {call} {first}"))),
        ["address"]
    );
    // A number that was computed is no address, whatever the walk takes it for.
    let sum = format!("600435 5f55 5f54 6001 01 {call} 604052 60206040f3");
    assert_eq!(types_hex(&contract(&sum)), ["uint256"]);
}

#[test]
fn cut_off_code_with_choices_is_no_problem() {
    for (_, code) in rows(CHOSEN) {
        for len in (0..code.len()).step_by(29) {
            types(&code[..len]);
        }
    }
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
fn a_check_says_something_about_the_copy_that_is_used_behind_it() {
    // Writes to slot 0 what `check` leaves of the argument, and the argument itself to slot 1. Returns both.
    let body = |check: &str| {
        format!("600435 {check} 5f55 600435 600155 5f54 604052 600154 606052 60406040f3")
    };
    let stored = |check: &str| types_hex(&contract(&body(check)));
    assert_eq!(stored(""), ["uint256,uint256"]);
    assert_eq!(stored("80 60a01c 60fail 57"), ["address,uint256"]);
    assert_eq!(stored("80 607f1c 60fail 57"), ["int128,uint256"]);
    // The copy is dropped, so this was the check of the argument, which is loaded again.
    assert_eq!(stored("80 60a01c 60fail 57 50 600435"), ["address,address"]);
    assert_eq!(stored("60a01c 60fail 57 600435"), ["address,address"]);
    // It is left on the stack, and nothing uses it.
    assert_eq!(stored("80 60a01c 60fail 57 600435"), ["address,address"]);
    // It is dropped after it was used: `x + 1`, which is checked again.
    let sum = "6001 81 01 80 60a01c 60fail 57 90 50";
    assert_eq!(
        stored(&format!("80 60a01c 60fail 57 {sum}")),
        ["address,uint256"]
    );
    // Only the copy for the check is dropped, and the one below it is used.
    assert_eq!(stored("80 80 60a01c 60fail 57 50"), ["address,uint256"]);
    // Another word is on top of the stack, so nothing says which copy was checked.
    assert_eq!(stored("80 5f 81 60a01c 60fail 57 50 50"), ["?,?"]);
    // Both sides go on.
    let goes_on = format!("80 60a01c 60{:02x} 57 5b", 21 + 3 + 7);
    assert_eq!(stored(&goes_on), ["uint256,uint256"]);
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
    for (number, (_, code)) in rows(MATRIX).chain(rows(CONVERSIONS)).enumerate() {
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
