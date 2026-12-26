//! Types of storage variables in code from Vyper, which reads and writes them without masks.
//!
//! `fixtures/vyper_storage/matrix.txt` holds runtimes compiled from `variables.vy` next to it.

use evm_re::{analyze_bytecode, emit::emit_solidity_skeleton_with_code};
use std::collections::BTreeMap;

const MATRIX: &str = include_str!("fixtures/vyper_storage/matrix.txt");
/// Runtimes compiled from `compared.vy`.
const COMPARED: &str = include_str!("fixtures/vyper_storage/compared.txt");

/// The variables of `variables.vy` in order. Those with `false` are what releases before 0.2.16 keep
/// behind two hashes, which the analysis may not report as a slot.
const EXPECTED: [(&str, bool); 15] = [
    ("address", true),
    ("uint256", true),
    ("int128", true),
    // Only ever set to `True`, like the lock against reentrancy.
    ("uint256", true),
    // Never written.
    ("uint256", true),
    ("mapping(address => uint256)", true),
    ("mapping(address => mapping(address => bool))", true),
    ("mapping(int128 => address)", true),
    ("mapping(address => {uint256;address;int128;})", false),
    ("mapping(uint256 => bool)", true),
    // Only ever set to 2, to 1 or one more, and to 3.
    ("mapping(uint256 => uint256)", true),
    ("mapping(address => uint256)", true),
    ("mapping(address => uint256)", true),
    // One of its keys was an address before it was converted.
    ("mapping(uint256 => uint256)", true),
    (
        "mapping(address => mapping(uint256 => {uint256;address;}))",
        false,
    ),
];

fn rows(matrix: &'static str) -> impl Iterator<Item = (&'static str, Vec<u8>)> {
    (matrix.lines().filter(|line| !line.starts_with('#'))).map(|line| {
        let (compiler, runtime) = line.split_once('|').expect("compiler|runtime");
        (compiler, hex::decode(runtime).expect("hex runtime"))
    })
}

/// The type of each variable in the skeleton by slot, with the types of the members for a struct.
fn variables(code: &[u8]) -> BTreeMap<u64, String> {
    let none = BTreeMap::new();
    let skeleton = emit_solidity_skeleton_with_code(code, &analyze_bytecode(code).0, &none, &none);
    let mut structs: Vec<(String, String)> = Vec::new();
    let mut found = BTreeMap::new();
    let mut lines = skeleton.lines();
    while let Some(line) = lines.next() {
        if let Some(name) = line.trim().strip_prefix("struct ") {
            let members = (lines.by_ref().take_while(|line| line.trim() != "}"))
                .map(|line| line.trim().split_once(' ').unwrap().0.to_string() + ";");
            let members = format!("{{{}}}", members.collect::<String>());
            structs.push((name.trim_end_matches(" {").to_string(), members));
        } else if let Some((ty, rest)) = line.trim().split_once(" internal ")
            && let Some((_, slot)) = rest.split_once("// slot=0x")
        {
            let digits = slot.split(' ').next().unwrap();
            let mut ty = ty.to_string();
            for (name, members) in &structs {
                ty = ty.replace(name, members);
            }
            found.insert(u64::from_str_radix(digits, 16).unwrap(), ty);
        }
    }
    found
}

#[test]
fn types_follow_from_what_is_written_and_used_as_a_key() {
    let mut count = 0;
    for (compiler, code) in rows(MATRIX) {
        let is_old = ["0.2.4", "0.2.8", "0.2.12"]
            .iter()
            .any(|version| compiler.ends_with(version));
        let found = variables(&code);
        for (slot, (ty, is_always)) in (0..).zip(EXPECTED) {
            match found.get(&slot) {
                Some(found) => assert_eq!(found, ty, "{compiler}: slot {slot}"),
                None => assert!(is_old && !is_always, "{compiler}: no slot {slot}"),
            }
        }
        assert!(found.len() <= EXPECTED.len(), "{compiler}: {found:?}");
        count += 1;
    }
    assert_eq!(count, 11);
}

/// The variables of a contract as Vyper 0.3.10 builds it with a single function, which runs `body` from
/// PC 22 on. Every failure jumps to the last seven bytes, `fail`.
fn variables_of(body: &str) -> BTreeMap<u64, String> {
    let body = body.replace(' ', "");
    let fail = 21 + body.len() / 2 + 1;
    assert!(fail < 256);
    let body = body.replace("fail", &format!("{fail:02x}"));
    let code = format!(
        "5f3560e01c 6312345678 8118 60{fail:02x} 57 60043610 60{fail:02x} 57 {body} 00 5b5f5ffd"
    );
    let code = hex::decode(code.replace(' ', "")).unwrap();
    variables(&code)
}

/// How slot 1 is declared, where [`element`] has its mapping.
fn mapping_of(body: &str) -> String {
    variables_of(body)[&1].clone()
}

/// The slot of the element at `key` of the mapping in slot 1.
fn element(key: &str) -> String {
    format!("{key} 602052 60015f52 60405f20")
}

/// The argument of the function, checked to be an address.
const ADDRESS: &str = "600435 80 60a01c 60fail 57";

#[test]
fn keys_have_one_type() {
    // Writes the time to the element at each key.
    let keys = |keys: &[&str]| {
        let writes = keys.iter().map(|key| format!("42 {} 55", element(key)));
        mapping_of(&writes.collect::<String>())
    };
    assert_eq!(keys(&["33"]), "mapping(address => uint256)");
    assert_eq!(keys(&[ADDRESS]), "mapping(address => uint256)");
    assert_eq!(keys(&["600435"]), "mapping(uint256 => uint256)");
    // The type of an argument that was moved by one bit is not known.
    let unknown = "600435 6001 1c";
    assert_eq!(keys(&[unknown]), "mapping(uint256 => uint256)");
    assert_eq!(keys(&["33", unknown]), "mapping(address => uint256)");
    // An address is converted to a number without a trace, and a number never to an address.
    assert_eq!(keys(&["33", "42"]), "mapping(uint256 => uint256)");
    assert_eq!(keys(&["33", "5f"]), "mapping(address => uint256)");
    // No address is as large as this literal, and a flag is none.
    assert_eq!(keys(&["33", "5f19"]), "mapping(uint256 => uint256)");
    assert_eq!(keys(&["33", "3415"]), "mapping(uint256 => uint256)");
}

/// `10 ** convert(decimals, uint256)` has a `uint8` in it and does not fit in one.
#[test]
fn a_power_is_not_as_narrow_as_its_exponent() {
    let first = |body: &str| variables_of(body)[&0].clone();
    let byte = "600435 80 6008 1c 60fail 57";
    assert_eq!(first(&format!("{byte} 600a 0a 5f55")), "uint256");
    // Nor is what is computed with it, or stored elsewhere first.
    let further = format!("{byte} 600a 0a 6001 55 6001 54 6002 90 04 5f55");
    assert_eq!(first(&further), "uint256");
    // A quotient is as narrow as its operands.
    assert_eq!(first(&format!("{byte} 6002 90 04 5f55")), "uint8");
}

/// Vyper 0.5.0 joins the checks of all arguments, here of a `uint8` and an `address`.
#[test]
fn checks_can_be_joined_into_one() {
    let types = |body: &str| {
        let found = variables_of(&format!("{body} 602435 5f55 600435 6001 55"));
        (found[&0].clone(), found[&1].clone())
    };
    let is = |address: &str, byte: &str| (address.to_string(), byte.to_string());
    let checks = "602435 60a0 1c 600435 6008 1c";
    let joined = types(&format!("{checks} 17 60fail 57"));
    assert_eq!(joined, is("address", "uint8"));
    let with_others = types(&format!("34 602436 10 17 {checks} 17 17 60fail 57"));
    assert_eq!(with_others, is("address", "uint8"));
    // Nothing fails, or the wrong side does, or only one of the two has to be zero.
    let unknown = is("uint256", "uint256");
    assert_eq!(types(&format!("{checks} 17 50")), unknown);
    assert_eq!(types(&format!("{checks} 17 15 60fail 57")), unknown);
    assert_eq!(types(&format!("{checks} 16 60fail 57")), unknown);
    assert_eq!(types(&format!("{checks} 01 60fail 57")), unknown);
    // The side that goes on is the one where a check failed.
    let other_side = types(&format!("{checks} 17 6029 57 5f5ffd 5b"));
    assert_eq!(other_side, unknown);
    // This fails if the first argument IS an address.
    let negated = types("602435 60a0 1c 15 600435 6008 1c 17 60fail 57");
    assert_eq!(negated, is("uint256", "uint8"));
    // The complement of a joined check is another word.
    assert_eq!(types(&format!("{checks} 17 19 60fail 57")), unknown);
    // More checks than are followed do no harm.
    let many = format!("{checks} 17 {} 60fail 57", "600435 6008 1c 17".repeat(20));
    assert_eq!(types(&many), is("address", "uint8"));
}

#[test]
fn a_flag_is_only_set_to_zero_and_one() {
    let mapping = |values: &[&str]| {
        let writes = (values.iter()).map(|value| format!("{value} {} 55", element("33")));
        mapping_of(&writes.collect::<String>())
    };
    assert_eq!(mapping(&["6001"]), "mapping(address => bool)");
    assert_eq!(mapping(&["5f", "6001"]), "mapping(address => bool)");
    assert_eq!(mapping(&["5f"]), "mapping(address => uint256)");
    assert_eq!(mapping(&["6001", "6002"]), "mapping(address => uint256)");
    assert_eq!(mapping(&["6001", "42"]), "mapping(address => uint256)");
    // One is added to it.
    let sum = format!("{} 54 6001 01 50", element("33"));
    let is_added = format!("6001 {} 55 {sum}", element("33"));
    assert_eq!(mapping_of(&is_added), "mapping(address => uint256)");
    // Vyper only compares numbers by size, on either side and for elements that are nested in others.
    let element_is = |test: &str| format!("6001 {0} 55 {0} 54 {test} 50", element("33"));
    for test in [
        "600435 10",
        "600435 11",
        "600435 90 10",
        "42 11",
        "5f 13",
        "42 12",
    ] {
        let found = mapping_of(&element_is(test));
        assert_eq!(found, "mapping(address => uint256)", "{test}");
    }
    // A flag is compared with others like it, and tested.
    for test in ["600435 14", "600435 18", "15", "5f 14"] {
        let found = mapping_of(&element_is(test));
        assert_eq!(found, "mapping(address => bool)", "{test}");
    }
    // What is compared is another element, so that nothing is known against this one.
    let other = format!("6001 {} 55 6002 54 600435 10 50", element("33"));
    assert_eq!(mapping_of(&other), "mapping(address => bool)");
    // It is compared as a number with a sign.
    let is_signed = format!("6001 {0} 55 6005 {0} 54 12 50", element("33"));
    assert_eq!(mapping_of(&is_signed), "mapping(address => uint256)");
    // A lock that is set and released is no variable of the source.
    assert_eq!(
        variables_of("5f54 60fail 57 6001 5f55 5f5f55")[&0],
        "uint256"
    );
}

/// `convert(msg.sender, uint256)` leaves no trace, but only numbers are compared by size, and only `uint256`
/// without a sign.
#[test]
fn only_numbers_are_compared_by_size() {
    let first = |body: &str| variables_of(body)[&0].clone();
    // An address, and one that was converted to `uint256` or `uint160`.
    assert_eq!(first("33 5f55"), "address");
    assert_eq!(first("33 5f55 5f54 600435 10 50"), "uint256");
    assert_eq!(first("33 5f55 600435 5f54 11 50"), "uint256");
    assert_eq!(first("33 5f55 5f54 600435 12 50"), "uint160");
    assert_eq!(first("33 5f55 5f54 600435 12 50 5f54 42 10 50"), "uint256");
    // A flag that was converted.
    assert_eq!(first("3415 5f55"), "bool");
    assert_eq!(first("3415 5f55 5f54 42 10 50"), "uint256");
    assert_eq!(first("3415 5f55 5f54 600435 13 50"), "uint256");
    // So is what a copy of the number is written to.
    let copied = variables_of("33 5f55 5f54 6001 55 5f54 42 10 50");
    assert_eq!(copied[&1], "uint256");
    // An account stays one: this compares its balance.
    assert_eq!(first("33 5f55 5f54 31 42 10 50"), "address");
}

/// All numbers except `uint256` are compared with a sign, also those that have none.
#[test]
fn compared_variables_keep_their_types() {
    let expected = [
        "uint8",
        "int128",
        "uint160",
        "uint256",
        "uint256",
        "int168",
        "mapping(address => uint256)",
        "mapping(uint256 => int24)",
    ];
    for (compiler, code) in rows(COMPARED) {
        let found = variables(&code);
        let found: Vec<(u64, &str)> = found.iter().map(|(&k, v)| (k, v.as_str())).collect();
        assert_eq!(found, (0..).zip(expected).collect::<Vec<_>>(), "{compiler}");
    }
    assert_eq!(rows(COMPARED).count(), 7);
}

/// Where paths meet, the walk may take different variables for one word, and not all of them have to be numbers.
#[test]
fn a_comparison_after_a_join_is_not_held_against_every_variable() {
    for (op, number, expected) in [("10", "uint256", 1), ("12", "uint160", 0)] {
        // slot 0 = slot 1 = caller; (argument ? slot 1 : slot 0) is compared with the time.
        let found = variables_of(&format!(
            "33 5f55 33 6001 55 6001 54 600435 6029 57 50 5f54 5b 42 {op} 50"
        ));
        let numbers = found.values().filter(|ty| *ty == number).count();
        assert_eq!((found.len(), numbers), (2, expected), "{op}: {found:?}");
    }
}

#[test]
fn a_comparison_keeps_the_type_of_a_narrow_number() {
    let first = |body: &str| variables_of(body)[&0].clone();
    // uint8 and int128 arguments, as they are checked.
    let byte = "600435 80 6008 1c 60fail 57";
    let signed = "600435 80 600f 0b 81 18 60fail 57";
    for (value, ty) in [(byte, "uint8"), (signed, "int128")] {
        assert_eq!(first(&format!("{value} 5f55")), ty);
        // On either side, with zero, and as an index, whose check has no sign.
        for test in [
            "42 12",
            "42 13",
            "42 90 12",
            "5f 13",
            "5f 90 12",
            "6005 90 10",
        ] {
            assert_eq!(first(&format!("{value} 5f55 5f54 {test} 50")), ty, "{test}");
        }
        // Another size contradicts it, and an argument without a check uses the whole word.
        assert_eq!(first(&format!("{value} 5f55 5f54 6003 0b 50")), "uint256");
        assert_eq!(first(&format!("{value} 5f55 602435 5f55")), "uint256");
    }
    // An argument that is compared with a sign and not checked is an `int256`.
    assert_eq!(first("600435 80 5f 13 50 80 42 13 50 5f55"), "uint256");
}

#[test]
fn members_of_a_struct_are_behind_its_first_word() {
    let base = element("33");
    let member = |by: &str| format!("33 {base} 60{by} 01 55");
    let first = format!("42 {base} 55");
    assert_eq!(
        mapping_of(&format!("{first} {}", member("02"))),
        "mapping(address => {uint256;uint256[1];address;})"
    );
    // Too far for a struct that is declared, and an index that is not known makes it an array.
    let word = "mapping(address => uint256)";
    assert_eq!(mapping_of(&format!("{first} {}", member("40"))), word);
    let indexed = format!("33 {base} 600435 01 55");
    let members = member("01");
    assert_eq!(mapping_of(&format!("{first} {indexed} {members}")), word);
}

#[test]
fn a_hash_without_a_key_is_no_mapping() {
    // Where releases before 0.3.0 keep the elements of an array: `keccak256(slot)`.
    let area = format!("42 {0} 55 42 {0} 5f52 60205f20 55", element("33"));
    assert_eq!(mapping_of(&area), "mapping(address => uint256)");
}

#[test]
fn solc_and_code_written_by_hand_are_left_alone() {
    // The same write behind `DUP1 PUSH4 EQ PUSH1 JUMPI`.
    let code = "5f3560e01c 80 6312345678 14 6012 57 5f5ffd 5b 33 5f55 00";
    let code = hex::decode(code.replace(' ', "")).unwrap();
    assert_eq!(variables(&code)[&0], "uint256");
    assert_eq!(variables_of("33 5f55")[&0], "address");
}

#[test]
fn mappings_are_nested_to_a_limit() {
    // Each hash is the slot of the next mapping.
    let deep = |levels: usize| {
        let hash = "5f52 33602052 60405f20";
        let found = mapping_of(&format!("42 6001 {} 55", hash.repeat(levels)));
        found.matches("mapping").count()
    };
    assert_eq!(deep(3), 3);
    assert!(deep(20) < 10);
}

#[test]
fn broken_code_does_not_panic() {
    for (number, (_, code)) in rows(MATRIX).enumerate() {
        for end in (number..code.len()).step_by(397) {
            variables(&code[..end]);
        }
        for at in (number..code.len()).step_by(211) {
            let mut code = code.clone();
            code[at] = code[at].wrapping_mul(31).wrapping_add(0x55);
            variables(&code);
        }
    }
}
