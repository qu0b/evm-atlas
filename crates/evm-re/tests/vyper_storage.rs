//! Types of storage variables in code from Vyper, which reads and writes them without masks.
//!
//! `fixtures/vyper_storage/matrix.txt` holds runtimes compiled from `variables.vy` next to it.

use evm_re::{analyze_bytecode, emit::emit_solidity_skeleton_with_code};
use std::collections::BTreeMap;

const MATRIX: &str = include_str!("fixtures/vyper_storage/matrix.txt");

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

fn rows() -> impl Iterator<Item = (&'static str, Vec<u8>)> {
    (MATRIX.lines().filter(|line| !line.starts_with('#'))).map(|line| {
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
    for (compiler, code) in rows() {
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
/// PC 21 on. Every failure jumps to the last seven bytes, `fail`.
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
    // It is compared as a number with a sign.
    let is_signed = format!("6001 {0} 55 6005 {0} 54 12 50", element("33"));
    assert_eq!(mapping_of(&is_signed), "mapping(address => uint256)");
    // A lock that is set and released is no variable of the source.
    assert_eq!(
        variables_of("5f54 60fail 57 6001 5f55 5f5f55")[&0],
        "uint256"
    );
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
    for (number, (_, code)) in rows().enumerate() {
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
