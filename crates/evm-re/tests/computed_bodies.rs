//! Bodies of functions that compute what they return.
//!
//! `fixtures/computed_bodies/matrix.txt` holds runtimes compiled from the sources next to it.

use evm_re::emit::emit_solidity_skeleton_with_code;
use evm_re::{analyze_bytecode, keccak256_hex};
use std::collections::BTreeMap;

const MATRIX: &str = include_str!("fixtures/computed_bodies/matrix.txt");

/// Signature, bodies that say what the source says, and in how many of the 7 builds there is one of them.
/// The order of the operands of `+`, `*`, and `^` is up to the compiler.
const CHECKED: &[(&str, &[&str], usize)] = &[
    (
        "sum()",
        &["return slot_0 + slot_1;", "return slot_1 + slot_0;"],
        7,
    ),
    ("difference()", &["return slot_0 - slot_1;"], 7),
    (
        "product()",
        &["return slot_0 * slot_1;", "return slot_1 * slot_0;"],
        7,
    ),
    ("quotient()", &["return slot_0 / slot_1;"], 7),
    ("rest()", &["return slot_0 % slot_1;"], 7),
    ("next()", &["return slot_0 + 1;"], 7),
    ("previous()", &["return slot_0 - 1;"], 7),
    // solc 0.8.4 computes `max / 2` itself, and the optimizer drops the type once.
    ("twice()", &["return slot_0 * 2;"], 5),
    (
        "part(uint256)",
        &[
            "return (arg0 * slot_0) / 10000;",
            "return (slot_0 * arg0) / 10000;",
        ],
        7,
    ),
    (
        "share(address)",
        &[
            "return (mapping_slot_2[arg0] * slot_0) / slot_1;",
            "return (slot_0 * mapping_slot_2[arg0]) / slot_1;",
        ],
        7,
    ),
    (
        "above(uint256)",
        &[r#"require(slot_0 < arg0, "low"); return arg0 - slot_0;"#],
        7,
    ),
    (
        "isMore(uint256)",
        &[
            "return slot_1 < (arg0 + slot_0);",
            "return slot_1 < (slot_0 + arg0);",
        ],
        7,
    ),
    (
        "several(uint256)",
        &[
            "return (arg0 + slot_0, slot_1 - arg0);",
            "return (slot_0 + arg0, slot_1 - arg0);",
        ],
        7,
    ),
    (
        "wrapping(uint256)",
        &[
            "unchecked { return ((arg0 * slot_1) + slot_0) - 3; }",
            "unchecked { return (slot_0 + (arg0 * slot_1)) - 3; }",
        ],
        7,
    ),
    ("inverse(uint256)", &["return ~arg0;"], 7),
    ("mixed(uint256)", &["return slot_0 ^ arg0;"], 7),
];

/// What `x + y` or `x / y` would not do. `S` stands for the sum of the arguments in either order, and
/// ` OR ` is between two bodies that are both right.
const LOOKALIKES: &[(&str, &str)] = &[
    (
        "otherNumber(uint256,uint256)",
        "unchecked { if ((S) < arg0) { _panic(0x12); } return S; }",
    ),
    (
        "otherSum(uint256,uint256)",
        "unchecked { if ((arg0 + slot_0) < arg0) { _panic(0x11); } return S; }",
    ),
    (
        "laterUse(uint256,uint256)",
        "unchecked { if ((S) < arg0) { _panic(0x11); } require(slot_0 != 0); return S; }",
    ),
    (
        "rareUse(uint256,uint256)",
        "unchecked { if ((S) < arg0) { _panic(0x11); } if (slot_0 == 0) { return 7; } return S; }",
    ),
    (
        "otherOrder(uint256,uint256)",
        "unchecked { if (arg1 == 0) { _panic(0x12); } if ((arg0 + slot_0) < arg0) { _panic(0x11); } \
         return (arg0 + slot_0) / arg1; }",
    ),
    (
        "opposite(uint256,uint256)",
        "unchecked { if ((S) >= arg0) { _panic(0x11); } return S; }",
    ),
    (
        "noUse(uint256,uint256)",
        "unchecked { if ((S) < arg0) { _panic(0x11); } return slot_0; }",
    ),
    ("sameWays(uint256)", "return slot_0;"),
    (
        "secondUse(uint256,uint256)",
        "unchecked { if ((S) < arg0) { _panic(0x11); } return slot_0 == 0 || (S) > 5; } \
         OR return (S) > 5 || slot_0 == 0;",
    ),
    ("bothFlags(uint256)", "return arg0 < slot_0 && arg0 > 9;"),
    ("notBoth(uint256)", "return arg0 >= slot_0 || arg0 <= 9;"),
    ("narrow(uint8)", "unchecked { return uint256(arg0) * 200; }"),
    // Solidity fails if it divides by zero, and nothing says that these do not.
    (
        "otherFactor(uint256,uint256)",
        "unchecked { if (arg1 != 0 && arg1 != _div(arg0 * arg1, arg0)) { _panic(0x11); } return arg0 * arg1; } \
         OR unchecked { if (arg1 != _div(arg1 * arg0, arg0) && arg1 != 0) { _panic(0x11); } return arg1 * arg0; }",
    ),
    (
        "zeroOrQuotient(uint256,uint256)",
        "return _div(arg0, arg1);",
    ),
    (
        "strictProduct(uint256,uint256)",
        "unchecked { if (arg1 != _div(arg0 * arg1, arg0)) { _panic(0x11); } return arg0 * arg1; } \
         OR unchecked { if (arg1 != _div(arg1 * arg0, arg0)) { _panic(0x11); } return arg1 * arg0; }",
    ),
];

/// Before 0.8.0, nothing is checked but what the source checks.
const SAFE_MATH: &[(&str, &[&str])] = &[
    (
        "sum()",
        &[
            r#"unchecked { require((slot_0 + slot_1) >= slot_0, "add"); return slot_0 + slot_1; }"#,
            r#"unchecked { require((slot_1 + slot_0) >= slot_0, "add"); return slot_1 + slot_0; }"#,
        ],
    ),
    (
        "difference()",
        &[r#"unchecked { require(slot_0 >= slot_1, "sub"); return slot_0 - slot_1; }"#],
    ),
    (
        "product()",
        &[
            r#"unchecked { if (slot_0 == 0) { return 0; } require(slot_1 == ((slot_0 * slot_1) / slot_0), "mul"); return slot_0 * slot_1; }"#,
        ],
    ),
    (
        "quotient()",
        &[r#"require(slot_1 != 0, "div"); return slot_0 / slot_1;"#],
    ),
    ("wraps(uint256)", &["unchecked { return slot_0 + arg0; }"]),
];

fn rows(contract: &str) -> Vec<(&'static str, Vec<u8>)> {
    (MATRIX.lines().filter(|line| !line.starts_with('#')))
        .map(|line| line.split('|').collect::<Vec<_>>())
        .filter(|fields| fields[0] == contract)
        .map(|fields| (fields[1], hex::decode(fields[2]).expect("hex runtime")))
        .collect()
}

fn selector(signature: &str) -> String {
    keccak256_hex(signature.as_bytes())[..10].to_string()
}

fn skeleton<'a>(code: &[u8], signatures: impl Iterator<Item = &'a str>) -> String {
    let names: BTreeMap<_, _> = signatures
        .map(|signature| (selector(signature), vec![signature.to_string()]))
        .collect();
    emit_solidity_skeleton_with_code(code, &analyze_bytecode(code).0, &names, &BTreeMap::new())
}

fn body(skeleton: &str, signature: &str) -> String {
    let comment = format!("/* selector={} ", selector(signature));
    let line = skeleton.lines().find(|line| line.contains(&comment));
    let (_, body) = line.expect(signature).split_once(" */").unwrap();
    body.strip_suffix('}').unwrap().trim().to_string()
}

#[test]
fn checks_of_solc_are_left_to_solc() {
    let rows = rows("Checked");
    assert_eq!(rows.len(), 7);
    let mut found = vec![0; CHECKED.len()];
    for (compiler, code) in rows {
        let skeleton = skeleton(&code, CHECKED.iter().map(|row| row.0));
        for ((signature, forms, _), found) in CHECKED.iter().zip(&mut found) {
            let body = body(&skeleton, signature);
            // Every other body has the check in full, or no type.
            let is_right = forms.contains(&body.as_str());
            let is_explicit = body.contains("_panic(0x11)") || body.contains("assembly");
            assert!(is_right || is_explicit, "{compiler} {signature}: {body}");
            *found += usize::from(is_right);
        }
    }
    let expected: Vec<usize> = CHECKED.iter().map(|row| row.2).collect();
    assert_eq!(found, expected);
}

#[test]
fn checks_that_solc_would_make_in_another_way_are_written_out() {
    let rows = rows("Lookalikes");
    assert_eq!(rows.len(), 7);
    for (compiler, code) in rows {
        let skeleton = skeleton(&code, LOOKALIKES.iter().map(|row| row.0));
        for (signature, expected) in LOOKALIKES {
            let body = body(&skeleton, signature);
            let is_right = (expected.split(" OR "))
                .flat_map(|form| ["arg0 + arg1", "arg1 + arg0"].map(|sum| form.replace('S', sum)))
                .any(|form| form == body);
            assert!(is_right, "{compiler} {signature}: {body}");
        }
        assert_eq!(skeleton.matches("function _panic(uint256 code)").count(), 1);
    }
}

#[test]
fn nothing_is_checked_that_the_code_does_not_check() {
    let rows = rows("SafeMath");
    assert_eq!(rows.len(), 6);
    for (compiler, code) in rows {
        let skeleton = skeleton(&code, SAFE_MATH.iter().map(|row| row.0));
        for (signature, forms) in SAFE_MATH {
            let body = body(&skeleton, signature);
            assert!(
                forms.contains(&body.as_str()),
                "{compiler} {signature}: {body}"
            );
        }
        assert!(!skeleton.contains("_panic"));
    }
}

#[test]
fn code_that_is_cut_off_does_not_panic() {
    for contract in ["Checked", "Lookalikes", "SafeMath"] {
        let signatures = || {
            CHECKED
                .iter()
                .map(|row| row.0)
                .chain(LOOKALIKES.iter().map(|row| row.0))
        };
        let (_, code) = rows(contract).remove(1);
        for len in (0..code.len()).step_by(23) {
            skeleton(&code[..len], signatures());
        }
    }
}
