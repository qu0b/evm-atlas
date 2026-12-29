//! Bodies of functions that read storage at computed places, ask the chain about a word, or fail with
//! `INVALID`.
//!
//! `fixtures/placed_bodies/matrix.txt` holds runtimes compiled from the sources next to it.

use evm_re::emit::emit_solidity_skeleton_with_code;
use evm_re::{analyze_bytecode, keccak256_hex};
use std::collections::BTreeMap;

const MATRIX: &str = include_str!("fixtures/placed_bodies/matrix.txt");

/// Signature, and what the body returns. `FAIL(n)` stands for the check of solc, which is `INVALID` before
/// 0.8.0 and this panic since then. The optimizer turns some sums, so there may be more than one text.
const PLACES: &[(&str, &[&str])] = &[
    (
        "personAt(uint256)",
        &[
            "unchecked { if (arg0 >= _load(0)) { FAIL(0x32) } return address(uint160(_load(arg0 + uint256(keccak256(abi.encode(0)))))); }",
        ],
    ),
    (
        "numberAt(uint256)",
        &[
            "unchecked { if (arg0 >= _load(1)) { FAIL(0x32) } return _load(uint256(keccak256(abi.encode(1))) + arg0); }",
        ],
    ),
    (
        "fiveAt(uint256)",
        &["unchecked { if (arg0 >= 5) { FAIL(0x32) } return _load(arg0 + 2); }"],
    ),
    (
        "pairAt(uint256)",
        &[
            "unchecked { if (arg0 >= _load(7)) { FAIL(0x32) } return (_load(uint256(keccak256(abi.encode(7))) + (arg0 * 2)), address(uint160(_load((uint256(keccak256(abi.encode(7))) + (arg0 * 2)) + 1)))); }",
        ],
    ),
    (
        "listed(address,uint256)",
        &[
            "unchecked { if (arg1 >= _load(uint256(keccak256(abi.encode(arg0, 8))))) { FAIL(0x32) } return _load(arg1 + uint256(keccak256(abi.encode(uint256(keccak256(abi.encode(arg0, 8))))))); }",
        ],
    ),
    (
        "through(uint256)",
        &[
            "unchecked { if (arg0 >= _load(1)) { FAIL(0x32) } return _load(uint256(keccak256(abi.encode(_load(uint256(keccak256(abi.encode(1))) + arg0), 10)))); }",
            "unchecked { if (arg0 >= _load(1)) { FAIL(0x32) } return mapping_slot_a[_load(uint256(keccak256(abi.encode(1))) + arg0)]; }",
        ],
    ),
    (
        "first()",
        &["if (_load(1) == 0) { FAIL(0x32) } return _load(uint256(keccak256(abi.encode(1))));"],
    ),
    ("anywhere(uint256)", &["return _load(arg0);"]),
    (
        "behind(uint256,uint256)",
        &[
            "unchecked { return _load(arg0 + arg1); }",
            "unchecked { return _load(arg1 + arg0); }",
        ],
    ),
    (
        "asserted(uint256)",
        &["if (arg0 >= slot_9) { FAIL(0x1) } return arg0;"],
    ),
    (
        "neither(uint256)",
        &["require(arg0 != 7); if (slot_9 < arg0) { assembly { invalid() } } return arg0;"],
    ),
    ("balanceOf(address)", &["return arg0.balance;"]),
    (
        "balanceOfWord(uint256)",
        &["return address(uint160(arg0)).balance;"],
    ),
    ("mine()", &["return address(this).balance;"]),
    ("isRich(address)", &["return arg0.balance >= slot_9;"]),
    (
        "balanceOfPerson()",
        &[
            "if (_load(0) == 0) { FAIL(0x32) } return address(uint160(_load(uint256(keccak256(abi.encode(0)))))).balance;",
        ],
    ),
    ("codeOf(address)", &["return uint256(arg0.codehash);"]),
    ("blockAt(uint256)", &["return uint256(blockhash(arg0));"]),
    ("origin()", &["return tx.origin;"]),
    ("price()", &["return tx.gasprice;"]),
    ("miner()", &["return address(block.coinbase);"]),
    ("gasLimit()", &["return block.gaslimit;"]),
];

/// Its sum has a check of solc's since 0.8.0, which is left to it.
const CHECKED: &str = "behindChecked(uint256,uint256)";

/// An element of an array of `uint8`, which is a part of a word that depends on the argument. With `via-ir`
/// the code moves it by a number of bits that is not known.
const SMALL: (&str, &str) = (
    "smallAt(uint256)",
    "unchecked { if (arg0 >= _load(0)) { _panic(0x32); } return uint8(_div(_load((arg0 / 32) + uint256(keccak256(abi.encode(0)))), uint256(256) ** (arg0 % 32))); }",
);

/// These ask for something that has no name in every release of solc 0.8 or that is not the same twice.
const LOOKALIKES: &[&str] = &["baseFee()", "random()", "transient(uint256)", "gasBefore()"];

/// Builds of `contract`: the compiler and its settings, and the runtime.
fn builds(contract: &str) -> Vec<(&'static str, Vec<u8>)> {
    let rows = MATRIX.lines().filter(|line| !line.starts_with('#'));
    rows.filter_map(|line| {
        let (name, rest) = line.split_once('|')?;
        let (build, code) = rest.split_once('|')?;
        (name == contract).then(|| (build, hex::decode(code).unwrap()))
    })
    .collect()
}

fn skeleton<'a>(code: &[u8], signatures: impl IntoIterator<Item = &'a str>) -> String {
    let mut names: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for signature in signatures {
        let selector = keccak256_hex(signature.as_bytes())[..10].to_string();
        names.insert(selector, vec![signature.to_string()]);
    }
    let analysis = analyze_bytecode(code).0;
    emit_solidity_skeleton_with_code(code, &analysis, &names, &BTreeMap::new())
}

/// The body of the function with this signature.
fn body(skeleton: &str, signature: &str) -> String {
    let selector = format!("selector={} ", &keccak256_hex(signature.as_bytes())[..10]);
    let line = skeleton.lines().find(|line| line.contains(&selector));
    let line = line.unwrap_or_else(|| panic!("{signature} is missing in\n{skeleton}"));
    let (_, body) = line.split_once("*/").unwrap();
    let body = body.trim().trim_start_matches('{');
    body.strip_suffix('}').unwrap_or(body).trim().to_string()
}

fn signatures() -> impl Iterator<Item = &'static str> {
    PLACES.iter().map(|(signature, _)| *signature)
}

#[test]
fn places_are_computed_as_the_code_computes_them() {
    let builds = builds("Places");
    assert_eq!(builds.len(), 9);
    for (build, code) in builds {
        let skeleton = skeleton(&code, signatures().chain([CHECKED]));
        let is_new = build.starts_with("0.8");
        let expected = |text: &str| {
            let (Some(start), true) = (text.find("FAIL("), text.contains("FAIL(")) else {
                return text.to_string();
            };
            let end = start + text[start..].find(')').unwrap() + 1;
            let failure = match is_new {
                true => format!("_panic{};", &text[start + 4..end]),
                false => "assembly { invalid() }".to_string(),
            };
            format!("{}{failure}{}", &text[..start], &text[end..])
        };
        for (signature, texts) in PLACES {
            let found = body(&skeleton, signature);
            let texts: Vec<String> = texts.iter().map(|text| expected(text)).collect();
            assert!(texts.contains(&found), "{build} {signature}: {found}");
        }
        // The same sum as in `behind`, and only here does it fail if it is too large.
        let checked = body(&skeleton, CHECKED);
        assert_eq!(checked.contains("unchecked"), !is_new, "{build}: {checked}");
        assert!(checked.contains(" + "), "{build}: {checked}");
    }
}

#[test]
fn what_no_expression_says_has_no_body() {
    let builds = builds("Lookalikes");
    assert_eq!(builds.len(), 3);
    for (build, code) in builds {
        let known =
            (LOOKALIKES.iter().copied()).chain(["numberAt(uint256)", "sizeOf(address)", SMALL.0]);
        let skeleton = skeleton(&code, known);
        for signature in LOOKALIKES {
            assert_eq!(body(&skeleton, signature), "", "{build} {signature}");
        }
        let small = if build.contains("via-ir") {
            ""
        } else {
            SMALL.1
        };
        assert_eq!(body(&skeleton, SMALL.0), small, "{build}");
        // The size of the code of an account can be said.
        let size = body(&skeleton, "sizeOf(address)");
        assert_eq!(size, "return arg0.code.length;", "{build}");
        // The one without the difference.
        assert!(
            body(&skeleton, "numberAt(uint256)").contains("return _load("),
            "{build}"
        );
    }
}

/// With a wrong signature, the code may refuse all calls that seem well-formed. So a call that only fails
/// says nothing about a function whose signature is not known.
#[test]
fn a_failure_only_counts_if_the_signature_is_known() {
    // Compares the selector with `asserted(uint256)`, and then fails.
    let selector = keccak256_hex(b"asserted(uint256)")[2..10].to_string();
    for (failure, text) in [("fe", "assembly { invalid() }"), ("5f5ffd", "revert();")] {
        // PUSH0 CALLDATALOAD 224 SHR PUSH4 EQ PUSH1 0x11 JUMPI PUSH0 PUSH0 REVERT JUMPDEST
        let code = format!("5f3560e01c63{selector}146011575f5ffd5b{failure}");
        let code = hex::decode(code).unwrap();
        let known = skeleton(&code, ["asserted(uint256)"]);
        assert_eq!(body(&known, "asserted(uint256)"), text, "{failure}");
        let unknown = skeleton(&code, []);
        assert_eq!(body(&unknown, "asserted(uint256)"), "", "{failure}");
    }
}

/// Code that is cut off anywhere, or has another byte somewhere, is still only followed.
#[test]
fn broken_places_do_not_panic() {
    let (_, code) = builds("Places").pop().unwrap();
    for (number, at) in (0..code.len()).step_by(67).enumerate() {
        skeleton(&code[..at], signatures());
        let mut code = code.clone();
        code[at] = [0x31, 0x40, 0xfe, 0x47, 0x01][number % 5];
        skeleton(&code, signatures());
    }
}
