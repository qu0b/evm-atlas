//! Bodies of functions with arguments of any size, with numbers that have a sign, and with errors that have
//! no known name.
//!
//! `fixtures/sized_bodies/matrix.txt` holds runtimes compiled from the sources next to it.

use evm_re::emit::emit_solidity_skeleton_with_code;
use evm_re::{analyze_bytecode, keccak256_hex};
use std::collections::BTreeMap;

const MATRIX: &str = include_str!("fixtures/sized_bodies/matrix.txt");

/// Signature, and the body. The optimizer may remove what shows the type of a result.
const SIZED: &[(&str, &[&str])] = &[
    (
        "onERC721Received(address,address,uint256,bytes)",
        &[
            "return 0x150b7a02;",
            "assembly { mstore(0, 0x150b7a0200000000000000000000000000000000000000000000000000000000) return(0, 32) }",
        ],
    ),
    (
        "copied(bytes)",
        &["return 7;", "assembly { mstore(0, 7) return(0, 32) }"],
    ),
    ("text(string)", &["return slot_0;"]),
    (
        "list(uint256[])",
        &["return true;", "assembly { mstore(0, 1) return(0, 32) }"],
    ),
    ("behind(bytes,uint256,uint256[])", &["return arg1;"]),
    (
        "amountOf(string,address,bytes)",
        &["return mapping_slot_1[arg1];"],
    ),
    ("pair((uint256,address),uint256)", &["return arg1;"]),
    ("fixedList(uint256[3],address)", &["return arg1;"]),
    (
        "named((uint256,bytes,int24),uint256)",
        &["require(arg1 < slot_0); return arg1;"],
    ),
    ("pairs((uint256,address)[],uint256)", &["return arg1;"]),
    ("refused(bytes)", &["revert(\"no\");"]),
    (
        "failing(bytes)",
        &["assembly { mstore(0, shl(224, 0x0a85dc29)) revert(0, 4) }"],
    ),
    (
        "failingWith(uint256,bytes)",
        &[
            "bytes memory data = abi.encodeWithSelector(0x11223344, arg0, slot_0); assembly { revert(add(data, 32), mload(data)) }",
        ],
    ),
    ("step(int24)", &["return arg0;"]),
    (
        "wide(int24)",
        &[
            "return uint256(int256(arg0));",
            "uint256 word = uint256(int256(arg0)); assembly { mstore(0, word) return(0, 32) }",
        ],
    ),
    ("isBelow(int128,int128)", &["return arg0 < arg1;"]),
];

/// The addresses in memory are checked one by one, so the way depends on their number.
const LOOPS: &str = "people(address[],bytes)";

/// These depend on how long an argument is, or on what is in it. The last one cuts off a number.
const LOOKALIKES: &[&str] = &[
    "isSignature(bytes)",
    "notHundred(bytes)",
    "isLong(bytes)",
    "isEndless(bytes)",
    "isEmpty(bytes)",
    "hasOne(bytes)",
    "length(bytes)",
    "starts(bytes)",
    "isOdd(bytes)",
    "hasRest(bytes)",
    "isRound(bytes)",
    "hasPeople(bytes)",
    "isNarrow(bytes)",
    "hasBits(bytes)",
    "areEven(bytes,bytes)",
    "areHundred(bytes,uint256[])",
    "isCrowd(uint256[])",
    "isLater(uint256[],bytes)",
    "isKnown(bytes)",
    "isMore(bool,bytes)",
    "isLess(bytes)",
    "overwritten(bytes)",
    "bigger(bytes)",
    "second(uint256[2])",
    "isFar(bool,bytes)",
    "isOver(bytes)",
    "narrowed(int24)",
];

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

#[test]
fn a_body_is_right_for_arguments_of_any_size() {
    let builds = builds("Sized");
    assert_eq!(builds.len(), 9);
    for (build, code) in builds {
        let signatures = SIZED.iter().map(|(signature, _)| *signature);
        let skeleton = skeleton(&code, signatures.chain([LOOPS]));
        for (signature, expected) in SIZED {
            let body = body(&skeleton, signature);
            assert!(expected.contains(&&*body), "{build} {signature}: {body}");
        }
        assert_eq!(body(&skeleton, LOOPS), "", "{build}");
    }
}

#[test]
fn what_depends_on_a_size_or_on_the_content_has_no_body() {
    let builds = builds("Lookalikes");
    assert_eq!(builds.len(), 5);
    let controls = [
        "untouched(bytes)",
        "isNegative(int24)",
        "shallow(uint256,bytes,bytes)",
        "deep(uint256,bytes,bytes,bytes,bytes)",
    ];
    for (build, code) in builds {
        let skeleton = skeleton(&code, LOOKALIKES.iter().copied().chain(controls));
        for signature in LOOKALIKES {
            assert_eq!(body(&skeleton, signature), "", "{build} {signature}");
        }
        // It writes behind the data and not over something else, so its result is always the same.
        let untouched = body(&skeleton, controls[0]);
        assert!(
            ["return 0;", "return false;"].contains(&&*untouched),
            "{build}: {untouched}"
        );
        assert_eq!(body(&skeleton, controls[1]), "return arg0 < 0;", "{build}");
        let shallow = body(&skeleton, controls[2]);
        assert!(shallow.contains("(1, 2, 3, 4, arg0)"), "{build}: {shallow}");
        // Each argument without a fixed size takes two places on the stack, so solc has none for this if the
        // results are declared as well.
        let has_results = shallow.starts_with("return ");
        assert_eq!(
            body(&skeleton, controls[3]).is_empty(),
            has_results,
            "{build}"
        );
    }
}

/// With a signature that has other arguments, the code refuses calls that seem well-formed.
#[test]
fn a_wrong_signature_gives_no_body_that_ignores_the_arguments() {
    for (build, code) in builds("Sized") {
        let selector = &keccak256_hex(b"behind(bytes,uint256,uint256[])")[..10];
        let analysis = analyze_bytecode(&code).0;
        for wrong in [
            "f(uint256[],bytes)",
            "f(bytes)",
            "f(int24,bytes)",
            "f(string[])",
        ] {
            let names = BTreeMap::from([(selector.to_string(), vec![wrong.to_string()])]);
            let skeleton =
                emit_solidity_skeleton_with_code(&code, &analysis, &names, &BTreeMap::new());
            let body = body(&skeleton, "behind(bytes,uint256,uint256[])");
            assert!(!body.contains("return"), "{build} {wrong}: {body}");
        }
    }
}

#[test]
fn damaged_code_does_not_panic() {
    let (_, code) = builds("Sized").pop().unwrap();
    let signatures = || SIZED.iter().map(|(signature, _)| *signature);
    for len in (0..code.len()).step_by(127) {
        skeleton(&code[..len], signatures());
    }
    for at in (0..code.len()).step_by(97) {
        let mut code = code.clone();
        code[at] ^= 0x15;
        skeleton(&code, signatures());
    }
}
