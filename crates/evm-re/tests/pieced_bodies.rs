//! Bodies of functions that hash data of any size, put words together from pieces, extend signs, or divide by
//! something that may be zero.
//!
//! `fixtures/pieced_bodies/matrix.txt` holds runtimes compiled from the sources next to it.

use evm_re::emit::emit_solidity_skeleton_with_code;
use evm_re::{analyze_bytecode, keccak256_hex};
use std::collections::BTreeMap;

const MATRIX: &str = include_str!("fixtures/pieced_bodies/matrix.txt");

/// Signature, and what the body computes. The optimizer turns some sums, so there may be more than one text.
const PIECES: &[(&str, &[&str])] = &[
    (
        "domain()",
        &["return uint256(keccak256(abi.encode(7, slot_0, address(this))));"],
    ),
    (
        "order(uint256,address,uint256,bool)",
        &[
            "return uint256(keccak256(abi.encodePacked(abi.encode(arg0, arg1, arg2, arg3, mapping_slot_2[arg1]), abi.encode(slot_0, slot_1))));",
        ],
    ),
    (
        "signedDigest(bytes32,bytes32)",
        &["return uint256(keccak256(abi.encodePacked(hex\"1901\", arg0, arg1)));"],
    ),
    (
        "created(bytes32)",
        &[
            "return address(uint160(uint256(keccak256(abi.encodePacked(hex\"ff\", address(this), arg0, hex\"0000000000000000000000000000000000000000000000000000000000000003\")))));",
        ],
    ),
    (
        "narrow(uint16,address,bytes4,bytes1)",
        &["return uint256(keccak256(abi.encodePacked(arg0, arg1, arg2, arg3)));"],
    ),
    (
        "signs(int24,int8,int24)",
        &["return uint256(keccak256(abi.encodePacked(arg0, arg1, uint256(int256(arg2)))));"],
    ),
    (
        "nested(uint256,address,uint256)",
        &[
            "return uint256(keccak256(abi.encodePacked(hex\"1901\", uint256(keccak256(abi.encode(arg0, arg1, arg2))))));",
        ],
    ),
    (
        "handover(address)",
        &[
            "return _load(uint256(keccak256(abi.encode((uint256(uint160(arg0)) << 96) | 949646817))));",
        ],
    ),
    (
        "pair(uint128,uint128)",
        &["return (uint256(arg1) << 128) | uint256(arg0);"],
    ),
    (
        "marked(address)",
        &["return (uint256(uint160(arg0)) << 96) | 4660;"],
    ),
    ("stampOf()", &["return uint32(block.timestamp);"]),
    (
        "shifted(address)",
        &[
            "return uint256(uint160(arg0)) << 96;",
            "uint256 word = uint256(uint160(arg0)) << 96; assembly { mstore(0, word) return(0, 32) }",
        ],
    ),
    (
        "tickOf()",
        &[
            "return slot_1_byte_20;",
            "uint256 word = uint256(int256(slot_1_byte_20)); assembly { mstore(0, word) return(0, 32) }",
        ],
    ),
    (
        "low(uint256)",
        &[
            "return uint256(int256(int32(uint32(arg0))));",
            "return int32(uint32(arg0));",
            "uint256 word = uint256(int256(int32(uint32(arg0)))); assembly { mstore(0, word) return(0, 32) }",
        ],
    ),
    (
        "lowest(uint256)",
        &[
            "return uint256(int256(int8(uint8(arg0))));",
            "return int8(uint8(arg0));",
            "uint256 word = uint256(int256(int8(uint8(arg0)))); assembly { mstore(0, word) return(0, 32) }",
        ],
    ),
    ("ratio(uint256,uint256)", &["return _div(arg0, arg1);"]),
    ("rest(uint256)", &["return _mod(arg0, slot_0);"]),
    (
        "share(uint256,uint256)",
        &[
            "unchecked { return _div(slot_0 * arg0, slot_0 + arg1); }",
            "unchecked { return _div(slot_0 * arg0, arg1 + slot_0); }",
        ],
    ),
];

/// What is hashed has an unknown size or content, or too many words, or the operation has no expression.
const LOOKALIKES: &[&str] = &[
    "ofBytes(bytes)",
    "ofSome(uint256)",
    "ofGas(uint256,uint256)",
    "signAt(uint256,uint256)",
    "signedRatio(uint256,uint256)",
    "long(uint256)",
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
    let body = body.trim();
    body.strip_suffix('}').unwrap_or(body).trim().to_string()
}

fn signatures() -> impl Iterator<Item = &'static str> {
    PIECES.iter().map(|(signature, _)| *signature)
}

/// Where the code given to [`body_of`] starts.
const START: usize = 0x12;

fn hex_len(code: &str) -> usize {
    code.replace(' ', "").len() / 2
}

/// The body of `f(uint256,address)` whose code is `code` behind a dispatcher.
fn body_of(code: &str) -> String {
    let signature = "f(uint256,address)";
    let selector = &keccak256_hex(signature.as_bytes())[2..10];
    // PUSH0 CALLDATALOAD 224 SHR PUSH4 EQ PUSH1 0x11 JUMPI PUSH0 PUSH0 REVERT JUMPDEST
    let code = format!("5f3560e01c63{selector}146011575f5ffd5b{code}").replace(' ', "");
    body(
        &skeleton(&hex::decode(code).unwrap(), [signature]),
        signature,
    )
}

#[test]
fn words_are_computed_from_the_same_pieces() {
    let builds = builds("Pieces");
    assert_eq!(builds.len(), 9);
    for (build, code) in builds {
        let skeleton = skeleton(&code, signatures());
        for (signature, texts) in PIECES {
            let found = body(&skeleton, signature);
            assert!(
                texts.contains(&found.as_str()),
                "{build} {signature}: {found}"
            );
        }
        for helper in ["_div", "_mod"] {
            let opcode = &helper[1..];
            let line = format!(
                "function {helper}(uint256 a, uint256 b) private pure returns (uint256 result) {{ assembly {{ result := {opcode}(a, b) }} }}"
            );
            assert_eq!(skeleton.matches(&line).count(), 1, "{build}\n{skeleton}");
        }
    }
}

#[test]
fn what_no_expression_says_has_no_body() {
    let builds = builds("Lookalikes");
    assert_eq!(builds.len(), 5);
    for (build, code) in builds {
        let known = LOOKALIKES
            .iter()
            .copied()
            .chain(["ofWords(uint256,uint256)"]);
        let skeleton = skeleton(&code, known);
        for signature in LOOKALIKES {
            assert_eq!(body(&skeleton, signature), "", "{build} {signature}");
        }
        // The one without the difference.
        assert_eq!(
            body(&skeleton, "ofWords(uint256,uint256)"),
            "return uint256(keccak256(abi.encode(arg0, arg1, slot_0)));",
            "{build}"
        );
        assert!(!skeleton.contains("function _div"), "{build}\n{skeleton}");
    }
}

/// `RETURN` of the word on top of the stack.
const RETURNED: &str = "5f52 6020 5ff3";
/// The second argument without the bits that an `address` does not have. Code that uses them has no body.
const ADDRESS: &str = "6024 35 73ffffffffffffffffffffffffffffffffffffffff 16";

#[test]
fn a_known_sign_is_a_constant() {
    // 0x1280 and 0x127f in a word whose other bytes are the argument.
    for (low, word) in [("1280", "ff80"), ("127f", "007f")] {
        let high = "6004 35 6010 1b";
        let one = body_of(&format!("{high} 61{low} 17 5f 0b {RETURNED}"));
        let (sign, rest) = word.split_at(2);
        let expected = match sign {
            "ff" => format!("0x{}{rest}", "ff".repeat(31)),
            _ => u8::from_str_radix(rest, 16).unwrap().to_string(),
        };
        assert!(one.contains(&expected), "{low}: {one}");
        assert!(!one.contains("arg0"), "{low}: {one}");
    }
}

#[test]
fn a_sign_is_only_extended_where_it_is() {
    // Extending it once more changes nothing, also from a later byte, and an earlier one is another number.
    let twice = |second: &str| body_of(&format!("6004 35 6002 0b {second} 0b {RETURNED}"));
    let once = "int24(uint24(arg0))";
    for second in ["6002", "6003", "601e", "601f", "61ffff"] {
        let found = twice(second);
        assert!(found.contains(once), "{second}: {found}");
        assert_eq!(found.matches("int24(").count(), 2, "{second}: {found}");
    }
    let found = twice("6001");
    assert!(
        found.contains("int16(uint16("),
        "the sign of the lowest two bytes: {found}"
    );
    // From the last byte on there is nothing to extend, whatever the number is.
    for last in ["601f".to_string(), format!("7f{}", "ff".repeat(32))] {
        let found = body_of(&format!("6004 35 {last} 0b {RETURNED}"));
        assert!(
            found.contains("arg0") && !found.contains("int24"),
            "{last}: {found}"
        );
    }
}

#[test]
fn a_hash_shows_each_byte_that_is_hashed() {
    // The first argument at 0 and the second one at 32, hashed from `from` on.
    let hashed = |from: u8, len: u16| {
        body_of(&format!(
            "6004 35 5f 52 {ADDRESS} 6020 52 61{len:04x} 60{from:02x} 20 {RETURNED}"
        ))
    };
    let whole = hashed(0, 96);
    assert!(
        whole.contains("abi.encode(arg0, arg1, 0)"),
        "a word of memory that nothing has written: {whole}"
    );
    // The address ends at 64.
    let packed = hashed(44, 20);
    assert!(packed.contains("abi.encodePacked(arg1)"), "{packed}");
    let zeros = hashed(43, 21);
    assert!(
        zeros.contains("abi.encodePacked(hex\"00\", arg1)"),
        "{zeros}"
    );
    // One byte less than the address, at either end.
    for (from, len) in [(45, 19), (44, 19)] {
        let part = hashed(from, len);
        assert!(!part.contains("encodePacked(arg1)"), "{from} {len}: {part}");
    }
    // Two, three, and four bytes of a number with a sign in three bytes.
    for (len, expected) in [
        (
            2,
            "encodePacked(uint16(uint256(int256(int24(uint24(arg0))))))",
        ),
        (3, "encodePacked(int24(uint24(arg0)))"),
        (
            4,
            "encodePacked(uint32(uint256(int256(int24(uint24(arg0))))))",
        ),
    ] {
        let from = 32 - len;
        let code = format!("6004 35 6002 0b 5f 52 60{len:02x} 60{from:02x} 20 {RETURNED}");
        let found = body_of(&code);
        assert!(found.contains(expected), "{len}: {found}");
    }
    // The number without its first byte.
    let short = hashed(1, 31);
    assert!(
        short.is_empty() || short.contains("encodePacked(uint248(arg0))"),
        "{short}"
    );
}

#[test]
fn a_divisor_that_is_not_zero_needs_no_helper() {
    // The first argument by the constant 7, by a word with a lowest bit, and by the first argument.
    let by = |divisor: &str| body_of(&format!("{divisor} 6004 35 04 {RETURNED}"));
    let constant = by("6007");
    assert!(constant.contains("arg0 / 7"), "{constant}");
    let anything = by("6004 35 5f 54 01");
    assert!(anything.contains("_div(arg0, "), "{anything}");
    // `if (x == 0) return 1` in front of the same quotient: the answer rules zero out. The constant does not say which
    // type the result has.
    let zero = "57 6001 5f52 6020 5ff3";
    let target = START + hex_len(&format!("{ADDRESS} 80 6000 {zero}"));
    let checked = body_of(&format!(
        "{ADDRESS} 80 60{target:02x} {zero} 5b 6004 35 04 {RETURNED}"
    ));
    assert!(
        checked.contains("arg0 / uint160(arg1);") && !checked.contains("_div("),
        "{checked}"
    );
    // `a / b == 7 || b == 0`, in both orders: the one that rules zero out is found first.
    let quotient = &format!("{ADDRESS} 6004 35 04 6007 14");
    let is_zero = &format!("{ADDRESS} 15");
    for [first, second] in [[quotient, is_zero], [is_zero, quotient]] {
        let either = body_of(&format!("{first} {second} 17 {RETURNED}"));
        assert!(
            either.contains("arg1 == address(0) || ") && !either.contains("_div("),
            "{either}"
        );
    }
}

/// Code that is cut off anywhere, or has another byte somewhere, is still only followed.
#[test]
fn broken_pieces_do_not_panic() {
    let (_, code) = builds("Pieces").pop().unwrap();
    for (number, at) in (0..code.len()).step_by(41).enumerate() {
        skeleton(&code[..at], signatures());
        let mut code = code.clone();
        code[at] = [0x20, 0x0b, 0x04, 0x17, 0x53][number % 5];
        skeleton(&code, signatures());
    }
}
