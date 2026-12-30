//! Bodies of functions that ask other contracts.
//!
//! `fixtures/asked_bodies/matrix.txt` holds runtimes compiled from the sources next to it.

use evm_re::emit::emit_solidity_skeleton_with_code;
use evm_re::{analyze_bytecode, keccak256_hex};
use std::collections::BTreeMap;

const MATRIX: &str = include_str!("fixtures/asked_bodies/matrix.txt");

/// Signature, and the body without the checks of types that solc makes since 0.8.0. `ASK` stands for the
/// function that asks, which checks for code before 0.8.10 and if nothing is returned.
const CALLS: &[(&str, &str)] = &[
    (
        "number()",
        r#"uint256 answer0 = ASK(slot_0, abi.encodeWithSignature("number()")); return answer0;"#,
    ),
    (
        "numberOf(address)",
        r#"uint256 answer0 = ASK(arg0, abi.encodeWithSignature("number()")); return answer0;"#,
    ),
    (
        "listed(address)",
        r#"uint256 answer0 = ASK(mapping_slot_2[arg0], abi.encodeWithSignature("number()")); return answer0;"#,
    ),
    (
        "person()",
        r#"uint256 answer0 = ASK(slot_0, abi.encodeWithSignature("person()")); return address(uint160(answer0));"#,
    ),
    (
        "flag(address)",
        r#"uint256 answer0 = ASK(slot_0, abi.encodeWithSignature("flag(address)", arg0)); return answer0 != 0;"#,
    ),
    (
        "small()",
        r#"uint256 answer0 = ASK(slot_0, abi.encodeWithSignature("small()")); return uint8(answer0);"#,
    ),
    (
        "mine()",
        r#"uint256 answer0 = ASK(slot_0, abi.encodeWithSignature("flag(address)", msg.sender)); return answer0 != 0;"#,
    ),
    (
        "second()",
        "uint256[] memory answer0 = ASKMany(slot_0, abi.encodeWithSelector(0x54204ad4), 3); return uint112(answer0[1]);",
    ),
    (
        "last()",
        "uint256[] memory answer0 = ASKMany(slot_0, abi.encodeWithSelector(0xe5f38a58), 7); return answer0[6];",
    ),
    (
        "chained()",
        r#"uint256 answer0 = ASK(slot_0, abi.encodeWithSignature("person()")); uint256 answer1 = ASK(address(uint160(answer0)), abi.encodeWithSignature("number()")); return answer1;"#,
    ),
    (
        "sum(uint256,uint256)",
        "uint256 answer0 = ASK(slot_0, abi.encodeWithSelector(0x9450268b, arg0, 7, arg1)); return answer0;",
    ),
    (
        "required(address)",
        r#"uint256 answer0 = ASK(slot_0, abi.encodeWithSignature("flag(address)", arg0)); require(answer0 != 0, "no"); return slot_1;"#,
    ),
    (
        "either(address)",
        r#"if (slot_1 > 5) { uint256 answer0 = ASK(slot_0, abi.encodeWithSignature("number()")); return answer0; } uint256 answer0 = ASK(arg0, abi.encodeWithSignature("number()")); return answer0;"#,
    ),
    (
        "twice()",
        // The second time, the contract certainly has code.
        r#"uint256 answer0 = ASK(slot_0, abi.encodeWithSignature("number()")); if (answer0 < 9) { return true; } uint256 answer1 = _ask(slot_0, abi.encodeWithSignature("number()")); return answer1 > 90;"#,
    ),
    (
        "checked(uint256)",
        "_askContractMany(slot_0, abi.encodeWithSelector(0x5f72f450, arg0), 0); return slot_1;",
    ),
];

/// These do something else if the call fails, returns too little, or returns more than one word, or they ask
/// something else about the code or limit the gas.
const LOOKALIKES: &[&str] = &[
    "caught(address)",
    "ownError(address)",
    "limited(address)",
    "ignored(address)",
    "anySize(address)",
    "otherSize(address)",
    "exactSize(address)",
    "size(address)",
    "halfError(address)",
    "changedError(address)",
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

fn skeleton(code: &[u8], signatures: &[&str]) -> String {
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
    body.trim().trim_end_matches('}').trim().to_string()
}

/// `body` without `require(answer0 < 2);` and `require(answer0 == uint8(answer0));`, and their number.
fn without_type_checks(body: &str) -> (String, usize) {
    let is_check = |statement: &&str| {
        let is_flag = statement.starts_with("require(answer") && statement.ends_with(" < 2)");
        let sides = (statement.strip_prefix("require(")).and_then(|rest| rest.split_once(" == "));
        let is_clean = sides.is_some_and(|(left, right)| {
            let right = right.strip_suffix(')').unwrap_or(right);
            left.contains(&format!("({right})")) || right.contains(&format!("({left})"))
        });
        is_flag || is_clean
    };
    let statements: Vec<&str> = body.split("; ").collect();
    let kept = statements.iter().filter(|statement| !is_check(statement));
    let kept = kept.copied().collect::<Vec<_>>();
    (kept.join("; "), statements.len() - kept.len())
}

#[test]
fn calls_are_made_as_the_code_makes_them() {
    let builds = builds("Calls");
    assert_eq!(builds.len(), 9);
    let signatures: Vec<&str> = CALLS.iter().map(|(signature, _)| *signature).collect();
    for (build, code) in builds {
        let skeleton = skeleton(&code, &signatures);
        let checks_code = !build.starts_with("0.8.28");
        let ask = if checks_code { "_askContract" } else { "_ask" };
        for (signature, expected) in CALLS {
            let found = body(&skeleton, signature);
            let (rest, checks) = without_type_checks(&found);
            // solc 0.8.28 forgets the type of the mapping with via-IR.
            let rest = rest.replace(
                "address(uint160(_load(uint256(keccak256(abi.encode(arg0, 2))))))",
                "mapping_slot_2[arg0]",
            );
            let expected = expected.replace("ASK", ask);
            assert_eq!(rest, expected, "{build} {signature}");
            let is_narrow = found.contains("uint160(")
                || found.contains("uint112(")
                || found.contains("uint8(")
                || found.contains("answer0 != 0");
            let is_checked = build.starts_with("0.8") && is_narrow && !found.contains("_load(");
            assert_eq!(checks > 0, is_checked, "{build} {signature}: {found}");
        }
        for name in ["_ask", "_askMany", "_askContract", "_askContractMany"] {
            let is_declared = skeleton.contains(&format!("function {name}("));
            assert_eq!(
                is_declared,
                skeleton.contains(&format!("{name}(")),
                "{name}"
            );
        }
    }
}

#[test]
fn calls_that_are_treated_in_another_way_have_no_body() {
    let builds = builds("Lookalikes");
    assert_eq!(builds.len(), 3);
    let mut signatures = LOOKALIKES.to_vec();
    signatures.extend(["same(address)", "emptyError(address)"]);
    signatures.extend(["codeOfAnother(address,address)", "codeIsRefused(address)"]);
    // The contract at address 1 is known. Nobody has to look at the size of its answer.
    let recovered = "recovered(bytes32,uint8,bytes32,bytes32)";
    signatures.push(recovered);
    for (build, code) in builds {
        let skeleton = skeleton(&code, &signatures);
        for signature in LOOKALIKES {
            assert_eq!(body(&skeleton, signature), "", "{build} {signature}");
        }
        assert_eq!(
            body(&skeleton, recovered),
            "return ecrecover(arg0, arg1, arg2, arg3);",
            "{build}"
        );
        // This one fails without data if the call fails, and has a function that does so, too.
        assert!(
            body(&skeleton, "emptyError(address)").contains("= _askSilently(arg0, "),
            "{build}"
        );
        // Looking for the code of an account belongs to a call only if it is the account that is called, and has to have
        // code. Otherwise it is a check of its own.
        let answer =
            "uint256 answer0 = _ask(arg0, abi.encodeWithSelector(0x8381f58a)); return answer0;";
        for (signature, check) in [
            ("codeOfAnother(address,address)", "arg1.code.length != 0"),
            ("codeIsRefused(address)", "arg0.code.length == 0"),
        ] {
            let told = format!("require({check}); {answer}");
            assert_eq!(body(&skeleton, signature), told, "{build} {signature}");
        }
        // The same assembly without the difference.
        assert!(
            body(&skeleton, "same(address)").contains("= _ask(arg0, "),
            "{build}"
        );
    }
}

/// A `view` function can give another answer the second time, although nothing has changed: reading a slot costs less
/// then, and it sees how much gas is left.
#[test]
fn the_same_question_is_asked_each_time() {
    let builds = builds("Again");
    assert_eq!(builds.len(), 8);
    let signatures = ["buy(uint256)", "steady()", "kept(uint256)", "price()"];
    for (build, code) in builds {
        let skeleton = skeleton(&code, &signatures);
        let ask = r#"(slot_0, abi.encodeWithSignature("price()")); "#;
        let first = match build.starts_with("0.8.28") {
            true => format!("uint256 answer0 = _ask{ask}"),
            false => format!("uint256 answer0 = _askContract{ask}"),
        };
        let second = format!("uint256 answer1 = _ask{ask}");
        assert_eq!(
            body(&skeleton, "buy(uint256)"),
            format!("{first}if (arg0 >= answer0) {{ {second}slot_1 = answer1; }}"),
            "{build}"
        );
        assert_eq!(
            body(&skeleton, "kept(uint256)"),
            format!("{first}if (arg0 >= answer0) {{ slot_1 = answer0; }}"),
            "{build}"
        );
        let steady = body(&skeleton, "steady()");
        let checks = [("answer0", "answer1"), ("answer1", "answer0")].map(|(a, b)| {
            format!(r#"{first}{second}require({a} == {b}, "changed"); return slot_1;"#)
        });
        assert!(checks.contains(&steady), "{build}: {steady}");
    }
}

/// `block.coinbase` is an `address payable`. Without a conversion, solc refuses the number of it, and with that the
/// whole skeleton.
#[test]
fn the_producer_of_the_block_is_converted_before_it_is_a_number() {
    for (build, code) in builds("Again") {
        let skeleton = skeleton(&code, &["producer(uint256)"]);
        assert_eq!(
            body(&skeleton, "producer(uint256)"),
            "return uint160(address(block.coinbase)) ^ arg0;",
            "{build}"
        );
    }
}

/// Code that is cut off anywhere, or has another byte somewhere, is still only followed.
#[test]
fn broken_calls_do_not_panic() {
    let (_, code) = builds("Calls").pop().unwrap();
    let signatures: Vec<&str> = CALLS.iter().map(|(signature, _)| *signature).collect();
    for (number, at) in (0..code.len()).step_by(131).enumerate() {
        skeleton(&code[..at], &signatures);
        let mut code = code.clone();
        code[at] = [0xfa, 0x3e, 0x3d, 0xff][number % 4];
        skeleton(&code, &signatures);
    }
}
