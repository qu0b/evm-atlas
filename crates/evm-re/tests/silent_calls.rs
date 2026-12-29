//! Bodies of functions that call other contracts and, if the call fails, fail without its data. Vyper does so up to
//! 0.3.0, and passes the data on since 0.3.1.
//!
//! `fixtures/silent_calls/matrix.txt` holds runtimes compiled from the source next to it.

use evm_re::emit::emit_solidity_skeleton_with_code;
use evm_re::{analyze_bytecode, keccak256_hex};
use std::collections::BTreeMap;

const MATRIX: &str = include_str!("fixtures/silent_calls/matrix.txt");

const SIGNATURES: [&str; 5] = [
    "ask(address)",
    "peek(address)",
    "give(address,address,uint256)",
    "poke(address)",
    "last()",
];

fn skeleton(code: &[u8], signatures: &[&str]) -> String {
    let names = (signatures.iter())
        .map(|name| {
            let selector = keccak256_hex(name.as_bytes())[..10].to_string();
            (selector, vec![name.to_string()])
        })
        .collect();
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

fn builds() -> impl Iterator<Item = (&'static str, Vec<u8>)> {
    let rows = MATRIX.lines().filter(|line| !line.starts_with('#'));
    rows.map(|row| {
        let (version, code) = row.split_once('|').unwrap();
        (version, hex::decode(code).unwrap())
    })
}

#[test]
fn vyper_drops_the_data_of_a_failure_up_to_0_3_0() {
    for (version, code) in builds() {
        let skeleton = skeleton(&code, &SIGNATURES);
        let how = match version {
            "0.2.8" | "0.2.16" | "0.3.0" => "Silently",
            _ => "",
        };
        let ask = format!("uint256 answer0 = _ask{how}(arg0, abi.encodeWithSelector(0x18160ddd));");
        assert_eq!(
            body(&skeleton, "ask(address)"),
            format!("{ask} slot_0 = answer0;"),
            "{version}"
        );
        // Up to 0.2.16 nothing shows the type of the result.
        let peek = body(&skeleton, "peek(address)");
        assert!(peek.starts_with(&ask), "{version} {peek}");
        let give = body(&skeleton, SIGNATURES[2]);
        let call = format!(
            "uint256 answer0 = _call{how}(arg0, 0, abi.encodeWithSelector(0xa9059cbb, arg1, arg2));"
        );
        assert!(give.starts_with(&call), "{version} {give}");
        assert!(
            give.ends_with("require(answer0 != 0); slot_0 = arg2;"),
            "{version} {give}"
        );
        // Without a result, the call only gives a flag.
        assert_eq!(
            body(&skeleton, "poke(address)"),
            format!("_callContractMany{how}(arg0, 0, abi.encodeWithSelector(0x18178358), 0);"),
            "{version}"
        );
        // Only what is used is defined.
        for (name, is_there) in [
            ("Silently(", !how.is_empty()),
            ("returndatacopy(0,", how.is_empty()),
        ] {
            assert_eq!(skeleton.contains(name), is_there, "{version} {name}");
        }
    }
}

/// The body of `f(uint256)`, which looks first whether the caller has code if `checks_code`, and asks it for one
/// word then. It runs `failed` if that fails, and `short` if the answer has less than 32 bytes. Otherwise it
/// stores the word.
fn asking(op: &str, checks_code: bool, failed: &str, short: &str) -> String {
    let check = if checks_code {
        "33 3b @there 57 5f 5f fd there:"
    } else {
        ""
    };
    let ask = match op {
        "call" => "6318160ddd 5f 52 6020 5f 6004 601c 5f 33 5a f1",
        _ => "6318160ddd 5f 52 6020 5f 6004 601c 33 5a fa",
    };
    alone(&format!(
        "{check} {ask} @ok 57 {failed} ok: 6020 3d 10 15 @long 57 {short} long: 5f 51 5f 55 00"
    ))
}

/// The same for a `CALL` that gives nothing but a flag.
fn telling(failed: &str) -> String {
    alone(&format!(
        "33 3b @there 57 5f 5f fd there: 5f 5f 5f 5f 5f 33 5a f1 @ok 57 {failed} ok: 6001 5f 55 00"
    ))
}

/// The body of `f(uint256)`, which runs `code`. `@x` pushes the place of the `JUMPDEST` that is written `x:`.
fn alone(code: &str) -> String {
    let selector = &keccak256_hex(b"f(uint256)")[2..10];
    let code = format!("5f 35 60e0 1c 63{selector} 14 @start 57 5f 5f fd start: {code}");
    let mut places = BTreeMap::new();
    let mut at = 0;
    for part in code.split_whitespace() {
        at += match part.strip_suffix(':') {
            Some(name) => {
                places.insert(name, at);
                1
            }
            None if part.starts_with('@') => 2,
            None => part.len() / 2,
        };
    }
    let bytes = |part: &str| match (part.strip_prefix('@'), part.ends_with(':')) {
        (Some(name), _) => format!("60{:02x}", places[name]),
        (_, true) => "5b".to_string(),
        _ => part.to_string(),
    };
    let code: String = code.split_whitespace().map(bytes).collect();
    let code = hex::decode(code).unwrap();
    body(&skeleton(&code, &["f(uint256)"]), "f(uint256)")
}

const SILENT: &str = "5f 5f fd";
/// A `CALL` whose answer has a name.
const TOLD: &str =
    "(bool sent0, bytes memory data0) = msg.sender.call(abi.encodeWithSelector(0x18160ddd));";
const PASS_ON: &str = "3d 5f 5f 3e 3d 5f fd";

#[test]
fn only_a_failure_without_any_data_is_silent() {
    for (op, ask) in [
        (
            "call",
            "_call(msg.sender, 0, abi.encodeWithSelector(0x18160ddd))",
        ),
        (
            "staticcall",
            "_ask(msg.sender, abi.encodeWithSelector(0x18160ddd))",
        ),
    ] {
        let body = |name: &str| format!("uint256 answer0 = {name}; slot_0 = answer0;");
        assert_eq!(asking(op, false, PASS_ON, SILENT), body(ask), "{op}");
        let silent = ask.replacen('(', "Silently(", 1);
        assert_eq!(asking(op, false, SILENT, SILENT), body(&silent), "{op}");
        // What a `CALL` does then is not silent, but the body can say it. These were compiled and run against the code.
        let word = "slot_0 = abi.decode(data0, (uint256));";
        let whole = format!("require(data0.length >= 32); {word}");
        let goes_on = format!("if (sent0) {{ {whole} }}");
        let invalid = "{ assembly { invalid() } }";
        for (failed, short, told) in [
            ("6001 5f fd", SILENT, String::new()), // a byte that is zero
            ("6001 5f 52 6020 5f fd", SILENT, String::new()), // other data
            ("5f 5f f3", SILENT, goes_on.clone()), // no failure at all
            ("00", SILENT, goes_on),
            // All gas is lost.
            ("fe", SILENT, format!("if (!sent0) {invalid} {whole}")),
            // A short answer is no failure.
            (
                "6001 5f 55 5f 5f fd",
                "00",
                format!(
                    "if (!sent0) {{ slot_0 = 1; revert(); }} if (data0.length >= 32) {{ {word} }}"
                ),
            ),
            (
                SILENT,
                "00",
                format!("require(sent0); if (data0.length >= 32) {{ {word} }}"),
            ),
            (
                SILENT,
                "fe",
                format!("require(sent0); if (data0.length < 32) {invalid} {word}"),
            ),
            (SILENT, "6001 5f fd", String::new()),
            (SILENT, PASS_ON, String::new()),
            // It depends on the size of the data.
            (
                "3d 6001 57 5f 5f fd",
                SILENT,
                format!(
                    "if (!sent0) {{ require(data0.length != 0); assembly {{ invalid() }} }} {whole}"
                ),
            ),
        ] {
            let told = match told.is_empty() || op != "call" {
                true => String::new(),
                false => format!("{TOLD} {told}"),
            };
            assert_eq!(
                asking(op, false, failed, short),
                told,
                "{op} {failed} | {short}"
            );
        }
    }
}

#[test]
fn a_check_for_code_belongs_to_a_silent_call_as_well() {
    let data = "abi.encodeWithSelector(0x18160ddd)";
    for (failed, how) in [(PASS_ON, ""), (SILENT, "Silently")] {
        for (op, call) in [
            ("call", format!("_callContract{how}(msg.sender, 0, {data})")),
            (
                "staticcall",
                format!("_askContract{how}(msg.sender, {data})"),
            ),
        ] {
            let expected = format!("uint256 answer0 = {call}; slot_0 = answer0;");
            assert_eq!(asking(op, true, failed, SILENT), expected, "{op}");
        }
        let expected = format!(r#"_callContractMany{how}(msg.sender, 0, "", 0); slot_0 = 1;"#);
        assert_eq!(telling(failed), expected);
    }
    for failed in [
        "6001 5f fd",
        "6001 5f 52 6020 5f fd",
        "5f 5f f3",
        "fe",
        "3d 5f fd",
    ] {
        // If the end is one that the body can say, it looks for the code itself.
        let check = "require(msg.sender.code.length != 0);";
        let told = r#"(bool sent0, ) = msg.sender.call("");"#;
        let whole = "require(data0.length >= 32); slot_0 = abi.decode(data0, (uint256));";
        let (tells, asks) = match failed {
            "5f 5f f3" => (
                format!("{check} {told} if (sent0) {{ slot_0 = 1; }}"),
                format!("{check} {TOLD} if (sent0) {{ {whole} }}"),
            ),
            "fe" => {
                let fails = "if (!sent0) { assembly { invalid() } }";
                (
                    format!("{check} {told} {fails} slot_0 = 1;"),
                    format!("{check} {TOLD} {fails} {whole}"),
                )
            }
            _ => (String::new(), String::new()),
        };
        assert_eq!(telling(failed), tells, "{failed}");
        assert_eq!(asking("call", true, failed, SILENT), asks, "{failed}");
    }
}

/// The function that a silent call uses makes the same kind of call, and drops the data.
#[test]
fn the_functions_that_are_used_do_what_their_names_say() {
    let (_, code) = builds().next().unwrap();
    let skeleton = skeleton(&code, &SIGNATURES);
    let definition = |name: &str| {
        let start = format!("    function {name}(address target, ");
        let line = skeleton.lines().find(|line| line.starts_with(&start));
        line.unwrap_or_else(|| panic!("{name} is missing in\n{skeleton}"))
    };
    let fails = "{ revert(0, 0) } if lt(returndatasize(), 32) { revert(0, 0) }";
    let ask = definition("_askSilently");
    assert!(ask.contains("private view "), "{ask}");
    assert!(
        ask.contains(&format!(
            "if iszero(staticcall(gas(), target, add(data, 32), mload(data), 0, 32)) {fails}"
        )),
        "{ask}"
    );
    let call = definition("_callSilently");
    assert!(!call.contains(" view "), "{call}");
    assert!(
        call.contains(&format!(
            "if iszero(call(gas(), target, value, add(data, 32), mload(data), 0, 32)) {fails}"
        )),
        "{call}"
    );
    // The function for no word at all is built from two others.
    let contract = definition("_callContractManySilently");
    assert!(
        contract.contains("if iszero(extcodesize(target)) { revert(0, 0) }"),
        "{contract}"
    );
    assert!(contract.contains("return _callManySilently("), "{contract}");
    let many = definition("_callManySilently");
    assert!(
        many.contains("0, 0)) { revert(0, 0) } if lt(returndatasize(), mul(count, 32))"),
        "{many}"
    );
}

#[test]
fn broken_calls_do_not_panic() {
    for (_, code) in builds() {
        for (number, at) in (0..code.len()).step_by(23).enumerate() {
            skeleton(&code[..at], &SIGNATURES);
            let mut code = code.clone();
            code[at] = [0xf1, 0x3e, 0x3d, 0xfa, 0x57][number % 5];
            skeleton(&code, &SIGNATURES);
        }
    }
}
