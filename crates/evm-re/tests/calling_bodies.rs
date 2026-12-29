//! Bodies of functions that call other contracts, which may change something.
//!
//! `fixtures/calling_bodies/matrix.txt` holds runtimes compiled from the sources next to it.

use evm_re::emit::emit_solidity_skeleton_with_code;
use evm_re::{analyze_bytecode, keccak256_hex};
use std::collections::BTreeMap;

const MATRIX: &str = include_str!("fixtures/calling_bodies/matrix.txt");

/// Signature and body. Where a build has another text than others, all are listed. `CALL` and `ASK` stand for the
/// functions that make a call: solc before 0.8.10 always looks first whether the other contract has code.
const CALLS: &[(&str, &[&str])] = &[
    ("pay(address,uint256)", &["payable(arg0).transfer(arg1);"]),
    (
        "payOwner()",
        &[
            r#"require(msg.sender == slot_1, "not the owner"); payable(slot_1).transfer(address(this).balance);"#,
        ],
    ),
    (
        "trySend(address,uint256)",
        &["bool sent0 = payable(arg0).send(arg1); emit Result(sent0);"],
    ),
    (
        "raw(address,uint256)",
        &[r#"(bool sent0, ) = arg0.call{value: arg1}(""); require(sent0, "failed");"#],
    ),
    (
        "rawData(address,uint256)",
        &[
            "(bool sent0, ) = arg0.call(abi.encodeWithSelector(0xa9059cbb, slot_1, arg1)); emit Result(sent0);",
        ],
    ),
    // The decoder looks whether the answer is a `bool` since 0.8.0.
    (
        "give(address,address,uint256)",
        &[
            r#"uint256 answer0 = CALL(arg0, 0, abi.encodeWithSelector(0xa9059cbb, arg1, arg2)); require(answer0 != 0, "no transfer"); slot_0 = arg2;"#,
            r#"uint256 answer0 = CALL(arg0, 0, abi.encodeWithSelector(0xa9059cbb, arg1, arg2)); require(answer0 < 2); require(answer0 != 0, "no transfer"); slot_0 = arg2;"#,
            r#"uint256 answer0 = CALL(arg0, 0, abi.encodeWithSelector(0xa9059cbb, arg1, arg2)); require(answer0 < 2); require(answer0 != 0, "no transfer"); _store(0, arg2);"#,
        ],
    ),
    // Without a result, solc still looks for code.
    (
        "ping(address)",
        &["_callContractMany(arg0, 0, abi.encodeWithSelector(0x5c36b186), 0);"],
    ),
    (
        "pair(address,uint256)",
        &[
            "uint256[] memory answer0 = MANY(arg0, msg.value, abi.encodeWithSelector(0x645751af, arg1), 2); if (answer0[1] < answer0[0]) { return answer0[0]; } return answer0[1];",
        ],
    ),
    // The other contract may come back and change `slot_0`: the first value is kept, the second read again.
    (
        "around(address)",
        &[
            "uint256 before0 = slot_0; _callContractMany(arg0, 0, abi.encodeWithSelector(0x5c36b186), 0); emit Seen(before0, slot_0);",
            "uint256 before0 = _load(0); _callContractMany(arg0, 0, abi.encodeWithSelector(0x5c36b186), 0); emit Seen(before0, _load(0));",
        ],
    ),
    (
        "balance(address)",
        &[
            "uint256 before0 = address(this).balance; payable(arg0).transfer(1); emit Seen(before0, address(this).balance);",
        ],
    ),
    (
        "withdraw()",
        &[
            r#"(bool sent0, ) = msg.sender.call{value: mapping_slot_3[msg.sender]}(""); require(sent0); mapping_slot_3[msg.sender] = 0;"#,
            r#"(bool sent0, ) = msg.sender.call{value: _load(uint256(keccak256(abi.encode(msg.sender, 3))))}(""); require(sent0); _store(uint256(keccak256(abi.encode(msg.sender, 3))), 0);"#,
        ],
    ),
    // The other contract may read what was written before, so the order stays.
    (
        "asksAfter(address)",
        &[
            "slot_0 = 1; uint256 answer0 = ASK(arg0, abi.encodeWithSelector(0x18160ddd)); slot_2 = answer0;",
            "_store(0, 1); uint256 answer0 = ASK(arg0, abi.encodeWithSelector(0x18160ddd)); slot_2 = answer0;",
        ],
    ),
    // And it may answer something else after a call.
    (
        "asksTwice(address,address)",
        &[
            "uint256 answer0 = ASK(arg0, abi.encodeWithSelector(0x18160ddd)); _callContractMany(arg1, 0, abi.encodeWithSelector(0x5c36b186), 0); uint256 answer2 = ASK(arg0, abi.encodeWithSelector(0x18160ddd)); emit Seen(answer0, answer2);",
        ],
    ),
];

/// What these do depends on more than whether the call succeeds.
const LOOKALIKES: &[&str] = &[
    "limited(address)",
    "limitedPing(address)",
    "data(address)",
    "size(address)",
    "one(address)",
    "part(address)",
    "first(address,address)",
    "returns_(address)",
    "delegates(address)",
];

const EVENTS: &[&str] = &["Seen(uint256,uint256)", "Result(bool)", "Data(bytes)"];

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
    let events = (EVENTS.iter())
        .map(|event| (keccak256_hex(event.as_bytes()), vec![event.to_string()]))
        .collect();
    let analysis = analyze_bytecode(code).0;
    emit_solidity_skeleton_with_code(code, &analysis, &names, &events)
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
    CALLS.iter().map(|(signature, _)| *signature)
}

#[test]
fn calls_are_made_where_the_code_makes_them() {
    let builds = builds("Calls");
    assert_eq!(builds.len(), 9);
    for (build, code) in builds {
        let skeleton = skeleton(&code, signatures());
        // Since 0.8.10, an answer of the right size shows that there is code.
        let checks_code = !build.starts_with("0.8.28");
        let [call, many, ask] = match checks_code {
            true => ["_callContract(", "_callContractMany(", "_askContract("],
            false => ["_call(", "_callMany(", "_ask("],
        };
        for (signature, texts) in CALLS {
            let found = body(&skeleton, signature);
            let mut texts = texts.iter().map(|text| {
                let text = text.replace(" CALL(", &format!(" {call}"));
                let text = text.replace(" MANY(", &format!(" {many}"));
                text.replace(" ASK(", &format!(" {ask}"))
            });
            assert!(
                texts.any(|text| text == found),
                "{build} {signature}: {found}"
            );
        }
        // Each function that a body needs is there once, and no other.
        for helper in [
            "_ask",
            "_askMany",
            "_askContract",
            "_askContractMany",
            "_call",
            "_callMany",
            "_callContract",
            "_callContractMany",
        ] {
            let declared = skeleton.matches(&format!("function {helper}(")).count();
            let used = skeleton.matches(&format!(" {helper}(")).count() > declared;
            assert_eq!(declared, usize::from(used), "{build} {helper}");
        }
    }
}

#[test]
fn what_depends_on_more_than_the_flag_has_no_body() {
    let builds = builds("Lookalikes");
    assert_eq!(builds.len(), 5);
    for (build, code) in builds {
        let others = ["plain(address)", "empty(address)", "maybe(address)"];
        let skeleton = skeleton(&code, LOOKALIKES.iter().copied().chain(others));
        for signature in LOOKALIKES {
            assert_eq!(body(&skeleton, signature), "", "{build} {signature}");
        }
        // The one without the difference.
        let plain = r#"(bool sent0, ) = arg0.call(""); require(sent0);"#;
        assert_eq!(body(&skeleton, "plain(address)"), plain, "{build}");
        // Those that ask whether there is an answer at all.
        let start = r#"(bool sent0, bytes memory data0) = arg0.call("");"#;
        let empty = format!("{start} if (data0.length == 0) {{ slot_0 = 1; }}");
        assert_eq!(body(&skeleton, "empty(address)"), empty, "{build}");
        let check = if build.starts_with("0.8") {
            "require(abi.decode(data0, (uint256)) < 2); "
        } else {
            ""
        };
        let maybe = format!(
            "{start} require(sent0); if (data0.length != 0) {{ require(data0.length >= 32); \
             {check}require(abi.decode(data0, (uint256)) != 0); }}"
        );
        assert_eq!(body(&skeleton, "maybe(address)"), maybe, "{build}");
    }
}

/// Runs `code` as the only function `f(uint256,uint256)`, and gives its body. `@x` pushes the place of the
/// `JUMPDEST` that is written `x:`.
fn alone(code: &str) -> String {
    let selector = keccak256_hex(b"f(uint256,uint256)")[2..10].to_string();
    let code = format!(
        "5f 35 60e0 1c 63{selector} 14 @start 57 5f 5f fd start: {}",
        code
    );
    let mut places = BTreeMap::new();
    let mut at = 0;
    for part in code.split_whitespace() {
        if let Some(name) = part.strip_suffix(':') {
            assert!(places.insert(name, at).is_none(), "{name}");
        }
        at += match (part.strip_prefix('@'), part.strip_suffix(':')) {
            (Some(_), _) => 3,
            (_, Some(_)) => 1,
            _ => part.len() / 2,
        };
    }
    let bytes = |part: &str| match (part.strip_prefix('@'), part.strip_suffix(':')) {
        (Some(name), _) => format!("61{:04x}", places[name]),
        (_, Some(_)) => "5b".to_string(),
        _ => part.to_string(),
    };
    let code: String = code.split_whitespace().map(bytes).collect();
    body(
        &skeleton(&hex::decode(code).unwrap(), ["f(uint256,uint256)"]),
        "f(uint256,uint256)",
    )
}

/// Calls whoever called, without a value and without data, and leaves the flag on the stack.
const CALL: &str = "5f 5f 5f 5f 5f 33 5a f1";
/// Fails with all that the call returned.
const PASS_ON: &str = "3d 5f 5f 3e 3d 5f fd";

/// A failure is only passed on if nothing but the `REVERT` with all of the data comes behind it.
#[test]
fn a_failure_is_passed_on_with_all_of_its_data() {
    let with = |fail: &str| alone(&format!("{CALL} @ok 57 {fail} ok: 00"));
    let passed_on = r#"_callMany(msg.sender, 0, "", 0);"#;
    assert_eq!(with(PASS_ON), passed_on);
    assert_eq!(with("3d 5f 6080 3e 3d 6080 fd"), passed_on);
    let refused = r#"(bool sent0, ) = msg.sender.call(""); require(sent0);"#;
    assert_eq!(with("5f 5f fd"), refused);
    for other in [
        "3d 5f 5f 3e 6020 5f fd",                 // 32 bytes of it
        "3d 5f 5f 3e 3d 6001 fd",                 // from another place
        "3d 5f fd",                               // as many bytes, but others
        "3d 5f 5f 3e 5f 5f 52 3d 5f fd",          // changed before
        "6001 3d 03 6001 5f 3e 6001 3d 03 5f fd", // without the first byte
    ] {
        assert_eq!(with(other), "", "{other}");
    }
}

/// Something else than the flag can decide whether the function fails with the data of the call.
#[test]
fn a_failure_that_the_flag_does_not_cause_is_written_where_it_is() {
    let found = alone(&format!("{CALL} 50 6004 35 @ok 57 {PASS_ON} ok: 00"));
    let start = r#"(bool sent0, ) = msg.sender.call(""); if (arg0 == 0) { "#;
    let fails = "assembly { returndatacopy(0, 0, returndatasize()) revert(0, returndatasize()) } }";
    assert_eq!(found, format!("{start}{fails}"));
    // The other way around, where it looks even more like a failed call.
    let found = alone(&format!("{CALL} 50 6004 35 15 @ok 57 {PASS_ON} ok: 00"));
    let start = start.replace("arg0 == 0", "arg0 != 0");
    assert_eq!(found, format!("{start}{fails}"));
}

/// The gas that `send` gives depends on the value, and no data comes with it.
#[test]
fn only_a_transfer_gives_a_stipend() {
    let sent = "bool sent0 = payable(msg.sender).send(arg0);";
    let send = |len: &str| {
        alone(&format!(
            "5f 5f {len} 5f 6004 35 33 6004 35 15 6108fc 02 f1 50 00"
        ))
    };
    assert_eq!(send("5f"), sent);
    assert_eq!(send("6004"), "");
    // gas = arg0 != 0 ? <some> : <none>
    let jump = |some: &str, none: &str| {
        let call = "5f 5f 5f 5f 6004 35 33 86 f1 50 00";
        alone(&format!(
            "6004 35 @some 57 {none} @call 56 some: {some} call: {call}"
        ))
    };
    assert_eq!(jump("5f", "6108fc"), sent);
    assert_eq!(jump("6108fc", "5f"), "");
    assert_eq!(jump("6108fc", "6108fc"), "");
}

/// A size that only matters behind another check is found, although that check alone changes nothing.
#[test]
fn a_size_behind_two_checks_is_found() {
    // if (returndatasize() > 1000 && returndatasize() == <size>) sstore(1, 7)
    let checked = |size: &str| {
        alone(&format!(
            "{CALL} 50 6103e8 3d 11 @large 57 00 large: 61{size} 3d 14 @this 57 00 this: 6007 6001 55 00"
        ))
    };
    assert_eq!(checked("05dc"), "");
    // Without the second check, every size does the same. Nobody looks behind the first one, so there is no body either.
    let plain = format!("{CALL} 50 6103e8 3d 11 @large 57 00 large: 00");
    assert_eq!(alone(&plain), "");
    // A check that is the same for every size is none.
    for check in [
        "6103e8 3d 10 15 50",
        "3d 610100 01 3d 10 @large 57 00 large:",
        "63ffffffff 3d 11 @large 57 00 large:",
    ] {
        let body = alone(&format!("{CALL} 50 {check} 00"));
        assert_eq!(body, r#"(bool sent0, ) = msg.sender.call("");"#, "{check}");
    }
}

/// Code that is cut off anywhere, or has another byte somewhere, is still only followed.
#[test]
fn broken_calls_do_not_panic() {
    for contract in ["Calls", "Lookalikes"] {
        let (_, code) = builds(contract).pop().unwrap();
        for (number, at) in (0..code.len()).step_by(199).enumerate() {
            skeleton(&code[..at], signatures());
            let mut code = code.clone();
            code[at] = [0xf1, 0x3e, 0x3d, 0xfa, 0x57][number % 5];
            skeleton(&code, signatures());
        }
    }
}
