//! Bodies of functions that write to storage and emit events.
//!
//! `fixtures/writing_bodies/matrix.txt` holds runtimes compiled from the sources next to it.

use evm_re::emit::emit_solidity_skeleton_with_code;
use evm_re::{analyze_bytecode, keccak256_hex};
use std::collections::BTreeMap;

const MATRIX: &str = include_str!("fixtures/writing_bodies/matrix.txt");

/// Signature, and what the body does. `FAIL(n)` stands for the check of solc, which is `INVALID` before 0.8.0
/// and this panic since then. The optimizer turns some sums, so there may be more than one text.
const WRITES: &[(&str, &[&str])] = &[
    ("setCount(uint256)", &["slot_2 = arg0;"]),
    (
        "pause()",
        &[r#"require(msg.sender == slot_0, "not the owner"); slot_1_byte_20 = true;"#],
    ),
    ("clear()", &["slot_1 = address(0); slot_2 = 0;"]),
    (
        "setBoth(address,bool)",
        &["slot_1 = arg0; slot_1_byte_20 = arg1;"],
    ),
    (
        "setNarrow(int64,bytes4)",
        &["slot_6 = arg0; slot_6_byte_8 = arg1;"],
    ),
    // The old value is needed after the write.
    (
        "changeOwner(address)",
        &["address before0 = slot_0; slot_0 = arg0; emit OwnerChanged(before0, arg0);"],
    ),
    (
        "exchange()",
        &[
            "uint256 before0 = mapping_slot_3[msg.sender]; mapping_slot_3[msg.sender] = slot_2; slot_2 = before0;",
        ],
    ),
    (
        "either(uint256)",
        &[
            "if (arg0 > 5) { slot_2 = arg0; } else { emit Plain(arg0, msg.sender, slot_1_byte_20); }",
        ],
    ),
    // Both slots may be the same one, so the first is read again.
    (
        "anywhere(uint256,uint256)",
        &["_store(arg0, 1); _store(arg1, 2); return _load(arg0);"],
    ),
    ("around(uint256)", &["_store(arg0, 7); return slot_2;"]),
    // An event with a text, and two without a declaration.
    (
        "say()",
        &[
            "_log1(abi.encode(32, 5, 0x68656c6c6f000000000000000000000000000000000000000000000000000000), 0x5ac0919f1b41505333556b99846ff7ae803c70a805340929c8325e9da81f1c2d);",
        ],
    ),
    (
        "secret(uint256)",
        &[r#"_log2(abi.encode(arg0), 4660, uint160(msg.sender)); _log0("");"#],
    ),
    (
        "setAt(uint256,uint256)",
        &[
            "unchecked { if (arg0 >= _load(5)) { FAIL(0x32) } _store(arg0 + uint256(keccak256(abi.encode(5))), arg1); }",
        ],
    ),
];

/// What solc checks for an overflow since 0.8.0: statements that each body has, in this order.
const CHECKED: &[(&str, &[&str])] = &[
    (
        "next()",
        &[
            "uint256 before0 = slot_2; ",
            "slot_2 = slot_2 + 1; ",
            "return before0;",
        ],
    ),
    (
        "move(address,uint256)",
        &[
            r#"require(mapping_slot_3[msg.sender] >= arg1, "too much"); "#,
            "mapping_slot_3[msg.sender] = mapping_slot_3[msg.sender] - arg1; ",
            "mapping_slot_3[arg0] = arg1 + mapping_slot_3[arg0]; ",
            "emit Moved(msg.sender, arg0, arg1); ",
        ],
    ),
    (
        "pay()",
        &[
            "mapping_slot_3[msg.sender] = ",
            "emit Moved(address(0), msg.sender, msg.value);",
        ],
    ),
];

/// These do something else as well, or something that depends on more than can be written.
const LOOKALIKES: &[&str] = &[
    "delegates(address)",
    "creates()",
    "ends(address)",
    "logs(uint256[])",
    "gasUsed()",
];

const EVENTS: &[&str] = &[
    "Moved(address,address,uint256)",
    "OwnerChanged(address,address)",
    "Plain(uint256,address,bool)",
    "Text(string)",
    "Many(uint256[])",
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

fn skeleton<'a>(
    code: &[u8],
    signatures: impl IntoIterator<Item = &'a str>,
    events: &[&str],
) -> String {
    let mut names: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for signature in signatures {
        let selector = keccak256_hex(signature.as_bytes())[..10].to_string();
        names.insert(selector, vec![signature.to_string()]);
    }
    let events = (events.iter())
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
    let checked = CHECKED.iter().map(|(signature, _)| *signature);
    WRITES
        .iter()
        .map(|(signature, _)| *signature)
        .chain(checked)
}

#[test]
fn writes_and_events_are_statements_in_the_order_of_the_code() {
    let builds = builds("Writes");
    assert_eq!(builds.len(), 9);
    for (build, code) in builds {
        let skeleton = skeleton(&code, signatures(), EVENTS);
        let is_new = build.starts_with("0.8");
        let failure = |code: &str| match is_new {
            true => format!("_panic({code});"),
            false => "assembly { invalid() }".to_string(),
        };
        for (signature, texts) in WRITES {
            let found = body(&skeleton, signature);
            let mut texts = texts
                .iter()
                .map(|text| text.replace("FAIL(0x32)", &failure("0x32")));
            assert!(
                texts.any(|text| text == found),
                "{build} {signature}: {found}"
            );
        }
        for (signature, statements) in CHECKED {
            let found = body(&skeleton, signature);
            let mut rest = found.as_str();
            for statement in *statements {
                let at = rest.find(statement);
                let at = at.unwrap_or_else(|| panic!("{build} {signature} {statement}: {found}"));
                rest = &rest[at + statement.len()..];
            }
            // Code that does not check for an overflow says so, and code that does fails as solc does.
            let is_checked = !found.contains("unchecked") || found.contains("_panic(0x11)");
            assert_eq!(is_checked, is_new, "{build} {signature}: {found}");
        }
        for helper in ["_store", "_log0", "_log1", "_log2"] {
            let declaration = format!("function {helper}(");
            assert_eq!(skeleton.matches(&declaration).count(), 1, "{helper}");
        }
        assert!(!skeleton.contains("function _log3("), "{build}");
    }
}

#[test]
fn an_event_without_a_name_is_emitted_with_its_topics() {
    for (build, code) in builds("Writes") {
        let skeleton = skeleton(&code, signatures(), &[]);
        let topic = keccak256_hex(b"OwnerChanged(address,address)");
        let expected = format!(
            "address before0 = slot_0; slot_0 = arg0; _log3(\"\", {topic}, uint160(before0), uint160(arg0));"
        );
        assert_eq!(body(&skeleton, "changeOwner(address)"), expected, "{build}");
    }
}

#[test]
fn what_is_not_only_a_write_or_an_event_has_no_body() {
    let builds = builds("Lookalikes");
    assert_eq!(builds.len(), 5);
    for (build, code) in builds {
        let bodies = ["sets(uint256)", "fills(uint256)"];
        let known = LOOKALIKES.iter().copied().chain(bodies);
        let skeleton = skeleton(&code, known, EVENTS);
        for signature in LOOKALIKES {
            assert_eq!(body(&skeleton, signature), "", "{build} {signature}");
        }
        // The one without the difference.
        assert_eq!(
            body(&skeleton, "sets(uint256)"),
            "slot_0 = arg0;",
            "{build}"
        );
        // A write in each round of a loop is followed, see `loops.rs`.
        assert_eq!(
            body(&skeleton, "fills(uint256)"),
            "unchecked { uint256 loop0 = 0; while (loop0 < arg0) \
             { mapping_slot_2[loop0] = 1; loop0 = loop0 + 1; } }",
            "{build}"
        );
    }
}

/// Functions of `Unchanged` that store what is there already. A body without that write would do something else in a
/// `STATICCALL`, where the code has failed.
const GO_ON: &[&str] = &[
    "keeps()",
    "refuses(uint256)",
    "sometimes(uint256)",
    "asks(address)",
];

/// The same with something else that fails there before anything can be seen.
const FAIL_TOO: &[(&str, &[&str])] = &[
    ("counts(uint256)", &["slot_0 = arg0;"]),
    ("tells(uint256)", &["emit Seen(arg0);"]),
    (
        "countsFirst(uint256)",
        &[
            "slot_0 = arg0; return 5;",
            "slot_0 = arg0; assembly { mstore(0, 5) return(0, 32) }",
        ],
    ),
    (
        "either(uint256)",
        &["if (arg0 > 5) { slot_0 = arg0; } else { emit Seen(arg0); }"],
    ),
];

#[test]
fn a_write_that_changes_nothing_still_fails_in_a_static_call() {
    let builds = builds("Unchanged");
    assert_eq!(builds.len(), 9);
    for (build, code) in builds {
        let twins = FAIL_TOO.iter().map(|(signature, _)| *signature);
        let known = GO_ON.iter().copied().chain(twins);
        let skeleton = skeleton(&code, known, &["Seen(uint256)"]);
        for signature in GO_ON {
            assert_eq!(body(&skeleton, signature), "", "{build} {signature}");
        }
        for (signature, texts) in FAIL_TOO {
            let found = body(&skeleton, signature);
            assert!(
                texts.contains(&found.as_str()),
                "{build} {signature}: {found}"
            );
        }
    }
}

/// Runs `code` as the only function `f(uint256,uint256)`, and gives its body.
fn alone(code: &str) -> String {
    let selector = keccak256_hex(b"f(uint256,uint256)")[2..10].to_string();
    // PUSH0 CALLDATALOAD 224 SHR PUSH4 EQ PUSH1 0x11 JUMPI PUSH0 PUSH0 REVERT JUMPDEST
    let code = format!("5f3560e01c63{selector}146011575f5ffd5b{code}").replace(' ', "");
    let code = hex::decode(code).unwrap();
    body(
        &skeleton(&code, ["f(uint256,uint256)"], &[]),
        "f(uint256,uint256)",
    )
}

/// What an old value needs depends on where the write goes that comes between.
#[test]
fn a_value_is_only_kept_if_the_write_may_change_it() {
    let returned = "5f 52 6020 5f f3";
    // x = sload(1); sstore(<slot>, 7); return x
    let kept = |slot: &str| alone(&format!("6001 54 6007 {slot} 55 {returned}"));
    assert_eq!(
        kept("6001"),
        format!("uint256 before0 = slot_1; slot_1 = 7; {RETURNS_KEPT}")
    );
    assert_eq!(
        kept("6004 35"),
        format!("uint256 before0 = slot_1; _store(arg0, 7); {RETURNS_KEPT}")
    );
    assert!(kept("6002").starts_with("slot_2 = 7;"));
    assert!(!kept("6002").contains("before"));
    // A slot behind a hash is none of the first ones.
    let hashed = "6004 35 5f 52 6001 6020 52 6040 5f 20";
    assert!(!kept(hashed).is_empty());
    assert!(!kept(hashed).contains("before"));
}

/// What was just written is read from where it is, as long as it is there, and what is known about it is used.
#[test]
fn a_written_value_is_there_until_the_next_write() {
    let returned = "5f 52 6020 5f f3";
    // x = sload(2) + 1; sstore(1, x); <between>; sstore(2, 0); return x
    let written = |between: &str| {
        alone(&format!(
            "6002 54 6001 01 80 6001 55 {between} 5f 6002 55 {returned}"
        ))
    };
    let found = written("");
    assert!(
        found.contains("slot_2 = 0; uint256 word = slot_1;"),
        "{found}"
    );
    let found = written("6007 6001 55");
    let end = "slot_1 = 7; uint256 before0 = slot_2; slot_2 = 0; uint256 word = before0 + 1;";
    assert!(found.contains(end), "{found}");
    // sstore(1, 0); if (sload(1) != 0) return; sstore(2, 7)
    let code = "5f 6001 55 6001 54 601f 57 6007 6002 55 00 5b 00";
    assert_eq!(alone(code), "slot_1 = 0; slot_2 = 7;");
}

/// What comes behind `sstore(1, sload(1))`, which has no statement of its own.
#[test]
fn a_write_is_only_left_out_if_another_one_fails_in_its_place() {
    let behind = |code: &str| alone(&format!("6001 54 6001 55 {code}"));
    let (write, log) = ("6007 6002 55", "5f 5f a0");
    // `if (arg0 != 0) { one } else { other }`, where the first one begins 7 bytes behind its jump.
    let either = |one: &str, other: &str| {
        let at = 0x12 + 6 + 6 + other.replace(' ', "").len() / 2;
        behind(&format!("6004 35 60{at:02x} 57 {other} 5b {one}"))
    };
    assert_eq!(behind("00"), "");
    assert_eq!(behind("5f 5f fd"), "");
    assert_eq!(behind(&format!("{write} 00")), "slot_2 = 7;");
    assert_eq!(behind(&format!("{log} 00")), r#"_log0("");"#);
    // It is enough if it came before.
    assert_eq!(alone(&format!("{write} 6001 54 6001 55 00")), "slot_2 = 7;");
    // Both ways have to fail.
    let (write, log, nothing) = (format!("{write} 00"), format!("{log} 00"), "00");
    assert_ne!(either(&write, &log), "");
    assert_eq!(either(&write, nothing), "");
    assert_eq!(either(nothing, &log), "");
    // Not the same word, or not the same slot.
    for code in ["6001 54 6001 01 6001 55 00", "6001 54 6002 55 00"] {
        assert_ne!(alone(code), "", "{code}");
    }
}

/// Nothing shows the type of the word, so it is returned as it is.
const RETURNS_KEPT: &str = "uint256 word = before0; assembly { mstore(0, word) return(0, 32) }";

/// A condition that is a comparison is turned around, and not only gets a `!` in front.
#[test]
fn a_comparison_is_negated_as_a_whole() {
    // if (!(arg0 < 4 && arg0 != 0)) fail(); sstore(1, 7)
    let code = "6004 6004 35 10 6004 35 15 15 16 6024 57 5f 5f fd 5b 6007 6001 55 00";
    assert_eq!(alone(code), "require(arg0 != 0 && arg0 < 4); slot_1 = 7;");
    // The same, and it fails with an error that has no name.
    let code = code.replace("6024 57 5f 5f fd", "602d 57 6311223344 5f 52 6004 601c fd");
    assert_eq!(
        alone(&code),
        "if (arg0 == 0 || arg0 >= 4) { assembly { mstore(0, shl(224, 0x11223344)) revert(0, 4) } } slot_1 = 7;"
    );
}

/// An event is only one that is declared if it has as many topics and as much data.
#[test]
fn an_event_has_the_topics_and_the_data_of_its_declaration() {
    let topic = keccak256_hex(b"OwnerChanged(address,address)")[2..].to_string();
    let selector = keccak256_hex(b"f(uint256,uint256)")[2..10].to_string();
    // Emits it with both topics, and then again in another way.
    let body = |second: &str| {
        let first = format!("33 33 7f{topic} 5f 5f a3");
        let start = format!("5f3560e01c63{selector}146011575f5ffd5b");
        let code = format!("{start} {first} {second} 00").replace(' ', "");
        let code = hex::decode(code).unwrap();
        let skeleton = skeleton(&code, ["f(uint256,uint256)"], EVENTS);
        self::body(&skeleton, "f(uint256,uint256)")
    };
    let emitted = "emit OwnerChanged(msg.sender, msg.sender);";
    assert_eq!(
        body(&format!("33 33 7f{topic} 5f 5f a3")),
        format!("{emitted} {emitted}")
    );
    for other in [
        format!("33 7f{topic} 5f 5f a2"),
        format!("33 33 7f{topic} 6020 5f a3"),
        format!("6004 35 33 7f{topic} 5f 5f a3"),
        format!("6004 35 33 33 7f{topic} 5f 5f a4"),
    ] {
        let found = body(&other);
        assert!(
            found.starts_with(&format!("{emitted} _log")),
            "{other}: {found}"
        );
    }
}

/// The number of effects and the size of an event are limited, and so is the number of values that are kept.
#[test]
fn only_so_many_effects_are_written() {
    let writes = |count: usize| {
        let write = |slot| format!("6007 60{slot:02x} 55 ");
        alone(&((1..=count).map(write).collect::<String>() + "00"))
    };
    assert_eq!(writes(32).matches(" = 7;").count(), 32);
    assert_eq!(writes(33), "");
    let logs = |words: usize| alone(&format!("61{:04x} 5f a0 00", 32 * words));
    assert!(logs(5).contains("_log0(abi.encode(0, 0, 0, 0, 0));"));
    assert_eq!(logs(6), "");
    // Reads so many slots, writes to all of them, and returns what was there.
    let kept = |count: usize| {
        let each = |code: &dyn Fn(usize) -> String| (1..=count).map(code).collect::<String>();
        let read = each(&|slot| format!("60{slot:02x} 54 "));
        let write = each(&|slot| format!("5f 60{slot:02x} 55 "));
        // The sum of all.
        let sum = "01 ".repeat(count - 1);
        alone(&format!("{read} {write} {sum} 5f 52 6020 5f f3"))
    };
    assert_eq!(kept(4).matches("uint256 before").count(), 4);
    assert_eq!(kept(9), "");
}

/// A function that takes too long uses up 20,000 steps. All first calls together have 200,000 of them. Functions with few
/// blocks come first, and those with as many in the order of their selectors.
#[test]
fn functions_that_take_too_long_use_up_the_steps_for_first_calls() {
    // The last of so many functions, which has so many blocks. Each of the slow ones has three.
    let last = |slow: usize, blocks: usize| {
        let selector = keccak256_hex(b"f(uint256,uint256)")[2..10].to_string();
        let selectors = (1..=slow).map(|n| format!("{n:08x}")).chain([selector]);
        // PUSH0 CALLDATALOAD 224 SHR, 11 bytes for each function, STOP
        let mut code = String::from("5f3560e01c");
        let start = code.len() / 2 + 11 * (slow + 1) + 1;
        let mut bodies = String::new();
        for (number, selector) in selectors.enumerate() {
            let at = start + bodies.len() / 2;
            code += &format!("8063{selector}1461{at:04x}57");
            bodies += &match number == slow {
                // sstore(1, 7)
                true => "5b".repeat(blocks) + "600760015500",
                // for (i = 0; i < 0xffff; i++) {}
                false => format!("5b5f5b6001018061ffff1161{:04x}5700", at + 2),
            };
        }
        let code = hex::decode(code + "00" + &bodies).unwrap();
        let skeleton = skeleton(&code, ["f(uint256,uint256)"], &[]);
        assert_eq!(skeleton.matches("selector=").count(), slow + 1);
        body(&skeleton, "f(uint256,uint256)")
    };
    assert_eq!(last(9, 3), "slot_1 = 7;");
    assert_eq!(last(10, 3), "");
    assert_eq!(last(10, 2), "slot_1 = 7;");
    assert_eq!(last(60, 1), "slot_1 = 7;");
}

/// A function that is declared `view` cannot write. The label comes from the same code, so nothing but a
/// caller of this library can disagree.
#[test]
fn a_view_function_does_not_write() {
    use evm_re::selector::Mutability;
    let (_, code) = builds("Lookalikes").pop().unwrap();
    let mut analysis = analyze_bytecode(&code).0;
    for function in &mut analysis.dispatch.functions {
        function.mutability = Mutability::View;
    }
    let selector = keccak256_hex(b"sets(uint256)")[..10].to_string();
    let names = BTreeMap::from([(selector, vec!["sets(uint256)".to_string()])]);
    let skeleton = emit_solidity_skeleton_with_code(&code, &analysis, &names, &BTreeMap::new());
    assert_eq!(body(&skeleton, "sets(uint256)"), "");
}

/// Code that is cut off anywhere, or has another byte somewhere, is still only followed.
#[test]
fn broken_writes_do_not_panic() {
    let (_, code) = builds("Writes").pop().unwrap();
    for (number, at) in (0..code.len()).step_by(41).enumerate() {
        skeleton(&code[..at], signatures(), EVENTS);
        let mut code = code.clone();
        code[at] = [0x55, 0xa1, 0x54, 0xa4, 0x20][number % 5];
        skeleton(&code, signatures(), EVENTS);
    }
}
