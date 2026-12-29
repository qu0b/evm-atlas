//! Labels of functions whose calls may end before they get to the function.
//!
//! Code in front of the dispatcher can catch a call and write, or take its value. Then this is what a call of the
//! function does, so the function is neither `view` nor `pure`. No compiler writes such code, but a trap looks like
//! this: an honest dispatcher, and one condition in front of it.
//!
//! `fixtures/writes_in_front/matrix.txt` holds the controls: contracts whose fallback writes, which says nothing about
//! their functions.

use evm_re::emit::emit_solidity_skeleton_with_code;
use evm_re::{analyze_bytecode, keccak256_hex};
use std::collections::BTreeMap;

/// The label of each function.
fn labels(code: &[u8]) -> BTreeMap<String, String> {
    let dispatch = analyze_bytecode(code).0.dispatch;
    (dispatch.functions.iter())
        .map(|f| {
            (
                f.selector.clone(),
                format!("{:?}", f.mutability).to_lowercase(),
            )
        })
        .collect()
}

#[test]
fn a_fallback_that_writes_says_nothing_about_the_functions() {
    let mut functions = 0;
    let rows = include_str!("fixtures/writes_in_front/matrix.txt").lines();
    for row in rows.filter(|row| !row.starts_with('#')) {
        let fields: Vec<&str> = row.split('|').collect();
        let [contract, compiler, expected, runtime] = fields[..] else {
            panic!("malformed row: {row:.80}");
        };
        let expected: BTreeMap<String, String> = (expected.split(','))
            .map(|pair| pair.split_once('=').expect("selector=label"))
            .map(|(selector, label)| (selector.to_string(), label.to_string()))
            .collect();
        functions += expected.len();
        let code = hex::decode(runtime).expect("hex");
        assert_eq!(labels(&code), expected, "{contract} ({compiler})");
    }
    assert!(functions > 200, "{functions}");
}

/// Hex and `@name` (pushes the address of a label) and `name:` (a `JUMPDEST`).
fn asm(source: &str) -> Vec<u8> {
    let mut code = Vec::new();
    let mut labels = BTreeMap::new();
    let mut uses = Vec::new();
    for token in source.split_whitespace() {
        if let Some(name) = token.strip_prefix('@') {
            uses.push((code.len() + 1, name));
            code.extend([0x61, 0, 0]);
        } else if let Some(name) = token.strip_suffix(':') {
            labels.insert(name, code.len() as u16);
            code.push(0x5b);
        } else {
            code.extend(hex::decode(token).expect("hex token"));
        }
    }
    for (at, name) in uses {
        code[at..at + 2].copy_from_slice(&labels[name].to_be_bytes());
    }
    code
}

/// `front`, then a dispatcher as solc writes it with the functions `11223344` and `aabbccdd`. Both refuse a value and
/// return a constant.
fn contract(front: &str) -> Vec<u8> {
    let function = "34 15 @k 57 5f5ffd";
    asm(&format!(
        "6080 6040 52 {front} 5f35 60e0 1c 80 6311223344 14 @a 57 80 63aabbccdd 14 @b 57 5f5ffd \
         a: {} k: 6001 5f 52 6020 5f f3 b: {} l: 6002 5f 52 6020 5f f3",
        function,
        function.replace("@k", "@l")
    ))
}

/// `if (condition) { body }` in front of the dispatcher.
fn caught(condition: &str, body: &str) -> Vec<u8> {
    contract(&format!("{condition} 15 @on 57 {body} on:"))
}

/// Writes the sender to slot 0 and stops.
const WRITE: &str = "33 5f 55 00";
/// Reverts if a value was sent.
const REFUSE: &str = "34 15 @no 57 5f5ffd no:";
const FIRST: &str = "0x11223344";
const SECOND: &str = "0xaabbccdd";

fn label(code: &[u8], selector: &str) -> String {
    labels(code)[selector].clone()
}

#[test]
fn a_call_that_writes_in_front_of_the_dispatcher_is_no_view() {
    assert_eq!(label(&contract(""), FIRST), "pure");
    for (what, condition) in [
        ("a slot", "6007 54"),
        ("the sender", "620ca11e 33 14"),
        ("the size of the call", "36 6023 10"),
        ("the first argument", "6005 6004 35 14"),
        ("the time", "42 6001 16"),
        ("what another contract says", "5f5f5f5f 33 5a fa"),
    ] {
        for (selector, other) in [(FIRST, SECOND), (SECOND, FIRST)] {
            let front = format!("{REFUSE} {condition} 15 @on 57 {WRITE} on:");
            let code = contract(&front);
            assert_eq!(label(&code, selector), "nonpayable", "{what}");
            // Without the write it is what the condition reads.
            let harmless = contract(&front.replace(WRITE, "00"));
            assert_ne!(label(&harmless, selector), "nonpayable", "{what}");
            assert_ne!(label(&harmless, other), "payable", "{what}");
        }
        // The functions refuse a value, but the code in front of them does not ask.
        assert_eq!(label(&caught(condition, WRITE), FIRST), "payable", "{what}");
        assert_eq!(label(&caught(condition, "00"), FIRST), "payable", "{what}");
        // What reverts does nothing.
        let reverts = caught(condition, "33 5f 55 5f5ffd");
        assert!(
            ["pure", "view"].contains(&&*label(&reverts, FIRST)),
            "{what}"
        );
    }
}

/// The write can be behind a jump whose target only a run would tell.
#[test]
fn a_computed_jump_in_front_of_the_dispatcher_may_lead_to_a_write() {
    let front = |target: &str, there: &str| {
        contract(&format!(
            "{REFUSE} 6007 54 15 @on 57 {target} 56 there: {there} on:"
        ))
    };
    for (what, target) in [
        ("an argument", "6024 35"),
        ("a slot", "6008 54"),
        ("memory", "6024 35 5f 52 5f 51"),
        ("a sum with the size of the call", "@there 36 01 6044 90 03"),
    ] {
        for selector in [FIRST, SECOND] {
            assert_eq!(
                label(&front(target, WRITE), selector),
                "nonpayable",
                "{what}"
            );
        }
    }
    // With a literal it is known what is there.
    assert_eq!(label(&front("@there", WRITE), FIRST), "nonpayable");
    assert_eq!(label(&front("@there", "00"), FIRST), "view");
}

/// The condition may be about the selector. Then only the calls that it lets through can write.
#[test]
fn only_the_functions_that_are_caught_can_write() {
    let front = |condition: &str| contract(&format!("{REFUSE} {condition} 15 @on 57 {WRITE} on:"));
    let both = |code: &[u8]| (label(code, FIRST), label(code, SECOND));
    let (view, write) = ("pure".to_string(), "nonpayable".to_string());
    for (condition, expected) in [
        // The lower half, the upper half, one function.
        ("6380000000 5f35 60e0 1c 10", (&write, &view)),
        ("6380000000 5f35 60e0 1c 11", (&view, &write)),
        ("63aabbccdd 5f35 60e0 1c 14", (&view, &write)),
        // A selector that is no function.
        ("63deadbeef 5f35 60e0 1c 14", (&view, &view)),
        // Less than a selector.
        ("6004 36 10", (&view, &view)),
    ] {
        let found = both(&front(condition));
        assert_eq!((&found.0, &found.1), expected, "{condition}");
    }
    // All calls but those of one function end in front, so the other one is out of reach.
    let found = labels(&front("63aabbccdd 5f35 60e0 1c 18"));
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[SECOND], "pure");
}

/// Whether a call of each of the two functions may change the state. No call may send a value.
fn may_write(code: &[u8]) -> [bool; 2] {
    [FIRST, SECOND].map(|selector| match &*label(code, selector) {
        "pure" | "view" => false,
        "nonpayable" => true,
        other => panic!("{selector} is {other}"),
    })
}

/// Calls that are too short for a selector get to the same place, and that says nothing about the functions. What the
/// others do there does.
#[test]
fn a_write_that_short_calls_get_to_as_well() {
    let ways = |lower: &str, upper: &str| {
        contract(&format!(
            "{REFUSE} 6004 36 10 @there 57 6380000000 5f35 60e0 1c 11 @upper 57 {lower} @on 56 \
             there: {WRITE} upper: {upper} on:"
        ))
    };
    let trap = "6007 54 @there 57";
    assert_eq!(may_write(&ways("", "")), [false, false]);
    assert_eq!(may_write(&ways(trap, "")), [true, false]);
    assert_eq!(may_write(&ways("", trap)), [false, true]);
    assert_eq!(may_write(&ways(trap, trap)), [true, true]);
}

/// Some calls go to another dispatcher, where the same selector leads to other code.
#[test]
fn a_function_with_two_places_does_what_both_do() {
    let to_first = "5f35 60e0 1c 6311223344 14 @other 57 5f5ffd";
    let (jumps, falls) = (
        format!("620ca11e 33 14 15 @on 57 {to_first}"),
        format!("620ca11e 33 14 @second 57 @on 56 second: {to_first}"),
    );
    for front in [jumps, falls] {
        for (there, expected) in [
            (WRITE, true),
            ("6007 54 00", false),
            ("5f5ffd", false),
            // Nobody can tell where this goes. It can be to the write.
            ("6024 35 56 write: 33 5f 55 00", true),
        ] {
            let code = contract(&format!("{REFUSE} {front} other: {there} on:"));
            assert_eq!(may_write(&code), [expected, false], "{there}");
        }
    }
}

/// Source code compares `msg.sig`, and the walk of the dispatcher does not follow the match.
#[test]
fn a_test_of_the_whole_word_in_front_of_the_dispatcher() {
    let flag = "6007 54 15 @on 57";
    for (selector, expected) in [
        ("11223344", [true, false]),
        ("aabbccdd", [false, true]),
        ("deadbeef", [false, false]),
    ] {
        let signature = format!("5f35 63ffffffff 60e0 1b 16 63{selector} 60e0 1b 14 15 @on 57");
        for conditions in [[flag, &signature], [&signature, flag]] {
            let front = format!("{REFUSE} {} {WRITE} on:", conditions.join(" "));
            assert_eq!(may_write(&contract(&front)), expected, "{conditions:?}");
        }
    }
}

/// The dispatcher itself can jump to an address that only a run would tell.
#[test]
fn a_selector_that_leads_to_a_computed_address() {
    for (selector, expected) in [("11223344", [true, false]), ("aabbccdd", [false, true])] {
        let front =
            format!("{REFUSE} 6007 54 15 @on 57 5f35 60e0 1c 63{selector} 14 6008 54 57 on:");
        assert_eq!(may_write(&contract(&front)), expected, "{selector}");
    }
}

/// If only such a jump knows a selector, there is no address to list for it. Then the report must not say that no other
/// call is accepted.
#[test]
fn a_selector_that_only_a_computed_jump_knows_is_some_other_call() {
    let accepts = |front: &str| {
        let report = analyze_bytecode(&contract(&format!("{REFUSE} {front}"))).0;
        report.dispatch.has_fallback_or_receive
    };
    assert!(!accepts(""));
    for test in [
        "5f35 60e0 1c 63deadbeef 14",
        "5f35 63ffffffff 60e0 1b 16 63deadbeef 60e0 1b 14",
    ] {
        for target in ["6008 54", "6004 35"] {
            assert!(accepts(&format!("{test} {target} 57")), "{test} {target}");
        }
        // There is no `JUMPDEST` at 1, so such a call fails.
        assert!(!accepts(&format!("{test} 6001 57")), "{test}");
    }
}

/// `count` functions that are compared with one after the other, and a fallback that writes and takes a value.
fn with_a_fallback(count: u32, front: &str, comparison: &str, end: &str) -> Vec<u8> {
    let comparisons: String = (0..count)
        .map(|i| {
            comparison.replace(
                "SELECTOR",
                &format!("63{:08x}", 0x1000_0000 + i * 0x10_0001),
            )
        })
        .collect();
    asm(&format!(
        "6080 6040 52 {front} {comparisons} {end} fallback: 33 5f 55 6007 54 @done 57 6008 54 @done 57 00 done: 00 \
         f: 34 15 @k 57 5f5ffd k: 6001 5f 52 6020 5f f3"
    ))
}

/// A fallback is behind the comparisons with all functions, however many there are.
#[test]
fn a_fallback_behind_many_comparisons_says_nothing_about_the_functions() {
    for (what, front, comparison, end) in [
        (
            "solc 0.4",
            "6004 36 10 @fallback 57 5f35 60e0 1c",
            "80 SELECTOR 14 @f 57 ",
            "",
        ),
        (
            "the state is the same as for a short call",
            "6003 36 11 @go 57 @fallback 56 go: 5f35 60e0 1c",
            "SELECTOR 81 14 @f 57 ",
            "50",
        ),
        (
            "no data at all",
            "36 15 @fallback 57 5f35 60e0 1c",
            "80 SELECTOR 14 @f 57 ",
            "",
        ),
        (
            "the size itself",
            "36 @go 57 @fallback 56 go: 5f35 60e0 1c",
            "80 SELECTOR 14 @f 57 ",
            "",
        ),
    ] {
        let code = with_a_fallback(600, front, comparison, end);
        let labels = labels(&code);
        assert_eq!(labels.len(), 600, "{what}");
        let wrong = labels.iter().filter(|(_, label)| *label != "pure").count();
        assert_eq!(wrong, 0, "{what}");
    }
}

/// Code written by hand compares the first byte before the whole selector. What the other bytes lead to says nothing
/// about a function.
#[test]
fn the_first_bytes_are_a_part_of_the_selector() {
    // Takes a value and writes, for calls that start with 5, or with the selector's own first or second byte.
    let front =
        |read: &str, byte: &str| format!("{read} 60{byte} 14 15 @on 57 6001 6002 55 00 on:");
    for (read, own) in [
        ("5f35 60f8 1c", "11"),
        ("5f35 5f 1a", "11"),
        ("5f35 6001 1a", "22"),
        ("5f35 6002 1a", "33"),
        ("5f35 6003 1a", "44"),
        ("5f35 60e0 1c 6018 1c", "11"),
    ] {
        let of = |byte| labels(&contract(&front(read, byte)));
        assert_eq!(of("05")["0x11223344"], "pure", "{read}");
        assert_eq!(of("05")["0xaabbccdd"], "pure", "{read}");
        let own = of(own);
        assert_eq!(own["0xaabbccdd"], "pure", "{read}");
        assert_ne!(
            own.get("0x11223344").map(String::as_str),
            Some("pure"),
            "{read}"
        );
    }
    // The fifth byte is an argument.
    let argument = labels(&contract(&front("5f35 6004 1a", "05")));
    assert_eq!(argument["0x11223344"], "payable");
}

#[test]
fn damaged_code_does_not_panic() {
    let code = caught("6007 54", WRITE);
    for len in 0..code.len() {
        labels(&code[..len]);
    }
    for at in 0..code.len() {
        for change in [0xff, 0x01, 0x5b] {
            let mut code = code.clone();
            code[at] ^= change;
            labels(&code);
        }
    }
}

/// The label and the body of `store()`, which refuses a value and then writes 1 to slot 2, with `front` in front of the
/// dispatcher.
fn stored(front: &str) -> (String, String) {
    let signature = "store()";
    let selector = keccak256_hex(signature.as_bytes())[..10].to_string();
    let code = asm(&format!(
        "6080 6040 52 {front} 5f35 60e0 1c 63{} 14 @a 57 5f5ffd a: 34 15 @k 57 5f5ffd k: 6001 6002 55 00",
        &selector[2..]
    ));
    let names = BTreeMap::from([(selector.clone(), vec![signature.to_string()])]);
    let analysis = analyze_bytecode(&code).0;
    let out = emit_solidity_skeleton_with_code(&code, &analysis, &names, &BTreeMap::new());
    let line = out.lines().find(|line| line.contains("function store()"));
    let (_, body) = line.and_then(|line| line.split_once("*/")).expect("a body");
    let body = body.trim().strip_suffix('}').expect("the end").trim();
    (label(&code, &selector), body.to_string())
}

/// A body follows the whole call. So it says what the code in front does, and it has the function's own check if a
/// value gets that far.
#[test]
fn a_body_says_what_happens_in_front() {
    const CHECK: &str = "require(msg.value == 0); ";
    let (label, plain) = stored("");
    assert_eq!(label, "nonpayable");
    assert!(plain.starts_with("slot_2 = "), "{plain}");
    let trap = format!("6007 54 15 @on 57 {WRITE} on:");
    let (label, refused) = stored(&format!("{REFUSE} {trap}"));
    assert_eq!(label, "nonpayable");
    assert!(!refused.contains("msg.value"), "{refused}");
    let (label, taken) = stored(&trap);
    assert_eq!(label, "payable");
    assert!(taken.contains(CHECK), "{taken}");
    assert_eq!(taken.replace(CHECK, ""), refused);
    assert!(refused.contains(&plain), "{refused}");
    assert!(
        refused.contains("slot_7") && refused.contains("slot_0 = "),
        "{refused}"
    );
}
