//! A fallback that takes long to follow hides no function.
//!
//! Compilers first ask if the calldata is long enough for a selector, so the fallback is next to the first comparison.
//! The search for the functions followed both side by side, with one budget. If the fallback has many ways through it,
//! such as the bonus of a token sale, nothing was left for the end of a long chain of comparisons. The functions there
//! were missing, and the report did not say so.
//!
//! solc writes such a chain for small values of `runs`, and before 0.5 always. `fixtures/costly_fallbacks/matrix.txt` has
//! `sale.sol` from four builds.

use evm_re::analyze_bytecode;
use std::collections::BTreeMap;
use std::fmt::Write;

/// The label of each function.
fn labels(code: &[u8]) -> BTreeMap<String, String> {
    let dispatch = analyze_bytecode(code).0.dispatch;
    let label = |f: &evm_re::selector::FunctionEntry| format!("{:?}", f.mutability).to_lowercase();
    (dispatch.functions.iter())
        .map(|f| (f.selector.clone(), label(f)))
        .collect()
}

#[test]
fn a_sale_keeps_all_its_functions() {
    let rows = include_str!("fixtures/costly_fallbacks/matrix.txt").lines();
    let mut builds = 0;
    for row in rows.filter(|row| !row.starts_with('#')) {
        let fields: Vec<&str> = row.split('|').collect();
        let [contract, compiler, expected, runtime] = fields[..] else {
            panic!("malformed row: {row:.80}");
        };
        let expected: BTreeMap<String, String> = (expected.split(','))
            .map(|pair| pair.split_once('=').expect("selector=label"))
            .map(|(selector, label)| (selector.to_string(), label.to_string()))
            .collect();
        let code = hex::decode(runtime).expect("hex");
        assert_eq!(labels(&code), expected, "{contract} ({compiler})");
        assert!(analyze_bytecode(&code).0.dispatch.has_fallback_or_receive);
        builds += 1;
    }
    assert_eq!(builds, 4);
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

/// `forks` decisions about the time, each of which leaves another number on the stack, so that no two paths are alike.
fn costly(forks: usize) -> String {
    let mut body = String::new();
    for i in 0..forks {
        write!(body, "42 @a{i} 57 6001 @b{i} 56 a{i}: 6002 b{i}: ").unwrap();
    }
    body
}

/// Comparisons with the selector in a row, from `first` on. Each function refuses a value and reads slot 0.
fn chain(first: u32, functions: u32) -> String {
    (first..first + functions).fold("5f35 60e0 1c ".to_string(), |mut chain, i| {
        write!(chain, "80 63{:08x} 14 @read 57 ", 0x1000_0000 + i).unwrap();
        chain
    })
}

const READ: &str = "read: 34 @no 57 5f54 5f52 6020 5f f3 no: 5f5ffd";

/// All the ways to ask if there can be a selector. The first one jumps to the fallback, the second one to the dispatcher.
const TOO_SHORT: [&str; 4] = ["6004 36 10", "36 6004 11", "36 15", "6003 36 11 15"];
const LONG_ENOUGH: [&str; 3] = ["36", "6003 36 11", "6004 36 10 15"];

#[test]
fn the_functions_come_first() {
    let end = "6001 5f 55 00";
    for forks in [0, 14] {
        let fallback = format!("other: {} {end} {READ}", costly(forks));
        let first = TOO_SHORT.map(|asks| format!("{asks} @other 57 {} {fallback}", chain(0, 80)));
        let second = LONG_ENOUGH.map(|asks| {
            let chain = chain(0, 80);
            format!("{asks} @chain 57 @other 56 chain: {chain} {fallback}")
        });
        for source in first.iter().chain(&second) {
            let code = asm(source);
            let found = labels(&code);
            assert_eq!(found.len(), 80, "{forks} forks, {source:.40}");
            // The fallback writes, and the functions do not.
            assert!(found.values().all(|label| label == "view"), "{source:.40}");
            assert!(analyze_bytecode(&code).0.dispatch.has_fallback_or_receive);
        }
    }
}

/// The smaller half of a split dispatcher gets to the fallback long before the other one has ended.
#[test]
fn the_other_half_of_a_dispatcher_is_found_as_well() {
    for asks in ["6004 36 10 @other 57", ""] {
        let (upper, lower) = (chain(10, 70), chain(0, 10));
        let source = format!(
            "{asks} 5f35 60e0 1c 631000000a 11 @lower 57 {upper} @other 56 lower: {lower} \
             other: {} 00 {READ}",
            costly(14)
        );
        assert_eq!(labels(&asm(&source)).len(), 80, "{asks}");
    }
}

/// 35 bytes are enough for a selector, so a call of a function can go to either side.
#[test]
fn a_call_without_arguments_is_not_too_short() {
    let source = format!(
        "6024 36 10 @short 57 {} 5f5ffd short: {} 5f5ffd {READ}",
        chain(0, 40),
        chain(100, 40)
    );
    let found = labels(&asm(&source));
    assert_eq!(found.len(), 80);
    assert!(found.contains_key("0x10000000") && found.contains_key("0x10000064"));
}

/// What calls that are too short do is still found out, with thousands of ways as well.
#[test]
fn other_calls_are_denied_if_they_fail() {
    for forks in [0, 3, 14] {
        for (end, accepts) in [("00", true), ("6001 5f 55 00", true), ("5f5ffd", false)] {
            let (chain, fallback) = (chain(0, 20), costly(forks));
            let source =
                format!("6004 36 10 @other 57 {chain} 5f5ffd other: {fallback} {end} {READ}");
            let dispatch = analyze_bytecode(&asm(&source)).0.dispatch;
            assert_eq!(dispatch.functions.len(), 20);
            assert_eq!(dispatch.has_fallback_or_receive, accepts, "{forks} {end}");
        }
    }
}

#[test]
fn damaged_code_does_not_panic() {
    let source = format!(
        "6004 36 10 @other 57 {} other: {} {READ}",
        chain(0, 6),
        costly(6)
    );
    let code = asm(&source);
    for len in 0..code.len() {
        analyze_bytecode(&code[..len]);
    }
    for at in 0..code.len() {
        let mut damaged = code.clone();
        damaged[at] ^= 0x20;
        analyze_bytecode(&damaged);
    }
}
