//! Code in front of the dispatcher runs in each call of a function, so what it writes and reads counts.
//!
//! No compiler does that on its own, except for libraries, but assembly and the fallbacks of proxies
//! can. `view` would hide such a write from the report, and `pure` such a read. The same is true if that code ends
//! some of these calls itself: the label of a function is about all calls with its selector.

use evm_re::analyze_bytecode;
use evm_re::selector::Mutability;
use std::collections::BTreeMap;

const SELECTORS: [&str; 2] = ["0x18160ddd", "0x70a08231"];

/// Bytecode from hex, with `name:` for a `JUMPDEST`, `@name` for a `PUSH2` of its address, and `+name` for
/// `PUSH2 n; PC; ADD` with the same result, which is how Vyper before 0.3 writes return addresses.
fn assemble(source: &str) -> Vec<u8> {
    let mut labels = BTreeMap::new();
    let mut pc = 0;
    for word in source.split_whitespace() {
        if let Some(name) = word.strip_suffix(':') {
            labels.insert(name, pc);
        }
        pc += match word.as_bytes() {
            [.., b':'] => 1,
            [b'@', ..] => 3,
            [b'+', ..] => 5,
            hex => hex.len() / 2,
        };
    }
    let mut pc = 0;
    let words = source.split_whitespace().map(|word| {
        let hex = if word.ends_with(':') {
            "5b".to_owned()
        } else if let Some(name) = word.strip_prefix('@') {
            format!("61{:04x}", labels[name])
        } else if let Some(name) = word.strip_prefix('+') {
            format!("61{:04x}5801", labels[name] - (pc + 3))
        } else {
            word.to_owned()
        };
        pc += hex.len() / 2;
        hex
    });
    hex::decode(words.collect::<String>()).unwrap()
}

/// Runtime code that runs `before`, rejects value, and then has a function that returns 1 and one that
/// returns slot 0.
fn contract(before: &str) -> Vec<u8> {
    assemble(&format!(
        "{before} 3415 @unpaid 57 5f5ffd unpaid: 5f3560e01c
         80 6370a08231 14 @one 57 80 6318160ddd 14 @load 57 5f5ffd
         one: 60015f52 60205ff3
         load: 5f545f52 60205ff3"
    ))
}

fn mutability(before: &str) -> Vec<Mutability> {
    let (analysis, _, _) = analyze_bytecode(&contract(before));
    let functions = &analysis.dispatch.functions;
    let found: Vec<_> = functions.iter().map(|f| f.selector.as_str()).collect();
    assert_eq!(found, SELECTORS, "{before}");
    assert!(functions.iter().all(|f| f.has_nonpayable_guard), "{before}");
    functions.iter().map(|f| f.mutability).collect()
}

#[test]
fn a_write_before_the_dispatcher_is_a_write_of_each_function() {
    for before in [
        "60015f55",                     // SSTORE
        "60015f5d",                     // TSTORE
        "5f5fa0",                       // LOG0
        "5f5f5ff050",                   // CREATE
        "5f5f5f5f5f335af150",           // CALL to the caller
        "5f5f5f5f335af450",             // DELEGATECALL
        "5f5f5f5f600160025af150",       // CALL to a builtin that also sends value
        "5f546001015f55",               // a counter
        "3615 @skip 57 60015f55 skip:", // SSTORE if there is calldata
    ] {
        assert_eq!(mutability(before), [Mutability::Nonpayable; 2], "{before}");
    }
}

#[test]
fn a_read_before_the_dispatcher_is_a_read_of_each_function() {
    for before in [
        "5f5450",                     // SLOAD
        "5f5c50",                     // TLOAD
        "3350",                       // CALLER
        "5a50",                       // GAS that no call uses
        "5f5f5f5f335afa50",           // STATICCALL to the caller
        "3615 @skip 57 5f5450 skip:", // SLOAD if there is calldata
    ] {
        assert_eq!(mutability(before), [Mutability::View; 2], "{before}");
    }
}

#[test]
fn code_that_leaves_state_alone_on_the_way_to_a_function_changes_nothing() {
    for before in [
        "",
        "60806040525f50",       // memory
        "363450503d50",         // sizes and the value of the call
        "5f5f5f5f5f60025af150", // CALL to a builtin
        "5f5f5f5f60025afa50",   // STATICCALL to a builtin
        // solc makes a library compare its own address with the one it was deployed at.
        "73111111111111111111111111111111111111111130145f52",
    ] {
        let found = mutability(before);
        assert_eq!(found, [Mutability::View, Mutability::Pure], "{before}");
    }
}

/// Only the `ADDRESS` that solc itself writes is exempt, not whatever else a library reads there.
#[test]
fn what_a_library_reads_besides_its_check_counts() {
    let check = "73111111111111111111111111111111111111111130145f52";
    let checked_first = "30731111111111111111111111111111111111111111145f52";
    for before in ["5f5450", "3350", "3050"] {
        for code in [
            format!("{check}{before}"),
            format!("{checked_first}{before}"),
            format!("{before}{check}"),
        ] {
            assert_eq!(mutability(&code), [Mutability::View; 2], "{code}");
        }
    }
    // `address(this) & constant` in both orders compares nothing, so it is no check.
    for code in [check, checked_first] {
        let masked = code.replace("145f52", "165f52");
        assert_eq!(mutability(&masked), [Mutability::View; 2], "{masked}");
    }
    for code in [check, checked_first] {
        let found = mutability(code);
        assert_eq!(found, [Mutability::View, Mutability::Pure], "{code}");
    }
}

/// The proxy pattern in which only the admin gets to the functions. The calls of all others go to another contract, with
/// their value, and it can do anything.
#[test]
fn what_happens_to_the_calls_of_others_counts() {
    let before = "5f5433 14 @admin 57
        5f5f5f5f 731111111111111111111111111111111111111111 5af4 5f5ff3 admin:";
    assert_eq!(mutability(before), [Mutability::Payable; 2]);
    let refuses = before.replace("57\n", "57 3415 @on 57 5f5ffd on:\n");
    assert_eq!(mutability(&refuses), [Mutability::Nonpayable; 2]);
    // Each call reads the admin.
    let fails = before.replace("5f5ff3", "5f5ffd");
    assert_eq!(mutability(&fails), [Mutability::View; 2]);
    // A call without data calls no function.
    let before = "36 @functions 57 5f54 5f5260205ff3 functions:";
    assert_eq!(mutability(before), [Mutability::View, Mutability::Pure]);
}

/// Behind a write, a walk with a limit looks for more functions. What it has not seen when it stops must not
/// make a function look harmless.
#[test]
fn a_detour_that_is_not_followed_to_its_end_may_write() {
    let sled = "5b".repeat(12_000);
    // Counts to 100, which is more than is followed exactly, and then returns.
    let count = "5f loop: 600101 80 6064 11 @loop 57 50 56";
    // Two ways that take turns, so both are open when the walk stops. Only one of them comes back.
    let half = &sled[..14_000];
    let fork = |a: &str, b: &str| format!("600435 @other 57 {half} {a} other: {half} {b}");
    let log = "5f5fa0";
    for (name, detour) in [
        ("short", log.to_string()),
        ("many blocks", format!("{log} {sled}")),
        (
            "one long block",
            format!("{log} {}", "600150".repeat(6_000)),
        ),
        ("the return address first", format!("{log} @back {sled} 56")),
        ("the write last", format!("{sled} {log}")),
        ("a return behind it", format!("@back {sled} {log} 56")),
        (
            "all of it behind the stop",
            format!("{sled} @back next: {log} 56"),
        ),
        (
            "both come back, one writes",
            fork(&format!("{log} @back 56"), "@back 56"),
        ),
        (
            "both come back, the other writes",
            fork("@back 56", &format!("{log} @back 56")),
        ),
        // The helper runs twice, and only the second time it returns to the dispatcher.
        (
            "a helper that is called again",
            format!("{sled} {log} @again @helper 56 again: @back @helper 56 helper: 56"),
        ),
        (
            "another way that returns",
            format!("{sled} @back 600435 @other 57 56 other: {log} 56"),
        ),
        ("one", format!("{log} {}", fork("@back 56", "5f5ffd"))),
        ("the other", format!("{log} {}", fork("5f5ffd", "@back 56"))),
        (
            "one, which writes last",
            fork(&format!("{log} @back 56"), "5f5ffd"),
        ),
        ("the other, which writes last", fork("5f5ffd", log)),
    ] {
        let before = format!("5f54 @log 57 @back 56 log: {detour} back:");
        assert_eq!(mutability(&before), [Mutability::Nonpayable; 2], "{name}");
    }
    // The same code, as long as a fallback can be, but no function runs after it.
    for (name, elsewhere) in [
        ("short", String::new()),
        ("long", sled.clone()),
        ("two long ways", fork("5f5ffd", "")),
        ("a call that returns", format!("{sled} @end 56 end:")),
        ("an address that is not used", format!("@back {sled}")),
        ("a jump to somewhere else", format!("@end {sled} 56 end:")),
        ("a loop and a return", format!("@end {count} end:")),
        // `mstore(0, n)`, where `n` is also the address of the dispatcher.
        (
            "a number that looks like an address",
            format!("@back 5f 52 @end {count} end:"),
        ),
    ] {
        let before = |end| format!("5f54 @log 57 @back 56 log: {log} {elsewhere} {end} back:");
        let label = |end| mutability(&before(end));
        // If such a call succeeds, it has written, and nobody has refused its value.
        assert_eq!(label("00"), [Mutability::Payable; 2], "{name}");
        // Behind so many rounds of a loop, nobody knows any more where the jump goes. It could be a success.
        let fails = match elsewhere.contains(count) {
            true => Mutability::Payable,
            false => Mutability::View,
        };
        assert_eq!(label("5f5ffd"), [fails; 2], "{name}");
    }
    // `end + 2` is the address of the dispatcher by chance. It stays on the stack, also below an address that
    // a jump takes.
    for elsewhere in [sled.clone(), format!("@other {sled} 56 other:")] {
        let before =
            format!("5f54 @log 57 @back 56 log: {log} @end 600201 {elsewhere} fe end: 00 back:");
        assert_eq!(
            mutability(&before),
            [Mutability::View; 2],
            "{elsewhere:.20}"
        );
    }
    // `PUSH2 n; CALLVALUE; ADD` is no address, although the same with `PC` is the one of the dispatcher.
    let sum = assemble("+back back:");
    let sum = format!("61{:02x}{:02x} 34 01", sum[1], sum[2] + 4);
    let before =
        format!("5f54 @log 57 @back 56 log: {log} {sled} @end next: {sum} 50 56 end: fe back:");
    assert_eq!(mutability(&before), [Mutability::View; 2]);
}

/// The same with the return address that Vyper before 0.3 computes from `PC`.
#[test]
fn a_detour_may_come_back_to_an_address_relative_to_pc() {
    let sled = "5b".repeat(12_000);
    for (name, detour) in [
        ("short", "5f5fa0 56".to_string()),
        ("the return address first", format!("5f5fa0 {sled} 56")),
        ("the write last", format!("{sled} 5f5fa0 56")),
    ] {
        let before = format!("5f54 @log 57 @back 56 log: +back {detour} back:");
        assert_eq!(mutability(&before), [Mutability::Nonpayable; 2], "{name}");
        // It writes the same, but does not come back.
        let ends = format!("5f54 @log 57 @back 56 log: +end {detour} end: fe back:");
        assert_eq!(mutability(&ends), [Mutability::View; 2], "{name}");
    }
    // Written behind the place where the walk stops.
    let before = format!("5f54 @log 57 @back 56 log: 5f5fa0 {sled} +back 56 back:");
    assert_eq!(mutability(&before), [Mutability::Nonpayable; 2]);
    // The address is the sum, neither `n` alone nor another number that is added to it.
    let before = format!("5f54 @log 57 @back 56 log: 5f5fa0 @back 6001 01 {sled} fe back:");
    assert_eq!(mutability(&before), [Mutability::View; 2]);
}

/// Only the way that does not write gets to the dispatcher, by a jump whose target is known.
#[test]
fn a_known_jump_leaves_no_address_behind() {
    let sled = "5b".repeat(12_000);
    let before = format!(
        "5f54 @log 57 @back 56 log: {sled} 600435 @other 57 @back 56
         other: @end next: 5f5fa0 56 end: fe back:"
    );
    assert_eq!(mutability(&before), [Mutability::View; 2]);
}

/// A way that is too long to follow may end the call with success.
#[test]
fn a_call_that_is_not_followed_to_its_end_may_succeed() {
    let accepts = |before: &str| {
        let report = analyze_bytecode(&contract(before)).0;
        report.dispatch.has_fallback_or_receive
    };
    for length in [10, 12_000] {
        let sled = "5b".repeat(length);
        assert!(accepts(&format!("36 @functions 57 {sled} 00 functions:")));
    }
    assert!(!accepts("36 @functions 57 5f5ffd functions:"));
}

#[test]
fn no_prefix_of_such_code_panics() {
    let code = contract("5f546001015f55");
    for end in 0..=code.len() {
        analyze_bytecode(&code[..end]);
    }
}
