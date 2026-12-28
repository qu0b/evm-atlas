//! Behind `if (msg.value != 0) revert`, `CALLVALUE` is a zero that costs less gas than `PUSH1 0`. Code written by
//! hand uses it as one, also for the offset at which the selector is read.

use evm_re::selector::{DispatchAnalysis, Mutability};
use evm_re::{analyze_bytecode, decode_hex_bytecode};
use std::collections::BTreeMap;

/// Bytecode from hex, with `name:` for a `JUMPDEST` and `@name` for a `PUSH2` of its address.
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
            hex => hex.len() / 2,
        };
    }
    let words = source.split_whitespace().map(|word| {
        if word.ends_with(':') {
            "5b".to_owned()
        } else if let Some(name) = word.strip_prefix('@') {
            format!("61{:04x}", labels[name])
        } else {
            word.to_owned()
        }
    });
    decode_hex_bytecode(&words.collect::<String>()).unwrap()
}

/// `check`, then a dispatcher that reads the selector at the offset `zero`. Its functions read slot 0, write it,
/// and send the call value on.
fn dispatch(check: &str, zero: &str) -> DispatchAnalysis {
    let code = format!(
        "{check} {zero} 35 60e01c 80 63aabbccdd 14 @reads 57 80 6311223344 14 @writes 57 6355667788 14 @sends 57 \
         fail: 5f5ffd reads: 5f 54 5f 52 60205ff3 writes: 6004 35 5f 55 00 sends: 5f5f5f5f 34 33 5a f1 00"
    );
    analyze_bytecode(&assemble(&code)).0.dispatch
}

fn functions(dispatch: &DispatchAnalysis) -> Vec<(&str, Mutability)> {
    let mut found: Vec<_> = (dispatch.functions.iter())
        .map(|f| (f.selector.as_str(), f.mutability))
        .collect();
    found.sort_unstable_by_key(|(selector, _)| *selector);
    found
}

/// The ways to say that no value is accepted, and what is on the stack afterwards.
const CHECKS: [(&str, &str); 4] = [
    ("a jump if there is one", "34 @fail 57"),
    ("a jump if there is none", "34 15 @go 57 5f5ffd go:"),
    (
        "the same with a copy, as solc has it",
        "34 80 15 @go 57 5f5ffd go: 50",
    ),
    ("twice", "34 @fail 57 34 15 @go 57 5f5ffd go:"),
];

#[test]
fn the_selector_may_be_read_at_the_call_value() {
    let abi = [
        ("0x11223344", Mutability::Nonpayable),
        ("0x55667788", Mutability::Nonpayable),
        ("0xaabbccdd", Mutability::View),
    ];
    for (name, check) in CHECKS {
        for zero in ["5f", "34"] {
            let found = dispatch(check, zero);
            assert_eq!(functions(&found), abi, "{name}, {zero}");
            assert!(!found.has_fallback_or_receive, "{name}, {zero}");
        }
    }
}

/// What a `CALLVALUE` before the check has left on the stack is a zero as well.
#[test]
fn a_copy_of_the_call_value_is_a_zero_behind_the_check() {
    for check in ["34 80 @fail 57", "34 80 15 @go 57 5f5ffd go:"] {
        let found = dispatch(check, "");
        assert_eq!(functions(&found).len(), 3, "{check}");
        assert!(!found.has_fallback_or_receive, "{check}");
    }
}

/// Without a check, or on the side of it where a value was sent, the caller chooses the offset.
#[test]
fn the_call_value_is_no_zero_without_the_check() {
    for (name, check) in [
        ("no check", ""),
        ("only with a value", "34 15 @fail 57"),
        (
            "the other side of a copy",
            "34 80 15 15 @go 57 5f5ffd go: 50",
        ),
        ("a check of the block number", "43 @fail 57"),
        ("not less than one", "6001 34 10 @fail 57"),
    ] {
        let found = dispatch(check, "34");
        assert!(found.functions.is_empty(), "{name}: {found:?}");
        // The same code finds them if the offset is a zero.
        assert_eq!(dispatch(check, "5f").functions.len(), 3, "{name}");
    }
}

/// Calls without a value get to the functions of this contract, although it does not reject the others.
#[test]
fn the_side_of_a_branch_without_a_value_is_enough() {
    let found = dispatch("34 @go 57 go:", "34");
    assert_eq!(found.functions.len(), 3);
}

/// A function that checks the value itself stays one that rejects it, and one that uses it stays payable.
#[test]
fn a_value_that_is_known_to_be_zero_changes_no_label() {
    let labels = |body: &str| {
        let code = format!("5f3560e01c 63aabbccdd 14 @f 57 5f5ffd f: {body} fail: 5f5ffd");
        let report = analyze_bytecode(&assemble(&code)).0;
        let found = report.dispatch.functions;
        assert_eq!(found.len(), 1, "{body}");
        (found[0].mutability, found[0].has_nonpayable_guard)
    };
    assert_eq!(labels("34 @fail 57 34 54 00"), (Mutability::View, true));
    assert_eq!(
        labels("34 @fail 57 34 34 55 00"),
        (Mutability::Nonpayable, true)
    );
    assert_eq!(labels("34 5f 55 00"), (Mutability::Payable, false));
    assert_eq!(
        labels("34 15 @fail 57 34 5f 55 00"),
        (Mutability::Payable, false)
    );
}

#[test]
fn truncated_code_does_not_panic() {
    let code = assemble("34 80 @fail 57 35 60e01c 63aabbccdd 14 @f 57 fail: 5f5ffd f: 34 54 00");
    for end in 0..=code.len() {
        analyze_bytecode(&code[..end]);
    }
}
