//! Code in front of the dispatcher runs in each call of a function, so what it writes counts.
//!
//! No compiler writes there, but assembly can, and `view` would hide such a write from the report.

use evm_re::analyze_bytecode;
use evm_re::selector::Mutability;
use std::collections::BTreeMap;

const SELECTORS: [&str; 2] = ["0x18160ddd", "0x70a08231"];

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
fn code_that_writes_nothing_on_the_way_to_a_function_changes_nothing() {
    for before in [
        "",
        "60806040525f50",       // memory
        "5f5450",               // SLOAD
        "5f5f5f5f335afa50",     // STATICCALL
        "5f5f5f5f5f60025af150", // CALL to a builtin
        // solc makes a library compare its own address with the one it was deployed at.
        "73111111111111111111111111111111111111111130145f52",
    ] {
        let found = mutability(before);
        assert_eq!(found, [Mutability::View, Mutability::Pure], "{before}");
    }
}

/// The proxy pattern in which only the admin gets to the functions: the write is on the other path.
#[test]
fn a_write_on_a_path_that_never_gets_to_a_function_does_not_count() {
    let before = "5f5433 14 @admin 57
        5f5f5f5f 731111111111111111111111111111111111111111 5af4 5f5ff3 admin:";
    assert_eq!(mutability(before), [Mutability::View, Mutability::Pure]);
}

#[test]
fn no_prefix_of_such_code_panics() {
    let code = contract("5f546001015f55");
    for end in 0..=code.len() {
        analyze_bytecode(&code[..end]);
    }
}
