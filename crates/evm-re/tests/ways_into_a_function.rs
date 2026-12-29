//! The dispatcher is not the only way to a function: `if callvalue() { deposit() }` in front of it can go to the same
//! block. What a call does on such a way counts for the label. Each program ran in an EVM, with and without a value.

use evm_re::analyze_bytecode;
use evm_re::selector::Mutability::{self, Nonpayable, Payable, View};
use std::collections::BTreeMap;

/// `selector == 0xd0e30db0`, which is `deposit()`.
const IS_IT: &str = "5f35 60e0 1c 63d0e30db0 14";
const REFUSE: &str = "no: 5f 5f fd";
/// `total += msg.value`.
const DEPOSIT: &str = "f: 34 5f 54 01 5f 55 00";
/// Returns `total`.
const TOTAL: &str = "f: 5f 54 5f 52 6020 5f f3";
/// Whether the caller is a certain one.
const IS_CALLER: &str = "33 61ffff 16 61a11e 14";

/// Hex, `@name` (pushes the address of a label), and `name:` (a `JUMPDEST`).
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

/// The label of `deposit()` if `front` runs before the dispatcher.
fn label(front: &str, function: &str) -> Mutability {
    let code = asm(&format!(
        "{front} {IS_IT} @f 57 {REFUSE} {function} w: 6001 5f 55 @f 56 l: 5f 5f a0 @f 56 r: 6001 54 50 @f 56"
    ));
    let functions = analyze_bytecode(&code).0.dispatch.functions;
    assert_eq!(functions.len(), 1, "{front}");
    functions[0].mutability
}

#[test]
fn a_call_with_a_value_can_get_to_the_function_past_the_dispatcher() {
    for front in [
        "34 @f 57",
        "34 15 15 @f 57",
        "34 15 @d 57 @f 56 d:",
        "34 36 15 17 @f 57",
        // Whoever sends 1 wei is refused, and whoever sends 2 gets there.
        "6001 34 11 @f 57 34 @no 57",
    ] {
        assert_eq!(label(front, DEPOSIT), Payable, "{front}");
        assert_eq!(label(front, TOTAL), Payable, "{front}");
    }
    // The way there has written before.
    assert_eq!(label("34 @w 57", TOTAL), Payable);
    // It gets there, and the function refuses it.
    let refuses = "f: 34 @no 57 6001 5f 55 00";
    assert_eq!(label("34 @f 57", refuses), Nonpayable);
}

#[test]
fn what_some_callers_do_on_the_way_to_a_function_counts() {
    for (way, expected) in [
        ("w", Nonpayable),
        ("l", Nonpayable),
        ("r", View),
        ("f", View),
    ] {
        let front = format!("34 @no 57 {IS_CALLER} @{way} 57");
        assert_eq!(label(&front, TOTAL), expected, "{way}");
    }
}

#[test]
fn a_value_that_is_refused_in_front_gets_nowhere() {
    assert_eq!(label("34 @no 57", DEPOSIT), Nonpayable);
    assert_eq!(label("34 @no 57", TOTAL), View);
    assert_eq!(label("", DEPOSIT), Payable);
}
