//! Behind `if (msg.value != 0) revert`, `CALLVALUE` is a zero that costs less gas than `PUSH1 0`, and code written
//! by hand uses it as one: for a slot, an address in memory, or the offset of an argument.

use evm_re::cfg::ControlFlowGraph;
use evm_re::disasm::disassemble;
use evm_re::ir::{SymbolicSummary, analyze_symbolic};
use std::collections::BTreeSet;

/// Bytecode from hex, with `name:` for a `JUMPDEST` and `@name` for a `PUSH2` of its address.
fn assemble(source: &str) -> Vec<u8> {
    let words = || source.split_whitespace();
    let len = |word: &str| match word.as_bytes() {
        [.., b':'] => 1,
        [b'@', ..] => 3,
        hex => hex.len() / 2,
    };
    let address = |name: &str| -> usize {
        let before = words().take_while(|word| word.strip_suffix(':') != Some(name));
        before.map(len).sum()
    };
    let bytes = words().flat_map(|word| {
        if word.ends_with(':') {
            vec![0x5b]
        } else if let Some(name) = word.strip_prefix('@') {
            let [.., high, low] = address(name).to_be_bytes();
            vec![0x61, high, low]
        } else {
            hex::decode(word).expect("hex")
        }
    });
    bytes.collect()
}

fn analyze(source: &str) -> SymbolicSummary {
    let insns = disassemble(&assemble(source));
    analyze_symbolic(&insns, &ControlFlowGraph::build(&insns))
}

/// Slots, with `map` in front of a mapping, and errors.
fn found(source: &str) -> (BTreeSet<String>, Vec<String>) {
    let summary = analyze(source);
    let slots = (summary.storage_slots.iter())
        .map(|s| format!("{}{}", if s.is_mapping { "map " } else { "" }, s.slot));
    (slots.collect(), summary.revert_selectors)
}

const REVERT: &str = "fail: 5f5ffd";
/// `sload(ZERO)`
const SLOT: &str = "34 54 50 00";
/// `mstore(ZERO, caller()) mstore(0x20, 5) sload(keccak256(ZERO, 0x40))`
const MAPPING: &str = "33 34 52 6005 6020 52 6040 34 20 54 50 00";
/// `mstore(ZERO, 0xaabbccdd) revert(0x1c, 4)`
const ERROR: &str = "63aabbccdd 34 52 6004 601c fd";
/// The same in a block of its own.
const ERROR_LATER: &str = "5f35 @later 57 00 later: 63aabbccdd 34 52 6004 601c fd";

#[test]
fn the_call_value_is_a_zero_behind_its_check() {
    for check in [
        "34 @fail 57",
        "34 15 @go 57 5f5ffd go:",
        "34 80 15 @go 57 5f5ffd go: 50",
        "34 @fail 57 5f35 @go 57 go:",
    ] {
        let behind = |body: &str| found(&format!("{check} {body} {REVERT}"));
        assert_eq!(behind(SLOT).0, ["0x0".to_string()].into(), "{check}");
        assert_eq!(behind(MAPPING).0, ["map 0x5".to_string()].into(), "{check}");
        assert_eq!(behind(ERROR).1, ["0xaabbccdd"], "{check}");
        assert_eq!(behind(ERROR_LATER).1, ["0xaabbccdd"], "{check}");
    }
}

/// What a `CALLVALUE` before the check has left on the stack is a zero as well.
#[test]
fn a_copy_of_the_call_value_is_a_zero_behind_the_check() {
    for check in ["34 80 @fail 57", "34 80 15 @go 57 5f5ffd go:"] {
        let (slots, _) = found(&format!("{check} 54 50 00 {REVERT}"));
        assert_eq!(slots, ["0x0".to_string()].into(), "{check}");
    }
}

/// Without a check, the caller chooses the slot.
#[test]
fn the_call_value_is_no_zero_without_the_check() {
    for (name, check) in [
        ("no check", ""),
        ("only with a value", "34 15 @fail 57"),
        ("another word", "43 @fail 57"),
        ("not less than one", "6001 34 10 @fail 57"),
    ] {
        for body in [SLOT, MAPPING, ERROR, ERROR_LATER] {
            let behind = |body: &str| found(&format!("{check} {body} {REVERT}"));
            assert_eq!(behind(body), Default::default(), "{name}, {body}");
            // The same code with a zero in the place of the call value.
            let (slots, errors) = behind(&body.replace("34", "5f"));
            assert_eq!(slots.len() + errors.len(), 1, "{name}, {body}");
        }
    }
}

/// A slot is reported if some way leads to it, and an error only if it is the same on every way.
#[test]
fn one_way_without_a_value_is_enough_for_a_slot_but_not_for_an_error() {
    for (name, check) in [
        ("both sides go on", "34 @go 57 go:"),
        ("a way around it", "5f35 @go 57 34 @fail 57 go:"),
    ] {
        let behind = |body: &str| found(&format!("{check} {body} {REVERT}"));
        assert_eq!(behind(SLOT).0, ["0x0".to_string()].into(), "{name}");
        assert_eq!(behind(MAPPING).0, ["map 0x5".to_string()].into(), "{name}");
        assert!(behind(ERROR).1.is_empty(), "{name}");
        assert!(behind(ERROR_LATER).1.is_empty(), "{name}");
    }
}

#[test]
fn truncated_code_does_not_panic() {
    let code = assemble(&format!("34 80 @fail 57 54 50 {ERROR_LATER} {REVERT}"));
    for end in 0..=code.len() {
        let insns = disassemble(&code[..end]);
        analyze_symbolic(&insns, &ControlFlowGraph::build(&insns));
    }
}
