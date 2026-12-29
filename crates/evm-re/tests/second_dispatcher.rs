//! A contract that hands calls which its own dispatcher does not know to other contracts, by a second chain of
//! comparisons: `if or(eq(msg.sig, A), eq(msg.sig, B)) { delegatecall(FACET) }`. One on mainnet has 78 of them.

use evm_re::analyze_bytecode;
use std::collections::{BTreeMap, BTreeSet};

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

const OWN: u32 = 0xaabb_ccdd;

/// `n` selectors all over the range, none of them [`OWN`].
fn selectors(n: u32) -> Vec<u32> {
    (1..=n).map(|i| i.wrapping_mul(0x9e37_79b1)).collect()
}

/// One function behind `shr(224, calldataload(0))`, then a chain that compares `msg.sig` with `others`. A match goes to
/// `target`, and all other calls fail.
fn two_dispatchers(others: &[u32], target: &str) -> Vec<u8> {
    let compare = |x: &u32| format!("63{x:08x} 60e0 1b 81 14 @other 57 ");
    let chain: String = others.iter().map(compare).collect();
    asm(&format!(
        "5f35 60e0 1c 63{OWN:08x} 14 @own 57 5f35 6001 60e0 1b 6001 90 03 19 16 {chain} 5f 5f fd \
         own: 6001 5f 55 00 other: {target}"
    ))
}

/// The selectors of a report, and whether other calls are accepted.
fn report(code: &[u8]) -> (BTreeSet<u32>, bool) {
    let dispatch = analyze_bytecode(code).0.dispatch;
    let number = |s: &str| u32::from_str_radix(&s[2..], 16).expect("a selector");
    let functions = dispatch.functions.iter();
    let functions = functions.map(|f| number(&f.selector)).collect();
    (functions, dispatch.has_fallback_or_receive)
}

const RETURNS_ONE: &str = "6001 5f 52 6020 5f f3";

#[test]
fn each_comparison_of_the_second_chain_is_a_function() {
    for n in [1, 40, 78, 150] {
        let others = selectors(n);
        let expected: BTreeSet<u32> = others.iter().copied().chain([OWN]).collect();
        let found = report(&two_dispatchers(&others, RETURNS_ONE));
        assert_eq!(found, (expected, false), "{n}");
    }
}

/// Nobody can try 4,000 selectors one by one in the time for a report. Then it may not claim that no other call is accepted.
#[test]
fn a_chain_that_is_too_long_leaves_other_calls_open() {
    let others = selectors(4_000);
    let (functions, accepts_others) = report(&two_dispatchers(&others, RETURNS_ONE));
    let is_complete = others.iter().all(|s| functions.contains(s));
    assert!(is_complete || accepts_others);
    assert!(functions.contains(&OWN));
}

/// The same comparisons, but a match fails like everything else.
#[test]
fn a_comparison_that_changes_nothing_is_no_function() {
    let found = report(&two_dispatchers(&selectors(150), "5f 5f fd"));
    assert_eq!(found, (BTreeSet::from([OWN]), false));
}
