//! Walks keep a digest of each state that they have seen instead of the state. A contract must not be able to hold two
//! states that have the same one: the walk would take the second for the first, and the report would not say what it
//! leads to.
//!
//! With a key that everybody knows, such states are easy to find. The digest of the memory is the XOR of one hash per
//! byte, so among the changes to 65 bytes there is always a set that changes nothing.

use evm_re::analyze_bytecode;
use evm_re::selector::Mutability;
use std::collections::BTreeMap;
use std::hash::{DefaultHasher, Hash, Hasher};

/// Where the four words are that the paths write. The first byte of each is zero: 32 bytes could be an `immutable`, whose
/// value some walks do not trust.
const START: usize = 0x80;
const LEN: usize = 128;
type Memory = [u8; LEN];

/// The hash of one constant byte in memory with the key of `DefaultHasher`, which is always zero.
fn public_hash(place: usize, byte: u8) -> u64 {
    let mut hasher = DefaultHasher::new();
    let (first_variant, is_from_code) = (0isize, false);
    (START + place, first_variant, byte, is_from_code).hash(&mut hasher);
    hasher.finish()
}

fn public_digest(memory: &Memory) -> u64 {
    let hashes = memory.iter().enumerate();
    hashes.fold(0, |all, (place, &byte)| all ^ public_hash(place, byte))
}

/// Two memories that differ, but not in their public digest.
fn equal_digests() -> [Memory; 2] {
    let decoy: Memory = std::array::from_fn(|place| if place % 32 == 0 { 0 } else { 0x11 });
    // Sums of changes, each with the places that take part in it. No two of them have the same highest bit.
    let mut sums: Vec<(u64, u128)> = Vec::new();
    for place in (0..LEN).filter(|place| place % 32 > 0) {
        let change = public_hash(place, 0x11) ^ public_hash(place, 0x22);
        let (sum, places) = sums
            .iter()
            .fold((change, 1 << place), |(sum, places), other| {
                let is_smaller = sum ^ other.0 < sum;
                if is_smaller {
                    (sum ^ other.0, places ^ other.1)
                } else {
                    (sum, places)
                }
            });
        if sum == 0 {
            let changed = |place| places >> place & 1 == 1;
            return [
                decoy,
                std::array::from_fn(|p| if changed(p) { 0x22 } else { decoy[p] }),
            ];
        }
        sums.push((sum, places));
    }
    unreachable!("65 numbers of 64 bits always have such a sum");
}

/// `name:` is a `JUMPDEST`, `@name` a `PUSH2` of its address, and everything else hex.
fn assemble(source: &str) -> Vec<u8> {
    let mut labels = BTreeMap::new();
    let mut code = Vec::new();
    let mut uses = Vec::new();
    for word in source.split_whitespace() {
        if let Some(name) = word.strip_suffix(':') {
            labels.insert(name, code.len());
            code.push(0x5b);
        } else if let Some(name) = word.strip_prefix('@') {
            uses.push((code.len() + 1, name));
            code.extend([0x61, 0, 0]);
        } else {
            code.extend(hex::decode(word).unwrap());
        }
    }
    for (at, name) in uses {
        code[at..at + 2].copy_from_slice(&(labels[name] as u16).to_be_bytes());
    }
    code
}

fn writes(memory: &Memory) -> String {
    let words = memory.chunks(32).enumerate();
    let words = words
        .map(|(n, word)| format!("7e{} 60{:02x} 52 ", hex::encode(&word[1..]), START + 32 * n));
    words.collect()
}

/// Jumps to `open` if the memory is not `decoy`.
fn asks(decoy: &Memory, hidden: &Memory) -> String {
    let at = (0..LEN)
        .step_by(32)
        .find(|&at| hidden[at..at + 32] != decoy[at..at + 32])
        .unwrap();
    format!(
        "60{:02x} 51 7e{} 14 15 @open 57",
        START + at,
        hex::encode(&decoy[at + 1..at + 32])
    )
}

/// The caller chooses one of three paths. Each writes its memory and goes on at the same block, which has the function
/// `0xdeadbeef` for `hidden` only. Every call succeeds, unless `hidden` was called with another selector.
fn hidden_function(paths: [&Memory; 3], asks: &str) -> Vec<u8> {
    let [first, second, third] = paths.map(writes);
    assemble(&format!(
        "33 6003 16 80 15 @first 57 6001 14 @second 57 {third} @join 56
         first: 50 {first} @join 56
         second: {second} @join 56
         join: {asks} 00
         open: 5f 35 60e0 1c 63deadbeef 14 @function 57 5f 5f fd
         function: 602a 5f 55 00"
    ))
}

/// `0xdeadbeef` with an argument that chooses one of two paths. Only the one with the hidden memory takes ether.
fn hidden_payment(paths: [&Memory; 2], asks: &str) -> Vec<u8> {
    let [first, second] = paths.map(writes);
    assemble(&format!(
        "5f 35 60e0 1c 63deadbeef 14 @function 57 5f 5f fd
         function: 6004 35 @first 57 {second} @join 56
         first: {first} @join 56
         join: {asks} 34 @refuse 57
         open: 602a 5f 52 6020 5f f3
         refuse: 5f 5f fd"
    ))
}

#[test]
fn no_function_hides_behind_an_equal_digest() {
    let [decoy, hidden] = equal_digests();
    assert_ne!(decoy, hidden);
    assert_eq!(public_digest(&decoy), public_digest(&hidden));
    // The walk follows a state twice, so the third path is the one that it would drop. Which one is the third depends on
    // the order in which it takes the paths.
    for place in 0..3 {
        let mut paths = [&decoy; 3];
        paths[place] = &hidden;
        let code = hidden_function(paths, &asks(&decoy, &hidden));
        let dispatch = analyze_bytecode(&code).0.dispatch;
        let selectors: Vec<_> = dispatch
            .functions
            .iter()
            .map(|f| f.selector.as_str())
            .collect();
        assert_eq!(selectors, ["0xdeadbeef"], "hidden on path {place}");
        assert!(dispatch.has_fallback_or_receive, "hidden on path {place}");
    }
}

#[test]
fn no_payment_hides_behind_an_equal_digest() {
    let [decoy, hidden] = equal_digests();
    let label = |paths| {
        let code = hidden_payment(paths, &asks(&decoy, &hidden));
        analyze_bytecode(&code).0.dispatch.functions[0].mutability
    };
    assert_eq!(label([&decoy, &hidden]), Mutability::Payable);
    assert_eq!(label([&hidden, &decoy]), Mutability::Payable);
    // If no path has the hidden memory, no call with ether succeeds.
    assert_eq!(label([&decoy, &decoy]), Mutability::Pure);
}
