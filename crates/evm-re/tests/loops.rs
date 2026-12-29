//! Bodies of functions with a loop whose number of rounds only a call shows.
//!
//! A round is followed once, with a word that nothing is known about at each place that a round changes. So the body is
//! right for every round only if all of these places are found. `fixtures/loops/loops.sol` has loops of all kinds, and
//! `hidden.sol` loops that do something in a later round that the first ones do not show. The bodies below were compiled
//! and run against these runtimes: 60 calls of each function, with the same output, failure, storage, and events.

use evm_re::emit::emit_solidity_skeleton_with_code;
use evm_re::{analyze_bytecode, keccak256_hex};
use std::collections::BTreeMap;

const LOOPS: &str = include_str!("fixtures/loops/loops.txt");
const HIDDEN: &str = include_str!("fixtures/loops/hidden.txt");
const TEXTS: &str = include_str!("fixtures/loops/texts.txt");
const AGAIN: &str = include_str!("fixtures/loops/again.txt");

/// The body of each function in the skeleton of `code`.
fn bodies(code: &[u8], signatures: &[&str]) -> BTreeMap<String, String> {
    let selector = |signature: &str| keccak256_hex(signature.as_bytes())[..10].to_string();
    let names = signatures.iter().map(|&s| (selector(s), vec![s.into()]));
    let names: BTreeMap<String, Vec<String>> = names.collect();
    let analysis = analyze_bytecode(code).0;
    let text = emit_solidity_skeleton_with_code(code, &analysis, &names, &BTreeMap::new());
    let body = |signature: &&str| {
        let line = text.lines().find(|l| l.contains(&selector(signature)))?;
        let body = line.split_once("*/")?.1.trim().strip_suffix('}')?;
        Some((signature.to_string(), body.trim().to_string()))
    };
    signatures.iter().filter_map(body).collect()
}

/// The name of each build, and its bodies.
fn builds(
    matrix: &'static str,
    signatures: &[&str],
) -> Vec<(&'static str, BTreeMap<String, String>)> {
    let rows = matrix.lines().filter(|line| !line.starts_with('#'));
    let builds = rows.map(|row| {
        let [_, build, code] = row.split('|').collect::<Vec<_>>()[..] else {
            panic!("{row}");
        };
        (build, bodies(&hex::decode(code).unwrap(), signatures))
    });
    let builds: Vec<_> = builds.collect();
    assert_eq!(builds.len(), 11);
    builds
}

/// The body in the build of solc 0.8.28 with the optimizer, and that all builds have one.
fn body<'a>(builds: &'a [(&str, BTreeMap<String, String>)], signature: &str) -> &'a str {
    for (build, bodies) in builds {
        assert!(
            bodies[signature].contains("while ("),
            "{build}: {signature}"
        );
    }
    let (_, bodies) = builds
        .iter()
        .find(|(build, _)| *build == "0.8.28 optimized")
        .unwrap();
    &bodies[signature]
}

#[test]
fn a_loop_over_numbers_is_written_as_one() {
    let signatures = [
        "root(uint256)",
        "digits(uint256)",
        "divisor(uint256,uint256)",
        "both(uint256,uint256)",
        "halves(uint256,uint256)",
    ];
    let builds = builds(LOOPS, &signatures);
    assert_eq!(
        body(&builds, "root(uint256)"),
        "uint256 loop0 = arg0; uint256 loop1 = (arg0 / 2) + 1; \
         while (loop1 < loop0) { loop0 = loop1; loop1 = (loop1 + (arg0 / loop1)) / 2; } return loop0;"
    );
    assert_eq!(
        body(&builds, "digits(uint256)"),
        "uint256 loop0 = arg0; uint256 loop1 = 0; \
         while (loop0 != 0) { loop0 = loop0 / 10; loop1 = loop1 + 1; } return loop1;"
    );
    // Both new values are computed from both old ones.
    assert_eq!(
        body(&builds, "divisor(uint256,uint256)"),
        "uint256 loop0 = arg0; uint256 loop1 = arg1; \
         while (loop1 != 0) { (loop0, loop1) = (loop1, loop0 % loop1); } return loop0;"
    );
    // The second loop begins with what the first one has left, and one function is called twice.
    assert_eq!(
        body(&builds, "both(uint256,uint256)"),
        "uint256 loop0 = arg0; while (loop0 > 7) { loop0 = loop0 / 3; } \
         uint256 loop1 = arg1; uint256 loop2 = loop0; \
         while (loop1 > 9) { loop1 = loop1 / 5; loop2 = loop2 + 1; } return loop2;"
    );
    let halves = body(&builds, "halves(uint256,uint256)");
    assert_eq!(halves.matches("while (").count(), 2, "{halves}");
}

#[test]
fn a_loop_reads_and_writes_storage() {
    let signatures = [
        "sum()",
        "has(address)",
        "place(address)",
        "last(address)",
        "spread(uint256)",
        "shrink(uint256)",
        "announce(uint256,uint256)",
        "check(uint256)",
        "table(uint256,uint256)",
    ];
    let builds = builds(LOOPS, &signatures);
    for signature in signatures {
        body(&builds, signature);
    }
    // It leaves the loop from the middle.
    assert_eq!(
        body(&builds, "has(address)"),
        "unchecked { uint256 loop0 = 0; while (loop0 < _load(1)) { \
         if (uint160(arg0) == uint160(_load(uint256(keccak256(abi.encode(1))) + loop0))) { return true; } \
         loop0 = loop0 + 1; } return false; }"
    );
    assert_eq!(
        body(&builds, "last(address)"),
        "address loop0 = arg0; while (mapping_slot_3[loop0] != address(0)) { loop0 = mapping_slot_3[loop0]; } \
         return loop0;"
    );
    // What the loop writes decides about the next round, and is there behind it.
    let shrink = body(&builds, "shrink(uint256)");
    let start = "while (arg0 < slot_4) { slot_4 = slot_4 / 2; } _log1(abi.encode(arg0, slot_4), 0x";
    assert!(shrink.starts_with(start), "{shrink}");
    // A round that ends early. Whatever it does, the next one begins in the same way.
    let announce = body(&builds, "announce(uint256,uint256)");
    let early = "while (loop0 < arg1) { if (slot_5 != loop0) { _log1(abi.encode(loop0, mapping_slot_2[msg.sender]), 0x";
    assert!(announce.contains(early), "{announce}");
    assert!(
        announce.ends_with("); } loop0 = loop0 + 1; } }"),
        "{announce}"
    );
    // A loop in a loop.
    let table = body(&builds, "table(uint256,uint256)");
    assert_eq!(table.matches("while (").count(), 2, "{table}");
    assert!(table.contains("while (loop3 < arg1) {"), "{table}");
}

#[test]
fn what_only_a_later_round_shows_is_in_the_body() {
    let signatures = [
        "late(uint256)",
        "remembers(uint256)",
        "grows(address,uint256)",
        "chain(uint256,uint256)",
        "cached(uint256)",
        "replaced(uint256)",
        "leaves(uint256,uint256,uint256)",
        "atLeastOnce(uint256)",
        "around(uint256)",
        "turns(uint256)",
    ];
    let builds = builds(HIDDEN, &signatures);
    for signature in signatures {
        body(&builds, signature);
    }
    // The first round changes one word, the second one another, and the third one the result.
    let late = body(&builds, "late(uint256)");
    let round = "{ loop0 = loop1; loop1 = loop2; loop2 = 7; loop3 = loop3 + 1; }";
    assert!(late.contains(round), "{late}");
    // The first round finds 5 in memory, and each later one what the one before has left there.
    let remembers = body(&builds, "remembers(uint256)");
    assert!(remembers.contains("uint256 loop2 = 5;"), "{remembers}");
    assert!(remembers.contains("loop2 = loop1 + 11;"), "{remembers}");
    // It is an address before the first round only.
    let grows = body(&builds, "grows(address,uint256)");
    assert!(grows.contains("uint256 loop0 = uint160(arg0);"), "{grows}");
    // A flag that each round turns around.
    let turns = body(&builds, "turns(uint256)");
    assert!(
        turns.contains("= false;") && turns.contains("= true;"),
        "{turns}"
    );
    // The number of rounds was read before the loop, which changes the slot.
    let cached = body(&builds, "cached(uint256)");
    let before = "uint256 before0 = slot_0; while (loop0 < before0) {";
    assert!(cached.contains(before), "{cached}");
    let replaced = body(&builds, "replaced(uint256)");
    assert!(
        replaced.starts_with("uint256 before0 = slot_0; while (arg0 < slot_0) {"),
        "{replaced}"
    );
    assert!(replaced.ends_with("return slot_0 ^ before0;"), "{replaced}");
    // The slot that is read may be the one that the round before has written.
    let chain = body(&builds, "chain(uint256,uint256)");
    let order = "uint256 before0 = mapping_slot_2[loop0]; mapping_slot_2[arg0] = loop1 + 40; loop0 = before0;";
    assert!(chain.contains(order), "{chain}");
}

/// The first text that is tried has 32 bytes, so its length is not another number in each round, but is one in each
/// call. And a word of memory of which a round changes one byte is no variable.
#[test]
fn a_loop_that_depends_on_a_size_has_no_body() {
    let signatures = ["sized(string,uint256)", "counted(string)", "piece(uint256)"];
    for (build, bodies) in builds(HIDDEN, &signatures) {
        for signature in signatures {
            assert_eq!(bodies[signature], "", "{build}: {signature}");
        }
    }
}

/// A loop around it, of which the code says how many rounds it has, reaches a loop again after it was left. Then both are
/// one loop with two ways to go on.
#[test]
fn a_loop_may_be_reached_again() {
    let signatures = [
        "fixedAround(uint256)",
        "between(uint256)",
        "shorter(uint256)",
        "byHand(uint256)",
        "inLoop(uint256,uint256)",
        "twoSteps(uint256)",
        "back(uint256,uint256)",
    ];
    let builds = builds(AGAIN, &signatures);
    for signature in signatures {
        body(&builds, signature);
    }
    let fixed = body(&builds, "fixedAround(uint256)");
    assert_eq!(fixed.matches("while (").count(), 1, "{fixed}");
    assert_eq!(fixed.matches("continue; }").count(), 2, "{fixed}");
    assert!(fixed.contains(" < 3) {"), "{fixed}");
    // Each call of one function has a loop of its own.
    let by_hand = body(&builds, "byHand(uint256)");
    assert_eq!(by_hand.matches("while (").count(), 3, "{by_hand}");
}

/// The size of a text, or its place, is the caller's choice. What a round takes from it for the next one is equal to what
/// was there before in the first call that is tried, or is no other number for it. Calls of other sizes show that.
/// Without the text, there is a body.
#[test]
fn what_a_round_takes_from_a_size_is_seen() {
    let with_a_size = [
        "chance(string,uint256)",
        "chanceInMemory(string,uint256)",
        "flagged(string,uint256)",
        "bound(string,uint256)",
        "boundByList(uint256[],uint256)",
        "hashed(string,uint256)",
        "offset(string,uint256)",
        "size(string,uint256)",
    ];
    let without = "beside(string,uint256)";
    let signatures = [&with_a_size[..], &[without]].concat();
    let builds = builds(TEXTS, &signatures);
    body(&builds, without);
    for (build, bodies) in builds {
        for signature in with_a_size {
            assert_eq!(bodies[signature], "", "{build}: {signature}");
        }
    }
}

/// Whatever bytes are changed or missing, there is a report, and it takes a limited time.
#[test]
fn broken_loops_are_no_problem() {
    let signatures = [
        "divisor(uint256,uint256)",
        "spread(uint256)",
        "table(uint256,uint256)",
    ];
    let row = LOOPS
        .lines()
        .find(|line| line.contains("|0.8.28 optimized|"))
        .unwrap();
    let code = hex::decode(row.rsplit('|').next().unwrap()).unwrap();
    for end in (0..code.len()).step_by(131) {
        bodies(&code[..end], &signatures);
    }
    for at in (0..code.len()).step_by(113) {
        let mut broken = code.clone();
        broken[at] ^= 0x01;
        bodies(&broken, &signatures);
    }
}
