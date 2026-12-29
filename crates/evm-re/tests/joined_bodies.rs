//! Bodies of functions whose ways meet again behind a condition.
//!
//! Each way is followed to its end, so what comes behind the condition is found once for each of them. If it is the same,
//! it is written once, as in the source. The bodies were compiled and run against the runtimes in `fixtures/joined`:
//! 60 calls of each function, with the same output, failure, storage, and events.

use evm_re::emit::emit_solidity_skeleton_with_code;
use evm_re::{analyze_bytecode, keccak256_hex};
use std::collections::BTreeMap;

const JOINED: &str = include_str!("fixtures/joined/joined.txt");

/// The body of the function with this signature in each of the eleven builds, by the name of the build.
fn bodies(signature: &str) -> Vec<(&'static str, String)> {
    let selector = keccak256_hex(signature.as_bytes())[..10].to_string();
    let names = BTreeMap::from([(selector.clone(), vec![signature.to_string()])]);
    let rows = JOINED.lines().filter(|line| !line.starts_with('#'));
    let bodies = rows.map(|row| {
        let [_, build, code] = row.split('|').collect::<Vec<_>>()[..] else {
            panic!("{row}");
        };
        let code = hex::decode(code).unwrap();
        let analysis = analyze_bytecode(&code).0;
        let text = emit_solidity_skeleton_with_code(&code, &analysis, &names, &BTreeMap::new());
        let line = text.lines().find(|line| line.contains(&selector));
        let (_, body) = line.expect(build).split_once("*/").unwrap();
        (build, body.trim().trim_end_matches('}').trim().to_string())
    });
    let bodies: Vec<_> = bodies.collect();
    assert_eq!(bodies.len(), 11);
    bodies
}

/// How often each of these pieces is in the body of a function, in every build.
#[track_caller]
fn assert_counts(signature: &str, pieces: &[(&str, usize)]) {
    for (build, body) in bodies(signature) {
        for (piece, count) in pieces {
            let found = body.matches(piece).count();
            assert_eq!(found, *count, "`{piece}` in {build}: {body}");
        }
    }
}

#[test]
fn what_comes_behind_a_condition_is_written_once() {
    assert_counts(
        "set(uint256)",
        &[
            (
                "if (msg.sender != slot_0) { require(msg.sender == slot_1, ",
                1,
            ),
            ("\"not allowed\"); } slot_2 = arg0; _log1(", 1),
            ("_log1(", 1),
            ("slot_2 = ", 1),
        ],
    );
    assert_counts(
        "move(address,address,uint256)",
        &[
            ("else", 0),
            ("\"allowance\"", 1),
            ("\"balance\"", 1),
            ("mapping_slot_5[arg0][msg.sender] = ", 1),
            ("mapping_slot_4[arg0] = ", 1),
            ("mapping_slot_4[arg1] = ", 1),
            ("_log3(", 1),
            ("return", 1),
        ],
    );
    assert_counts(
        "either(bool,uint256)",
        &[
            ("if (arg0) { slot_2 = arg1; } else { slot_3 = arg1; } ", 1),
            ("_log1(", 1),
        ],
    );
    // The next round of a loop is such a place, too.
    assert_counts(
        "count(uint256,uint256)",
        &[
            ("while (", 1),
            ("} else {", 1),
            ("loop2 = loop2 + 1;", 1),
            ("continue;", 0),
            ("return (", 1),
        ],
    );
}

/// Five conditions have 32 ways. On each of them, there are at most five questions.
#[test]
fn many_ways_become_a_short_body() {
    for (build, body) in bodies("flags(bool,bool,bool,bool,bool,uint256)") {
        assert_eq!(body.matches("if (").count(), 5, "{build}: {body}");
        assert_eq!(body.matches("_log1(").count(), 1, "{build}: {body}");
        for (flag, slot) in ["slot_9", "slot_a", "slot_b", "slot_c", "slot_d"]
            .iter()
            .enumerate()
        {
            let set = format!("if (arg{flag}) {{ {slot} = arg5; }}");
            assert!(body.contains(&set), "{build}: no `{set}` in {body}");
        }
    }
}

/// A way that returns in the middle keeps its own end, and the others share theirs.
#[test]
fn a_way_may_leave_before_the_others_meet() {
    assert_counts(
        "leaves(uint256)",
        &[("if (", 2), ("slot_2 = arg0;", 1), ("slot_3 = arg0;", 1)],
    );
}

/// The ends look alike in the source, but each way has something else for them. If one of them was written behind both,
/// the body would do something wrong.
#[test]
fn ends_that_differ_are_written_for_each_way() {
    for signature in [
        "differs(bool,uint256)",
        "reads(bool,uint256)",
        "swaps(bool)",
        "asks(bool,address)",
    ] {
        for (build, body) in bodies(signature) {
            assert_eq!(
                body.matches("return").count(),
                2,
                "{build}: {signature}: {body}"
            );
            assert!(!body.contains("else"), "{build}: {signature}: {body}");
        }
    }
    for (build, body) in bodies("asks(bool,address)") {
        assert_eq!(
            body.matches("uint256 answer0 = ").count(),
            2,
            "{build}: {body}"
        );
    }
}
