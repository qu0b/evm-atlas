//! What a function does, if all of its paths can be followed.
//!
//! `fixtures/function_bodies/matrix.txt` holds runtimes compiled from the sources next to it. The
//! expected mutabilities are the declared ones; solc reports none that could be stricter.

use evm_re::analyze_bytecode;
use evm_re::selector::Mutability::{self, Nonpayable, Pure, View};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// Generous, because other processes may be using the machine.
const LIMIT: Duration = Duration::from_secs(60);
const MATRIX: &str = include_str!("fixtures/function_bodies/matrix.txt");

/// `(label, selector -> mutability, runtime)`
fn rows() -> Vec<(String, BTreeMap<String, String>, Vec<u8>)> {
    let rows = MATRIX.lines().filter(|line| !line.starts_with('#'));
    rows.map(|line| {
        let fields: Vec<&str> = line.split('|').collect();
        let [name, compiler, functions, runtime] = fields[..] else {
            panic!("malformed row: {line:.80}");
        };
        let functions = functions.split(',').map(|function| {
            let (selector, mutability) = function.split_once(':').expect("selector:mutability");
            (selector.to_string(), mutability.to_string())
        });
        let runtime = hex::decode(runtime).expect("hex runtime");
        (format!("{name} ({compiler})"), functions.collect(), runtime)
    })
    .collect()
}

fn labels(code: &[u8]) -> BTreeMap<String, String> {
    let functions = analyze_bytecode(code).0.dispatch.functions;
    (functions.into_iter())
        .map(|f| (f.selector, format!("{:?}", f.mutability).to_lowercase()))
        .collect()
}

#[test]
fn compiled_functions_get_the_mutability_they_are_declared_with() {
    let rows = rows();
    assert_eq!(rows.len(), 16);
    for (label, declared, runtime) in rows {
        assert_eq!(labels(&runtime), declared, "{label}");
    }
}

/// Assemble hex, `@name` (pushes the address of a label), and `name:` (a `JUMPDEST`).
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

/// The mutability and unresolved-jump flag of a function with this body. A block that reverts is
/// available as `fail`.
fn analyze_body(body: &str) -> (Mutability, bool) {
    let mut code = asm(&format!(
        "5f35 60e0 1c 63aabbccdd 14 @entry 57 5f5ffd entry: 34 @fail 57 @body 56 \
         fail: 5f5ffd body: {body}"
    ));
    // Addresses take two bytes, as in any contract of a realistic size.
    code.push(0xfe);
    code.resize(code.len().max(0x120), 0);
    let functions = analyze_bytecode(&code).0.dispatch.functions;
    assert_eq!(functions.len(), 1);
    (functions[0].mutability, functions[0].has_dynamic_jumps)
}

fn label(body: &str) -> Mutability {
    analyze_body(body).0
}

#[test]
fn a_call_goes_to_a_builtin_if_its_address_is_one_on_every_path() {
    // staticcall(gas, to, 0, 0, 0, 0) in another block than the one that pushes `to`.
    let call = "call: 5f5f5f5f 84 5a fa 00";
    for (name, before, expected) in [
        ("sha256", "6002 @call 56", Pure),
        ("identity", "6004 @call 56", Pure),
        ("another precompile", "6005 @call 56", View),
        ("address zero", "5f @call 56", View),
        ("the caller", "33 @call 56", View),
        (
            "one builtin on both paths",
            "6002 5f35 @call 57 @call 56",
            Pure,
        ),
        // The same call, entered with 2 or with calldataload(0).
        (
            "a builtin on one path",
            "5f35 @other 57 6002 @call 56 other: 5f35 @call 56",
            View,
        ),
        // 2 on one path, 3 on the other. Both are builtins, but their merge is unknown.
        (
            "two builtins",
            "5f35 @other 57 6002 @call 56 other: 6003 @call 56",
            View,
        ),
        // for (i = calldataload(0); i != 0; i--) {}
        (
            "behind a loop",
            "6002 5f35 loop: 80 15 @done 57 6001 90 03 @loop 56 done: 50 @call 56",
            Pure,
        ),
        // The loop counts the address up: 1, 2, 3, ..
        (
            "changed by a loop",
            "6001 loop: 5f35 @call 57 6001 01 @loop 56",
            View,
        ),
        // helper(back) { return }, called twice.
        (
            "behind a helper",
            "6002 @one @helper 56 one: @call @helper 56 helper: 56",
            Pure,
        ),
    ] {
        assert_eq!(label(&format!("{before} {call}")), expected, "{name}");
    }

    // call(gas, 2, value, 0, 0, 0, 0), with `value` from another block.
    let call = "call: 5f5f5f5f 84 6002 5a f1 00";
    for (name, before, expected) in [
        ("nothing", "5f @call 56", Pure),
        ("one wei", "6001 @call 56", Nonpayable),
        ("an unknown value", "5f35 @call 56", Nonpayable),
        (
            "a value on one path",
            "5f35 @other 57 5f @call 56 other: 6001 @call 56",
            Nonpayable,
        ),
    ] {
        assert_eq!(label(&format!("{before} {call}")), expected, "{name}");
    }
}

#[test]
fn a_branch_on_what_deployment_fills_in_can_go_both_ways() {
    let store = "on: 6001 5f 55 00";
    let zeros = "00".repeat(31);
    // if (immutable) store. The immutable is false here, then true.
    assert_eq!(label(&format!("7f{zeros}00 @on 57 00 {store}")), Nonpayable);
    assert_eq!(
        label(&format!("7f{zeros}01 15 @on 57 00 {store}")),
        Nonpayable
    );
    // Vyper copies it from behind the code: codecopy(0, 0x2000, 32); mload(0).
    let copy = "6020 612000 5f 39 5f 51";
    assert_eq!(label(&format!("{copy} @on 57 00 {store}")), Nonpayable);
    // A literal is the same in every copy, so the write is dead code.
    assert_eq!(label(&format!("5f @on 57 00 {store}")), Pure);
}

/// A number can equal the address of a block by chance. If every jump is known, that says nothing.
#[test]
fn numbers_that_look_like_addresses_do_not_change_the_label() {
    // mstore(0, address of `other`), which only another function would jump to.
    let body = |rest: &str| label(&format!("@other 5f 52 {rest} other: 6001 5f 55 00"));
    assert_eq!(body("00"), Pure);
    assert_eq!(body("5f 54 50 00"), View);
    // Also if a helper returns to a known place in between.
    assert_eq!(body("@back @helper 56 back: 00 helper: 56"), Pure);
}

/// `depth` helpers that each call the next one twice: little code with `2^depth` call stacks. The
/// last one runs `last`.
fn nested(depth: usize, last: &str) -> String {
    let helpers: String = (0..depth)
        .map(|n| {
            let next = n + 1;
            format!("h{n}: @a{n} @h{next} 56 a{n}: @b{n} @h{next} 56 b{n}: 56 ")
        })
        .collect();
    format!("{helpers} h{depth}: {last} 56")
}

/// All budgets can be spent on call stacks before the block with the write is entered. No block looks
/// unfinished then: every jump that was seen is resolved.
#[test]
fn a_write_behind_any_number_of_call_stacks_is_never_reported_as_view() {
    for depth in (0..=20).chain([30, 40]) {
        let helpers = nested(depth, "");
        for (name, body) in [
            (
                "after the return",
                format!("@back @h0 56 back: 6001 5f 55 00 {helpers}"),
            ),
            (
                "after a second call",
                format!("@back @leaf 56 back: @then @h0 56 then: 6001 5f 55 00 leaf: 56 {helpers}"),
            ),
            (
                "in the last helper",
                format!("@back @h0 56 back: 00 {}", nested(depth, "6001 5f 55")),
            ),
        ] {
            assert_eq!(label(&body), Nonpayable, "{name}, depth {depth}");
        }
    }
    // Paths that were followed to their end need no such caution.
    for depth in 0..=8 {
        let helpers = nested(depth, "");
        assert_eq!(
            label(&format!("@back @h0 56 back: 00 {helpers}")),
            Pure,
            "{depth}"
        );
        let load = format!("@back @h0 56 back: 5f 54 50 00 {helpers}");
        assert_eq!(label(&load), View, "{depth}");
    }
}

#[test]
fn a_jump_that_cannot_be_followed_is_reported() {
    // jump(calldataload(0)), also if only one path gets there.
    assert_eq!(analyze_body("5f35 56"), (View, true));
    assert_eq!(analyze_body("5f35 @on 57 00 on: 5f35 56"), (View, true));
    // A jump to an invalid destination halts, so it is known.
    assert_eq!(analyze_body("6001 56"), (Pure, false));
    // `throw` in solc before 0.4.10.
    assert_eq!(analyze_body("5f35 6001 57 00"), (Pure, false));
}

#[test]
fn malformed_and_hostile_bodies_are_bounded() {
    for (_, _, runtime) in rows() {
        for cut in (0..runtime.len()).step_by(97) {
            analyze_bytecode(&runtime[..cut]);
        }
        for at in (0..runtime.len()).step_by(211) {
            let mut code = runtime.clone();
            code[at] ^= 0x57;
            analyze_bytecode(&code);
        }
    }
    // 300 functions with a deep stack that share helpers with a million call stacks.
    let functions = 0..300;
    let tests = functions
        .clone()
        .map(|n| format!("80 63aabb{n:04x} 14 @f{n} 57 "));
    let entries = functions.map(|n| format!("f{n}: 34 @fail 57 {} @back @h0 56 ", "36".repeat(40)));
    let code = asm(&format!(
        "5f35 60e0 1c {} fail: 5f5ffd {} back: 6001 5f 55 00 {}",
        tests.collect::<String>(),
        entries.collect::<String>(),
        nested(20, "")
    ));
    let start = Instant::now();
    let labels = labels(&code);
    let elapsed = start.elapsed();
    assert_eq!(labels.len(), 300);
    assert!(labels.values().all(|label| label == "nonpayable"));
    assert!(elapsed < LIMIT, "{elapsed:?}");
}
