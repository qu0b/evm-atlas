//! What a function does, if all of its paths can be followed.
//!
//! `fixtures/function_bodies/matrix.txt` holds runtimes compiled from the sources next to it. The
//! expected mutabilities are the declared ones; solc reports none that could be stricter.

mod timing;

use evm_re::analyze_bytecode;
use evm_re::selector::Mutability::{self, Nonpayable, Pure, View};
use std::collections::BTreeMap;
use std::time::Duration;
use timing::timed;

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
    assert_eq!(rows.len(), 20);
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

    // One that fills the word looks like a literal: if (a == 0) store, and if (a != b) store.
    let hash = "a7".repeat(32);
    assert_eq!(label(&format!("7f{hash} 15 @on 57 00 {store}")), Nonpayable);
    assert_eq!(
        label(&format!("7f{hash} 80 18 @on 57 00 {store}")),
        Nonpayable
    );
    // Not if it begins with ones, as masks and negative numbers do.
    let ones = "ff".repeat(32);
    assert_eq!(label(&format!("7f{ones} 15 @on 57 00 {store}")), Pure);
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
            // jump(calldataload(4)), and no literal leads to the write.
            (
                "behind a computed jump",
                format!("@back @h0 56 back: 6004 35 56 {helpers} 5b 6001 5f 55 00"),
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

/// Stores one of `n` addresses in each of four words of memory. They tell contexts apart, so there are up to `n^4` of them,
/// although no call waits.
fn choices(n: usize) -> String {
    let word = |word: usize| {
        // if (calldataload(choice)) mstore(32 * word, address of `d`)
        let tests: String = (0..n)
            .map(|choice| format!("60{choice:02x} 35 @set{word}x{choice} 57 "))
            .collect();
        let stores: String = (0..n)
            .map(|choice| {
                let at = 32 * word;
                format!("set{word}x{choice}: @d{choice} 60{at:02x} 52 @next{word} 56 ")
            })
            .collect();
        format!("{tests} @next{word} 56 {stores} next{word}: ")
    };
    (0..4).map(word).collect()
}

/// The walk of a function can run out of states before it gets to a jump, or before it has seen every address that the jump
/// gets. What it knows about such a jump is not all of it.
#[test]
fn a_walk_that_was_cut_off_knows_no_computed_jump() {
    for n in [1, 2, 4, 8, 12, 20] {
        let ends: String = (0..n).map(|choice| format!("d{choice}: 00 ")).collect();
        // Every choice takes this way, and most of the budget goes there.
        let choices = choices(n) + &"5b ".repeat(60);
        for (name, body) in [
            // jump(calldataload(4)), and no literal leads to the write.
            ("never reached", format!("{choices} 6004 35 56 {ends}")),
            // The same `JUMP` goes to `first` before that.
            (
                "reached with another address",
                format!("@first @leaf 56 first: {choices} 6004 35 @leaf 56 leaf: 56 {ends}"),
            ),
        ] {
            assert_eq!(
                analyze_body(&format!("{body} 5b 6001 5f 55 00")),
                (Nonpayable, true),
                "{name}, {n} choices"
            );
        }
        // The same states without such a jump. The write behind them is dead code.
        let body = format!("{choices} 00 {ends} {WRITER}");
        assert_eq!(analyze_body(&body), (Pure, false), "{n} choices");
    }
}

/// Pushes a number that is also the address of a write, and drops it. Only following every path shows
/// that nothing jumps there.
const LOOKALIKE: &str = "@writer 36 50 50";
const WRITER: &str = "writer: 6001 5f 55 00";

#[test]
fn a_number_is_no_jump_target_in_functions_with_many_call_stacks() {
    for depth in 0..=11 {
        let helpers = nested(depth, "");
        let body = format!("{LOOKALIKE} @back @h0 56 back: 00 {helpers} {WRITER}");
        assert_eq!(label(&body), Pure, "depth {depth}");
        // The same number, and something does jump there.
        let body = format!("{LOOKALIKE} @back @h0 56 back: @writer 56 {helpers} {WRITER}");
        assert_eq!(label(&body), Nonpayable, "depth {depth}");
    }
}

/// Functions that need too much work come first, and still leave enough for the others.
#[test]
fn functions_that_need_too_much_work_do_not_starve_the_others() {
    let mut bodies = vec!["34 @fail 57 @done @h0 56".to_string(); 60];
    bodies.push(format!("34 @fail 57 {LOOKALIKE} 00"));
    let shared = format!("done: 00 {} {WRITER}", nested(24, ""));
    let labels = labels(&dispatch_to(&bodies, &shared));
    assert_eq!(labels.len(), bodies.len());
    assert_eq!(
        labels.values().next_back().map(String::as_str),
        Some("pure")
    );
}

#[test]
fn a_jump_that_cannot_be_followed_is_reported() {
    // jump(calldataload(4)), also if only one path gets there.
    assert_eq!(analyze_body("6004 35 56"), (View, true));
    assert_eq!(
        analyze_body("6004 35 @on 57 00 on: 6004 35 56"),
        (View, true)
    );
    // A jump to an invalid destination halts, so it is known.
    assert_eq!(analyze_body("6001 56"), (Pure, false));
    // The first word of the calldata begins with the selector, so it is larger than any address.
    assert_eq!(analyze_body("5f35 56"), (Pure, false));
    assert_eq!(analyze_body("5f35 @on 57 00 on: 5f35 56"), (Pure, false));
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
    let (labels, spent) = timed(|| labels(&code));
    assert_eq!(labels.len(), 300);
    assert!(labels.values().all(|label| label == "nonpayable"));
    assert!(spent < LIMIT, "{spent:?}");
}

/// A contract that dispatches to `bodies`, followed by `shared` code.
fn dispatch_to(bodies: &[String], shared: &str) -> Vec<u8> {
    let tests: String = (0..bodies.len())
        .map(|n| format!("80 63aabb{n:04x} 14 @f{n} 57 "))
        .collect();
    let bodies: String = (bodies.iter().enumerate())
        .map(|(n, body)| format!("f{n}: {body} "))
        .collect();
    asm(&format!(
        "5f35 60e0 1c {tests} fail: 5f5ffd {bodies} {shared}"
    ))
}

/// Every function runs into the next one, and all of them share a maze that ends in a check of the
/// call value, a write, and a jump that cannot be followed. No walk gets through that.
///
/// The functions share one budget, so four times as many must not take four times as long.
#[test]
fn many_functions_that_reach_the_whole_contract_share_one_budget() {
    let maze: String = (0..900)
        .map(|n| format!("m{n}: 33 @m{} 57 36 ", (n * 389 + 7) % 900))
        .collect();
    let shared = format!("{maze} 34 @fail 57 33 @far 57 6001 5f 55 00 far: 5f35 56");
    let cost = |functions: usize| {
        let code = dispatch_to(&vec!["36".to_string(); functions], &shared);
        let (labels, spent) = timed(|| labels(&code));
        assert_eq!(labels.len(), functions);
        for (selector, label) in labels {
            // Running out of budget never leads to a claim that the function does not write.
            let claims_nothing = label == "nonpayable" || label == "payable";
            assert!(claims_nothing, "{selector}: {label}");
        }
        spent
    };
    let (few, many) = std::thread::scope(|scope| {
        let many = scope.spawn(|| cost(1_200));
        (cost(300), many.join().expect("analysis finishes"))
    });
    assert!(many < few * 5 / 2, "{few:?} -> {many:?}");
}

/// The shared budget is far beyond what as many ordinary functions need.
#[test]
fn many_ordinary_functions_keep_exact_labels() {
    let kinds = [
        ("6001", Pure),
        ("5f 54", View),
        ("6001 5f 55 5f", Nonpayable),
    ];
    let bodies: Vec<String> = (0..1_000)
        .map(|n| {
            let (body, _) = kinds[n % kinds.len()];
            format!("34 @fail 57 {body} @b{n} @helper 56 b{n}: 00")
        })
        .collect();
    let labels = labels(&dispatch_to(&bodies, "helper: 5f35 @skip 57 5b skip: 56"));
    assert_eq!(labels.len(), bodies.len());
    for (n, label) in labels.into_values().enumerate() {
        let (_, expected) = kinds[n % kinds.len()];
        assert_eq!(label, format!("{expected:?}").to_lowercase(), "{n}");
    }
}

const WRITE: &str = "write: 6001 5f 55 00";

/// `staticcall(gas, calldataload(4), 0, 0, 0, 0)`.
const CALL: &str = "5f5f5f5f 6004 35 5a fa";

/// Legacy solc tests the result of a call twice in a `try`. If the call failed, the returned values are not on the
/// stack, and a walk that enters the code for a success would take a word below them for the return address.
#[test]
fn both_ways_through_a_try_return_to_the_caller() {
    let decoded = "80 15 @end 57 50 6007 6008 6001 end: @ok 57 56 ok: 50 50 56 ret: 00";
    assert_eq!(
        analyze_body(&format!("@ret {CALL} {decoded}")),
        (View, false)
    );
    // An address for `CREATE`, which is zero if it failed.
    let created = "80 15 @end 57 6001 end: @ok 57 56 ok: 50 56 ret: 00";
    let creation = analyze_body(&format!("@ret 5f5f5f f0 {created}"));
    assert_eq!(creation, (Nonpayable, false));
}

#[test]
fn a_call_that_failed_did_not_succeed() {
    for (name, tests) in [
        ("zero", "80 15 @failed 57 00 failed: @write 57 00"),
        ("not zero", "80 @fine 57 @write 57 00 fine: 00"),
        (
            "zero twice",
            "80 15 15 @fine 57 15 15 @write 57 00 fine: 00",
        ),
        ("succeeded", "80 15 81 @fine 57 50 00 fine: @write 57 50 00"),
    ] {
        let body = format!("{CALL} {tests} {WRITE}");
        assert_eq!(analyze_body(&body), (View, false), "{name}");
    }
    // The same tests in the other direction.
    for (name, tests) in [
        ("zero", "80 15 @failed 57 00 failed: 15 @write 57 00"),
        ("not zero", "80 @fine 57 00 fine: @write 57 00"),
        (
            "zero twice",
            "80 15 15 @fine 57 00 fine: 15 15 @write 57 00",
        ),
        (
            "succeeded",
            "80 15 81 @fine 57 50 00 fine: 15 @write 57 50 00",
        ),
    ] {
        let body = format!("{CALL} {tests} {WRITE}");
        assert_eq!(label(&body), Nonpayable, "{name}");
    }
}

/// What a test shows about one call says nothing about another, also if the same instruction makes both.
#[test]
fn a_call_that_failed_says_nothing_about_an_earlier_one() {
    // failed: the second result is zero, and the first one decides about the write.
    let test_second = "15 @failed 57 50 00 failed: @write 57 00";
    let twice = format!("{CALL} {CALL} {test_second} {WRITE}");
    assert_eq!(label(&twice), Nonpayable);
    let helper = format!("call: {CALL} 90 56");
    let shared = format!("@one @call 56 one: @two @call 56 two: {test_second} {helper} {WRITE}");
    assert_eq!(label(&shared), Nonpayable);
    // Nothing is known about a word that only may be the result: calldataload(36) ? result : calldataload(4).
    let either = format!("{CALL} 80 6024 35 @same 57 50 6004 35 same:");
    let test_result = "90 15 @failed 57 50 00 failed: @write 57 00";
    assert_eq!(
        label(&format!("{either} {test_result} {WRITE}")),
        Nonpayable
    );
}

/// A jump that cannot be followed may lead to the writer, whatever address its function wrote down. That counts for
/// the functions that reach the jump, and for no others.
#[test]
fn only_functions_that_cannot_be_followed_get_the_write_that_nothing_leads_to() {
    let unknown = "33 @lost 57";
    let bodies = [
        // The write is in a helper that only a written address leads to, behind a loop.
        format!("34 @fail 57 @writer 5f 52 {unknown} 00"),
        format!("34 @fail 57 @reader 5f 52 {unknown} 00"),
        // Followed to the end: the write next to it says nothing.
        "34 @fail 57 6001 50 00".to_string(),
    ];
    let shared = "reader: 5f 54 50 00 \
                  writer: 33 @writer 57 @store 5f 51 56 store: 6001 5f 55 00";
    let labels = |lost: &str| {
        let labels = labels(&dispatch_to(&bodies, &format!("lost: {lost} {shared}")));
        labels.into_values().collect::<Vec<_>>()
    };
    // jump(calldataload(4)), and jump(mload(calldataload(4))).
    assert_eq!(labels("6004 35 56"), ["nonpayable", "nonpayable", "pure"]);
    assert_eq!(
        labels("6004 35 51 56"),
        ["nonpayable", "nonpayable", "pure"]
    );
    // The first word of the calldata begins with the selector, so a jump there always fails.
    assert_eq!(labels("5f35 56"), ["view", "view", "pure"]);
}
