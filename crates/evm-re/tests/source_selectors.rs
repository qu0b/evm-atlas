//! Selectors that source code tests itself, in a fallback or in assembly.
//!
//! `fixtures/source_selectors/matrix.txt` holds runtimes compiled from the sources next to it. Every
//! runtime was executed with all selectors its source mentions: the listed ones, and no others,
//! succeed for some caller where an unmatched selector fails.

use evm_re::analyze_bytecode;
use evm_re::selector::{DispatchAnalysis, Mutability};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

const MATRIX: &str = include_str!("fixtures/source_selectors/matrix.txt");

struct Row {
    label: String,
    functions: String,
    accepts_unmatched: bool,
    runtime: Vec<u8>,
}

fn rows() -> Vec<Row> {
    MATRIX
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let fields: Vec<&str> = line.split('|').collect();
            let [name, compiler, functions, unmatched, runtime] = fields[..] else {
                panic!("malformed row: {line:.80}");
            };
            Row {
                label: format!("{name} ({compiler})"),
                functions: functions.to_string(),
                accepts_unmatched: unmatched == "accepts",
                runtime: hex::decode(runtime).expect("hex runtime"),
            }
        })
        .collect()
}

fn dispatch(code: &[u8]) -> DispatchAnalysis {
    analyze_bytecode(code).0.dispatch
}

fn selectors(code: &[u8]) -> Vec<String> {
    let functions = dispatch(code).functions;
    let sorted: BTreeSet<String> = functions.into_iter().map(|f| f.selector).collect();
    sorted.into_iter().collect()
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

/// `selector << 224` as a `PUSH32`.
fn push_aligned(selector: u32) -> String {
    format!("7f{selector:08x}{}", "0".repeat(56))
}

/// `msg.sig`: the first calldata word without its low 28 bytes.
fn msg_sig() -> String {
    format!("5f35 {} 16", push_aligned(u32::MAX))
}

#[test]
fn compiled_matrix_matches_execution() {
    let mut failures = Vec::new();
    let rows = rows();
    for row in &rows {
        let found = dispatch(&row.runtime);
        let mut functions: Vec<String> = (found.functions.iter())
            .map(|f| format!("{}:{:?}", f.selector, f.mutability).to_lowercase())
            .collect();
        functions.sort_unstable();
        let actual = (functions.join(","), found.has_fallback_or_receive);
        let expected = (row.functions.clone(), row.accepts_unmatched);
        if actual != expected {
            failures.push(format!("{}: {actual:?}, expected {expected:?}", row.label));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert!(rows.len() >= 40, "{} rows", rows.len());
}

#[test]
fn every_spelling_of_an_equality_test_names_the_selector() {
    let c = 0xaabb_ccddu32;
    let aligned = push_aligned(c);
    let negated = push_aligned(c.wrapping_neg());
    let high_bits = "f".repeat(56);
    let equal = "@hit 57 5f5ffd hit: 00";
    let unequal = "@miss 57 00 miss: 5f5ffd";
    let sig = msg_sig();
    for (name, source) in [
        ("EQ", format!("{sig} {aligned} 14 {equal}")),
        ("SUB", format!("{sig} {aligned} 03 {unequal}")),
        ("SUB, swapped", format!("{aligned} {sig} 03 {unequal}")),
        ("XOR", format!("{sig} {aligned} 18 {unequal}")),
        // solc 0.8.28 via-IR: the selector does not occur in the code.
        (
            "ADD of the negation",
            format!("{sig} {negated} 01 {unequal}"),
        ),
        (
            "ADD of the negation, right-aligned",
            format!(
                "5f3560e01c 7f{high_bits}{:08x} 01 {unequal}",
                c.wrapping_neg()
            ),
        ),
        // (msg.sig >> 224) << 224, and the multiplication and division of solc 0.4
        (
            "shifted down and up",
            format!("5f3560e01c60e01b {aligned} 14 {equal}"),
        ),
        (
            "multiplied back up",
            format!(
                "5f3560e01c 7c01{} 02 {aligned} 14 {equal}",
                &high_bits[..56].replace('f', "0")
            ),
        ),
        // The whole word: this call has no arguments.
        ("calldataload(0)", format!("5f35 {aligned} 14 {equal}")),
        // Read back from a copy of the calldata that is longer than what is tracked.
        (
            "copied",
            format!("61010060045f37 60645f5f37 5f5160e01c 63{c:08x} 14 {equal}"),
        ),
    ] {
        assert_eq!(selectors(&asm(&source)), ["0xaabbccdd"], "{name}");
    }

    for (name, source) in [
        (
            "a bit below the selector is set",
            format!("{sig} 7faabbccdd{:0>56} 14 {equal}", 1),
        ),
        (
            "only three bytes are compared",
            format!(
                "5f35 {} 16 {} 14 {equal}",
                push_aligned(0xffff_ff00),
                push_aligned(0xaabb_cc00)
            ),
        ),
        (
            "an argument is compared",
            format!("600435 {} 16 {aligned} 14 {equal}", push_aligned(u32::MAX)),
        ),
        (
            "the constant is stored",
            format!("{sig} 50 {aligned} 5f52 00"),
        ),
    ] {
        assert!(selectors(&asm(&source)).is_empty(), "{name}");
    }
}

/// A constant compared with the selector is not a function if an unmatched call can do the same.
#[test]
fn a_test_that_does_not_change_the_outcome_is_not_a_function() {
    let is_a = format!("{} {} 14", msg_sig(), push_aligned(0xaabb_ccdd));
    let by_owner = "5f54 33 14";
    let body = "hit: 6001 5f 55 00";
    for (name, source) in [
        // msg.sig == A || msg.sender == owner, with `OR` and with two branches
        ("or", format!("{is_a} {by_owner} 17 @hit 57 5f5ffd {body}")),
        (
            "branches",
            format!("{is_a} @hit 57 {by_owner} @hit 57 5f5ffd {body}"),
        ),
        // require(msg.sig != A), which rejects the selector
        (
            "rejected",
            format!("{is_a} @no 57 6001 5f 55 00 no: 5f5ffd"),
        ),
        // msg.sig == A && false
        ("dead", format!("{is_a} 5f 16 @hit 57 00 {body}")),
        ("unused", format!("{is_a} 50 6001 5f 55 00")),
    ] {
        assert!(selectors(&asm(&source)).is_empty(), "{name}");
    }

    // Running off the end of the code is a success that only A has.
    let implicit_stop = asm(&format!("{is_a} @hit 57 5f5ffd hit: 6001 50"));
    assert_eq!(selectors(&implicit_stop), ["0xaabbccdd"]);

    // msg.sig == A && msg.sender == owner does need A.
    let both = asm(&format!("{is_a} {by_owner} 16 @hit 57 5f5ffd {body}"));
    assert_eq!(selectors(&both), ["0xaabbccdd"]);
}

/// A call has at least the four bytes of its selector, and may have exactly these.
#[test]
fn calldata_size_is_known_up_to_the_selector_only() {
    let is_a = format!("{} {} 14", msg_sig(), push_aligned(0xaabb_ccdd));
    let then_a = format!("{is_a} @hit 57 5f5ffd hit: 00");
    for size in ["04", "64"] {
        for (name, condition) in [
            ("size > n", format!("60{size} 36 11")),
            ("n < size", format!("36 60{size} 10")),
        ] {
            let source = format!("{condition} @no 57 {then_a} no: 5f5ffd");
            assert_eq!(selectors(&asm(&source)), ["0xaabbccdd"], "{name} {size}");
        }
        for (name, condition) in [
            ("size == n", format!("60{size} 36 14")),
            ("n == size", format!("36 60{size} 14")),
        ] {
            let source = format!("{condition} @go 57 5f5ffd go: {then_a}");
            assert_eq!(selectors(&asm(&source)), ["0xaabbccdd"], "{name} {size}");
        }
    }
    // A call with a selector never has three bytes, and always has more.
    for impossible in ["6003 36 14", "36 6003 14", "6004 36 10", "6003 36 11 15"] {
        let source = format!("{impossible} @go 57 5f5ffd go: {then_a}");
        assert!(selectors(&asm(&source)).is_empty(), "{impossible}");
    }
}

/// `msg.sig` reads as zero if there is no calldata, which is not a call to `0x00000000`.
#[test]
fn a_zero_selector_needs_calldata() {
    let is_zero = format!("{} 15", msg_sig());
    // if (msg.data.length < 4) { require(msg.sig == 0); stop } revert
    let short = format!("6004 36 10 @short 57 5f5ffd short: {is_zero} @hit 57 5f5ffd hit: 00");
    let found = dispatch(&asm(&short));
    assert!(found.functions.is_empty());
    assert!(found.has_fallback_or_receive);

    let any = asm(&format!("{is_zero} @hit 57 5f5ffd hit: 00"));
    assert_eq!(selectors(&any), ["0x00000000"]);
}

/// A lock taken first, with `SSTORE` or `TSTORE`, does not end the dispatcher.
#[test]
fn dispatch_continues_behind_a_state_change() {
    for lock in ["6001 5f 55", "6001 5f 5d"] {
        let code = asm(&format!(
            "{lock} 5f3560e01c
             80 63aaaaaaaa 14 @a 57 80 63bbbbbbbb 14 @b 57
             6044 35 @b 57 5f5ffd
             a: 5f 5f 55 00
             b: 6002 5f 55 00"
        ));
        let found = dispatch(&code);
        // An unmatched call can reach `b` too, but a comparison of its own leads there.
        assert_eq!(selectors(&code), ["0xaaaaaaaa", "0xbbbbbbbb"], "{lock}");
        assert!(found.has_fallback_or_receive);
    }
}

/// Several ways can lead to a function, and only the shortest one is needed to find it.
#[test]
fn what_a_call_does_on_any_way_to_a_function_counts() {
    let is_a = format!("{} {} 14", msg_sig(), push_aligned(0xaabb_ccdd));
    let no_value = "34 @no 57";
    let test = format!("{is_a} @hit 57 no: 5f5ffd hit: 5f 54 5f 52 60205ff3");
    let pure = format!("{is_a} @hit 57 no: 5f5ffd hit: 60205ff3");
    for (name, source, expected) in [
        (
            "the longer way writes",
            format!("{no_value} 5f 54 @log 57 back: {test} log: 5f 5f a0 @back 56"),
            Mutability::Nonpayable,
        ),
        (
            "the longer way reads",
            format!("{no_value} 600435 @read 57 back: {pure} read: 33 50 @back 56"),
            Mutability::View,
        ),
        (
            "the longer way does nothing",
            format!("{no_value} 600435 @idle 57 back: {pure} idle: 6001 50 @back 56"),
            Mutability::Pure,
        ),
        (
            "the longer way takes a value",
            format!("5f 54 @long 57 {no_value} back: {test} long: 6001 50 @back 56"),
            Mutability::Payable,
        ),
        (
            "another function for the same selector writes",
            format!(
                "{no_value} 5f 54 @other 57 {test}
                 other: {is_a} @log 57 5f5ffd log: 5f 5f a0 00"
            ),
            Mutability::Nonpayable,
        ),
        (
            "a way goes to code that is not known",
            format!("{no_value} 5f 54 @far 57 {test} far: 6004 35 56"),
            Mutability::Nonpayable,
        ),
        // These do not get to the function.
        (
            "a way that writes and reverts",
            format!("{no_value} 5f 54 @log 57 {test} log: 5f 5f a0 5f5ffd"),
            Mutability::View,
        ),
        (
            "a way that ends where any call does",
            format!("{no_value} 5f 54 @log 57 {test} log: 5f 5f a0 00"),
            Mutability::View,
        ),
        (
            "a write behind the test",
            format!("{no_value} {is_a} @hit 57 5f 5f a0 no: 5f5ffd hit: 5f 54 5f 52 60205ff3"),
            Mutability::View,
        ),
    ] {
        let functions = dispatch(&asm(&source)).functions;
        assert_eq!(functions.len(), 1, "{name}");
        assert_eq!(functions[0].mutability, expected, "{name}");
    }
}

/// A binary search sends the call that matches nothing to the other half, which has a tail of its own.
#[test]
fn calls_are_compared_with_one_to_the_same_half() {
    let is_a = format!("{} {} 14", msg_sig(), push_aligned(0x1122_3344));
    // The boundary is just above the selector, which only the low bits of the second one tell.
    for pivot in [
        "5f3560e01c 6311223345".to_string(),
        format!("{} 7f11223344{:0>56}", msg_sig(), 1),
    ] {
        let code = asm(&format!(
            "34 @no 57 {pivot} 11 @low 57 no: 5f5ffd
             low: 5f 54 @log 57 {is_a} @hit 57 5f5ffd
             log: 5f 5f a0 00 hit: 5f 54 5f 52 60205ff3"
        ));
        let functions = dispatch(&code).functions;
        assert_eq!(functions.len(), 1, "{pivot}");
        assert_eq!(functions[0].mutability, Mutability::View, "{pivot}");
        assert_eq!(functions[0].entry_pc, code.len() - 9, "{pivot}");
    }
}

/// Finding the functions comes first. Where the budget for all other ways ends, a function may write.
#[test]
fn ways_that_were_not_followed_may_write() {
    let test = |i: u32| {
        let selector = push_aligned(0x0100_0000 + i);
        format!("{} {selector} 14 @hit 57 ", msg_sig())
    };
    let tests: String = (0..40).map(test).collect();
    let labels = |blocks: usize| {
        let sled = "5b".repeat(blocks);
        let code = asm(&format!(
            "34 @no 57 5f 54 @long 57 {tests} no: 5f5ffd
             hit: 5f 54 5f 52 60205ff3 long: {sled} 5f5ffd"
        ));
        let functions = dispatch(&code).functions;
        assert_eq!(functions.len(), 40, "{blocks}");
        let labels: Vec<Mutability> = functions.iter().map(|f| f.mutability).collect();
        labels
    };
    assert_eq!(labels(10), [Mutability::View; 40]);
    let labels = labels(5_000);
    let known = (labels.iter())
        .filter(|&&label| label == Mutability::View)
        .count();
    let unknown = (labels.iter())
        .filter(|&&label| label == Mutability::Nonpayable)
        .count();
    assert!(known > 0 && unknown > 0, "{labels:?}");
    assert_eq!(known + unknown, 40, "{labels:?}");
}

/// The short way to each function rejects value, the long one takes it.
#[test]
fn ways_that_were_not_followed_may_take_a_value() {
    let test = |i: u32| {
        let selector = push_aligned(0x0100_0000 + i);
        format!("{} {selector} 14 @hit 57 ", msg_sig())
    };
    let tests: String = (0..40).map(test).collect();
    for blocks in [10, 5_000] {
        let sled = "5b".repeat(blocks);
        let code = asm(&format!(
            "5f 54 @long 57 34 @no 57 test: {tests} no: 5f5ffd
             hit: 33 5f 55 00 long: {sled} @test 56"
        ));
        let functions = dispatch(&code).functions;
        assert_eq!(functions.len(), 40, "{blocks}");
        for f in functions {
            assert_eq!(
                f.mutability,
                Mutability::Payable,
                "{blocks}: {}",
                f.selector
            );
        }
    }
}

/// The tested function returns to a caller that writes, so `view` would be wrong.
#[test]
fn a_return_to_unseen_code_gets_the_weakest_label() {
    let is_a = format!("{} {} 14", msg_sig(), push_aligned(0xaabb_ccdd));
    let code = asm(&format!(
        "34 @no 57 @after {is_a} @hit 57 no: 5f5ffd
         hit: 5f 54 50 56
         after: 6001 5f 55 00"
    ));
    let functions = dispatch(&code).functions;
    assert_eq!(functions.len(), 1);
    assert!(functions[0].has_nonpayable_guard);
    assert_eq!(functions[0].mutability, Mutability::Nonpayable);
}

#[test]
fn truncated_and_corrupted_runtimes_never_panic() {
    for row in rows().iter().step_by(5) {
        for len in (0..row.runtime.len()).step_by(7) {
            dispatch(&row.runtime[..len]);
        }
        for at in (0..row.runtime.len()).step_by(11) {
            let mut code = row.runtime.clone();
            code[at] ^= 0xff;
            dispatch(&code);
        }
    }
}

/// Every candidate selector runs the contract again, so the runs must share one budget.
/// Time this thread has been running, where Linux reports it. Other processes must not count towards the
/// bound.
fn cpu_time() -> Option<Duration> {
    let stat = std::fs::read_to_string("/proc/thread-self/schedstat").ok()?;
    let nanos = stat.split_whitespace().next()?.parse().ok()?;
    Some(Duration::from_nanos(nanos))
}

#[test]
fn work_is_bounded_with_many_candidates_and_much_state() {
    let test = |i: u32| {
        format!(
            "{} {} 14 @end 57 ",
            msg_sig(),
            push_aligned(0x0100_0000 + i)
        )
    };
    let memory: String = (0..32)
        .map(|i| format!("7f{} 61{:04x} 52 ", "5a".repeat(32), 32 * i))
        .collect();
    let sled = "5b".repeat(16_000);
    let loops: String = (0..500)
        .map(|i| format!("l{i}: 6001 01 80 5f 35 11 @l{i} 57 "))
        .collect();
    let many: String = (0..200).map(test).collect();
    let few: String = (0..40).map(test).collect();
    let started = Instant::now();
    let before = cpu_time();
    for source in [
        format!("{memory} {few} end: {sled} 00"),
        format!("{many} {loops} end: {sled} 00"),
        format!("6001 5f 55 {memory} {few} {loops} end: {sled} 00"),
    ] {
        dispatch(&asm(&source));
    }
    let spent = match (before, cpu_time()) {
        (Some(before), Some(after)) => after - before,
        _ => started.elapsed(),
    };
    assert!(spent < Duration::from_secs(5), "{spent:?}");
}
