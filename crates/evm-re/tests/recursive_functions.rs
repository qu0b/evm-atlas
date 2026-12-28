//! Labels of functions that call themselves. The calls of such a function have no last one that shows in the code, so
//! what it does is followed once for all of its callers. A write that only one of them gets to must not get lost.

use evm_re::selector::Mutability::{self, Nonpayable, Pure, View};
use evm_re::{analyze_bytecode, decode_hex_bytecode, keccak256_hex};
use std::collections::BTreeMap;

const MATRIX: &str = include_str!("fixtures/recursive_functions/matrix.txt");

const FUNCTIONS: [(&str, Mutability); 12] = [
    ("sum(uint256)", View),
    ("sumWrites(uint256)", Nonpayable),
    ("fib(uint256)", Pure),
    ("fibWrites(uint256)", Nonpayable),
    ("isEven(uint256)", Pure),
    ("isOdd(uint256)", Pure),
    ("isEvenWrites(uint256)", Nonpayable),
    ("depth(uint256)", View),
    ("depthWrites(uint256)", Nonpayable),
    ("fold(uint256)", Pure),
    ("foldWrites(uint256)", Nonpayable),
    ("sorted(uint256)", Pure),
];

/// Checks the labels in the `count` builds with these settings.
fn check(settings: &str, count: usize) {
    let rows = MATRIX.lines().filter(|row| !row.starts_with('#'));
    let rows = rows.map(|row| row.split(' ').collect::<Vec<_>>());
    let mut found = 0;
    for row in rows.filter(|row| row[1] == settings) {
        let (version, runtime) = (row[0], hex::decode(row[2]).expect("fixture hex"));
        let functions = analyze_bytecode(&runtime).0.dispatch.functions;
        assert_eq!(functions.len(), FUNCTIONS.len(), "{version}");
        for (signature, expected) in FUNCTIONS {
            let selector = &keccak256_hex(signature.as_bytes())[..10];
            let function = functions.iter().find(|f| f.selector == selector).unwrap();
            let found = (function.mutability, function.has_dynamic_jumps);
            assert_eq!(found, (expected, false), "{version} {signature}");
        }
        found += 1;
    }
    assert_eq!(found, count);
}

#[test]
fn recursions_without_the_optimizer_have_the_labels_of_their_source() {
    check("legacy", 3);
}

#[test]
fn optimized_recursions_have_the_labels_of_their_source() {
    check("optimized", 4);
}

#[test]
fn via_ir_recursions_have_the_labels_of_their_source() {
    check("via-ir", 1);
    check("via-ir-optimized", 2);
}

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
    decode_hex_bytecode(&words.collect::<String>()).unwrap()
}

/// The label of a function that rejects value and runs `body`, where `ACT` stores the caller, and the label of its
/// twin, which loads the same slot there.
fn labels(body: &str) -> [Mutability; 2] {
    ["33 5f 55", "5f 54 50"].map(|act| {
        let body = body.replace("ACT", act);
        let start = "5f35 60e01c 6311223344 14 @f 57 5f5ffd f: 34 15 @start 57 5f5ffd start:";
        let functions = analyze_bytecode(&assemble(&format!("{start} {body}")))
            .0
            .dispatch
            .functions;
        assert_eq!(functions.len(), 1, "{body}");
        functions[0].mutability
    })
}

/// `rec(n)` with the return address below `n`: `n + rec(n - 1)`, and 0 for 0.
const CALL: &str = "@end 6004 35 @rec 56 end: 5f 52 6020 5f f3 base: 90 56 back: 01 90 56";

#[test]
fn a_write_at_one_depth_of_a_recursion_is_found() {
    let programs = [
        (
            "in the function",
            "rec: 80 15 @base 57 80 6003 14 15 @no 57 ACT no: @back 81 6001 90 03 @rec 56",
        ),
        (
            "where one call returns to",
            "rec: 80 15 @base 57 80 6003 14 @odd 57 @back @call 56 odd: @w \
             call: 81 6001 90 03 @rec 56 w: ACT @back 56",
        ),
        (
            "in a second function, which calls the first one",
            "rec: 80 15 @base 57 @back 81 6001 90 03 @other 56 \
             other: 80 15 @base 57 80 6003 14 15 @no 57 ACT no: @back 81 6001 90 03 @rec 56",
        ),
        (
            "where the second function returns to at one depth",
            "rec: 80 15 @base 57 @back 81 6001 90 03 @other 56 \
             other: 80 15 @base 57 80 6003 14 @odd 57 @back @call 56 odd: @w \
             call: 81 6001 90 03 @rec 56 w: ACT @back 56",
        ),
        (
            "behind the second of two calls",
            "rec: 80 15 @base 57 @mid 81 6001 90 03 @rec 56 \
             mid: 50 80 6003 14 @odd 57 @back @call 56 odd: @w call: 5f @rec 56 w: ACT @back 56",
        ),
    ];
    for (place, rec) in programs {
        let found = labels(&format!("{CALL} {rec}"));
        assert_eq!(found, [Nonpayable, View], "{place}");
    }
}

/// The end of the recursion jumps to an address that lies below all of it, and gets there from one depth only.
#[test]
fn a_block_that_reaches_into_the_callers_is_followed_there() {
    // At depth `n`, the stack is `w 0 end` and `n` pairs of `n` and `back`, then 0. No `DUP` reaches further than 16.
    for depth in 1u8..=5 {
        let reach = 2 * depth + 4;
        let (address, again) = (0x7f + reach, 0x80 + reach);
        let body = format!(
            "@w 5f @end 60{depth:02x} @rec 56 end: 00 \
             rec: 80 15 @base 57 @back 81 6001 90 03 @rec 56 back: 01 90 56 \
             base: {address:02x} 80 @w 14 @go 57 50 90 56 \
             go: 50 @after {again:02x} 56 after: 90 56 w: ACT 56"
        );
        assert_eq!(labels(&body), [Nonpayable, View], "{depth}");
    }
}

/// A block swaps a word that belongs to the caller. If it were followed without that word, the rest of the stack of the
/// caller would be one word off, and the harmless address would be on top.
#[test]
fn a_block_that_changes_the_stack_of_its_caller_is_followed_there() {
    let body = "@w @harmless @next @drop 56 drop: 90 50 56 next: 56 harmless: 00 w: ACT 00";
    assert_eq!(labels(body), [Nonpayable, View]);
}

/// The function writes if a call that it has made returns 3, and only in calls that it has made itself. The first thing
/// that such a call is known to return is a literal 0, and the function is known as its own caller by the time when
/// there is more.
#[test]
fn what_a_call_returns_later_gets_to_all_callers() {
    let body = "@end 6004 35 @rec 56 end: 00 rec: 80 15 @base 57 @back 81 6001 90 03 @rec 56 base: 50 5f 90 56 \
                back: 82 @back 14 15 @skip 57 80 6003 14 15 @skip 57 ACT skip: 01 90 56";
    assert_eq!(labels(body), [Nonpayable, View]);
}

/// `STATICCALL` runs twice in the same place. What the second one returned says nothing about the first.
#[test]
fn an_older_result_of_the_same_call_stays_open() {
    let body = "@one @ask 56 one: @two @ask 56 \
                two: 80 @end 57 50 @w 57 end: 00 w: ACT 00 \
                ask: 5f5f5f5f 6004 35 5a fa 90 56";
    assert_eq!(labels(body), [Nonpayable, View]);
}

/// A function that is called again after everything it does is known, and one that is called with something else.
#[test]
fn a_later_caller_goes_on_as_well() {
    let again = "@a @outer 56 a: @b @outer 56 b: ACT 00 outer: @in @inner 56 in: 56 inner: 56";
    assert_eq!(labels(again), [Nonpayable, View]);
    let other = "@a 5f @outer 56 a: @b 6001 @outer 56 b: 00 \
                 outer: @in 81 @inner 56 in: 50 56 inner: @yes 57 56 yes: ACT 56";
    assert_eq!(labels(other), [Nonpayable, View]);
}

/// Two functions deep, callers pass a number, and one that nobody passes writes. The return addresses that the inner
/// function sees are the same for all of them.
#[test]
fn what_callers_pass_is_told_apart_up_to_a_limit() {
    let calls = |numbers: std::ops::Range<u8>| {
        let calls = numbers.map(|n| format!("@r{n} 60{n:02x} @outer 56 r{n}:"));
        let outer = "outer: @in 81 @inner 56 in: 50 56";
        let inner = "inner: 6000 14 @yes 57 56 yes: ACT 56";
        format!("{} 00 {outer} {inner}", calls.collect::<Vec<_>>().join(" "))
    };
    assert_eq!(labels(&calls(1..3)), [Pure, Pure]);
    assert_eq!(labels(&calls(1..9)), [Pure, Pure]);
    // From here on, the number is unknown for some of them.
    assert_eq!(labels(&calls(1..13)), [Nonpayable, View]);
}

/// A pointer to an internal function has the address in its low 32 bits, and one for the constructor above it.
#[test]
fn pointers_to_functions_that_callers_pass_are_followed() {
    let pointer = |name: &str| format!("63aabbccdd 6020 1b @{name} 17");
    let call = |to: &str, name: &str| format!("@{to} {} @outer 56 {to}:", pointer(name));
    let body = format!(
        "{} {} 00 outer: @in 81 @inner 56 in: 50 56 inner: @back 90 63ffffffff 16 56 back: 56 \
         one: 56 two: ACT 56",
        call("a", "one"),
        call("b", "two"),
    );
    assert_eq!(labels(&body), [Nonpayable, View]);
    let harmless = body.replace("two: ACT 56", "two: 56 unused: ACT 56");
    assert_eq!(labels(&harmless), [Pure, Pure]);
}

/// More values than the walk keeps lie on top of a return address. It must not take one of the caller for it.
#[test]
fn a_return_address_that_gets_lost_is_not_replaced_by_another() {
    for more in [100, 125, 127, 128, 129, 130, 140, 200] {
        let pushes = "5f ".repeat(more);
        // Below the return address of `many` lie the address where it goes on, two numbers, and a harmless one.
        let pops = "50 ".repeat(more / 2) + "@rest 56 rest: " + &"50 ".repeat(more - more / 2);
        let body = format!(
            "@end 5f 5f @w @back @many 56 end: 00 back: 00 w: ACT 00 \
             many: {pushes} @pops 56 pops: {pops} 50 56"
        );
        assert_eq!(labels(&body), [Nonpayable, View], "{more}");
    }
}
