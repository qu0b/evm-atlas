//! The contracts here have the form that solc gives them: a dispatcher that compares selectors, and
//! behind it the blocks of the functions, which push the places of others with two bytes.

use super::*;
use crate::verify::ImmutableRange;
use std::time::{Duration, Instant};

/// A piece of code: bytes as hex, or the place of the block with this name.
pub(crate) enum Part {
    Hex(&'static str),
    Place(&'static str),
}
use Part::{Hex, Place};

/// A block starts with a `JUMPDEST`, which is where its name leads to.
pub(crate) type Block = (&'static str, Vec<Part>);

/// `PUSH2` in front of each place, and the blocks in the given order behind a dispatcher for `functions`.
pub(crate) fn contract(functions: &[(&'static str, &'static str)], blocks: &[Block]) -> Vec<u8> {
    let mut places: BTreeMap<&str, usize> = BTreeMap::new();
    let mut code = Vec::new();
    // The first round finds the places, the second one writes them.
    for _ in 0..2 {
        code = hex::decode("60003560e01c").unwrap();
        let push = |code: &mut Vec<u8>, name: &str| {
            let place = places.get(name).copied().unwrap_or_default();
            code.push(0x61);
            code.extend(u16::try_from(place).unwrap().to_be_bytes());
        };
        for (selector, entry) in functions {
            code.extend(hex::decode(format!("8063{selector}14")).unwrap());
            push(&mut code, entry);
            code.push(0x57);
        }
        code.extend(hex::decode("60006000fd").unwrap());
        let mut found = BTreeMap::new();
        for (name, parts) in blocks {
            found.insert(*name, code.len());
            code.push(0x5b);
            for part in parts {
                match part {
                    Hex(bytes) => code.extend(hex::decode(bytes).unwrap()),
                    Place(name) => push(&mut code, name),
                }
            }
        }
        places = found;
    }
    code
}

/// Both functions store a number, `set` through a block that `other` uses as well.
fn blocks(number: &'static str, shared: &'static str) -> Vec<Block> {
    vec![
        (
            "set",
            vec![Hex(number), Place("end"), Place("store"), Hex("56")],
        ),
        (
            "other",
            vec![Hex("6007"), Place("end"), Place("store"), Hex("56")],
        ),
        ("alone", vec![Hex("60015f5500")]),
        ("store", vec![Hex("90"), Hex(shared), Hex("5556")]),
        ("end", vec![Hex("00")]),
    ]
}

const FUNCTIONS: [(&str, &str); 3] = [
    ("11111111", "set"),
    ("22222222", "other"),
    ("33333333", "alone"),
];

pub(crate) fn compiled(runtime: Vec<u8>, open_ranges: Vec<ImmutableRange>) -> CompiledRuntime {
    CompiledRuntime {
        runtime,
        open_ranges,
        embedded_digests: Vec::new(),
        compiler_version: String::new(),
        without_digest: false,
        maybe_unused: Vec::new(),
        names_used_files: false,
        signatures: BTreeMap::new(),
    }
}

fn compare(target: &[u8], code: &[u8]) -> CodeComparison {
    compare_code(target, &compiled(code.to_vec(), Vec::new()))
}

/// What a difference shows: the functions, and the instructions of both.
fn shown(comparison: &CodeComparison) -> Vec<(String, String, String)> {
    let differences = comparison.differences.iter();
    let shown = differences.map(|d| {
        let [functions, target, compiled] =
            [&d.functions, &d.target, &d.compiled].map(|list| list.join(" "));
        (functions, target, compiled)
    });
    shown.collect()
}

fn text(functions: &str, target: &str, compiled: &str) -> (String, String, String) {
    (functions.into(), target.into(), compiled.into())
}

#[test]
fn code_is_the_same_as_itself() {
    let code = contract(&FUNCTIONS, &blocks("6005", "6000"));
    let result = compare(&code, &code);
    assert_eq!(
        result.same_functions,
        ["0x11111111", "0x22222222", "0x33333333"]
    );
    assert_eq!(result.differences, []);
    assert!(result.different_functions.is_empty() && !result.is_cut_off);
    assert!(result.compared_instructions > 20);
    assert_eq!(result.same_instructions, result.compared_instructions);
}

/// The code of all functions can be the same with another release, and then nothing else shows why the
/// contract is not.
#[test]
fn metadata_says_what_compiled_the_code() {
    let code = contract(&FUNCTIONS, &blocks("6005", "5f"));
    let with = |metadata: &str, digest: &str| {
        let metadata = metadata.replace("DIGEST", &digest.repeat(32));
        [&code[..], &hex::decode(metadata).unwrap()].concat()
    };
    let words = |metadata: &Metadata| {
        let version = metadata.compiler_version.as_deref().unwrap_or("-");
        format!("{} {version}", metadata.keys.join(","))
    };
    // In the form that solc gives it: 0.5.8, 0.5.14, 0.8.18, 0.8.19, then 0.8.18 with `bytecodeHash: none`, with
    // `pragma experimental`, and with `appendCBOR: false`.
    let forms = [
        ("a165627a7a72305820DIGEST0029", "bzzr0 -"),
        (
            "a265627a7a72315820DIGEST64736f6c634300050e0032",
            "bzzr1,solc 0.5.14",
        ),
        (
            "a2646970667358221220DIGEST64736f6c63430008120033",
            "ipfs,solc 0.8.18",
        ),
        (
            "a2646970667358221220DIGEST64736f6c63430008130033",
            "ipfs,solc 0.8.19",
        ),
        ("a164736f6c6343000812000a", "solc 0.8.18"),
        (
            "a3646970667358221220DIGEST6c6578706572696d656e74616cf564736f6c63430008120041",
            "ipfs,experimental,solc 0.8.18",
        ),
        ("", " -"),
        // A target can have anything: a key that clears the screen, and a version that does.
        ("a2641b5b324a0164736f6c63430008120010", "?,solc 0.8.18"),
        ("a164736f6c63641b5b324a000b", "solc ?"),
    ];
    for (target, in_target) in forms {
        for (compiled, in_compiled) in forms {
            let comparison = compare(&with(target, "11"), &with(compiled, "22"));
            assert_eq!(comparison.differences, [], "{in_target} | {in_compiled}");
            assert_eq!(comparison.same_functions.len(), FUNCTIONS.len());
            let found = comparison
                .metadata
                .map(|m| (words(&m.target), words(&m.compiled)));
            // The digest of the source is always another one, and says nothing about the compiler.
            let expected =
                (in_target != in_compiled).then(|| (in_target.into(), in_compiled.into()));
            assert_eq!(found, expected);
        }
    }
}

#[test]
fn only_the_function_that_changed_is_different() {
    let target = contract(&FUNCTIONS, &blocks("6005", "6000"));
    let result = compare(&target, &contract(&FUNCTIONS, &blocks("6006", "6000")));
    assert_eq!(result.different_functions, ["0x11111111"]);
    assert_eq!(result.same_functions, ["0x22222222", "0x33333333"]);
    assert_eq!(
        shown(&result),
        [text("0x11111111", "PUSH1 0x05", "PUSH1 0x06")]
    );
    let difference = &result.differences[0];
    assert_eq!(difference.before, ["JUMPDEST"]);
    assert_eq!(difference.target_offset, difference.compiled_offset);
    assert_eq!(target[difference.target_offset..][..2], [0x60, 0x05]);
    assert_eq!(result.compared_instructions, result.same_instructions + 1);
}

#[test]
fn a_difference_in_shared_code_is_shown_once_with_all_its_functions() {
    let target = contract(&FUNCTIONS, &blocks("6005", "6000"));
    let result = compare(&target, &contract(&FUNCTIONS, &blocks("6005", "6001")));
    assert_eq!(result.different_functions, ["0x11111111", "0x22222222"]);
    assert_eq!(result.same_functions, ["0x33333333"]);
    let both = "0x11111111 0x22222222";
    assert_eq!(shown(&result), [text(both, "PUSH1 0x00", "PUSH1 0x01")]);
}

/// All places are others if one function gets longer or the blocks have another order. This is the
/// reason for the first byte that differs in nearly every pair of codes.
#[test]
fn it_does_not_matter_where_the_code_is() {
    let target = contract(&FUNCTIONS, &blocks("6005", "6000"));
    let mut moved = blocks("6005", "6000");
    moved.reverse();
    let result = compare(&target, &contract(&FUNCTIONS, &moved));
    assert_eq!(result.same_functions.len(), 3);
    assert_eq!(result.differences, []);

    let mut longer = blocks("6005", "6000");
    longer[0].1.insert(0, Hex("600150"));
    let result = compare(&target, &contract(&FUNCTIONS, &longer));
    assert_eq!(result.same_functions, ["0x22222222", "0x33333333"]);
    assert_eq!(shown(&result), [text("0x11111111", "", "PUSH1 0x01 POP")]);
    // And the other way around.
    let result = compare(&contract(&FUNCTIONS, &longer), &target);
    assert_eq!(shown(&result), [text("0x11111111", "PUSH1 0x01 POP", "")]);
}

/// The start of a loop: nothing in front of it names its place.
#[test]
fn a_block_that_the_code_runs_into_is_compared() {
    let with_loop = |number| {
        let mut blocks = blocks("6005", "6000");
        blocks[0].1 = vec![Hex("5f")];
        let again = vec![Hex(number), Hex("50"), Place("loop"), Hex("56")];
        blocks.insert(1, ("loop", again));
        contract(&FUNCTIONS, &blocks)
    };
    let result = compare(&with_loop("6005"), &with_loop("6006"));
    assert_eq!(result.different_functions, ["0x11111111"]);
    assert_eq!(
        shown(&result),
        [text("0x11111111", "PUSH1 0x05", "PUSH1 0x06")]
    );
}

/// Of two functions that end with the same block, one runs into it and the other one jumps there. Which one
/// depends on the order of the functions, so on their selectors, and a wrong name changes that.
#[test]
fn it_does_not_matter_which_function_has_the_block_that_two_share() {
    let layout = |first: &'static str, second: &'static str, shared: &'static str| {
        let start = |name| {
            vec![
                Hex(if name == "set" { "6005" } else { "6007" }),
                Place("end"),
            ]
        };
        let jump = [Place("store"), Hex("56")];
        let blocks = [
            ("alone", vec![Hex("60015f5500")]),
            (first, start(first).into_iter().chain(jump).collect()),
            (second, start(second)),
            ("store", vec![Hex("90"), Hex(shared), Hex("5556")]),
            ("end", vec![Hex("00")]),
        ];
        contract(&FUNCTIONS, &blocks)
    };
    let target = layout("set", "other", "6000");
    for (code, instructions) in [
        (&target, 5 + 3 + 5 + 2 + 5),
        (&layout("other", "set", "6000"), 5 + 3 + 5 + 2 + 5),
    ] {
        let result = compare(&target, code);
        assert_eq!(result.same_functions.len(), 3);
        assert_eq!(result.differences, []);
        let in_front = 4 + 3 * 5 + 3;
        assert_eq!(result.compared_instructions, instructions + in_front);
        assert_eq!(result.same_instructions, result.compared_instructions);
    }
    // What follows still has to be the same,
    let result = compare(&target, &layout("other", "set", "6001"));
    assert_eq!(result.different_functions, ["0x11111111", "0x22222222"]);
    let both = "0x11111111 0x22222222";
    assert_eq!(shown(&result), [text(both, "PUSH1 0x00", "PUSH1 0x01")]);
    // also if it is another block: this one jumps to `alone` where the target runs into `store`.
    let mut wrong = layout("other", "set", "6000");
    let alone = wrong
        .windows(3)
        .position(|w| w == [0x5b, 0x60, 0x01])
        .unwrap();
    let jumps: Vec<usize> = (0..wrong.len() - 4)
        .filter(|&at| wrong[at] == 0x61 && wrong[at + 3] == 0x56)
        .collect();
    let [jump] = jumps[..] else {
        panic!("{jumps:?}")
    };
    wrong[jump + 2] = u8::try_from(alone).unwrap();
    let result = compare(&target, &wrong);
    assert_eq!(result.different_functions, ["0x22222222"]);
    // or if it only goes there under a condition.
    let mut conditional = layout("other", "set", "6000");
    conditional[jump + 3] = 0x57;
    let result = compare(&target, &conditional);
    assert_eq!(result.different_functions, ["0x22222222"]);
}

/// The twin of the test about moved code: the same blocks at the same places, but a jump leads to another one.
#[test]
fn a_jump_to_another_block_is_a_difference() {
    let target = contract(&FUNCTIONS, &blocks("6005", "6000"));
    let mut wrong = blocks("6005", "6000");
    wrong[0].1[1] = Place("alone");
    let result = compare(&target, &contract(&FUNCTIONS, &wrong));
    assert_eq!(result.different_functions, ["0x11111111"]);
    assert_eq!(result.same_functions, ["0x22222222", "0x33333333"]);
}

#[test]
fn functions_of_only_one_code_are_named() {
    let target = contract(&FUNCTIONS, &blocks("6005", "6000"));
    let others = [FUNCTIONS[0], ("44444444", "other"), FUNCTIONS[2]];
    let result = compare(&target, &contract(&others, &blocks("6005", "6000")));
    assert_eq!(result.missing_functions, ["0x22222222"]);
    assert_eq!(result.extra_functions, ["0x44444444"]);
    assert_eq!(result.same_functions, ["0x11111111", "0x33333333"]);
    // That the dispatcher has another selector is no news.
    assert_eq!(result.differences, []);
}

fn other_name(target: &str, compiled: &str, same_percent: usize) -> OtherName {
    OtherName {
        target: target.into(),
        compiled: compiled.into(),
        signature: None,
        is_same: same_percent == 100,
        same_percent,
    }
}

/// Half of all contracts have a function whose name nobody knows. Its author wants to know if the rest is
/// right before looking for a name with the same selector.
#[test]
fn a_function_with_another_name_is_compared_all_the_same() {
    let target = contract(&FUNCTIONS, &blocks("6005", "6000"));
    let others = [FUNCTIONS[0], ("44444444", "other"), FUNCTIONS[2]];
    let mut code = compiled(contract(&others, &blocks("6005", "6000")), Vec::new());
    let result = compare_code(&target, &code);
    assert_eq!(
        result.other_names,
        [other_name("0x22222222", "0x44444444", 100)]
    );
    assert_eq!(result.differences, []);
    assert_eq!(result.same_functions, ["0x11111111", "0x33333333"]);
    // All functions but nothing in front of them.
    assert_eq!(result.compared_instructions, 5 + 5 + 5 + 2 + 5);
    assert_eq!(result.same_instructions, result.compared_instructions);

    // The compiler knows what it is called in the source.
    for (selector, name) in [("0x44444444", "mine()"), ("0x22222222", "theirs()")] {
        code.signatures.insert(selector.into(), name.into());
    }
    let result = compare_code(&target, &code);
    assert_eq!(result.other_names[0].signature.as_deref(), Some("mine()"));
    let mine = ("0x44444444".to_string(), "mine()".to_string());
    assert_eq!(result.extra_names, BTreeMap::from([mine]));

    let mut wrong = blocks("6005", "6000");
    wrong[1].1[0] = Hex("6008");
    let result = compare(&target, &contract(&others, &wrong));
    assert_eq!(
        result.other_names,
        [other_name("0x22222222", "0x44444444", 91)]
    );
    assert_eq!(
        shown(&result),
        [text("0x22222222", "PUSH1 0x07", "PUSH1 0x08")]
    );
    // It has the same name in no code, so it is in none of the lists of functions that do.
    assert_eq!(result.same_functions, ["0x11111111", "0x33333333"]);
    assert!(result.different_functions.is_empty());

    // What it shares with others is shown once, and its place in the list is that of its selector.
    let others = [("44444444", "set"), FUNCTIONS[1], FUNCTIONS[2]];
    let result = compare(&target, &contract(&others, &blocks("6005", "6001")));
    assert_eq!(
        result.other_names,
        [other_name("0x11111111", "0x44444444", 91)]
    );
    let both = "0x11111111 0x22222222";
    assert_eq!(shown(&result), [text(both, "PUSH1 0x00", "PUSH1 0x01")]);
}

/// Getters differ in one number, so each is like all others.
#[test]
fn the_functions_that_are_most_alike_belong_together() {
    let getter = |number| vec![Hex(number), Hex("545f5260205ff3")];
    let target = contract(
        &[
            ("10000000", "a"),
            ("20000000", "b"),
            ("30000000", "c"),
            ("40000000", "d"),
        ],
        &[
            ("a", getter("6001")),
            ("b", getter("6002")),
            ("c", getter("6003")),
            ("d", vec![Hex("5f5ffd")]),
        ],
    );
    // In another order, and nothing reads slot 3.
    let code = contract(
        &[
            ("50000000", "e"),
            ("60000000", "f"),
            ("70000000", "g"),
            ("80000000", "h"),
        ],
        &[
            ("e", getter("6009")),
            ("f", getter("6002")),
            ("g", getter("6001")),
            ("h", vec![Hex("5f35600455505050505000")]),
        ],
    );
    let result = compare(&target, &code);
    let expected = [
        other_name("0x10000000", "0x70000000", 100),
        other_name("0x20000000", "0x60000000", 100),
        other_name("0x30000000", "0x50000000", 87),
        // What is left. They push the same number, and that is all.
        other_name("0x40000000", "0x80000000", 26),
    ];
    assert_eq!(result.other_names, expected);
    let guess = "CALLDATALOAD PUSH1 0x04 SSTORE POP POP POP POP POP STOP";
    assert_eq!(
        shown(&result),
        [
            text("0x30000000", "PUSH1 0x03", "PUSH1 0x09"),
            text("0x40000000", "PUSH0 REVERT", guess),
        ]
    );
    // The functions that have nothing in common count for nothing, and neither do the attempts.
    assert_eq!(
        (result.compared_instructions, result.same_instructions),
        (3 * 8, 3 * 8 - 1)
    );
    assert_eq!(
        (result.missing_functions.len(), result.extra_functions.len()),
        (4, 4)
    );
    // The other way around, the same functions belong together.
    let result = compare(&code, &target);
    let expected = [
        other_name("0x50000000", "0x30000000", 87),
        other_name("0x60000000", "0x20000000", 100),
        other_name("0x70000000", "0x10000000", 100),
        other_name("0x80000000", "0x40000000", 26),
    ];
    assert_eq!(result.other_names, expected);
}

/// The first function is like both others and the same as the second one, whichever comes first.
#[test]
fn a_function_that_is_the_same_wins_over_one_that_is_like_it() {
    let getter = |number| vec![Hex(number), Hex("545f5260205ff3")];
    let target = contract(&[("10000000", "a")], &[("a", getter("6001"))]);
    for (first, second) in [("6001", "6002"), ("6002", "6001")] {
        let functions = [("20000000", "b"), ("30000000", "c")];
        let code = contract(&functions, &[("b", getter(first)), ("c", getter(second))]);
        let right = if first == "6001" {
            "0x20000000"
        } else {
            "0x30000000"
        };
        let result = compare(&target, &code);
        assert_eq!(result.other_names, [other_name("0x10000000", right, 100)]);
        // And if two functions want the same one, it goes to the one that it is the same as.
        let result = compare(&code, &target);
        assert_eq!(result.other_names, [other_name(right, "0x10000000", 100)]);
    }
}

/// None is the same: two numbers of the first one are others, and one number of the second one.
#[test]
fn of_two_functions_that_are_like_one_the_nearer_one_belongs_to_it() {
    let function = |numbers| vec![Hex(numbers)];
    let target = contract(
        &[("10000000", "a")],
        &[("a", function("600160026003600460056006600760085000"))],
    );
    let code = contract(
        &[("20000000", "b"), ("30000000", "c")],
        &[
            ("b", function("60ff60026003600460056006600760fe5000")),
            ("c", function("600160026003600460056006600760fe5000")),
        ],
    );
    let result = compare(&target, &code);
    let expected = [other_name("0x10000000", "0x30000000", 90)];
    assert_eq!(result.other_names, expected);
    assert_eq!(result.differences.len(), 1);
    // And of two that want the same one, the nearer one gets it.
    let result = compare(&code, &target);
    let expected = [other_name("0x30000000", "0x10000000", 90)];
    assert_eq!(result.other_names, expected);
}

/// One function of the source stands for one of the contract, also if two of them have the same code.
#[test]
fn no_function_belongs_to_two_others() {
    let getter = || vec![Hex("6001545f5260205ff3")];
    let functions = [("10000000", "a"), ("20000000", "b")];
    let target = contract(&functions, &[("a", getter()), ("b", getter())]);
    let code = contract(&[("30000000", "c")], &[("c", getter())]);
    let result = compare(&target, &code);
    let expected = [other_name("0x10000000", "0x30000000", 100)];
    assert_eq!(result.other_names, expected);
    let result = compare(&code, &target);
    let expected = [other_name("0x30000000", "0x10000000", 100)];
    assert_eq!(result.other_names, expected);
}

/// The instructions of both count: 6 of 10 are the same, 6 of 9, and 6 of 8.
#[test]
fn functions_with_too_little_in_common_are_a_guess() {
    let function = |parts: &'static str| contract(&[("10000000", "a")], &[("a", vec![Hex(parts)])]);
    let other = |parts: &'static str| contract(&[("20000000", "b")], &[("b", vec![Hex(parts)])]);
    for (target, code, percent, is_guess, difference) in [
        ("5f015f00", "5f025000", 60, true, ("ADD PUSH0", "MUL POP")),
        ("5f015000", "5f0200", 66, true, ("ADD POP", "MUL")),
        ("5f015000", "5f00", 75, false, ("ADD POP", "")),
    ] {
        let result = compare(&function(target), &other(code));
        let expected = other_name("0x10000000", "0x20000000", percent);
        assert_eq!(expected.is_guess(), is_guess);
        assert_eq!(result.other_names, [expected]);
        let (target, compiled) = difference;
        assert_eq!(shown(&result), [text("0x10000000", target, compiled)]);
        let compared = if is_guess { 0 } else { 5 };
        assert_eq!(result.compared_instructions, compared);
    }
}

/// `count` pushes with the numbers from 1 on, but 0xff every `other` ones, and a `STOP`.
fn pushes(count: u8, other: u8) -> String {
    let numbers = (1..=count).map(|n| if n % other == 0 { 0xff } else { n });
    let pushes: Vec<String> = numbers.map(|n| format!("60{n:02x}")).collect();
    pushes.concat() + "00"
}

/// Two short functions with less in common can have fewer instructions that are not the same than two long
/// ones. The long ones belong together.
#[test]
fn the_share_in_common_decides_and_not_the_number_of_others() {
    let function = |selector, count, other| {
        let code: &'static str = pushes(count, other).leak();
        ((selector, code), (code, vec![Hex(code)]))
    };
    // The first one is the start of the one in the code, which goes on for 22 more: 40 and 40 of 102 are the
    // same. The second one has 12 other numbers, so 24 are not: 50 and 50 of 124.
    let short = function("10000000", 38, 0xff);
    let long = function("20000000", 60, 5);
    let code = function("30000000", 60, 0xff);
    let target = contract(&[short.0, long.0], &[short.1, long.1]);
    let code = contract(&[code.0], &[code.1]);
    let expected = [other_name("0x20000000", "0x30000000", 80)];
    assert_eq!(compare(&target, &code).other_names, expected);
    let expected = [other_name("0x30000000", "0x20000000", 80)];
    assert_eq!(compare(&code, &target).other_names, expected);
}

/// A guess has the 60 differences of the block that it shares with a function that is certain, and one of its
/// own. That one is the first to go if there are too many.
#[test]
fn differences_of_a_guess_are_cut_off_first() {
    let code = |selector: &'static str, unknown: &'static str, byte: &str| {
        let many: &'static str = format!("{byte}0303").repeat(60).leak();
        contract(
            &[(selector, "unknown"), ("20000000", "known")],
            &[
                ("unknown", vec![Hex(unknown), Place("shared"), Hex("56")]),
                ("known", vec![Hex(many), Place("shared"), Hex("56")]),
                ("shared", vec![Hex(many), Hex("00")]),
            ],
        )
    };
    let result = compare(&code("10000000", "34", "01"), &code("30000000", "33", "02"));
    assert!(result.other_names[0].is_guess(), "{result:?}");
    assert_eq!(result.differences.len(), MAX_DIFFERENCES);
    assert_eq!(result.more_differences, 60 + 60 + 1 - MAX_DIFFERENCES);
    let known = "0x20000000".to_string();
    let mut functions = result.differences.iter().map(|d| &d.functions);
    assert!(functions.all(|functions| functions.contains(&known)));
}

/// The contract has a function that nobody has written yet, and the source has one that the contract lacks.
/// These two are compared, because nobody can know that, but what is certain comes first.
#[test]
fn a_guess_comes_last_and_counts_for_nothing() {
    let contract = |unknown: &'static str, names: [&'static str; 2], number, shared| {
        contract(
            &[(names[0], "unknown"), (names[1], "known")],
            &[
                ("unknown", vec![Hex(unknown), Place("shared"), Hex("56")]),
                ("known", vec![Hex(number), Place("shared"), Hex("56")]),
                ("shared", vec![Hex(shared)]),
            ],
        )
    };
    let target = contract("34545f3410", ["10000000", "20000000"], "6001", "600300");
    let code = contract("3301620102030b", ["30000000", "20000000"], "6002", "600400");
    let result = compare(&target, &code);
    let [other] = &result.other_names[..] else {
        panic!("{result:?}");
    };
    assert!(other.is_guess() && !other.is_same, "{other:?}");
    let both = "0x10000000 0x20000000";
    assert_eq!(
        shown(&result),
        [
            text("0x20000000", "PUSH1 0x01", "PUSH1 0x02"),
            // The guess gets here as well, but it is not the only one.
            text(both, "PUSH1 0x03", "PUSH1 0x04"),
            text(
                "0x10000000",
                "CALLVALUE SLOAD PUSH0 CALLVALUE LT",
                "CALLER ADD PUSH3 0x010203 SIGNEXTEND"
            ),
        ]
    );
    // JUMPDEST, a number, a place, JUMP, and then JUMPDEST, a number, STOP.
    assert_eq!(
        (result.compared_instructions, result.same_instructions),
        (4 + 3, 4 + 3 - 2)
    );
    assert_eq!(result.more_differences, 0);
}

#[test]
fn code_in_front_of_the_functions_is_compared_too() {
    let target = contract(&FUNCTIONS, &blocks("6005", "6000"));
    let mut other = target.clone();
    let revert = target
        .windows(5)
        .position(|w| w == [0x60, 0, 0x60, 0, 0xfd]);
    other[revert.unwrap() + 3] = 9;
    let result = compare(&target, &other);
    assert_eq!(result.same_functions.len(), 3);
    assert_eq!(shown(&result), [text("", "PUSH1 0x00", "PUSH1 0x09")]);
    // Without any function there is only that.
    let result = compare(&[0x5f, 0x5f, 0xf3], &[0x5f, 0xf3]);
    assert_eq!(shown(&result), [text("", "PUSH0", "")]);
    assert_eq!(
        (result.compared_instructions, result.same_instructions),
        (3, 2)
    );
}

/// A decompilation that takes a constant for an immutable is the most usual mistake, and the other way
/// around. Both are the same 32 bytes in the source.
#[test]
fn an_immutable_has_any_value_but_a_constant_does_not() {
    let word = "7f00000000000000000000000000000000000000000000000000000000000000ff";
    let zero = "7f0000000000000000000000000000000000000000000000000000000000000000";
    let target = contract(&FUNCTIONS, &blocks(word, "6000"));
    let code = contract(&FUNCTIONS, &blocks(zero, "6000"));
    let push = code.windows(2).position(|w| w == [0x7f, 0]).unwrap();
    let open = |offset| ImmutableRange {
        offset,
        len: 32,
        label: None,
    };
    let immutable = compiled(code.clone(), vec![open(push + 1)]);
    let result = compare_code(&target, &immutable);
    assert_eq!(result.same_functions.len(), 3);

    let result = compare(&target, &code);
    assert_eq!(result.different_functions, ["0x11111111"]);

    // solc writes an address that it knows with 20 bytes.
    let address = "7300000000000000000000000000000000000000ff";
    let target = contract(&FUNCTIONS, &blocks(address, "6000"));
    let result = compare_code(&target, &immutable);
    let constant = format!("PUSH20 0x{}", &address[2..]);
    assert_eq!(
        shown(&result),
        [text("0x11111111", &constant, "PUSH32 <immutable>")]
    );

    // The other way around, the zeros in front show what it is. A hash can be either.
    let hash = "7f11000000000000000000000000000000000000000000000000000000000000ff";
    let code = contract(&FUNCTIONS, &blocks(address, "6000"));
    for (word, remark) in [(word, " <immutable>"), (zero, " <immutable>"), (hash, "")] {
        let result = compare(&contract(&FUNCTIONS, &blocks(word, "6000")), &code);
        let of_target = format!("PUSH32 0x{}{remark}", &word[2..]);
        assert_eq!(shown(&result), [text("0x11111111", &of_target, &constant)]);
    }
}

/// Code can end in the middle of a push, and the bytes that it lacks read as zeros.
#[test]
fn a_push_that_is_cut_off_is_no_immutable() {
    for (len, is_whole) in [(0, false), (1, false), (31, false), (32, true)] {
        let target = [&[0x5f, 0x7f][..], &vec![0; len]].concat();
        let result = compare(&target, &[0x5f, 0x50, 0x00]);
        let [(_, of_target, _)] = &shown(&result)[..] else {
            panic!("{result:?}");
        };
        assert!(of_target.starts_with("PUSH32"), "{of_target}");
        assert_eq!(of_target.contains("immutable"), is_whole, "{of_target}");
    }
}

/// `PUSH1 0x40` is the most usual instruction, and there can be a block at 0x40 in both codes.
#[test]
fn a_number_is_no_place_because_a_block_has_the_same_offset() {
    let mut target = blocks("6005", "6000");
    // Blocks at 0x40 to 0x42, and what is there is not the same.
    target.insert(
        0,
        (
            "fill",
            vec![Hex("5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b600100")],
        ),
    );
    target[1].1.insert(0, Hex("604051"));
    let mut other: Vec<Block> = blocks("6005", "6000");
    other.insert(
        0,
        (
            "fill",
            vec![Hex("5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b600200")],
        ),
    );
    other[1].1.insert(0, Hex("604051"));
    let (target, other) = (contract(&FUNCTIONS, &target), contract(&FUNCTIONS, &other));
    assert_eq!((target[0x40], other[0x40]), (0x5b, 0x5b));
    let result = compare(&target, &other);
    assert_eq!(result.differences, []);
    assert_eq!(result.same_functions.len(), 3);
    // And a number stays one, even if both are offsets of blocks.
    let at = other.windows(2).position(|w| w == [0x60, 0x40]).unwrap();
    let mut wrong = other.clone();
    wrong[at + 1] = 0x41;
    let result = compare(&other, &wrong);
    assert_eq!(
        shown(&result),
        [text("0x11111111", "PUSH1 0x40", "PUSH1 0x41")]
    );
}

/// Every pair of short codes, against the definition: what is left after the edits is the same in both, and
/// there is no longer common part.
#[test]
fn as_little_as_possible_is_different() {
    let codes: Vec<Vec<u8>> = (0..5usize)
        .flat_map(|len| {
            let count = 3usize.pow(u32::try_from(len).unwrap());
            (0..count).map(move |n| {
                let digit = |at: usize| n / 3usize.pow(u32::try_from(at).unwrap()) % 3;
                (0..len).map(|at| [0x01, 0x02, 0x03][digit(at)]).collect()
            })
        })
        .collect();
    fn common(a: &[u8], b: &[u8]) -> usize {
        match (a, b) {
            ([x, a @ ..], [y, b @ ..]) if x == y => 1 + common(a, b),
            ([_, rest_a @ ..], [_, rest_b @ ..]) => common(rest_a, b).max(common(a, rest_b)),
            _ => 0,
        }
    }
    for a in &codes {
        for b in &codes {
            // The codes end with the same instruction.
            let with_end = |code: &[u8]| [code, &[0x00]].concat();
            let code = compiled(with_end(b), Vec::new());
            let result =
                compare_functions(&with_end(a), &code, Default::default(), MAX_STEPS, |_| None);
            let expected = common(a, b) + 1;
            assert_eq!(result.same_instructions, expected, "{a:x?} {b:x?}");
            assert_eq!(result.compared_instructions, a.len() + 1);
            let left_out: usize = result.differences.iter().map(|d| d.target.len()).sum();
            let added: usize = result.differences.iter().map(|d| d.compiled.len()).sum();
            assert_eq!(
                (left_out, added),
                (a.len() + 1 - expected, b.len() + 1 - expected)
            );
        }
    }
}

#[test]
fn code_with_nothing_in_common_is_one_difference() {
    let (target, other) = ([0x01; 3000], [0x02; 2000]);
    let result = compare(&target, &other);
    assert_eq!(result.differences.len(), 1);
    assert_eq!(
        (result.compared_instructions, result.same_instructions),
        (3000, 0)
    );
    let difference = &result.differences[0];
    assert_eq!(difference.target.len(), MAX_SHOWN + 1);
    assert_eq!(difference.target[MAX_SHOWN], "2976 more instructions");
    assert_eq!(difference.compiled[MAX_SHOWN], "1976 more instructions");
}

/// Only what runs together with a difference can say where that comes from.
#[test]
fn what_is_around_ends_where_the_code_does() {
    let block = || [vec![0x01; 20], vec![0x00]].concat();
    let code = Code::new(&[block(), block()].concat(), std::iter::empty());
    let around = |own| {
        let near = code.around(own);
        (near.in_front, near.behind)
    };
    assert_eq!(around(10..12), (2..10, 12..20));
    assert_eq!(around(0..1), (0..0, 1..9));
    // Up to the `STOP`, and from the first instruction behind it.
    assert_eq!(around(18..19), (10..18, 19..21));
    assert_eq!(around(20..21), (12..20, 21..21));
    assert_eq!(around(21..22), (21..21, 22..30));
    assert_eq!(around(24..25), (21..24, 25..33));
    // The end of the code, and behind it.
    assert_eq!(around(41..42), (33..41, 42..42));
    assert_eq!(around(42..43), (42..42, 43..43));
}

#[test]
fn only_so_many_differences_are_listed() {
    // Two pieces with 60 differences each, and a jump from one to the other.
    let code = |byte: u8| -> Vec<u8> {
        let piece = (0..180).map(|n| if n % 3 == 0 { byte } else { 0x03 });
        let jump = [0x61, 0x00, 184, 0x56, 0x5b];
        piece.clone().chain(jump).chain(piece).chain([0]).collect()
    };
    let result = compare(&code(0x01), &code(0x02));
    assert_eq!(result.differences.len(), MAX_DIFFERENCES);
    assert_eq!(result.more_differences, 20);
    let offsets: Vec<usize> = result.differences.iter().map(|d| d.target_offset).collect();
    assert!(offsets.is_sorted(), "{offsets:?}");
}

/// Rings of blocks that only jump to the next one, with 2,000 and 1,999 of them. Each block of one meets
/// each one of the other, and they never differ.
#[test]
fn a_comparison_that_is_cut_off_says_so() {
    let ring = |blocks: usize| -> Vec<u8> {
        let place = |n: usize| u16::try_from(n % blocks * 5).unwrap().to_be_bytes();
        let block = |n| [&[0x5b, 0x61][..], &place(n + 1), &[0x56]].concat();
        (0..blocks).flat_map(block).collect()
    };
    let (target, code) = (ring(2000), compiled(ring(1999), Vec::new()));
    let limit = 100_000;
    let entries = || BTreeMap::from([("0x11111111".to_string(), 0)]);
    let result = compare_functions(&target, &code, (entries(), entries()), limit, |_| None);
    assert!(result.is_cut_off);
    assert_eq!(
        (result.same_functions.len(), result.differences.len()),
        (0, 0)
    );
    // Also if it is no function, or has another name.
    let result = compare_functions(&target, &code, Default::default(), limit, |_| None);
    assert!(result.is_cut_off);
    let other = || BTreeMap::from([("0x22222222".to_string(), 0)]);
    let result = compare_functions(&target, &code, (entries(), other()), limit, |_| None);
    assert!(result.is_cut_off);
    assert_eq!((result.other_names.len(), result.differences.len()), (0, 0));
    // A ring with itself is done after one round.
    let same = compiled(ring(2000), Vec::new());
    let result = compare_functions(&target, &same, (entries(), entries()), limit, |_| None);
    assert!(!result.is_cut_off);
    assert_eq!(result.same_functions, ["0x11111111"]);
}

/// A function with another name is followed twice: to find it, and to say what is different. This one is
/// different in its last block, so if only the first time gets that far, nobody may call it the same.
#[test]
fn a_function_with_another_name_is_not_called_the_same_after_a_part_of_it() {
    let blocks = 1000;
    let chain = |last: u8| -> Vec<u8> {
        let place = |n: usize| u16::try_from(n * 5).unwrap().to_be_bytes();
        let block = |n: usize| [&[0x5b, 0x61][..], &place(n + 1), &[0x56]].concat();
        let chain = (0..blocks).flat_map(block);
        chain.chain([0x5b, 0x60, last, 0x50, 0x00]).collect()
    };
    let (target, code) = (chain(1), compiled(chain(2), Vec::new()));
    let entry = |selector: &str| BTreeMap::from([(selector.to_string(), 0)]);
    // The second time takes 2 steps for each block, so some of these limits are in between.
    let results = (1..40).map(|limit| {
        let functions = (entry("0x11111111"), entry("0x22222222"));
        let result = compare_functions(&target, &code, functions, limit * 1_000, |_| None);
        assert_eq!(result.is_cut_off, result.other_names.is_empty(), "{limit}");
        assert!(
            result.other_names.iter().all(|other| !other.is_same),
            "{limit}"
        );
        result.is_cut_off
    });
    let cut_off = results.filter(|is_cut_off| *is_cut_off).count();
    assert!((5..35).contains(&cut_off), "{cut_off}");
}

/// The target can be any code. Nothing here ends in a panic or takes long, whatever is in it.
#[test]
fn hostile_code_ends_the_comparison_early() {
    let honest = contract(&FUNCTIONS, &blocks("6005", "6000"));
    // Many blocks that push the places of many others: each could be compared with each.
    let mut hostile = honest.clone();
    let start = hostile.len();
    let blocks = 2000;
    for block in 0..blocks {
        hostile.push(0x5b);
        for n in 1..=4 {
            let place = start + (block * 7 + n * 31) % blocks * 15;
            hostile.push(0x61);
            hostile.extend(u16::try_from(place).unwrap().to_be_bytes());
        }
        hostile.extend([0x56, 0x50]);
    }
    assert!(hostile.len() < 1 << 16);
    let mut shifted = hostile.clone();
    shifted[start + 1] ^= 1;
    for (target, code) in [
        (&hostile, &honest),
        (&honest, &hostile),
        (&hostile, &shifted),
    ] {
        compare(target, code);
    }
    for end in 0..honest.len() {
        let result = compare(&honest[..end], &honest);
        assert!(result.same_instructions <= result.compared_instructions);
        compare(&honest, &honest[..end]);
    }
    assert_eq!(compare(&[], &[]), CodeComparison::default());
}

/// The end of a piece is found once for all instructions, and has to be what a search from each of them finds.
#[test]
fn a_piece_goes_on_to_the_next_instruction_that_ends_it() {
    let honest = contract(&FUNCTIONS, &blocks("6005", "6000"));
    // Also code that breaks off, code that nothing ends, and every instruction with one behind it.
    let cut_off = (0..=honest.len()).map(|end| honest[..end].to_vec());
    let mut checked = 0;
    for code in cut_off.chain([
        vec![0x5b; 9],
        vec![0xfe; 9],
        (0..=255).chain([0x50, 0x50]).collect(),
    ]) {
        let code = Code::new(&code, std::iter::empty());
        assert_eq!(code.end.len(), code.insns.len());
        for (at, &end) in code.end.iter().enumerate() {
            let runs_on = |insn: &Instruction| {
                let name = insn.opcode.name;
                !matches!(
                    name,
                    "STOP" | "JUMP" | "RETURN" | "REVERT" | "INVALID" | "SELFDESTRUCT"
                )
            };
            assert!(at < end && end <= code.insns.len());
            assert!(code.insns[at..end - 1].iter().all(runs_on));
            assert!(end == code.insns.len() || !runs_on(&code.insns[end - 1]));
            checked += 1;
        }
    }
    assert!(checked > 1_000, "{checked}");
}

/// The result of `run`, and the CPU time that it took, because others use the machine as well. Where the system
/// does not tell that, all of the time that passed.
pub(crate) fn timed<T>(run: impl FnOnce() -> T) -> (T, Duration) {
    let used = || {
        let stat = std::fs::read_to_string("/proc/thread-self/schedstat").ok()?;
        stat.split_whitespace().next()?.parse().ok()
    };
    let (start, before) = (Instant::now(), used());
    let result = run();
    let spent = before.zip(used()).map(|(a, b): (u64, u64)| b - a);
    (
        result,
        spent.map_or_else(|| start.elapsed(), Duration::from_nanos),
    )
}

/// The limit for steps ends only what is counted in steps. Nothing else may grow faster than the code.
#[test]
fn hostile_code_has_no_cost_that_is_not_counted() {
    // Each block of a run starts a piece of its own, and all of these end at the same place.
    let mut run = vec![0x5b; (1 << 16) - 1];
    run.push(0x00);
    let (result, spent) = timed(|| {
        let same = compiled(run.clone(), Vec::new());
        compare_functions(&run, &same, Default::default(), MAX_STEPS, |_| None)
    });
    assert_eq!(result.same_instructions, run.len());
    assert!(!result.is_cut_off);
    assert!(spent < TIME_LIMIT, "{spent:?} for a run of blocks");

    // 10,000 functions, and each of them gets to the same 80 differences.
    let chain = |number: u8| -> Vec<u8> {
        let numbers = [0x60, number, 0x50].repeat(40);
        let block = |n: u16| {
            let next = (n + 1) * 125;
            [&[0x5b][..], &numbers, &[0x61], &next.to_be_bytes(), &[0x56]].concat()
        };
        (0..2).flat_map(block).chain([0x5b, 0x00]).collect()
    };
    let functions = || -> Functions { (0..10_000).map(|n| (format!("{n:#010x}"), 0)).collect() };
    let (result, spent) = timed(|| {
        let other = compiled(chain(2), Vec::new());
        compare_functions(
            &chain(1),
            &other,
            (functions(), functions()),
            MAX_STEPS,
            |_| None,
        )
    });
    assert!(!result.is_cut_off);
    assert_eq!(result.differences.len(), 80);
    let all: Vec<String> = functions().into_keys().collect();
    assert_eq!(result.different_functions, all);
    assert!(result.differences.iter().all(|one| one.functions == all));
    assert!(spent < TIME_LIMIT, "{spent:?} for shared differences");
}

/// Much more than either of these takes in a debug build, and much less than it took before.
pub(crate) const TIME_LIMIT: Duration = Duration::from_secs(10);

/// Code that copies `data`, which is behind it, in one of the ways that solc writes. `front` runs before that.
fn copies(form: usize, front: &str, data: &[u8]) -> Vec<u8> {
    let size = data.len() as u8;
    let code = |start: u8| {
        let copy = match form {
            // A constant: how much, from where, and to where, which is on the stack.
            0 => format!("60{size:02x}60{start:02x}8339"),
            // The same with a place in memory that is known.
            1 => format!("60{size:02x}60{start:02x}5f39"),
            // A contract to create, whose size is needed again.
            2 => format!("60{size:02x}8060{start:02x}8339"),
            // A long text.
            _ => format!("60{start:02x}60{size:02x}9139"),
        };
        hex::decode(format!("{front}{copy}00fe")).unwrap()
    };
    let start = code(0).len() as u8;
    [&code(start)[..], data].concat()
}

const TEXT: &[u8] = b"ERC20: transfer amount exceeds allowance";

/// As soon as something in front gets longer, all data behind the code is at another place. Of 696 random
/// contracts, 307 copy some, and their comparisons began with differences that are none.
#[test]
fn data_behind_the_code_can_be_anywhere() {
    for form in 0..4 {
        let (target, code) = (copies(form, "3434", TEXT), copies(form, "34", TEXT));
        let result = compare(&target, &code);
        assert_eq!(result.differences.len(), 1, "{form}: {result:?}");
        assert_eq!(result.differences[0].target, ["CALLVALUE"], "{form}");
        assert_eq!(result.differences[0].compiled, [""; 0], "{form}");
    }
}

/// Another text of the same size at the same place was the same before, and the author searched in vain.
#[test]
fn other_data_is_a_difference_wherever_it_is() {
    let other = b"ERC20: transfer amount exceeds balance..";
    assert_eq!(other.len(), TEXT.len());
    for form in 0..4 {
        for front in ["34", "3434"] {
            let result = compare(&copies(form, front, TEXT), &copies(form, "34", other));
            let shown = |code: &[String]| code.iter().find(|insn| insn.contains('<')).cloned();
            let mut texts = result.differences.iter();
            let texts = texts.find_map(|d| Some((shown(&d.target)?, shown(&d.compiled)?)));
            let (target, compiled) = texts.unwrap_or_else(|| panic!("{form} {front}: {result:?}"));
            assert!(target.ends_with(" <\"ERC20: transfer amount exceeds allowance\">"));
            assert!(compiled.ends_with(" <\"ERC20: transfer amount exceeds balance..\">"));
        }
        // Less of the same text.
        let result = compare(&copies(form, "34", TEXT), &copies(form, "34", &TEXT[..30]));
        assert!(!result.differences.is_empty(), "{form}");
    }
}

/// A number stays one, also if the code has the same bytes at both places.
#[test]
fn a_number_is_no_place_of_data() {
    let zeros = [0; 40];
    let codes = |copy: &str| {
        let code = |start: u8| {
            let code = hex::decode(copy.replace("##", &format!("{start:02x}"))).unwrap();
            [&code[..], &zeros].concat()
        };
        compare(&code(12), &code(13)).differences.len()
    };
    // The control: from both places, 16 zeros are copied.
    assert_eq!(codes("601060##833900fe"), 0);
    assert_eq!(codes("60##6010913900fe"), 0);
    // From the arguments of a call, from the code of another contract, and to these places.
    assert_eq!(codes("601060##833700fe"), 1);
    assert_eq!(codes("601060##5f303c00fe"), 1);
    assert_eq!(codes("6010600c60##3900fe"), 1);
    assert_eq!(codes("601060##6020903900fe"), 1);
    // The place is not the number itself, or nobody knows how much is copied.
    assert_eq!(codes("601060##513900fe"), 1);
    assert_eq!(codes("3460##833900fe"), 1);
    assert_eq!(codes("60##34913900fe"), 1);
    assert_eq!(codes("60##833900fe"), 1);
    assert_eq!(codes("8060##833900fe"), 1);
    // More than there is.
    assert_eq!(codes("60ff60##833900fe"), 1);
    assert_eq!(
        codes("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff60##833900fe"),
        1
    );
}

/// A contract that creates another one has its code, with a digest of the source.
#[test]
fn the_digest_of_a_contract_in_another_one_is_left_out() {
    let child = |digest: u8, number: u8| {
        let mut child = vec![0x60, number, 0x00, 0xfe];
        let start = child.len();
        child.extend(hex::decode("a2646970667358221220").unwrap());
        child.extend([digest; 32]);
        child.extend(hex::decode("64736f6c634300081c0033").unwrap());
        let metadata = evm_re::metadata::find_all_metadata(&child);
        assert_eq!(metadata[0].offset, start);
        child
    };
    // Something has to be behind it, or it is the metadata of the code itself.
    let code = |digest, number| [copies(2, "34", &child(digest, number)), vec![0; 8]].concat();
    assert_eq!(compare(&code(7, 1), &code(7, 1)).differences, []);
    assert_eq!(compare(&code(7, 1), &code(9, 1)).differences, []);
    assert_eq!(compare(&code(7, 1), &code(9, 2)).differences.len(), 1);
}

#[test]
fn data_is_shown_as_a_text_if_it_is_one() {
    assert_eq!(in_words(b"a \"b\"\n"), "<\"a \\\"b\\\"\\n\">");
    assert_eq!(in_words(&[0x1b, b'a']), "<0x1b61>");
    assert_eq!(in_words("é".as_bytes()), "<0xc3a9>");
    assert_eq!(in_words(&[]), "<\"\">");
    // At most so many characters, also if a few bytes get longer when they are escaped.
    let fits = [b'x'; MAX_WORDS - 2];
    assert_eq!(
        in_words(&fits),
        format!("<\"{}\">", "x".repeat(MAX_WORDS - 2))
    );
    let shown = format!("\"{}\\", "\\n".repeat(MAX_WORDS / 2 - 1));
    assert_eq!(shown.len(), MAX_WORDS);
    assert_eq!(
        in_words(&[b'\n'; MAX_WORDS]),
        format!("<{shown}..., {MAX_WORDS} bytes>")
    );
}

/// The target can be any code. What is copied is compared only up to a limit, or each instruction could
/// cost as much as all of the code.
#[test]
fn large_data_is_compared_by_its_place() {
    let code = |front: &str, len: usize| {
        let start = hex::decode(front).unwrap().len() + 9;
        let copy = format!("{front}61{len:04x}61{start:04x}833900");
        [hex::decode(copy).unwrap(), vec![1; len]].concat()
    };
    let differences = |len| {
        compare(&code("34", len), &code("3434", len))
            .differences
            .len()
    };
    assert_eq!(differences(MAX_COPIED), 1);
    assert_eq!(differences(MAX_COPIED + 1), 2);
    let same = code("34", MAX_COPIED + 1);
    assert_eq!(compare(&same, &same).differences, []);
}
