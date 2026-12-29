//! The contracts here have the form that solc gives them: a dispatcher that compares selectors, and
//! behind it the blocks of the functions, which push the places of others with two bytes.

use super::*;
use crate::verify::ImmutableRange;

/// A piece of code: bytes as hex, or the place of the block with this name.
enum Part {
    Hex(&'static str),
    Place(&'static str),
}
use Part::{Hex, Place};

/// A block starts with a `JUMPDEST`, which is where its name leads to.
type Block = (&'static str, Vec<Part>);

/// `PUSH2` in front of each place, and the blocks in the given order behind a dispatcher for `functions`.
fn contract(functions: &[(&'static str, &'static str)], blocks: &[Block]) -> Vec<u8> {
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

fn compiled(runtime: Vec<u8>, open_ranges: Vec<ImmutableRange>) -> CompiledRuntime {
    CompiledRuntime {
        runtime,
        open_ranges,
        embedded_digests: Vec::new(),
        compiler_version: String::new(),
        without_digest: false,
        maybe_unused: Vec::new(),
        names_used_files: false,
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
            let result = compare_functions(&with_end(a), &code, Default::default(), MAX_STEPS);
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
    let result = compare_functions(&target, &code, (entries(), entries()), limit);
    assert!(result.is_cut_off);
    assert_eq!(
        (result.same_functions.len(), result.differences.len()),
        (0, 0)
    );
    // Also if it is no function.
    let result = compare_functions(&target, &code, Default::default(), limit);
    assert!(result.is_cut_off);
    // A ring with itself is done after one round.
    let same = compiled(ring(2000), Vec::new());
    let result = compare_functions(&target, &same, (entries(), entries()), limit);
    assert!(!result.is_cut_off);
    assert_eq!(result.same_functions, ["0x11111111"]);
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
