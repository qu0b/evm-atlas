//! `tests/fixtures/solc/source-map.json` has what real compilers print for one source: the code, the map,
//! and as `target` the code of the same source with 500 instead of 400 and 9 instead of 7.

use super::super::comparison::compare_and_locate;
use super::super::comparison::tests::compiled;
use super::*;
use serde_json::json;

const FIXTURE: &str = include_str!("../../tests/fixtures/solc/source-map.json");
const FILE: &str = "Fees.sol";

/// The same with a custom error, which has another name in the source of `target`.
const ERROR: &str = include_str!("../../tests/fixtures/solc/source-map-of-an-error.json");

fn sources(text: &str) -> BTreeMap<String, String> {
    BTreeMap::from([(FILE.to_string(), text.to_string())])
}

/// The place that one instruction with the range `start..start + len` comes from.
fn place(text: &str, start: usize, len: usize) -> Option<(usize, usize, String)> {
    let map = json!(format!("{start}:{len}:0:-:0"));
    let map = SourceMap::read(&map, &json!({ FILE: { "id": 0 } })).unwrap();
    let found = map.line(0..1, &sources(text))?;
    assert_eq!(found.file, FILE);
    Some((found.line, found.column, found.text))
}

#[test]
fn real_compilers_name_the_lines_of_other_numbers() {
    let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
    let text = fixture["source"].as_str().unwrap();
    let lines: Vec<&str> = text.lines().collect();
    let builds = fixture.as_object().unwrap().iter();
    let builds: Vec<_> = builds
        .filter(|(_, build)| build["code"].is_string())
        .collect();
    assert_eq!(builds.len(), 4);
    for (name, build) in builds {
        let code = |key: &str| hex::decode(build[key].as_str().unwrap()).unwrap();
        let map = SourceMap::read(&build["sourceMap"], &fixture["sources"]).unwrap();
        let sources = sources(text);
        let line = |instructions| map.line(instructions, &sources);
        let result = compare_and_locate(&code("target"), &compiled(code("code"), vec![]), line);
        assert_eq!(result.different_functions.len(), 1, "{name}");
        let mut found = Vec::new();
        for difference in &result.differences {
            let source = difference.source.as_ref().unwrap();
            let line = lines[source.line - 1];
            assert_eq!(source.text, line.trim(), "{name}");
            let at: String = line.chars().skip(source.column - 1).collect();
            found.push((difference.compiled.join("; "), at));
        }
        // Up to 0.8, the number itself. `viaIR` keeps the whole expression for the first one.
        let of_quotient = |(insn, at): &(String, String)| {
            insn == "PUSH2 0x0190" && (at == "400;" || at.starts_with("amount / 400;"))
        };
        let of_condition = |(insn, at): &(String, String)| {
            insn == "PUSH1 0x07" && (at == "7);" || at.starts_with("amount > 7);"))
        };
        assert_eq!(found.len(), 2, "{name}: {found:?}");
        assert!(found.iter().any(of_quotient), "{name}: {found:?}");
        assert!(found.iter().any(of_condition), "{name}: {found:?}");
        // Without a map, everything else is the same.
        let mut without =
            compare_and_locate(&code("target"), &compiled(code("code"), vec![]), |_| None);
        for (difference, with) in without.differences.iter_mut().zip(&result.differences) {
            assert_eq!(difference.source, None);
            difference.source.clone_from(&with.source);
        }
        assert_eq!(without, result, "{name}");
    }
}

/// With the optimizer, the selector of an error is written by instructions that come from no line. Only what
/// uses it does.
#[test]
fn another_error_has_the_line_that_throws_it() {
    let fixture: Value = serde_json::from_str(ERROR).unwrap();
    let text = fixture["source"].as_str().unwrap().to_string();
    let sources = BTreeMap::from([("Lock.sol".to_string(), text)]);
    let mut without = Vec::new();
    for (name, build) in fixture.as_object().unwrap() {
        if !build["code"].is_string() {
            continue;
        }
        let code = |key: &str| hex::decode(build[key].as_str().unwrap()).unwrap();
        let map = SourceMap::read(&build["sourceMap"], &fixture["sources"]).unwrap();
        let compare = |line: &dyn Fn(Near) -> Option<SourceLine>| {
            let result = compare_and_locate(&code("target"), &compiled(code("code"), vec![]), line);
            let differences = result.differences.into_iter();
            differences.map(|d| d.source).collect::<Vec<_>>()
        };
        let lines = compare(&|near| map.line(near, &sources));
        assert!(!lines.is_empty(), "{name}");
        for line in lines {
            let line = line.unwrap_or_else(|| panic!("{name}"));
            assert_eq!((line.line, line.column), (10, 28), "{name}");
            assert_eq!(line.text, "if (locked) revert Locked();");
        }
        if compare(&|near| map.line(near.own, &sources)).contains(&None) {
            without.push(&name[..]);
        }
    }
    assert_eq!(without, ["0.8.28", "0.8.4"]);
}

#[test]
fn the_nearest_line_counts_if_the_instructions_have_none() {
    let text = "contract C {\n  a;\n  b;\n  c;\n}\n";
    let whole = text.len() - 1;
    // The contract, `a`, nothing, the contract, `b`, nothing, `c`, and what goes from `a` to `b`.
    let map = format!("0:{whole}:0;15:1;-1:-1:-1;0:{whole}:0;20:1;-1:-1:-1;25:1:0;15:6");
    let map = SourceMap::read(&json!(map), &json!({ FILE: { "id": 0 } })).unwrap();
    let sources = sources(text);
    let line = |in_front, own, behind| {
        let near = Near {
            own,
            behind,
            in_front,
        };
        map.line(near, &sources).map(|at: SourceLine| at.text)
    };
    let text = |text: &str| Some(text.to_string());
    // Its own line, or that of the function or statement.
    assert_eq!(line(0..1, 1..2, 2..7), text("a;"));
    assert_eq!(line(0..1, 1..4, 4..7), text("a;"));
    assert_eq!(line(6..7, 7..8, 4..7), text("a;"));
    // Behind it, although the one in front of it is nearer. The whole contract counts as nothing.
    assert_eq!(line(0..2, 2..3, 3..7), text("b;"));
    assert_eq!(line(0..3, 3..4, 4..7), text("b;"));
    // Nothing behind it has a line, so the nearest one in front of it.
    assert_eq!(line(0..5, 5..6, 6..6), text("b;"));
    assert_eq!(line(0..5, 5..6, 5..6), text("b;"));
    // The contract is better than nothing.
    assert_eq!(line(3..3, 3..4, 4..4), text("contract C {"));
    assert_eq!(line(2..2, 2..3, 3..3), None);
}

/// The rules of the format: a field that is empty, or missing at the end, is the one of the entry before.
#[test]
fn fields_that_are_left_out_are_repeated() {
    let sources = json!({ "a.sol": { "id": 7 }, "b.sol": { "id": 2 } });
    let map = "10:5:7:-:0;;12;:3;::2:i;-1:-1:-1:-;;0:1:2;:::o:4;4:1:9;5:1:7";
    let map = SourceMap::read(&json!(map), &sources).unwrap();
    assert_eq!(map.files, ["a.sol", "b.sol"]);
    let expected = [
        Some((0, 10..15)),
        Some((0, 10..15)),
        Some((0, 12..17)),
        Some((0, 12..15)),
        Some((1, 12..15)),
        // The compiler added these two.
        None,
        None,
        Some((1, 0..1)),
        Some((1, 0..1)),
        // A file that the compiler made itself.
        None,
        Some((0, 5..6)),
    ];
    assert_eq!(map.instructions, expected);
}

/// The first field can be missing as well. There is nothing to repeat then.
#[test]
fn what_is_no_map_says_nothing() {
    let ids = json!({ FILE: { "id": 0 } });
    for map in [json!(null), json!(""), json!(3), json!(["0:1:0"])] {
        assert_eq!(SourceMap::read(&map, &ids), None, "{map}");
    }
    for ids in [
        json!(null),
        json!({ FILE: {} }),
        json!({ FILE: { "id": "0" } }),
    ] {
        assert_eq!(SourceMap::read(&json!("0:1:0"), &ids), None, "{ids}");
    }
    let most = u64::MAX;
    for map in [
        ";",
        ":",
        ":::",
        "0",
        "0:1",
        "x:1:0",
        "0:y:0",
        "0:1:z",
        &format!("{most}:{most}:0"),
    ] {
        let map = SourceMap::read(&json!(map), &ids).unwrap();
        assert!(map.instructions.iter().all(Option::is_none), "{map:?}");
        assert_eq!(map.line(0..9, &sources("contract C {}")), None);
    }
    // More instructions than the map has entries.
    let map = SourceMap::read(&json!("0:1:0"), &ids).unwrap();
    assert_eq!(map.line(1..usize::MAX, &sources("contract C {}")), None);
    // A file that is not in the submission.
    assert_eq!(map.line(0..1, &BTreeMap::new()), None);
}

#[test]
fn lines_and_columns_start_at_one() {
    let text = "contract C {\r\n\tstring s = \"é€\"; uint x = 5;\r\n}";
    let at = |part: &str| text.find(part).unwrap();
    let line = "string s = \"é€\"; uint x = 5;".to_string();
    assert_eq!(place(text, 0, 8), Some((1, 1, "contract C {".into())));
    assert_eq!(place(text, at("string"), 6), Some((2, 2, line.clone())));
    // Columns count characters and not bytes.
    assert_eq!(place(text, at("5"), 1), Some((2, 28, line)));
    assert_eq!(place(text, at("}"), 1), Some((3, 1, "}".into())));
    // Behind the last character, and what is no range of the text.
    assert_eq!(place(text, text.len(), 0), Some((3, 2, "}".into())));
    assert_eq!(place(text, text.len(), 1), None);
    assert_eq!(place(text, text.len() + 1, 0), None);
    assert_eq!(place(text, at("é") + 1, 1), None);
    assert_eq!(place(text, at("é"), 1), None);
    assert_eq!(place("", 0, 0), Some((1, 1, String::new())));
}

/// Generated files can have everything in one line.
#[test]
fn a_long_line_is_shown_from_the_place() {
    let fits = "é".repeat(MAX_SHOWN);
    assert_eq!(place(&fits, 4, 2), Some((1, 3, fits.clone())));
    let long = format!("  {}x = 5;{}\nnext", "é".repeat(80), "é".repeat(200));
    let start = long.find('x').unwrap();
    let (line, column, text) = place(&long, start, 1).unwrap();
    assert_eq!((line, column), (1, 83));
    assert!(text.starts_with("x = 5;é"), "{text}");
    assert_eq!(text.chars().count(), MAX_SHOWN);
    // Near its end, nothing of the next line follows.
    let end = long.find('\n').unwrap() - 2;
    assert_eq!(place(&long, end, 2), Some((1, 288, "é".into())));
}

/// What a function does as a whole, such as looking for ether, belongs to all of it. An instruction from
/// within a line says more.
#[test]
fn a_place_within_a_line_is_better_than_a_whole_function() {
    let text = "contract C {\n  function f() {\n    a = 1;\n  }\n}\n";
    let function = text.find("function").unwrap();
    let whole = text.rfind("  }").unwrap() + 3 - function;
    let number = text.find('1').unwrap();
    let name = text.find("a = 1").unwrap();
    // Added by the compiler, the function, the number, the function, the name.
    let map = json!(format!(
        "-1:-1:-1;{function}:{whole}:0;{number}:1;{function}:{whole};{name}:1"
    ));
    let map = SourceMap::read(&map, &json!({ FILE: { "id": 0 } })).unwrap();
    let sources = sources(text);
    let line = |range| {
        map.line(range, &sources)
            .map(|at: SourceLine| (at.line, at.column))
    };
    assert_eq!(line(0..1), None);
    assert_eq!(line(0..2), Some((2, 3)));
    assert_eq!(line(0..4), Some((3, 9)));
    assert_eq!(line(3..4), Some((2, 3)));
    // Of several, the first one.
    assert_eq!(line(4..5), Some((3, 5)));
    assert_eq!(line(0..5), Some((3, 9)));
    assert_eq!(line(2..2), None);
}

/// If the source lacks something, no instruction of the author is another one. Then the place is the one
/// where it is missing.
#[test]
fn what_is_missing_has_the_place_in_front_of_it() {
    let text = "a\nb\nc\nd\n";
    // Each instruction comes from a line of its own.
    let map = json!("0:1:0;2:1;4:1;6:1");
    let map = SourceMap::read(&map, &json!({ FILE: { "id": 0 } })).unwrap();
    let sources = sources(text);
    let line = |instructions| map.line(instructions, &sources);
    let places = |target: &str, code: &str| {
        let [target, code] = [target, code].map(|code| hex::decode(code).unwrap());
        let result = compare_and_locate(&target, &compiled(code, vec![]), line);
        let places = result.differences.into_iter();
        let places = places.map(|d| (d.compiled.len(), d.source.unwrap().text));
        places.collect::<Vec<_>>()
    };
    // PUSH1 1, PUSH1 2, ADD, STOP. The contract has a NOT behind the second one, or in front of all.
    let code = "600160020100";
    assert_eq!(places("60016002190100", code), [(0, "b".into())]);
    assert_eq!(places("19600160020100", code), [(0, "a".into())]);
    // It has another number, or not the second one.
    assert_eq!(places("600160030100", code), [(1, "b".into())]);
    assert_eq!(places("60010100", code), [(1, "b".into())]);
    assert_eq!(places(code, code), []);
}
