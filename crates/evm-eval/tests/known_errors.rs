//! The gate over generated contracts, and that it notices every kind of error.

use evm_eval::abi::{AbiItem, function_selector, words_of};
use evm_eval::known_errors::{
    Comparison, Errors, Fixture, Storage, SuiteErrors, check_suite, compare, evaluate_suite,
    find_errors, find_storage_type_errors, find_type_errors,
};
use evm_eval::types::Words;
use evm_re::ContractAnalysis;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn suite_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/generated")
}

/// A new directory with a copy of the first contracts of the suite and `known` as the known errors.
fn copy_of_suite(label: &str, contracts: usize, known: &SuiteErrors) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("evm-eval-known-{label}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("contracts")).unwrap();
    let mut files: Vec<_> = fs::read_dir(suite_dir().join("contracts"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    files.sort();
    for file in &files[..contracts] {
        fs::copy(file, dir.join("contracts").join(file.file_name().unwrap())).unwrap();
    }
    write_known(&dir, known);
    dir
}

fn write_known(dir: &Path, known: &SuiteErrors) {
    let text = serde_json::to_string(known).unwrap();
    fs::write(dir.join("known-errors.json"), text).unwrap();
}

fn read_known(dir: &Path) -> SuiteErrors {
    serde_json::from_str(&fs::read_to_string(dir.join("known-errors.json")).unwrap()).unwrap()
}

fn errors(items: &[(&str, &str)]) -> Errors {
    items
        .iter()
        .map(|(item, problem)| (item.to_string(), problem.to_string()))
        .collect()
}

#[test]
fn the_engine_makes_only_known_errors() {
    let comparison = check_suite(&suite_dir(), false).unwrap();
    assert!(
        comparison.passed(),
        "see corpus/README.md, \"Known errors\": {comparison:#?}"
    );
}

#[test]
fn every_contract_has_a_source_and_judges_more_than_the_abi() {
    let names: Vec<_> = read_known(&suite_dir()).into_keys().collect();
    assert_eq!(names.len(), 50);
    let mut with_storage = 0;
    let (mut taken, mut returned, mut stored) = (BTreeSet::new(), BTreeSet::new(), Vec::new());
    for name in names {
        let text = fs::read_to_string(suite_dir().join(format!("contracts/{name}.json"))).unwrap();
        let fixture: Fixture = serde_json::from_str(&text).unwrap();
        let is_vyper = name.contains("-vyper-");
        let suffix = if is_vyper { "vy" } else { "sol" };
        assert!(
            suite_dir()
                .join(format!("sources/{name}.{suffix}"))
                .is_file()
        );
        assert_eq!(fixture.truth.operations.is_some(), !is_vyper, "{name}");
        assert_eq!(fixture.truth.code_length.is_some(), !is_vyper, "{name}");
        if let Some(storage) = fixture.truth.storage {
            with_storage += 1;
            let variables = storage.mappings.into_iter().chain(storage.values);
            stored.extend(variables.flat_map(|v| v.types.unwrap_or_default()));
        }
        returned.extend(fixture.abi.iter().flat_map(|item| words_of(&item.outputs)));
        let functions = fixture
            .abi
            .iter()
            .filter(|item| item.item_type == "function");
        taken.extend(functions.flat_map(|item| words_of(&item.inputs)));
    }
    assert!(with_storage >= 15, "only {with_storage} have storage truth");
    assert!(returned.len() >= 20, "few types of results: {returned:?}");
    assert!(taken.len() >= 20, "few types of parameters: {taken:?}");
    // Its members are behind two offsets, like those of each call in a batch.
    assert!(taken.contains("(int24,bytes,uint256[])[]"));
    // The lists and texts in these are easily taken for the only result.
    for of_a_struct in [
        "(uint64,bytes)",
        "(uint256[],uint256)",
        "(uint128,(uint256,address,bool)[],bool)",
        "((int24,bytes,uint256[]),uint256)",
    ] {
        assert!(returned.contains(of_a_struct), "none returns {of_a_struct}");
    }
    let kinds: BTreeSet<_> = stored.iter().map(|(_, name)| name).collect();
    assert!(stored.len() >= 500, "only {} stored values", stored.len());
    assert!(kinds.len() >= 10, "few types of variables: {kinds:?}");
}

fn analysis(functions: Value, events: Value, symbolic: Value, fallback: bool) -> ContractAnalysis {
    let mut summary = json!({
        "storage_slots": [], "calldata_offsets": [], "external_call_count": 0,
        "staticcall_count": 0, "delegatecall_count": 0, "create_count": 0, "selfdestruct_count": 0
    });
    for (key, value) in symbolic.as_object().unwrap() {
        summary[key] = value.clone();
    }
    serde_json::from_value(json!({
        "codehash": "0x01", "raw_len": 100, "exec_len": 100, "instruction_count": 0,
        "block_count": 0, "valid_jumpdest_count": 0, "dynamic_jump_block_count": 0,
        "metadata": null,
        "proxy": {
            "kind": "none", "static_target": null, "slots_to_probe": [], "has_delegatecall": false
        },
        "dispatch": {
            "functions": functions, "events": events, "has_fallback_or_receive": fallback,
            "dispatcher_blocks": [], "resolved_dynamic_jump_blocks": 0, "cfa_states_explored": 0
        },
        "symbolic": summary
    }))
    .unwrap()
}

fn function(selector: &str, mutability: &str, entry_pc: usize) -> Value {
    json!({
        "selector": selector, "entry_pc": entry_pc, "mutability": mutability,
        "has_nonpayable_guard": true, "reachable_blocks": 1, "has_dynamic_jumps": false
    })
}

fn slot(slot: &str, is_mapping: bool, access: &str) -> Value {
    json!({"slot": slot, "is_mapping": is_mapping, "access": access})
}

const TOTAL_SUPPLY: &str = "0x18160ddd";

fn fixture(truth: Value) -> Fixture {
    let abi = json!([
        {"type": "function", "name": "totalSupply", "inputs": [], "stateMutability": "view"},
        {"type": "receive", "stateMutability": "payable"}
    ]);
    serde_json::from_value(json!({
        "license": "MIT", "bytecode": "0x00", "abi": abi, "truth": truth
    }))
    .unwrap()
}

#[test]
fn a_right_report_has_no_errors() {
    let truth = json!({
        "code_length": 50,
        "operations": ["staticcall"],
        "storage": {
            "mappings": [{"slots": ["0x2"], "written": true}],
            "values": [{"slots": ["0x0"], "written": false}, {"slots": ["0x5", "0x7"]}],
            "namespaces": ["0xab00"],
            "exact": true
        }
    });
    let report = analysis(
        json!([function(TOTAL_SUPPLY, "view", 49)]),
        json!([]),
        json!({
            "staticcall_count": 3,
            "erc7201_slots": ["0x00AB00"],
            "storage_slots": [
                slot("0x02", true, "read_write"), slot("0x0", false, "read"),
                slot("0x7", false, "write")
            ]
        }),
        true,
    );
    assert_eq!(find_errors(&fixture(truth), &report), Errors::new());
}

#[test]
fn every_kind_of_error_is_listed() {
    let truth = json!({
        "code_length": 50,
        "operations": ["staticcall"],
        "storage": {
            "mappings": [{"slots": ["0x2"], "written": true}],
            "values": [{"slots": ["0x0"], "written": false}, {"slots": ["0x5", "0x7"]}],
            "namespaces": ["0xab00"],
            "exact": true
        }
    });
    let report = analysis(
        json!([
            function(TOTAL_SUPPLY, "pure", 50),
            function("0xdeadbeef", "view", 1)
        ]),
        json!([{"topic0": "0x77", "log_arity": 1, "pc": 60}]),
        json!({
            "create_count": 1,
            "revert_selectors": ["0x11223344", "0x08c379a0"],
            "erc7201_slots": ["0xcd00"],
            "storage_slots": [
                slot("0x2", true, "read"), slot("0x0", false, "write"),
                slot("0x2", false, "read"), slot("0x6", false, "read")
            ]
        }),
        false,
    );
    let expected = errors(&[
        ("error 0x11223344", "extra"),
        ("event 0x77", "extra"),
        ("fallback", "missed"),
        ("function 0x18160ddd", "predicted pure, expected view"),
        ("function 0xdeadbeef", "extra"),
        ("mapping 0x2", "written, but reported as only read"),
        ("namespace 0xab00", "missed"),
        ("namespace 0xcd00", "extra"),
        ("operation create", "extra"),
        ("operation staticcall", "missed"),
        ("place of event 0x77", "in the data"),
        ("place of function 0x18160ddd", "in the data"),
        ("value 0x0", "only read, but reported as written"),
        ("value 0x2", "extra"),
        ("value 0x5", "missed"),
        ("value 0x6", "extra"),
    ]);
    assert_eq!(find_errors(&fixture(truth), &report), expected);
}

#[test]
fn facts_that_the_compiler_does_not_give_are_not_judged() {
    let hash = format!("0x{}", "9".repeat(64));
    let report = analysis(
        json!([function(TOTAL_SUPPLY, "view", 90)]),
        json!([]),
        json!({
            "create_count": 1,
            "erc7201_slots": [hash],
            "storage_slots": [slot(&hash, false, "read"), slot("0x3", false, "read")]
        }),
        true,
    );
    assert_eq!(find_errors(&fixture(json!({})), &report), Errors::new());
    // An inexact layout only judges slots that are no hash.
    let inexact = json!({"storage": {"mappings": [], "values": [], "exact": false}});
    let expected = errors(&[("value 0x3", "extra")]);
    assert_eq!(find_errors(&fixture(inexact), &report), expected);
}

/// What is wrong about `inferred`, given as `selector: types` for each function, where the truth is a
/// function `f` that returns `types`, and has the selector `F` here. A function that takes them is
/// judged in the same way.
fn type_errors(types: Value, inferred: &[(&str, &[&str])]) -> Errors {
    let kinds = [
        (Words::Results, "outputs", "result "),
        (Words::Parameters, "inputs", "parameter "),
    ];
    let [results, parameters] = kinds.map(|(words, list, start)| {
        let abi = json!([
            {"type": "function", "name": "f", list: types},
            {"type": "event", "name": "f", "inputs": types},
        ]);
        let abi: Vec<AbiItem> = serde_json::from_value(abi).unwrap();
        let selector = function_selector(&abi[0]);
        let inferred = inferred.iter().map(|(of, types)| {
            let of = if *of == F { &selector } else { *of };
            (
                of.to_string(),
                types.iter().map(|t| t.to_string()).collect(),
            )
        });
        let found = find_type_errors(&abi, words, &inferred.collect::<BTreeMap<_, Vec<_>>>());
        let items = found.into_iter().map(|(item, problem)| {
            let place = item
                .strip_prefix(start)
                .expect("the name says what it is about");
            (format!("result {}", place.replace(&selector, F)), problem)
        });
        items.collect::<Errors>()
    });
    assert_eq!(parameters, results);
    results
}

const F: &str = "0x26121ff0";

#[test]
fn right_types_are_no_errors() {
    let point = json!({"type": "tuple", "components": [{"type": "int24"}, {"type": "bytes32"}]});
    let types = json!([{"type": "bool"}, point, {"type": "string"}, {"type": "uint160[]"}]);
    // A selector does not say which of the types with the same encoding it was.
    let found: &[&str] = &["bool", "int24", "uint256", "string", "address[]"];
    assert_eq!(type_errors(types.clone(), &[(F, found)]), Errors::new());
    let found: &[&str] = &["bool", "int24", "bytes32", "bytes", "address[]"];
    assert_eq!(type_errors(types, &[(F, found)]), Errors::new());

    // A struct behind an offset is one word, however its members are written.
    let texts = json!([{"type": "string"}, {"type": "bytes"}]);
    let inner =
        json!([{"type": "int24"}, {"type": "tuple[]", "components": texts}, {"type": "uint8[3]"}]);
    let types = json!([{"type": "tuple", "components": inner}, {"type": "bool"}]);
    for found in [
        "(int24,(bytes,string)[],uint8,uint8,uint8)",
        "(int24,(bytes,bytes)[],uint8[3])",
    ] {
        assert_eq!(
            type_errors(types.clone(), &[(F, &[found, "bool"])]),
            Errors::new()
        );
    }

    // Nothing is returned, whether the engine says so or not. Other functions are not judged here.
    assert_eq!(type_errors(json!([]), &[(F, &[])]), Errors::new());
    assert_eq!(
        type_errors(json!([]), &[("0xdeadbeef", &["bool"])]),
        Errors::new()
    );
}

#[test]
fn unknown_and_wrong_types_are_listed_by_word() {
    let types = json!([{"type": "int24"}, {"type": "address"}, {"type": "bytes4[]"}]);
    let missed = errors(&[
        ("result 0 of 0x26121ff0", "missed int24"),
        ("result 1 of 0x26121ff0", "missed address"),
        ("result 2 of 0x26121ff0", "missed bytes4[]"),
    ]);
    assert_eq!(type_errors(types.clone(), &[]), missed);
    assert_eq!(type_errors(types.clone(), &[(F, &["?", "?", "?"])]), missed);
    assert_eq!(
        type_errors(types.clone(), &[(F, &["?", "?", "?[]"])]),
        missed
    );

    // Alone, it says that nothing is known, and not that there is one word.
    assert_eq!(type_errors(types.clone(), &[(F, &["?"])]), missed);
    assert_eq!(type_errors(json!([]), &[(F, &["?"])]), Errors::new());
    let two: &[&str] = &["?", "?"];
    let number = [(
        "result of 0x26121ff0",
        "predicted (?,?), expected (int24,address,bytes4[])",
    )];
    assert_eq!(type_errors(types.clone(), &[(F, two)]), errors(&number));
    let number = [(
        "result of 0x26121ff0",
        "predicted (?[]), expected (int24,address,bytes4[])",
    )];
    assert_eq!(
        type_errors(types.clone(), &[(F, &["?[]"])]),
        errors(&number)
    );

    let found: &[&str] = &["bool", "address", "uint256[]"];
    let wrong = errors(&[
        ("result 0 of 0x26121ff0", "predicted bool, expected int24"),
        (
            "result 2 of 0x26121ff0",
            "predicted uint256[], expected bytes4[]",
        ),
    ]);
    assert_eq!(type_errors(types.clone(), &[(F, found)]), wrong);
    // That it is a list is wrong here, even if its elements are not known.
    let found: &[&str] = &["int24", "?[]", "bytes4[]"];
    let wrong = errors(&[("result 1 of 0x26121ff0", "predicted ?[], expected address")]);
    assert_eq!(type_errors(types.clone(), &[(F, found)]), wrong);

    // What is known about a struct has to be right, and the rest may be open.
    let pair = json!([{"type": "uint8[1000000000]"}, {"type": "address[]"}]);
    let structs = json!([{"type": "tuple[]", "components": pair}]);
    let expected = "(uint8*1000000000,address[])[]";
    for found in [
        "?",
        "?[]",
        "(uint8[1000000000],?)[]",
        "(uint8[999999999],?,?[])[]",
    ] {
        let missed = errors(&[("result 0 of 0x26121ff0", &format!("missed {expected}"))]);
        assert_eq!(
            type_errors(structs.clone(), &[(F, &[found])]),
            missed,
            "{found}"
        );
    }
    let texts = json!([{"type": "tuple", "components": [{"type": "string"}, {"type": "bytes"}]}]);
    let missed = errors(&[("result 0 of 0x26121ff0", "missed (bytes*2)")]);
    assert_eq!(type_errors(texts, &[(F, &["(?,?)"])]), missed);
    for (found, shown) in [
        ("(?,?)[]", "(?*2)[]"),
        ("(bool,uint8[999999999],?)[]", "(bool,uint8*999999999,?)[]"),
        ("(uint8[1000000000],?,?)[]", "(uint8*1000000000,?*2)[]"),
        ("(uint8[1000000000],?)", "(uint8*1000000000,?)"),
    ] {
        let problem = format!("predicted {shown}, expected {expected}");
        let wrong = errors(&[("result 0 of 0x26121ff0", &problem)]);
        assert_eq!(
            type_errors(structs.clone(), &[(F, &[found])]),
            wrong,
            "{found}"
        );
    }

    // With another number of words, none of them can be compared.
    for (found, text) in [(&["?", "address"] as &[&str], "?,address"), (&[], "")] {
        let problem = format!("predicted ({text}), expected (int24,address,bytes4[])");
        let wrong = errors(&[("result of 0x26121ff0", &problem)]);
        assert_eq!(type_errors(types.clone(), &[(F, found)]), wrong);
    }
    let wrong = errors(&[("result of 0x26121ff0", "predicted (bool), expected ()")]);
    assert_eq!(type_errors(json!([]), &[(F, &["bool"])]), wrong);
}

/// Finding a function is better than missing it. A type is only better than none if it is right.
#[test]
fn a_wrong_type_is_worse_than_an_unknown_one() {
    for of in ["result", "parameter"] {
        wrong_types_are_worse_than_unknown_ones(of);
    }

    // What is known about the results of a function excuses nothing about its parameters.
    let suite = |item, problem| SuiteErrors::from([("a".to_string(), errors(&[(item, problem)]))]);
    let missed = suite("parameter 1 of 0x01", "missed bool");
    for (item, is_excused) in [("result of 0x01", false), ("parameter of 0x01", true)] {
        let known = suite(item, "predicted (uint8), expected (bool,bool)");
        assert_eq!(compare(&known, &missed).passed(), is_excused, "{item}");
    }
}

fn wrong_types_are_worse_than_unknown_ones(of: &str) {
    let suite = |list: &[(&str, &str)]| {
        let list = errors(list).into_iter();
        let list = list.map(|(item, problem)| (item.replace("result", of), problem));
        SuiteErrors::from([("a".to_string(), list.collect())])
    };
    let missed = suite(&[("result 0 of 0x01", "missed bool")]);
    let wrong = suite(&[("result 0 of 0x01", "predicted uint8, expected bool")]);
    let other = suite(&[("result 0 of 0x01", "predicted uint16, expected bool")]);
    let right = suite(&[]);

    assert!(compare(&wrong, &missed).passed());
    assert_eq!(compare(&missed, &wrong).new, wrong);
    assert_eq!(compare(&wrong, &other).new, other);
    for worse in [&missed, &wrong] {
        assert!(compare(worse, worse).passed() && compare(worse, &right).passed());
        assert_eq!(&compare(&right, worse).new, worse);
    }
    // The other words of a result do not make up for it.
    let elsewhere = suite(&[("result 1 of 0x01", "missed bool")]);
    assert_eq!(compare(&wrong, &elsewhere).new, elsewhere);

    // A wrong number of words is wrong about each of them, in this function only.
    let number = suite(&[("result of 0x01", "predicted (uint8), expected (bool,bool)")]);
    let found = compare(&number, &elsewhere);
    assert!(found.passed());
    assert_eq!(found.fixed, number);
    for worse in [
        suite(&[("result 1 of 0x01", "predicted uint8, expected bool")]),
        suite(&[("result 1 of 0x02", "missed bool")]),
    ] {
        assert_eq!(compare(&number, &worse).new, worse);
    }
    assert_eq!(compare(&elsewhere, &number).new, number);

    // The type that a list with one word too many had in the same place is no new one.
    let list = "predicted ((bool,uint8)[],uint8,bytes), expected (bytes,bool)";
    let list = suite(&[("result of 0x01", list)]);
    for (item, problem, is_known) in [
        ("result 1 of 0x01", "predicted uint8, expected bool", true),
        (
            "result 0 of 0x01",
            "predicted (bool,uint8)[], expected bytes",
            true,
        ),
        ("result 1 of 0x01", "predicted uint, expected bool", false),
        ("result 1 of 0x01", "predicted uint80, expected bool", false),
        ("result 0 of 0x01", "predicted uint8, expected bytes", false),
        ("result 1 of 0x02", "predicted uint8, expected bool", false),
        ("result 3 of 0x01", "predicted uint8, expected bool", false),
    ] {
        let found = compare(&list, &suite(&[(item, problem)]));
        assert_eq!(found.new.is_empty(), is_known, "{item}: {problem}");
    }
}

/// What is wrong about the `lines` of a skeleton if the analysis has all of the `slots`.
fn storage_type_errors(storage: &Value, slots: &[(&str, bool)], lines: &[&str]) -> Errors {
    let found: Vec<_> = slots
        .iter()
        .map(|(at, map)| slot(at, *map, "read"))
        .collect();
    let report = analysis(
        json!([]),
        json!([]),
        json!({ "storage_slots": found }),
        false,
    );
    let storage: Storage = serde_json::from_value(storage.clone()).unwrap();
    let lines = lines.join("\n    ");
    let skeleton = format!("    // --- Recovered Storage Slots ---\n    {lines}\n\n}}");
    find_storage_type_errors(&storage, &report, &skeleton).unwrap()
}

#[test]
fn types_in_mappings_are_judged_by_place() {
    let truth = json!({"exact": true, "values": [], "mappings": [{"slots": ["0x2"], "types": {
        "/key": "address", "/value": "uint128", "/value.16": "bool", "/value+1/key": "uint8",
        "/value+1/value": "uint256"
    }}]});
    let judge = |lines: &[&str]| storage_type_errors(&truth, &[("0x2", true)], lines);
    let right = [
        "struct Slot_2_Value {",
        "    uint128 word_0;",
        "    bool word_0_byte_16;",
        "    uint120 __gap_0_17; // bytes 17 to 31 of word 0x0 not recovered",
        "    mapping(uint8 => bytes32) word_1;",
        "}",
        "mapping(uint160 => Slot_2_Value) internal mapping_slot_2; // slot=0x2 access=read",
    ];
    assert_eq!(judge(&right), Errors::new());

    // `uint256` is what a skeleton says if it does not know, for a part or for all of it.
    let missed = [
        ("type of mapping 0x2/key", "missed address"),
        ("type of mapping 0x2/value", "missed uint128"),
        ("type of mapping 0x2/value+1/key", "missed uint8"),
        ("type of mapping 0x2/value+1/value", "missed uint256"),
        ("type of mapping 0x2/value.16", "missed bool"),
    ];
    for unknown in ["uint256 => uint256", "uint256 => uint256[2]"] {
        let line = format!("mapping({unknown}) internal mapping_slot_2; // slot=0x2 access=read");
        assert_eq!(judge(&[&line]), errors(&missed), "{unknown}");
    }
    // Nothing is declared, for whatever reason.
    assert_eq!(judge(&[]), errors(&missed));

    let mut wrong = errors(&missed);
    wrong.extend(errors(&[
        (
            "type of mapping 0x2/key",
            "predicted bytes4, expected address",
        ),
        (
            "type of mapping 0x2/value",
            "predicted address, expected uint128",
        ),
        ("type of mapping 0x2/value+1", "extra address"),
        ("type of mapping 0x2/value+2", "extra address"),
    ]));
    assert_eq!(
        judge(&["mapping(bytes4 => address[3]) internal mapping_slot_2;"]),
        wrong
    );
    // More of what is not known is wrong as well: there are only two words.
    let found = judge(&["mapping(address => uint256[3]) internal mapping_slot_2;"]);
    let mut wrong = errors(&missed[1..]);
    wrong.extend(errors(&[("type of mapping 0x2/value+2", "extra uint256")]));
    assert_eq!(found, wrong);
}

#[test]
fn types_of_other_variables_are_judged_by_byte() {
    let judge = |types: Value, lines: &[&str]| {
        let values = json!([{"slots": ["0x5", "0x6"], "types": types}]);
        let truth = json!({"exact": true, "mappings": [], "values": values});
        storage_type_errors(&truth, &[("0x5", false), ("0x6", false)], lines)
    };
    let packed = json!({"": "address", ".20": "uint64"});
    let right = [
        "address internal slot_5;",
        "uint64 internal slot_5_byte_20;",
    ];
    assert_eq!(judge(packed.clone(), &right), Errors::new());
    // One element of an array is enough, but none may be wrong.
    let one = [
        "uint256 internal slot_5;",
        "address internal slot_6;",
        "uint64 internal slot_6_byte_20;",
    ];
    assert_eq!(judge(packed.clone(), &one), Errors::new());
    let other = ["address internal slot_5;", "uint8 internal slot_6;"];
    let expected = errors(&[
        ("type of value 0x5", "predicted uint8, expected address"),
        ("type of value 0x5.20", "missed uint64"),
    ]);
    assert_eq!(judge(packed.clone(), &other), expected);
    let expected = errors(&[
        ("type of value 0x5", "missed address"),
        ("type of value 0x5.20", "missed uint64"),
        ("type of value 0x5.8", "extra uint64"),
    ]);
    let cut = ["uint64 internal slot_5_byte_8;"];
    assert_eq!(judge(packed, &cut), expected);

    // Vyper has these in the upper bytes. An unknown word covers them, a narrower one does not.
    let upper = json!({".28": "bytes4"});
    let missed = errors(&[("type of value 0x5.28", "missed bytes4")]);
    assert_eq!(judge(upper.clone(), &["uint256 internal slot_5;"]), missed);
    let mut wrong = missed.clone();
    wrong.extend(errors(&[("type of value 0x5", "extra uint32")]));
    assert_eq!(judge(upper, &["uint32 internal slot_5;"]), wrong);

    // A list is no word, and a word is no list.
    let list = json!({"/element": "address"});
    let missed = errors(&[("type of value 0x5/element", "missed address")]);
    assert_eq!(judge(list.clone(), &["uint256 internal slot_5;"]), missed);
    let mut wrong = missed.clone();
    wrong.extend(errors(&[("type of value 0x5", "extra bool")]));
    assert_eq!(judge(list, &["bool internal slot_5;"]), wrong);
    let expected = errors(&[
        ("type of value 0x5", "missed uint256"),
        ("type of value 0x5/element", "extra uint256"),
    ]);
    let word = json!({"": "uint256"});
    assert_eq!(judge(word, &["uint256[] internal slot_5;"]), expected);
}

#[test]
fn types_are_only_judged_of_variables_that_were_found() {
    let hash = format!("0x{}", "9".repeat(64));
    let types = json!({"": "address"});
    let truth = json!({"exact": true, "mappings": [], "values": [
        {"slots": ["0x1"], "types": types}, {"slots": [hash], "types": types}, {"slots": ["0x3"]}
    ]});
    let wrong = ["bool internal slot_1;", "bool internal slot_3;"];
    // Neither one that is only a mapping, nor a slot that no skeleton can declare, nor one without
    // types in the truth.
    let found = [("0x1", true), (&hash, false), ("0x3", false)];
    assert_eq!(storage_type_errors(&truth, &found, &wrong), Errors::new());
    let expected = errors(&[("type of value 0x1", "predicted bool, expected address")]);
    assert_eq!(
        storage_type_errors(&truth, &[("0x01", false)], &wrong),
        expected
    );
}

#[test]
fn the_suite_judges_the_types_of_variables() {
    let dir = copy_of_suite("stored", 2, &SuiteErrors::new());
    let mut paths: Vec<_> = fs::read_dir(dir.join("contracts"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    paths.sort();
    let mut contract: Value =
        serde_json::from_str(&fs::read_to_string(&paths[1]).unwrap()).unwrap();
    let storage = &mut contract["truth"]["storage"];
    for kind in ["mappings", "values"] {
        for variable in storage[kind].as_array_mut().unwrap() {
            variable["types"] = json!({"": "bytes31"}); // no variable has this type
        }
    }
    fs::write(&paths[1], contract.to_string()).unwrap();
    let suite = evaluate_suite(&dir).unwrap();
    let wrong = suite
        .values()
        .flatten()
        .filter(|(item, problem)| item.starts_with("type of ") && problem.contains("bytes31"));
    assert_eq!(wrong.count(), 4);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn a_type_of_a_variable_may_be_lost_if_it_was_wrong_or_the_variable_was_missed() {
    let suite = |list: &[(&str, &str)]| SuiteErrors::from([("a".to_string(), errors(list))]);
    let item = "type of mapping 0x2/value+1.20";
    let missed = suite(&[(item, "missed bool")]);
    let wrong = suite(&[(item, "predicted uint8, expected bool")]);
    let extra = suite(&[(item, "extra uint8")]);
    let absent = suite(&[("mapping 0x2", "missed")]);
    for (before, after) in [(&wrong, &missed), (&absent, &missed), (&extra, &suite(&[]))] {
        assert!(compare(before, after).passed(), "{before:?} {after:?}");
    }
    let unwritten = suite(&[("mapping 0x2", "written, but reported as only read")]);
    let neighbor = suite(&[("mapping 0x21", "missed"), ("value 0x2", "missed")]);
    for (before, after) in [
        (&suite(&[]), &missed),
        (&missed, &wrong),
        (&missed, &extra),
        (&extra, &wrong),
        (&absent, &wrong),
        (&unwritten, &missed),
        (&neighbor, &missed),
    ] {
        assert_eq!(&compare(before, after).new, after, "{before:?}");
    }
}

#[test]
fn only_a_missed_item_may_get_another_error() {
    let suite = |list: &[(&str, &str)]| SuiteErrors::from([("a".to_string(), errors(list))]);
    let wrong = [("function 0x01", "predicted view, expected pure")];
    let missed = [("function 0x01", "missed f()")];

    let found = compare(&suite(&missed), &suite(&wrong));
    assert!(found.passed());
    assert_eq!(found.fixed, suite(&missed));
    let lost = compare(&suite(&wrong), &suite(&missed));
    assert!(!lost.passed());
    assert_eq!(lost.new, suite(&missed));

    // A fixed error does not make up for a new one.
    let other = [("event 0x02", "extra")];
    let traded = compare(&suite(&wrong), &suite(&other));
    assert!(!traded.passed());
    assert_eq!((traded.new, traded.fixed), (suite(&other), suite(&wrong)));
    assert_eq!(
        compare(&suite(&wrong), &suite(&wrong)),
        Comparison::default()
    );
}

#[test]
fn recording_only_shortens_the_list_of_a_known_contract() {
    let dir = copy_of_suite("record", 2, &SuiteErrors::new());
    // No engine finds a function that is not there, so there is an error however good the engine gets.
    let first = evaluate_suite(&dir).unwrap().into_keys().next().unwrap();
    let path = dir.join(format!("contracts/{first}.json"));
    let mut contract: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    let absent =
        json!({"type": "function", "name": "absent", "inputs": [], "stateMutability": "view"});
    contract["abi"].as_array_mut().unwrap().push(absent);
    fs::write(&path, contract.to_string()).unwrap();
    let current = evaluate_suite(&dir).unwrap();

    // New contracts fail until they are recorded.
    let comparison = check_suite(&dir, false).unwrap();
    assert_eq!(comparison.unrecorded.len(), 2);
    assert!(!comparison.passed() && read_known(&dir).is_empty());
    assert!(check_suite(&dir, true).unwrap().passed());
    assert_eq!(read_known(&dir), current);

    // Fixed errors and contracts that are gone are dropped.
    let mut outdated = current.clone();
    let fixed = errors(&[("event 0x01", "extra")]);
    outdated.get_mut(&first).unwrap().extend(fixed.clone());
    write_known(&dir, &outdated);
    let comparison = check_suite(&dir, false).unwrap();
    assert!(comparison.passed());
    assert_eq!(
        comparison.fixed,
        SuiteErrors::from([(first.clone(), fixed)])
    );
    outdated.insert("gone".into(), Errors::new());
    write_known(&dir, &outdated);
    assert_eq!(check_suite(&dir, false).unwrap().stale, ["gone"]);
    assert!(check_suite(&dir, true).unwrap().passed());
    assert_eq!(read_known(&dir), current);

    // A new error is never recorded, not even next to a fixed one.
    let missed = current[&first]
        .iter()
        .find(|(_, what)| what.contains("absent()"));
    let lost = missed.expect("the absent function").0.clone();
    outdated = current.clone();
    outdated.get_mut(&first).unwrap().remove(&lost);
    write_known(&dir, &outdated);
    let output = Command::new(env!("CARGO_BIN_EXE_evm-eval"))
        .args(["known-errors", "--record", "--corpus"])
        .arg(&dir)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let printed = String::from_utf8_lossy(&output.stdout);
    assert!(printed.contains(&format!("new error: {first}: {lost}: ")));
    assert!(printed.contains("known-errors: FAIL (1 new, 0 fixed)"));
    assert_eq!(read_known(&dir), outdated);

    // Without the list nothing is known, which is an error and not a fresh start.
    fs::remove_file(dir.join("known-errors.json")).unwrap();
    assert!(check_suite(&dir, true).is_err());
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn unusable_contracts_are_rejected() {
    let dir = copy_of_suite("reject", 1, &SuiteErrors::new());
    let file = fs::read_dir(dir.join("contracts")).unwrap().next();
    let path = file.unwrap().unwrap().path();
    let good: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    let twice = json!([{"slots": ["0x1"]}, {"slots": ["0x0", "0x1"]}]);
    for (key, bad) in [
        ("license", json!("GPL-3.0-only")),
        ("bytecode", json!("0x")),
        ("bytecode", json!("0xzz")),
        ("abi", json!([{"type": "function", "name": ""}])),
        ("truth", json!({"unknown_fact": 1})),
        (
            "truth",
            json!({"storage": {"mappings": [], "values": twice, "exact": true}}),
        ),
        (
            "truth",
            json!({"storage": {"mappings": [{"slots": []}], "values": [], "exact": true}}),
        ),
    ] {
        let mut changed = good.clone();
        changed[key] = bad;
        fs::write(&path, changed.to_string()).unwrap();
        assert!(evaluate_suite(&dir).is_err(), "accepted {key}");
    }
    fs::remove_file(&path).unwrap();
    assert!(evaluate_suite(&dir).is_err(), "accepted an empty suite");
    let _ = fs::remove_dir_all(dir);
}
