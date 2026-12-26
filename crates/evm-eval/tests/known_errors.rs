//! The gate over generated contracts, and that it notices every kind of error.

use evm_eval::known_errors::{
    Comparison, Errors, Fixture, SuiteErrors, check_suite, compare, evaluate_suite, find_errors,
};
use evm_re::ContractAnalysis;
use serde_json::{Value, json};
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
    assert_eq!(names.len(), 28);
    let mut with_storage = 0;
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
        with_storage += usize::from(fixture.truth.storage.is_some());
    }
    assert!(with_storage >= 15, "only {with_storage} have storage truth");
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
