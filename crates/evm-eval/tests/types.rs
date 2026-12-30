//! Scoring inferred types on a small contract whose ABI is told in several versions.
//!
//! solc 0.8.28 with `--optimize --no-cbor-metadata` made the code from this source:
//!
//! ```solidity
//! contract T {
//!     struct Pool { address token; uint24 fee; }
//!     uint256 total;
//!     function pay(uint8 kind, address to) external { total = uint256(uint160(to)) + kind; }
//!     function isTotal(uint256 x) external view returns (bool, address) { return (total == x, msg.sender); }
//!     function reset() external { total = 1; }
//!     function join(Pool calldata pool) external { total = uint160(pool.token); }
//! }
//! ```

use evm_eval::function_selector;
use evm_eval::known_errors::{Fixture, find_type_errors};
use evm_eval::types::{
    DeclaredContract, Difference, Problem, TypeCounts, TypeReport, Words, score_lines, score_types,
};
use evm_re::emit::return_types;
use evm_re::ir::parameter_types;
use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

const CODE: &str = "608060405234801561000f575f5ffd5b506004361061004a575f3560e01c8063385ede071461004e578063651e\
    cf8e146100875780638c43bddb1461009c578063d826f88f146100af575b5f5ffd5b61006461005c3660046100\
    ef565b5f5414903390565b6040805192151583526001600160a01b0390911660208301520160405180910390f3\
    5b61009a610095366004610106565b6100b8565b005b61009a6100aa36600461013a565b6100d3565b61009a60\
    015f55565b6100c56020820182610172565b6001600160a01b03165f5550565b6100e960ff83166001600160a0\
    1b038316610192565b5f555050565b5f602082840312156100ff575f5ffd5b5035919050565b5f604082840312\
    8015610117575f5ffd5b509092915050565b80356001600160a01b0381168114610135575f5ffd5b919050565b\
    5f5f6040838503121561014b575f5ffd5b823560ff8116811461015b575f5ffd5b91506101696020840161011f\
    565b90509250929050565b5f60208284031215610182575f5ffd5b61018b8261011f565b9392505050565b8082\
    01808211156101b157634e487b7160e01b5f52601160045260245ffd5b9291505056";
const PAY: &str = "0x8c43bddb";
const IS_TOTAL: &str = "0x385ede07";
const RESET: &str = "0xd826f88f";
const JOIN: &str = "0x651ecf8e";

fn contract(functions: Value) -> Value {
    json!({"codehash": "0x01", "bytecode": CODE, "functions": functions})
}

/// Score the contract as if its ABI had these functions: `selector: [inputs, outputs]`, each a list of types.
fn score(functions: &[(&str, &[&str], &[&str])]) -> TypeReport {
    let list = |types: &[&str]| -> Vec<_> { types.iter().map(|t| json!({"type": t})).collect() };
    let functions = functions.iter().map(|(selector, inputs, outputs)| {
        let function = json!({"inputs": list(inputs), "outputs": list(outputs)});
        (selector.to_string(), function)
    });
    let line = contract(Value::Object(functions.collect()));
    score_types(&serde_json::from_value(line).unwrap()).unwrap()
}

fn difference(selector: &str, words: Words, problem: Problem, types: [&str; 2]) -> Difference {
    let [declared, inferred] = types.map(String::from);
    let selector = selector.to_string();
    Difference {
        selector,
        words,
        problem,
        declared,
        inferred,
    }
}

#[test]
fn right_types_count_by_function_and_by_word() {
    let report = score(&[
        (PAY, &["uint8", "address"], &[]),
        (IS_TOTAL, &["bytes32"], &["bool", "address"]),
        (RESET, &[], &[]),
    ]);
    let parameters = TypeCounts {
        declared: 2,
        right: 2,
        words_right: 3,
        ..TypeCounts::default()
    };
    let results = TypeCounts {
        declared: 1,
        right: 1,
        words_right: 2,
        ..TypeCounts::default()
    };
    assert_eq!((report.parameters, report.results), (parameters, results));
    assert_eq!(report.differences, []);
}

#[test]
fn a_type_that_is_not_known_is_not_wrong() {
    // Nothing reads the second member of the struct.
    let report = score(&[(JOIN, &["address", "uint24"], &[])]);
    let counts = TypeCounts {
        declared: 1,
        words_right: 1,
        words_unknown: 1,
        ..TypeCounts::default()
    };
    assert_eq!(report.parameters, counts);
    let unknown = difference(
        JOIN,
        Words::Parameters,
        Problem::UnknownType,
        ["uint24", "?"],
    );
    assert_eq!(report.differences, [unknown]);
}

#[test]
fn wrong_types_and_wrong_numbers_are_told_apart() {
    use Problem::*;
    for (selector, inputs, words, problem, types) in [
        (
            PAY,
            vec!["uint8", "uint256"],
            [1, 1],
            WrongType,
            ["uint256", "address"],
        ),
        (
            PAY,
            vec!["uint8", "address", "bool"],
            [0, 0],
            MissingAtTheEnd,
            ["uint8,address,bool", "uint8,address"],
        ),
        (
            PAY,
            vec!["address", "uint8", "bool"],
            [0, 0],
            WrongNumber,
            ["address,uint8,bool", "uint8,address"],
        ),
        (
            PAY,
            vec!["uint8"],
            [0, 0],
            WrongNumber,
            ["uint8", "uint8,address"],
        ),
        (
            RESET,
            vec!["uint256"],
            [0, 0],
            MissingAtTheEnd,
            ["uint256", ""],
        ),
        // A claim about a function that takes nothing is as wrong as any other.
        (PAY, vec![], [0, 0], WrongNumber, ["", "uint8,address"]),
    ] {
        let report = score(&[(selector, &inputs, &[])]);
        let counts = TypeCounts {
            declared: usize::from(!inputs.is_empty()),
            wrong: 1,
            words_right: words[0],
            words_wrong: words[1],
            ..TypeCounts::default()
        };
        assert_eq!(report.parameters, counts, "{inputs:?}");
        let expected = difference(selector, Words::Parameters, problem, types);
        assert_eq!(report.differences, [expected], "{inputs:?}");
    }

    // Two wrong words are one wrong function.
    let report = score(&[(PAY, &["address", "uint8"], &[])]);
    let counts = &report.parameters;
    assert_eq!((counts.wrong, counts.words_wrong), (1, 2));
    assert_eq!(report.differences.len(), 2);

    let report = score(&[(IS_TOTAL, &["uint256"], &["uint8", "address"])]);
    assert_eq!((report.results.right, report.results.wrong), (0, 1));
    let expected = difference(IS_TOTAL, Words::Results, WrongType, ["uint8", "bool"]);
    assert_eq!(report.differences, [expected]);
}

#[test]
fn functions_that_the_engine_does_not_find_are_left_out() {
    let report = score(&[("0xdeadbeef", &["uint256"], &["uint256"])]);
    assert_eq!(report, score(&[]));
    assert_eq!(report.parameters, TypeCounts::default());
}

/// Both commands judge with the same rules, so they find the same errors in the generated contracts.
///
/// The list of known errors says nothing here: an engine that makes fewer of them is no reason to fail.
#[test]
fn both_commands_find_the_same_errors() {
    let contracts = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/generated/contracts");
    let mut compared = [0; 4];
    // One each of solc, Vyper, and Solar.
    for name in [
        "11-solc-0.8.28-f2bc8287",
        "15-vyper-0.2.16-6ea74626",
        "22-solar-0.8.39-dcf52a2d",
    ] {
        let text = fs::read_to_string(contracts.join(format!("{name}.json"))).unwrap();
        let Fixture {
            mut abi, bytecode, ..
        } = serde_json::from_str(&text).unwrap();
        abi.retain(|item| item.item_type == "function");
        // Each function gets the results of the next one, so there are errors, whatever the engine knows.
        let mut results: Vec<_> = abi.iter().map(|item| item.outputs.clone()).collect();
        results.rotate_left(1);
        for (function, outputs) in abi.iter_mut().zip(results) {
            function.outputs = outputs;
        }
        let code = evm_re::decode_hex_bytecode(&bytecode).unwrap();
        let (analysis, _, _) = evm_re::analyze_bytecode(&code);
        let functions = abi.iter().map(|f| (function_selector(f), f.clone()));
        let contract = DeclaredContract {
            codehash: name.into(),
            bytecode,
            functions: functions.collect(),
        };
        let report = score_types(&contract).unwrap();
        assert!(report.engine.is_some());
        assert_eq!(
            report.engine,
            analysis.engine.clone().map(|e| e.fingerprint)
        );
        for (words, inferred, counts) in [
            (
                Words::Parameters,
                parameter_types(&code, &analysis),
                &report.parameters,
            ),
            (
                Words::Results,
                return_types(&code, &analysis),
                &report.results,
            ),
        ] {
            let errors = find_type_errors(&abi, words, &inferred);
            let is_number = |item: &str| item.split(' ').nth(1) == Some("of");
            let numbers = errors.keys().filter(|item| is_number(item)).count();
            let missed = errors
                .values()
                .filter(|problem| problem.starts_with("missed"));
            let missed = missed.count();
            assert_eq!(counts.words_unknown, missed, "{name}: {words:?}");
            let wrong = errors.len() - numbers - missed;
            assert_eq!(counts.words_wrong, wrong, "{name}: {words:?}");
            let of_words = report.differences.iter().filter(|d| d.words == words);
            let listed = of_words
                .filter(|d| matches!(d.problem, Problem::MissingAtTheEnd | Problem::WrongNumber));
            assert_eq!(listed.count(), numbers, "{name}: {words:?}");
            for (sum, n) in compared
                .iter_mut()
                .zip([missed, wrong, numbers, counts.right])
            {
                *sum += n;
            }
        }
    }
    assert!(
        compared[1..].iter().all(|&n| n > 0),
        "nothing was compared: {compared:?}"
    );
}

#[test]
fn lines_are_scored_in_a_stable_order() {
    let line = |hash: &str| {
        let mut contract = contract(json!({PAY: {"inputs": [{"type": "bool"}]}}));
        contract["codehash"] = hash.into();
        contract.to_string()
    };
    let input = format!("{}\n\n{}\n{}\n", line("0x03"), line("0x01"), line("0x02"));
    let reports = score_lines(&input, 1).unwrap();
    let hashes: Vec<&str> = reports.iter().map(|r| r.codehash.as_str()).collect();
    assert_eq!(hashes, ["0x01", "0x02", "0x03"]);
    assert_eq!(reports, score_lines(&input, 8).unwrap());

    assert!(score_lines(&format!("{input}{{}}"), 2).is_err());
    let odd = json!({"codehash": "0x04", "bytecode": "0x6", "functions": {}}).to_string();
    let error = score_lines(&odd, 1).unwrap_err();
    assert!(error.contains("0x04"), "{error}");
}

#[test]
fn the_command_reads_and_writes_lines() {
    let run = |input: String| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_evm-eval"))
            .args(["types", "--jobs", "2"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        std::io::Write::write_all(child.stdin.as_mut().unwrap(), input.as_bytes()).unwrap();
        child.wait_with_output().unwrap()
    };
    let functions = json!({PAY: {"inputs": [{"type": "uint8"}, {"type": "uint256"}]}});
    let done = run(contract(functions).to_string());
    assert!(done.status.success());
    let report: Value = serde_json::from_slice(&done.stdout).unwrap();
    assert_eq!(report["parameters"]["wrong"], 1);
    let difference = json!({
        "selector": PAY, "words": "parameters", "problem": "wrong_type",
        "declared": "uint256", "inferred": "address",
    });
    assert_eq!(report["differences"], json!([difference]));

    let failed = run("{}".into());
    assert!(!failed.status.success() && failed.stdout.is_empty());
}
