//! Result types of functions that the source tells apart itself, by comparing `msg.sig` in a `fallback`.
//!
//! With many optimizer runs, solc writes each of these selectors as a whole `PUSH32`, which looks like an immutable that
//! fills its word. If the comparison is not decided for that reason, every function gets the results of all the others.
//! `Twins.byKind` compares a real immutable, so nothing may be claimed about it.

use evm_re::analyze_bytecode;
use evm_re::emit::return_types;

const MATRIX: &str = include_str!("fixtures/results_behind_a_fallback/matrix.txt");

#[test]
fn each_function_has_results_of_its_own() {
    let mut functions = 0;
    for row in MATRIX.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<&str> = row.split('|').collect();
        let [contract, compiler, expected, runtime] = fields[..] else {
            panic!("malformed row: {row:.80}");
        };
        let code = hex::decode(runtime).expect("hex runtime");
        let found = return_types(&code, &analyze_bytecode(&code).0);
        for function in expected.split(';') {
            let (selector, types) = function.split_once('=').expect("selector=types");
            let found = (found.get(selector)).map_or("-".to_string(), |types| types.join(","));
            assert_eq!(found, types, "{contract} {compiler} {selector}");
            functions += 1;
        }
    }
    assert_eq!(functions, 56);
}

/// Code that ends anywhere must not make the walk panic.
#[test]
fn truncated_code_is_no_problem() {
    let row = MATRIX.lines().nth(1).expect("a row");
    let code = hex::decode(row.rsplit('|').next().expect("runtime")).expect("hex runtime");
    for len in (0..code.len()).step_by(41) {
        let code = &code[..len];
        return_types(code, &analyze_bytecode(code).0);
    }
}
