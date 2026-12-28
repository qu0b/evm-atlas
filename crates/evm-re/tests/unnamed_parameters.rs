//! Declarations and bodies of functions whose selector is in no signature database.
//!
//! The code comes from the fixtures of other tests, where the same functions are emitted with their names.

use evm_re::emit::{emit_solidity_skeleton, emit_solidity_skeleton_with_code};
use evm_re::{analyze_bytecode, keccak256_hex};
use std::collections::BTreeMap;

const PARAMETERS: &str = include_str!("fixtures/parameters/matrix.txt");
const WRITES: &str = include_str!("fixtures/writing_bodies/matrix.txt");
const CALLS: &str = include_str!("fixtures/calling_bodies/matrix.txt");

type Names = BTreeMap<String, Vec<String>>;

fn selector(signature: &str) -> String {
    keccak256_hex(signature.as_bytes())[..10].to_string()
}

fn names(signatures: &[&str]) -> Names {
    let named = |signature: &&str| (selector(signature), vec![signature.to_string()]);
    signatures.iter().map(named).collect()
}

fn skeleton(code: &[u8], names: &Names) -> String {
    let analysis = analyze_bytecode(code).0;
    emit_solidity_skeleton_with_code(code, &analysis, names, &BTreeMap::new())
}

/// The skeleton of one build of the probes in `fixtures/parameters`.
fn probe(build: &str, names: &Names) -> String {
    let row = PARAMETERS.lines().find_map(|line| line.strip_prefix(build));
    let code = hex::decode(row.expect("a build in the matrix").trim()).expect("hex");
    skeleton(&code, names)
}

/// The builds in a matrix whose lines start with `contract`, each with its runtime.
fn builds<'a>(matrix: &'a str, contract: &str) -> Vec<(&'a str, Vec<u8>)> {
    let rows = matrix.lines().filter(|line| !line.starts_with('#'));
    rows.filter(|line| line.starts_with(contract))
        .filter_map(|line| line.rsplit_once('|'))
        .map(|(build, code)| (build, hex::decode(code.trim()).expect("hex")))
        .collect()
}

/// The declared parameters and the body of the function with this selector.
fn function<'a>(skeleton: &'a str, selector: &str) -> (&'a str, &'a str) {
    let line = (skeleton.lines()).find(|line| line.contains(&format!("selector={selector} ")));
    let line = line.unwrap_or_else(|| panic!("{selector} is missing in\n{skeleton}"));
    let (declaration, body) = line.split_once("*/").expect("a comment");
    let (_, params) = declaration.split_once('(').expect("a list");
    let (params, _) = params.split_once(") external").expect("a function");
    let body = body.trim_end().strip_suffix('}').expect("a body");
    (params, body.trim())
}

#[test]
fn functions_without_a_name_have_the_parameters_that_the_code_shows() {
    let out = probe("StructProbe 0.8.28 optimized", &Names::new());
    let (params, _) = function(&out, &selector("order((address,uint64,bytes),int24)"));
    assert!(params.starts_with("Struct_"), "{params}");
    assert!(params.contains(" calldata"), "{params}");
    // A struct without references is encoded like a list of its members.
    let (params, _) = function(&out, &selector("inPlace((uint128,address),bool)"));
    let types: Vec<&str> = (params.split(','))
        .filter_map(|param| param.split(' ').next())
        .collect();
    assert_eq!(types, ["uint128", "address", "bool"]);
    assert!(out.contains("the parameters of functions without a known name"));
}

#[test]
fn unknown_types_are_a_remark_and_not_a_declaration() {
    // Only the length of the array is read.
    let out = probe("ArrayProbe 0.7.6 optimized", &Names::new());
    let list = selector("counted(address[])");
    let line = out.lines().find(|line| line.contains(&list));
    let line = line.expect("the function");
    assert!(line.contains(&format!("unresolved_{}() external", &list[2..])));
    assert!(line.contains(" params=?[] "), "{line}");
}

#[test]
fn a_known_signature_is_not_replaced() {
    let signature = "words(bytes4,bytes32)";
    let out = probe("ValueProbe 0.8.28 optimized", &names(&[signature]));
    let id = &selector(signature)[2..];
    assert!(out.contains("function words(bytes4"), "{out}");
    assert!(!out.contains(&format!("unresolved_{id}")), "{out}");
}

#[test]
fn nothing_is_declared_without_the_code() {
    let code = [
        0x5f, 0x35, 0x60, 0xe0, 0x1c, 0x63, 1, 2, 3, 4, 0x14, 0x60, 16, 0x57, 0x5f, 0xfd,
    ];
    let analysis = analyze_bytecode(&[&code[..], &[0x5b, 0x00]].concat()).0;
    let none = BTreeMap::new();
    let out = emit_solidity_skeleton(&analysis, &none, &none);
    assert!(
        out.contains("function unresolved_01020304() external"),
        "{out}"
    );
}

/// What the code shows is enough: neither the parameters nor the body need the name.
#[test]
fn bodies_are_the_same_without_a_name() {
    const WRITTEN: &[&str] = &[
        "setCount(uint256)",
        "setBoth(address,bool)",
        "setNarrow(int64,bytes4)",
        "changeOwner(address)",
        "either(uint256)",
        "anywhere(uint256,uint256)",
        "around(uint256)",
        "secret(uint256)",
        "setAt(uint256,uint256)",
        "move(address,uint256)",
        "pause()",
        "exchange()",
        "next()",
    ];
    const CALLED: &[&str] = &[
        "pay(address,uint256)",
        "trySend(address,uint256)",
        "raw(address,uint256)",
        "rawData(address,uint256)",
        "give(address,address,uint256)",
        "ping(address)",
        "pair(address,uint256)",
        "around(address)",
        "balance(address)",
        "asksAfter(address)",
        "asksTwice(address,address)",
        "payOwner()",
        "withdraw()",
    ];
    for (matrix, contract, signatures) in [(WRITES, "Writes|", WRITTEN), (CALLS, "Calls|", CALLED)]
    {
        let builds = builds(matrix, contract);
        assert_eq!(builds.len(), 9);
        for (build, code) in builds {
            let with = skeleton(&code, &names(signatures));
            let without = skeleton(&code, &Names::new());
            for signature in signatures {
                let id = selector(signature);
                let (params, body) = function(&with, &id);
                assert!(!body.is_empty(), "{build} {signature}");
                assert_eq!(
                    function(&without, &id),
                    (params, body),
                    "{build} {signature}"
                );
            }
        }
    }
}

/// Damaged code must not crash the engine, whatever parameters it seems to have.
#[test]
fn damaged_code_is_no_problem() {
    let rows = PARAMETERS.lines().filter(|line| !line.starts_with('#'));
    for line in rows.step_by(12) {
        let (_, code) = line.rsplit_once(' ').expect("a build");
        let code = hex::decode(code).expect("hex");
        for end in (0..code.len()).step_by(401) {
            skeleton(&code[..end], &Names::new());
        }
        for at in (0..code.len()).step_by(503) {
            let mut code = code.clone();
            code[at] ^= 0x15;
            skeleton(&code, &Names::new());
        }
    }
}
