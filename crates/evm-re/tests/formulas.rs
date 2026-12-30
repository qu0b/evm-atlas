//! Bodies of functions that compute one word from many others, each inside of the next: what a share in a pool is worth.
//!
//! `fixtures/formulas/matrix.txt` holds runtimes compiled from the source next to it.

use evm_re::emit::emit_solidity_skeleton_with_code;
use evm_re::{analyze_bytecode, keccak256_hex};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

const MATRIX: &str = include_str!("fixtures/formulas/matrix.txt");
const SIGNATURES: [&str; 6] = [
    "perShare()",
    "earned(address)",
    "worth(uint256)",
    "price(uint256,uint256)",
    "isLate(uint256)",
    "update(address)",
];

fn selector(signature: &str) -> String {
    keccak256_hex(signature.as_bytes())[..10].to_string()
}

/// The body of each function with one of these `signatures` in the skeleton of `code`. It is empty if there is none.
fn bodies(code: &[u8], signatures: &[String]) -> Vec<String> {
    let names = signatures.iter().map(|s| (selector(s), vec![s.clone()]));
    let names: BTreeMap<String, Vec<String>> = names.collect();
    let analysis = analyze_bytecode(code).0;
    let text = emit_solidity_skeleton_with_code(code, &analysis, &names, &BTreeMap::new());
    let body = |signature: &String| {
        let line = text.lines().find(|l| l.contains(&selector(signature)))?;
        let body = line.split_once("*/")?.1.trim().strip_suffix('}')?;
        Some(body.trim().to_string())
    };
    signatures.iter().filter_map(body).collect()
}

fn builds() -> Vec<(&'static str, Vec<u8>)> {
    let rows = MATRIX.lines().filter(|line| !line.starts_with('#'));
    rows.map(|row| {
        let (build, code) = row.split_once('|').unwrap();
        (build, hex::decode(code).unwrap())
    })
    .collect()
}

#[test]
fn a_formula_of_a_dozen_words_has_a_body() {
    let builds = builds();
    assert_eq!(builds.len(), 8);
    let signatures = SIGNATURES.map(str::to_string);
    for (build, code) in builds {
        let bodies = bodies(&code, &signatures);
        assert_eq!(bodies.len(), 6, "{build}");
        for (signature, body) in SIGNATURES.iter().zip(bodies) {
            assert!(!body.is_empty(), "{signature} has no body ({build})");
            if build == "solc 0.4.26 optimized" && *signature == "earned(address)" {
                // Without the checks of solc 0.8 it is what the source says.
                let per_share = "(slot_5 + ((((block.timestamp - slot_2) * slot_1) * 1000000000000000000) / slot_0))";
                let earned =
                    format!("(mapping_slot_6[arg0] * ({per_share} - mapping_slot_7[arg0]))");
                let whole = format!(
                    "unchecked {{ if (slot_0 == 0) {{ assembly {{ invalid() }} }} \
                     return ({earned} / 1000000000000000000) + mapping_slot_8[arg0]; }}"
                );
                assert_eq!(body, whole);
            }
        }
    }
}

/// Code of so many functions, each of which leaves the word that `body` computes from the number of the function.
fn functions(count: usize, body: impl Fn(usize) -> String) -> (Vec<u8>, Vec<String>) {
    let signatures: Vec<String> = (0..count).map(|i| format!("f{i}()")).collect();
    let bodies: Vec<String> = (0..count)
        .map(|i| format!("5b50{}5f5260205ff3", body(i)))
        .collect();
    // Each entry of the table has eleven bytes, and what comes in front of and behind it has ten.
    let mut at = 10 + 11 * count;
    let mut table = String::new();
    for (signature, body) in signatures.iter().zip(&bodies) {
        table += &format!("8063{}1461{at:04x}57", &selector(signature)[2..]);
        at += body.len() / 2;
    }
    let code = format!("5f3560e01c{table}5f5ffd0000{}", bodies.concat());
    (hex::decode(code).unwrap(), signatures)
}

/// What cannot be written in one way is tried in another one, at each level, so the time could double with each.
#[test]
fn words_inside_of_words_take_no_long_time() {
    let flags = |start: &str| {
        let mut code = start.to_string();
        for i in 1..22 {
            let op = if i % 2 == 0 { "16" } else { "17" };
            code += &format!("60{i:02x}5460{:02x}5410{op}", i + 1);
        }
        code
    };
    let sums = |start: &str| {
        let code = (1..22).map(|i| format!("60{i:02x}5401"));
        start.to_string() + &code.collect::<String>()
    };
    let squares = "5f54".to_string() + &"8002".repeat(22);
    // How many of 40 functions have a body: `GAS` has no name, and a square of a square is written four times.
    for (word, expected) in [
        (flags("5a5f5410"), 0),
        (flags("5f5460015410"), 40),
        (sums("5a"), 0),
        (sums("5f54"), 40),
        (squares, 0),
    ] {
        let (code, signatures) = functions(40, |_| word.clone());
        let start = Instant::now();
        let bodies = bodies(&code, &signatures);
        let written = bodies.iter().filter(|body| !body.is_empty()).count();
        assert_eq!((bodies.len(), written), (40, expected), "{word}");
        assert!(start.elapsed() < Duration::from_secs(20), "{word}");
    }
}

#[test]
fn damaged_code_does_not_panic() {
    let (_, code) = &builds()[6];
    let signatures = SIGNATURES.map(str::to_string);
    for len in (0..code.len()).step_by(61) {
        bodies(&code[..len], &signatures);
    }
    for at in (0..code.len()).step_by(67) {
        let mut code = code.clone();
        code[at] ^= 0x01;
        bodies(&code, &signatures);
    }
}
