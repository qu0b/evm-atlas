//! The same bytecode gives the same report and the same skeleton every time.
//!
//! Catalogs are keyed by `codehash`, and whoever analyzes a contract again has to get what is stored. Each
//! hash table has a random seed of its own, so a result that depends on the order of one, for example because
//! a limit is reached in the middle of it, differs between two runs, also within one process.

mod hostile;

use evm_re::analyze_bytecode;
use evm_re::emit::emit_solidity_skeleton;
use hostile::{one_type_behind_many_slots, shifting_stacks, tables_behind_a_table};
use std::collections::BTreeMap;
use std::path::Path;

fn output(code: &[u8]) -> String {
    let (names, analysis) = (BTreeMap::new(), analyze_bytecode(code).0);
    let report = serde_json::to_string_pretty(&analysis).expect("a report is valid JSON");
    report + &emit_solidity_skeleton(&analysis, &names, &names)
}

fn assert_repeatable(name: &str, code: &[u8], runs: usize) {
    let first = output(code);
    for _ in 1..runs {
        let again = output(code);
        let mut lines = first.lines().zip(again.lines());
        let different = lines.find(|(a, b)| a != b);
        assert!(first == again, "{name}: {different:?}");
    }
}

fn golden_contracts() -> Vec<(String, Vec<u8>)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/golden/contracts");
    let mut found: Vec<_> = (std::fs::read_dir(dir).expect("the golden corpus"))
        .map(|entry| {
            let path = entry.expect("a file").path();
            let text = std::fs::read_to_string(&path).expect("text");
            let contract: serde_json::Value = serde_json::from_str(&text).expect("JSON");
            let code = contract["bytecode"].as_str().expect("bytecode");
            let code = hex::decode(code.trim_start_matches("0x")).expect("hex");
            (path.display().to_string(), code)
        })
        .collect();
    found.sort();
    found
}

/// Copies and overwrites pieces of `code`, so that jumps lead to other places and paths meet that never did.
fn damage(code: &mut [u8], random: &mut impl FnMut(usize) -> usize) {
    let len = code.len();
    for _ in 0..=random(20) {
        let (from, to) = (random(len), random(len));
        let size = random(100).min(len - from.max(to));
        code.copy_within(from..from + size, to);
        code[random(len)] = random(256) as u8;
    }
}

#[test]
fn contracts_and_damaged_copies_of_them() {
    let contracts = golden_contracts();
    assert!(contracts.len() >= 20, "{} contracts", contracts.len());
    let mut state = 1_u64;
    let mut random = |below: usize| {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        (state >> 33) as usize % below
    };
    for (name, code) in contracts {
        assert_repeatable(&name, &code, 4);
        for copy in 0..6 {
            let mut code = code.clone();
            damage(&mut code, &mut random);
            assert_repeatable(
                &format!("{name}, copy {copy}: {}", hex::encode(&code)),
                &code,
                4,
            );
        }
    }
}

/// Each of these reaches a limit of some engine, which takes seconds without optimizations.
#[test]
fn code_that_reaches_the_limits() {
    let prefix = [0x60, 0x80, 0x60, 0x40, 0x52];
    std::thread::scope(|scope| {
        scope.spawn(|| assert_repeatable("stacks", &shifting_stacks(), 2));
        scope.spawn(|| assert_repeatable("types", &one_type_behind_many_slots(), 2));
        for goes_back in [false, true] {
            scope.spawn(move || {
                assert_repeatable("tables", &tables_behind_a_table(&prefix, goes_back), 2)
            });
        }
    });
}
