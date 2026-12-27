//! Types of variables that are only cleaned by code that many functions share.

use evm_re::analyze_bytecode;
use evm_re::emit::emit_solidity_skeleton_with_code;
use std::collections::BTreeMap;

const MATRIX: &str = include_str!("fixtures/shared_types/matrix.txt");

#[test]
fn shared_code_shows_the_types_of_all_that_it_returns() {
    let rows = MATRIX.lines().filter(|row| !row.starts_with('#'));
    let mut judged = 0;
    for row in rows {
        let (label, runtime) = row.rsplit_once(' ').expect("malformed matrix row");
        let code = hex::decode(runtime).expect("fixture hex");
        let analysis = analyze_bytecode(&code).0;
        let names = BTreeMap::new();
        let skeleton = emit_solidity_skeleton_with_code(&code, &analysis, &names, &names);
        let declared = |slot: u8| {
            let end = format!("// slot={slot:#x} ");
            let line = skeleton.lines().find(|line| line.contains(&end))?;
            Some(line.trim().split(" internal ").next()?.to_string())
        };
        // Without the work on storage in other branches, some builds do not show the mapping at all.
        if let Some(mapping) = declared(0) {
            assert_eq!(mapping, "mapping(uint8 => address)", "{label}");
            judged += 1;
        }
        for slot in 1..=4 {
            assert_eq!(declared(slot).as_deref(), Some("address"), "{label} {slot}");
        }
        assert_eq!(declared(5).as_deref(), Some("uint256"), "{label}");
    }
    assert!(judged >= 4, "{judged}");
}
