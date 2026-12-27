//! The same contract with its blocks in another order, and dead code between them.
//!
//! Where a block lies is the compiler's choice, and code that nothing leads to does nothing. So neither may
//! change what a report says about the contract.

use evm_re::analyze_bytecode;
use evm_re::ir::{SymbolicSummary, analyze_symbolic};
use std::collections::BTreeSet;

const MATRIX: &str = include_str!("fixtures/reordered_blocks/matrix.txt");

/// `Bought(uint256,address,uint256)`
const BOUGHT: &str = "0xd2728f908c7e0feb83c6278798370fcb86b62f236c9dbf1a3f541096c2159040";

/// The external functions of reordered.sol, by their selectors.
const FUNCTIONS: usize = 9;

/// Mode, code as solc wrote it, and code with its blocks in another order.
fn builds() -> Vec<(&'static str, Vec<u8>, Vec<u8>)> {
    let rows = MATRIX.lines().filter(|line| !line.starts_with('#'));
    let builds: Vec<_> = rows
        .map(|row| {
            let mut columns = row.split(' ');
            let mode = columns.next().unwrap();
            let mut code = || hex::decode(columns.next().unwrap()).unwrap();
            (mode, code(), code())
        })
        .collect();
    assert_eq!(builds.len(), 3);
    builds
}

/// Calls, static calls, delegate calls, creations, and selfdestructs.
fn operations(s: &SymbolicSummary) -> [usize; 5] {
    [
        s.external_call_count,
        s.staticcall_count,
        s.delegatecall_count,
        s.create_count,
        s.selfdestruct_count,
    ]
}

/// What the report says about the contract, without the addresses in the code. Storage is left out: the pass
/// that finds it takes some return addresses for slots, and those are other numbers in another order.
fn findings(code: &[u8]) -> [BTreeSet<String>; 5] {
    let report = analyze_bytecode(code).0;
    let (dispatch, proxy) = (&report.dispatch, &report.proxy);
    let functions = dispatch.functions.iter();
    let events = dispatch.events.iter();
    let other = [
        format!("fallback: {}", dispatch.has_fallback_or_receive),
        format!("operations: {:?}", operations(&report.symbolic)),
    ];
    let proxy = [
        format!("{:?}, {:?}", proxy.kind, proxy.static_target),
        format!("{:?}, {}", proxy.slots_to_probe, proxy.has_delegatecall),
    ];
    [
        functions
            .map(|f| format!("{} {:?}", f.selector, f.mutability))
            .collect(),
        events
            .map(|e| format!("{} {}", e.topic0, e.log_arity))
            .collect(),
        report.symbolic.revert_selectors.iter().cloned().collect(),
        proxy.into(),
        other.into(),
    ]
}

#[test]
fn the_order_of_the_blocks_and_dead_code_between_them_change_no_finding() {
    for (mode, original, reordered) in builds() {
        let [functions, events, errors, proxy, other] = findings(&original);
        assert_eq!(functions.len(), FUNCTIONS, "{mode}: {functions:?}");
        assert_eq!(events, BTreeSet::from([format!("{BOUGHT} 3")]), "{mode}");
        let expected = [functions, events, errors, proxy, other];
        assert_eq!(findings(&reordered), expected, "{mode}");
    }
}

/// The dead code is not harmless: whoever reads all bytes finds a lot in it.
#[test]
fn dead_code_looks_like_findings_to_whoever_reads_all_bytes() {
    for (mode, original, reordered) in builds() {
        let everything = |code: &[u8]| {
            let (_, insns, cfg) = analyze_bytecode(code);
            let logs = insns.iter().filter(|insn| insn.opcode.byte == 0xa1);
            (operations(&analyze_symbolic(&insns, &cfg)), logs.count())
        };
        assert_eq!(everything(&original), ([1, 0, 0, 0, 0], 0), "{mode}");
        let ([.., delegatecalls, _, selfdestructs], logs) = everything(&reordered);
        assert!(delegatecalls > 5 && selfdestructs > 5 && logs > 5, "{mode}");
    }
}
