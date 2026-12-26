//! Scoring recovered control flow against hand-written traces of small contracts.

use evm_eval::flow::{FlowReport, MissKind, TracedCall, TracedContract, score_flow, score_lines};
use serde_json::json;

const SELECTOR: &str = "0xaabbccdd";
/// Selector test at pc 0x0f that jumps to the function at pc 0x14, else a revert.
const DISPATCHER: &str = "60003560e01c8063aabbccdd14601457600080fd";
const ENTER: &str = "15:20";
/// 0x14: call the helper at 0x1c, which returns to 0x1a.
const CALLS_HELPER: &str = "5b601a601c565b005b56";
/// 0x14: jump to an address from calldata. 0x19: a possible target.
const JUMPS_TO_CALLDATA: &str = "5b600435565b00";

fn score(body: &str, selector: &str, jumps: &[&str]) -> Result<FlowReport, String> {
    score_flow(&TracedContract {
        codehash: "0x01".into(),
        bytecode: format!("0x{DISPATCHER}{body}"),
        calls: jumps
            .iter()
            .map(|jumps| TracedCall {
                selector: selector.into(),
                jumps: (*jumps).into(),
            })
            .collect(),
    })
}

#[test]
fn a_followed_call_and_return_is_covered() {
    let report = score(CALLS_HELPER, SELECTOR, &["15:20 25:28 29:26"]).unwrap();
    let counts = &report.counts;
    assert_eq!(
        (counts.functions, counts.entered, counts.covered),
        (1, 1, 1)
    );
    assert_eq!((counts.blocks, counts.blocks_reached), (3, 3));
    assert_eq!(
        (counts.claimed_complete, counts.claimed_complete_wrongly),
        (1, 0)
    );
    // Only the return takes its target from the stack.
    assert_eq!(
        (counts.computed_jumps, counts.computed_jumps_resolved),
        (1, 1)
    );
    assert!(report.misses.is_empty() && report.unresolved_jumps.is_empty());
}

#[test]
fn a_block_behind_an_unknown_target_is_missed() {
    let report = score(JUMPS_TO_CALLDATA, SELECTOR, &["15:20 24:25"]).unwrap();
    let [miss] = &report.misses[..] else {
        panic!("{report:?}");
    };
    assert_eq!(miss.kind, MissKind::UnknownTarget);
    assert_eq!((miss.from_block, miss.to_block), (0x14, 0x19));
    assert!(!miss.claimed_complete);
    assert_eq!(report.unresolved_jumps, [(0x14, 0x19)]);
    assert_eq!((report.counts.blocks, report.counts.blocks_reached), (2, 1));
    assert_eq!(
        (
            report.counts.covered,
            report.counts.claimed_complete_wrongly
        ),
        (0, 0)
    );
}

#[test]
fn a_taken_branch_that_the_analysis_excludes_contradicts_it() {
    // if (0) goto 0x1b. No EVM takes this jump: the trace stands for a condition evaluated wrongly.
    let report = score("5b6000601b57005b00", SELECTOR, &["15:20 25:27"]).unwrap();
    assert_eq!(report.misses.len(), 1);
    assert_eq!(report.misses[0].kind, MissKind::ExcludedBranch);
    assert_eq!(report.counts.claimed_complete_wrongly, 1);
}

#[test]
fn only_what_ran_after_the_entry_belongs_to_the_function() {
    let report = score(JUMPS_TO_CALLDATA, SELECTOR, &["24:25 15:20"]).unwrap();
    assert!(report.misses.is_empty());
    assert_eq!((report.counts.blocks, report.counts.covered), (1, 1));
    // It is still a jump of the contract.
    assert_eq!(report.unresolved_jumps, [(0x14, 0x19)]);
}

#[test]
fn blocks_that_run_into_the_next_one_are_followed() {
    let report = score("5b5b5b00", SELECTOR, &[ENTER]).unwrap();
    assert_eq!((report.counts.blocks, report.counts.blocks_reached), (3, 3));
}

#[test]
fn calls_are_attributed_by_selector_and_merged() {
    let report = score(JUMPS_TO_CALLDATA, "0xAABBCCDD", &[ENTER, "15:20 24:25"]).unwrap();
    assert_eq!((report.counts.functions, report.counts.blocks), (1, 2));

    for selector in ["", "0x11223344"] {
        let report = score(JUMPS_TO_CALLDATA, selector, &["15:20 24:25"]).unwrap();
        assert_eq!(
            (report.counts.functions, report.counts.computed_jumps),
            (0, 1)
        );
        assert!(report.misses.is_empty());
    }
}

#[test]
fn a_reported_entry_that_never_ran_is_listed() {
    let report = score(CALLS_HELPER, SELECTOR, &["15:16"]).unwrap();
    assert_eq!((report.counts.functions, report.counts.entered), (1, 0));
    assert_eq!(report.not_entered, [SELECTOR]);
}

#[test]
fn a_target_without_a_block_is_not_decoded() {
    let report = score(JUMPS_TO_CALLDATA, SELECTOR, &["15:20 24:9999"]).unwrap();
    assert_eq!(report.misses[0].kind, MissKind::NotDecoded);
}

#[test]
fn malformed_input_is_an_error_and_truncated_code_is_not() {
    for jumps in ["15", "15:", "x:20", "15:-1", "15:20:3"] {
        let err = score(CALLS_HELPER, SELECTOR, &[jumps]).unwrap_err();
        assert!(
            err.contains("0x01") && err.contains("malformed jump"),
            "{err}"
        );
    }
    assert!(score("5", SELECTOR, &[]).is_err());
    let whole = format!("{DISPATCHER}{CALLS_HELPER}");
    for end in (0..=whole.len()).step_by(2) {
        let contract = TracedContract {
            codehash: "0x01".into(),
            bytecode: whole[..end].into(),
            calls: vec![TracedCall {
                selector: SELECTOR.into(),
                jumps: "15:20 25:28 29:26 7:7 99:0".into(),
            }],
        };
        score_flow(&contract).unwrap();
    }
}

#[test]
fn lines_are_scored_in_a_stable_order() {
    let line = |hash: &str| {
        let calls = json!([{"selector": SELECTOR, "jumps": "15:20 25:28 29:26"}]);
        let bytecode = format!("0x{DISPATCHER}{CALLS_HELPER}");
        json!({"codehash": hash, "bytecode": bytecode, "calls": calls}).to_string()
    };
    let input = format!("{}\n\n{}\n{}\n", line("0x03"), line("0x01"), line("0x02"));
    let one = score_lines(&input, 1).unwrap();
    let hashes: Vec<&str> = one.iter().map(|r| r.codehash.as_str()).collect();
    assert_eq!(hashes, ["0x01", "0x02", "0x03"]);
    assert_eq!(one, score_lines(&input, 0).unwrap());
    assert_eq!(one, score_lines(&input, 8).unwrap());
    assert!(score_lines(&format!("{input}{{}}"), 2).is_err());
}
