//! Events of contracts that are too large for the first exploration.

use evm_re::analysis::DiagnosticKind;
use evm_re::analyze_bytecode;

const TOPIC: [u8; 32] = [0x5a; 32];

/// Calls a function of `blocks` blocks from `calls` places. Then one more function emits the event, with a
/// topic that its caller pushes, or that comes from the calldata if it is not `known`.
fn program(calls: usize, blocks: usize, known: bool) -> Vec<u8> {
    program_with_text(calls, blocks, known, b"")
}

/// The same with a `text` in front of the function that emits the event. If there is one, the code copies it.
fn program_with_text(calls: usize, blocks: usize, known: bool, text: &[u8]) -> Vec<u8> {
    const CALL: usize = 8;
    let copy = if text.is_empty() { 0 } else { 7 };
    let long = calls * CALL + copy + if known { 33 } else { 3 } + 4;
    let text_at = long + 1 + blocks + 1;
    let emit = text_at + text.len();
    let mut code = Vec::new();
    let push2 = |code: &mut Vec<u8>, pc: usize| {
        code.push(0x61);
        code.extend(u16::try_from(pc).unwrap().to_be_bytes());
    };
    for at in 0..calls {
        push2(&mut code, at * CALL + CALL - 1); // the return address
        push2(&mut code, long);
        code.extend([0x56, 0x5b]);
    }
    if !text.is_empty() {
        code.extend([0x60, text.len() as u8]);
        push2(&mut code, text_at);
        code.extend([0x5f, 0x39]); // codecopy(0, text_at, text.len())
    }
    if known {
        code.push(0x7f);
        code.extend(TOPIC);
    } else {
        code.extend([0x60, 0x04, 0x35]); // calldataload(4)
    }
    push2(&mut code, emit);
    code.push(0x56);
    assert_eq!(code.len(), long);
    code.extend(vec![0x5b; blocks + 1]);
    code.push(0x56);
    code.extend(text);
    code.extend([0x5b, 0x5f, 0x5f, 0xa1, 0x00]); // log1(0, 0, topic)
    code
}

fn events(code: &[u8]) -> (Vec<String>, usize) {
    let dispatch = analyze_bytecode(code).0.dispatch;
    let topics = dispatch.events.into_iter().map(|event| event.topic0);
    (topics.collect(), dispatch.cfa_states_explored)
}

#[test]
fn an_event_behind_the_first_limit_is_found() {
    let topic = format!("0x{}", "5a".repeat(32));
    let (found, states) = events(&program(30, 100, true));
    assert_eq!(found, std::slice::from_ref(&topic));
    assert!(states < 24_000);
    let (found, states) = events(&program(300, 100, true));
    assert_eq!(
        states, 24_000,
        "the program is too small to reach the limit"
    );
    assert_eq!(found, [topic]);
}

#[test]
fn an_event_that_no_exploration_reaches_is_found() {
    // More states than the higher limit. What is not reached by then is entered with an unknown state.
    let topic = format!("0x{}", "5a".repeat(32));
    assert_eq!(events(&program(1000, 100, true)).0, [topic]);
    assert!(events(&program(1000, 100, false)).0.is_empty());
}

/// Where data seems to begin matters only for code that no known path leads to.
#[test]
fn an_event_that_runs_is_found_behind_data() {
    let topic = format!("0x{}", "5a".repeat(32));
    for calls in [30, 300] {
        let code = program_with_text(calls, 100, true, b"TEXT 42");
        assert_eq!(events(&code).0, std::slice::from_ref(&topic), "{calls}");
    }
}

#[test]
fn a_topic_that_nobody_knows_is_not_guessed() {
    assert!(events(&program(300, 100, false)).0.is_empty());
}

#[test]
fn truncated_programs_do_not_panic() {
    let code = program(300, 100, true);
    for len in (0..code.len())
        .step_by(97)
        .chain(code.len() - 8..code.len())
    {
        events(&code[..len]);
    }
}

/// Without a note, "nothing found" and "stopped before it was found" look the same.
#[test]
fn a_report_says_that_a_limit_cut_it_short() {
    let is_cut_off = |code: &[u8]| {
        let notes = analyze_bytecode(code).0.diagnostics;
        let cut = DiagnosticKind::ExplorationCap;
        (notes.iter()).any(|note| note.pass == "symbolic" && note.kind == cut)
    };
    // 200,000 states, far more than any exploration visits.
    assert!(is_cut_off(&program(2_000, 100, true)));
    // The first limit is reached here, but not the higher one.
    assert!(!is_cut_off(&program(300, 100, true)));
    assert!(!is_cut_off(&program(30, 100, true)));
}
