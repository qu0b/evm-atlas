//! A list of events looks complete, so the report has to say how many logs it cannot show.

use evm_re::analyze_bytecode;

const TOPIC: &str = "7fddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

/// How many logs are not listed, and how many events are.
fn logs(code: &str) -> (usize, usize) {
    let code = hex::decode(code.replace(' ', "")).unwrap();
    let analysis = analyze_bytecode(&code).0;
    let listed = analysis.dispatch.events.len();
    let unlisted = analysis.symbolic.unlisted_logs;
    // Reports without them look as before.
    let json = serde_json::to_value(&analysis.symbolic).unwrap();
    assert_eq!(json.get("unlisted_logs").is_some(), unlisted > 0);
    (unlisted, listed)
}

#[test]
fn a_log_without_a_known_topic_is_counted() {
    for (what, code, expected) in [
        ("a constant", format!("{TOPIC} 5f5f a1 00"), (0, 1)),
        ("the caller chooses it", "600435 5f5f a1 00".into(), (1, 0)),
        ("it is in storage", "33 34 600554 5f5f a3 00".into(), (1, 0)),
        (
            "a hash of call data",
            "602460045f37 60245f20 5f5f a1 00".into(),
            (1, 0),
        ),
        ("a small number", "6001 5f5f a1 00".into(), (1, 0)),
        ("no topic at all", "5f5f a0 00".into(), (1, 0)),
        // Only the first one names the event.
        (
            "the second topic",
            format!("600435 {TOPIC} 5f5f a2 00"),
            (0, 1),
        ),
        (
            "one of each",
            format!("{TOPIC} 5f5f a1 600435 5f5f a1 5f5f a0 00"),
            (2, 1),
        ),
    ] {
        assert_eq!(logs(&code), expected, "{what}");
    }
}

/// `msg.sig` as the first topic of an anonymous event, as in the modifier `note` of MakerDAO:
/// `log4(0, 0, shl(224, shr(224, calldataload(0))), caller, calldataload(4), calldataload(36))`
#[test]
fn an_event_named_after_the_function_is_counted() {
    let note = "602435 600435 33 5f35 60e01c 60e01b 5f5f a4 00";
    assert_eq!(logs(note), (1, 0));
}

/// Two ways lead to one `LOG1`, and only one of them has a constant.
#[test]
fn a_shared_log_counts_if_one_way_does_not_know_the_topic() {
    // if (msg.value > 0) { push(TOPIC) } else { push(other) }; log1(0, 0, pop())
    for (other, expected) in [("600435", (1, 1)), ("600a 5b", (1, 1)), (TOPIC, (0, 1))] {
        let len = hex::decode(other.replace(' ', "")).unwrap().len();
        let other_way = 4 + len + 3;
        let end = other_way + 1 + 33;
        let code =
            format!("34 60{other_way:02x} 57 {other} 60{end:02x} 56 5b {TOPIC} 5b 5f5f a1 00");
        assert_eq!(logs(&code), expected, "{other}");
    }
}

#[test]
fn a_log_that_cannot_run_is_not_counted() {
    assert_eq!(
        logs(&format!("{TOPIC} 5f5f a1 00 5b 600435 5f5f a1 00")),
        (0, 1)
    );
}

/// Nobody knows what is on the stack where a computed jump leads.
#[test]
fn a_log_behind_a_jump_that_nobody_can_follow_is_counted() {
    for (leave, expected) in [("56", (1, 0)), ("00", (0, 0))] {
        assert_eq!(
            logs(&format!("600435 {leave} 5b 5f5f a1 00")),
            expected,
            "{leave}"
        );
    }
}
