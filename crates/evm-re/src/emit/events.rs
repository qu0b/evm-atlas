use crate::ContractAnalysis;
use crate::selector::EventTopic;
use std::collections::BTreeMap;
use std::fmt::Write;

fn topic_fragment(topic0: &str) -> String {
    let hex = topic0
        .strip_prefix("0x")
        .or_else(|| topic0.strip_prefix("0X"))
        .unwrap_or(topic0);
    let frag: String = hex.chars().take(8).collect();
    if frag.is_empty() {
        "unknown".to_string()
    } else {
        frag.to_ascii_lowercase()
    }
}

fn sort_name<'a>(ev: &'a EventTopic, ev_names: &'a BTreeMap<String, Vec<String>>) -> &'a str {
    ev_names
        .get(&ev.topic0)
        .and_then(|cands| cands.first())
        .map(String::as_str)
        .unwrap_or(ev.topic0.as_str())
}

pub(crate) fn write_events(
    out: &mut String,
    analysis: &ContractAnalysis,
    ev_names: &BTreeMap<String, Vec<String>>,
) {
    if analysis.dispatch.events.is_empty() {
        return;
    }

    let mut events: Vec<_> = analysis.dispatch.events.iter().collect();
    events.sort_by(|a, b| {
        sort_name(a, ev_names)
            .cmp(sort_name(b, ev_names))
            .then_with(|| a.topic0.cmp(&b.topic0))
            .then_with(|| a.log_arity.cmp(&b.log_arity))
            .then_with(|| a.pc.cmp(&b.pc))
    });

    let _ = writeln!(out, "    // --- Recovered Events ---");
    for ev in events {
        if let Some(name) = ev_names.get(&ev.topic0).and_then(|cands| cands.first()) {
            let _ = writeln!(
                out,
                "    event {name}; // topic0={} log_arity={}",
                ev.topic0, ev.log_arity
            );
        } else {
            let _ = writeln!(
                out,
                "    // event UnknownEvent_{} (LOG{}, topic0={})",
                topic_fragment(&ev.topic0),
                ev.log_arity,
                ev.topic0
            );
        }
    }
    let _ = writeln!(out);
}
